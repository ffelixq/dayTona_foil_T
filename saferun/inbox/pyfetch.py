"""Download Python packages without running any of their code. Prints one JSON line about what it got.

Usage: pyfetch.py DEST SPECS.json [PROJECT]      (runs in the sandbox while PyPI is reachable)

``pip download`` runs a source package's setup.py to read its metadata. That would run untrusted
code before the lock-down and out of sight. So pip only fetches ready-made wheels here; anything
published as source is saved as a file straight from PyPI and first runs in the watched install.
With PROJECT, the names in its requirements.txt are fetched too.
"""
import ast
import concurrent.futures
import configparser
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import urllib.parse
import urllib.request

from pip._vendor.packaging.requirements import InvalidRequirement, Requirement
from pip._vendor.packaging.version import InvalidVersion, Version

PLAIN = re.compile(r"^[A-Za-z0-9][\w.-]*\s*(\[[^\]]*\])?\s*[^@]*$")
MAX_BYTES = 100 * 1024 * 1024


def requirement_lines(path, project, seen):
    real = os.path.realpath(path)
    if real in seen or not real.startswith(os.path.realpath(project) + os.sep):
        return []
    seen.add(real)
    try:
        with open(real, encoding="utf-8-sig", errors="replace") as handle:
            text = handle.read(200000).replace("\\\n", " ")
    except OSError:
        return []
    out = []
    for line in text.splitlines():
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        include = re.match(r"^(?:-r|--requirement)[\s=]+(\S+)$", line)
        if include:
            out += requirement_lines(os.path.join(os.path.dirname(real), include.group(1)), project, seen)
        elif line:
            out.append(re.sub(r"\s+--hash[=\s]\S+", "", line).strip())
    return out


def declared(project):
    """Dependencies a project lists in setup.cfg, setup.py or Poetry's table, read as text and never run."""
    out = []
    config = configparser.ConfigParser(interpolation=None)
    try:
        config.read(os.path.join(project, "setup.cfg"), encoding="utf-8")
        out += config.get("options", "install_requires", fallback="").splitlines()
        out += config.get("options", "setup_requires", fallback="").splitlines()
    except (configparser.Error, UnicodeDecodeError):
        pass
    try:
        with open(os.path.join(project, "setup.py"), encoding="utf-8", errors="replace") as handle:
            tree = ast.parse(handle.read(500000))
    except (OSError, SyntaxError, ValueError):
        tree = ast.Module(body=[], type_ignores=[])
    lists = {node.targets[0].id: node.value for node in ast.walk(tree)
             if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg in ("install_requires", "setup_requires"):
            value = lists.get(node.value.id) if isinstance(node.value, ast.Name) else node.value
            if isinstance(value, (ast.List, ast.Tuple)):
                out += [e.value for e in value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
    try:
        import tomllib
        with open(os.path.join(project, "pyproject.toml"), "rb") as handle:
            poetry = tomllib.load(handle).get("tool", {}).get("poetry", {}).get("dependencies", {})
        out += [name for name in poetry if name.lower() != "python"]
    except (OSError, ValueError, ImportError, AttributeError):
        pass
    return [line.strip() for line in out if line.strip() and not line.strip().startswith("#")]


def parse(spec):
    """A plain "name version" requirement, or None for links, local folders and pip options."""
    if spec.startswith(("-", ".", "/")) or not PLAIN.match(spec):
        return None
    try:
        requirement = Requirement(spec)
    except InvalidRequirement:
        return None
    return None if requirement.url else requirement


def wheels(dest, specs):
    done = subprocess.run([sys.executable, "-m", "pip", "download", "-q", "--disable-pip-version-check",
                           "--only-binary", ":all:", "-d", dest, *map(str, specs)], capture_output=True, text=True)
    return done.returncode == 0, done.stderr[-2000:]


def get(url, limit):
    with urllib.request.urlopen(url, timeout=30) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise OSError("too large")
    return data


def source(dest, requirement):
    """Save a source package from PyPI, checked against its published hash. Returns what it needs."""
    name = urllib.parse.quote(requirement.name)
    releases = json.loads(get(f"https://pypi.org/pypi/{name}/json", 50 * 1024 * 1024))["releases"]
    versions = {}
    for text, files in releases.items():
        if any(f["packagetype"] == "sdist" and not f.get("yanked") for f in files):
            try:
                versions[Version(text)] = text
            except InvalidVersion:
                pass
    wanted = sorted(requirement.specifier.filter(versions))
    if not wanted:
        raise LookupError("Could not find a version that satisfies the requirement")
    text = versions[wanted[-1]]
    chosen = next(f for f in releases[text] if f["packagetype"] == "sdist")
    if urllib.parse.urlsplit(chosen["url"]).hostname != "files.pythonhosted.org":
        raise OSError("unexpected download address")
    data = get(chosen["url"], MAX_BYTES)
    if hashlib.sha256(data).hexdigest() != chosen["digests"]["sha256"]:
        raise OSError("the download didn't match its published hash")
    path = os.path.join(dest, os.path.basename(chosen["filename"]))
    with open(path, "wb") as handle:
        handle.write(data)
    info = json.loads(get(f"https://pypi.org/pypi/{name}/{urllib.parse.quote(text)}/json", 5 * 1024 * 1024))["info"]
    return list(info.get("requires_dist") or []) + build_needs(path)


def build_needs(path):
    try:
        import tomllib
        with tarfile.open(path) as archive:
            for member in archive:
                if member.isfile() and member.name.count("/") == 1 and member.name.endswith("/pyproject.toml"):
                    data = tomllib.loads(archive.extractfile(member).read(200000).decode("utf-8", "replace"))
                    return [r for r in data.get("build-system", {}).get("requires", []) if isinstance(r, str)]
    except Exception:  # noqa: BLE001 - it is only a hint; the install will say what is missing
        pass
    return []


def wanted_here(requirement):
    return requirement.marker is None or requirement.marker.evaluate({"extra": ""})


def main():
    dest = sys.argv[1]
    with open(sys.argv[2], encoding="utf-8") as handle:
        specs = json.load(handle)
    if len(sys.argv) > 3:
        specs += requirement_lines(os.path.join(sys.argv[3], "requirements.txt"), sys.argv[3], set())
        specs += declared(sys.argv[3])
    os.makedirs(dest, exist_ok=True)
    result = {"source": [], "skipped": [], "missing": []}
    queue = []
    for spec in dict.fromkeys(specs):
        requirement = parse(spec)
        if requirement is None:
            result["skipped"].append(spec[:200])
        elif wanted_here(requirement):
            queue.append(requirement)
    for _ in range(3):  # a source package can need further source packages
        if not queue or wheels(dest, queue)[0]:
            break
        following = []

        def one(requirement):
            ok, output = wheels(dest, [requirement])
            if ok:
                return None
            try:
                return requirement, source(dest, requirement), None
            except Exception as error:  # noqa: BLE001
                return requirement, [], f"{output} {error}"
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            for item in pool.map(one, queue[:150]):
                if item is None:
                    continue
                requirement, needs, problem = item
                if problem is not None:
                    result["missing"].append({"spec": str(requirement), "why": problem[-600:]})
                    continue
                result["source"].append(str(requirement))
                following += [r for r in map(parse, needs) if r is not None and wanted_here(r)]
        queue = following
    print(json.dumps(result))


main()
