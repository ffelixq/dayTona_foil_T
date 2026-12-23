"""Look at a downloaded project without running any of it, and print what was found as one JSON line.

Usage: look.py PROJECT [PYPI_NAME]      (runs in the sandbox, standard library only)
"""
import json
import os
import re
import sys
import zipfile

SKIP = {".git", "node_modules", ".saferun-wheels", "test", "tests", "docs", "examples", "venv", ".venv", "__pycache__"}
MANIFESTS = ("package.json", "pyproject.toml", "setup.py", "requirements.txt", "index.html")
LANGUAGES = {"go.mod": "Go", "Cargo.toml": "Rust", "pom.xml": "Java", "build.gradle": "Java", "build.gradle.kts": "Java",
             "composer.json": "PHP", "Gemfile": "Ruby", "CMakeLists.txt": "C or C++", "Package.swift": "Swift",
             "pubspec.yaml": "Dart", "mix.exs": "Elixir"}
WEB = (("flask", re.compile(r"^(\w+)\s*(?::[^=\n]+)?=\s*(?:flask\.)?Flask\(", re.M)),
       ("fastapi", re.compile(r"^(\w+)\s*(?::[^=\n]+)?=\s*(?:fastapi\.)?FastAPI\(", re.M)),
       ("streamlit", re.compile(r"^\s*(?:import|from)\s+(streamlit)\b", re.M)),
       ("gradio", re.compile(r"^\s*(?:import|from)\s+(gradio)\b", re.M)))
SCRIPT = re.compile(r"""['"]\s*([\w.-]+)\s*=\s*[\w.]+:[\w.]+\s*(?:\[[^\]]*\])?['"]""")


def read(path, limit=200000):
    try:
        if os.path.islink(path):
            return ""
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read(limit)
    except OSError:
        return ""


def node(root):
    try:
        data = json.loads(read(os.path.join(root, "package.json"), 1000000))
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    text = lambda v: v if isinstance(v, str) else ""  # noqa: E731
    table = lambda v: {str(k): x for k, x in v.items() if isinstance(x, str)} if isinstance(v, dict) else {}  # noqa: E731
    name = text(data.get("name"))
    bins = data.get("bin")
    bins = {name.rsplit("/", 1)[-1]: bins} if isinstance(bins, str) else table(bins)
    return {"name": name, "scripts": table(data.get("scripts")), "bin": bins, "private": data.get("private") is True,
            "deps": sorted({**table(data.get("dependencies")), **table(data.get("devDependencies"))})[:400],
            "library": bool(data.get("main") or data.get("exports") or data.get("module")
                            or os.path.exists(os.path.join(root, "index.js")))}


def python_apps(root):
    """Files that define a web app, nearest to the top first."""
    found = []
    for folder, inside, files in os.walk(root):
        depth = os.path.relpath(folder, root).count(os.sep) + (folder != root)
        inside[:] = sorted(d for d in inside if d not in SKIP and not d.startswith(".")) if depth < 2 else []
        for name in sorted(files)[:60]:
            if name.endswith(".py"):
                path = os.path.relpath(os.path.join(folder, name), root)
                text = read(os.path.join(root, path))
                for kind, pattern in WEB:
                    match = pattern.search(text)
                    if match:
                        found.append({"kind": kind, "file": path, "object": match.group(1), "depth": depth})
                        break
    order = {"app.py": 0, "main.py": 1, "streamlit_app.py": 0, "server.py": 2, "wsgi.py": 2, "__init__.py": 3}
    return sorted(found, key=lambda f: (f["depth"], order.get(os.path.basename(f["file"]), 5)))[:5]


def python(root):
    setup = read(os.path.join(root, "setup.py")) + read(os.path.join(root, "setup.cfg"))
    pyproject = read(os.path.join(root, "pyproject.toml"))
    scripts = SCRIPT.findall(setup)
    section = re.search(r"^\[project\.scripts\]\s*$(.*?)(?=^\[|\Z)", pyproject, re.M | re.S)
    if section:
        scripts += re.findall(r"""^\s*["']?([\w.-]+)["']?\s*=""", section.group(1), re.M)
    scripts += re.findall(r"^\s*([\w.-]+)\s*=\s*[\w.]+:[\w.]+\s*$", read(os.path.join(root, "setup.cfg")), re.M)
    top = sorted(f for f in os.listdir(root) if f.endswith(".py") and os.path.isfile(os.path.join(root, f)))
    return {"package": bool(setup or re.search(r"^\[(project|build-system)\]", pyproject, re.M)),
            "requirements": os.path.exists(os.path.join(root, "requirements.txt")),
            "scripts": list(dict.fromkeys(scripts))[:10], "top": top[:40], "apps": python_apps(root)}


def wheel(root, name):
    """Read a PyPI package's own description and commands out of its wheel."""
    folder = os.path.join(root, ".saferun-wheels")
    want = re.sub(r"[-_.]+", "-", name).lower()
    for item in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        if not item.endswith(".whl") or re.sub(r"[-_.]+", "-", item.split("-", 1)[0]).lower() != want:
            continue
        try:
            with zipfile.ZipFile(os.path.join(folder, item)) as archive:
                names = archive.namelist()
                meta = next((n for n in names if n.endswith(".dist-info/METADATA")), None)
                entry = next((n for n in names if n.endswith(".dist-info/entry_points.txt")), None)
                description = archive.read(meta)[:40000].decode("utf-8", "replace") if meta else ""
                text = archive.read(entry)[:20000].decode("utf-8", "replace") if entry else ""
        except (OSError, zipfile.BadZipFile):
            return {}
        section = re.search(r"^\[console_scripts\]\s*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
        scripts = re.findall(r"^\s*([\w.-]+)\s*=", section.group(1), re.M) if section else []
        summary = re.search(r"^Summary:\s*(.+)$", description, re.M)
        body = re.split(r"\r?\n\r?\n", description, maxsplit=1)
        return {"scripts": scripts[:10], "files": names[:80],
                "readme": (summary.group(1) + "\n\n" if summary else "") + (body[1] if len(body) > 1 else "")}
    return {}


def projects(root):
    """Folders inside a collection that look like projects of their own."""
    out = []
    for folder, inside, files in os.walk(root):
        rel = os.path.relpath(folder, root)
        inside[:] = sorted(d for d in inside if d not in SKIP and not d.startswith("."))
        if rel != "." and any(m in files for m in MANIFESTS):
            out.append(rel.replace(os.sep, "/"))
            inside[:] = []
        if rel.count(os.sep) >= 2:
            inside[:] = []
        if len(out) >= 40:
            break
    return out


def main():
    root = sys.argv[1]
    names = sorted(os.listdir(root))
    print(json.dumps({
        "files": [n for n in names if n not in (".git", ".saferun-wheels")][:200],
        "node": node(root) if "package.json" in names else None, "python": python(root),
        "wheel": wheel(root, sys.argv[2]) if len(sys.argv) > 2 else {},
        "languages": sorted({LANGUAGES[n] for n in names if n in LANGUAGES}), "projects": projects(root)}))


main()
