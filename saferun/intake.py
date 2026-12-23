"""Parse and validate what a user pastes into SafeRun.

Accepted:
- a public GitHub repository URL (optionally /tree/<ref>/<subdir>)
- an npm package: ``npm:left-pad``, ``npm:@scope/name@1.2.3``, or an npmjs.com URL
- a PyPI package: ``pip:requests``, ``pip:requests==2.32.0``, or a pypi.org URL

Everything is fetched inside the sandbox, never on the SafeRun server. Inputs
are matched against strict patterns, so nothing a user types reaches a shell
unquoted.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

GITHUB = re.compile(r"^/(?P<owner>[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/(?P<repo>[A-Za-z0-9._-]{1,100}?)(?:\.git)?"
                    r"(?:/tree/(?P<ref>[A-Za-z0-9._/-]{1,200}))?/?$")
NPM_NAME = re.compile(r"^(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]{0,213}$")
NPM_VERSION = re.compile(r"^[0-9A-Za-z.+_-]{1,64}$")
PIP_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$")
PIP_VERSION = re.compile(r"^[0-9A-Za-z.+!_-]{1,64}$")


class IntakeError(ValueError):
    """The input isn't something SafeRun can check. The message is safe to show."""


@dataclass(frozen=True)
class Target:
    kind: str            # github | npm | pip
    name: str            # owner/repo, or package name
    version: str | None  # git ref or package version
    url: str             # canonical link shown to the user

    @property
    def label(self) -> str:
        return f"{self.name}@{self.version}" if self.version else self.name


def parse(raw: str) -> Target:
    text = (raw or "").strip()
    if not text or len(text) > 300:
        raise IntakeError("Paste a GitHub link, or a package such as npm:left-pad or pip:requests.")
    lower = text.lower()
    if lower.startswith(("npm:", "npm ")):
        return _npm(text[4:].strip())
    if lower.startswith(("pip:", "pypi:", "pip ")):
        return _pip(text.split(":", 1)[1].strip() if ":" in text[:5] else text[4:].strip())
    if "://" not in text and text.startswith(("github.com/", "www.github.com/")):
        text = "https://" + text
    if "://" in text:
        parts = urlsplit(text)
        if parts.scheme != "https" or parts.username or parts.password or parts.port:
            raise IntakeError("Use a plain https:// link.")
        host = (parts.hostname or "").lower()
        download = _download(host, parts.path)
        if download:
            return download
        if host in ("github.com", "www.github.com"):
            return _github(parts.path)
        if host in ("www.npmjs.com", "npmjs.com"):
            match = re.match(r"^/package/(?P<name>(?:@[^/]+/)?[^/]+)(?:/v/(?P<version>[^/]+))?/?$", parts.path)
            if not match:
                raise IntakeError("That npm link doesn't point to a package.")
            return _npm(match["name"] + ("@" + match["version"] if match["version"] else ""))
        if host in ("pypi.org", "www.pypi.org"):
            match = re.match(r"^/project/(?P<name>[^/]+)(?:/(?P<version>[^/]+))?/?$", parts.path)
            if not match:
                raise IntakeError("That PyPI link doesn't point to a project.")
            return _pip(match["name"] + ("==" + match["version"] if match["version"] else ""))
        raise IntakeError("SafeRun checks GitHub repositories and npm or PyPI packages for now.")
    raise IntakeError("Paste a GitHub link, or prefix a package with npm: or pip:.")


# Download links, so a click on "Download ZIP" or a package file can be checked first.
GH_ARCHIVE = re.compile(r"^/(?P<owner>[A-Za-z0-9-]{1,39})/(?P<repo>[A-Za-z0-9._-]{1,100})/"
                        r"(?:archive/(?P<ref>.+?)\.(?:zip|tar\.gz)|(?:zipball|tarball)/(?P<ref2>.+))$")
CODELOAD = re.compile(r"^/(?P<owner>[A-Za-z0-9-]{1,39})/(?P<repo>[A-Za-z0-9._-]{1,100})/"
                      r"(?:zip|tar\.gz|legacy\.zip|legacy\.tar\.gz)/(?P<ref>.+)$")
NPM_TARBALL = re.compile(r"^/(?P<name>(?:@[^/]+/)?[^/@]+)/-/(?P<file>[^/]+)\.tgz$")
PYPI_FILE = re.compile(r"^/packages/(?:[^/]+/)+(?P<file>[^/]+?)(?P<ext>\.tar\.gz|\.zip|\.whl)$")
REF = re.compile(r"^[A-Za-z0-9._/+-]{1,200}$")


def _download(host: str, path: str) -> Target | None:
    """Map a download link to the project it comes from, or None if it isn't one."""
    if host in ("github.com", "www.github.com", "codeload.github.com"):
        match = (CODELOAD if host == "codeload.github.com" else GH_ARCHIVE).match(path)
        if not match:
            return None
        ref = match.groupdict().get("ref") or match.groupdict().get("ref2") or ""
        ref = re.sub(r"^refs/(?:heads|tags)/", "", ref)
        if not REF.match(ref) or ".." in ref:
            raise IntakeError("That download link names a branch SafeRun can't read.")
        owner, repo = match["owner"], match["repo"]
        return Target("github", f"{owner}/{repo}", ref, f"https://github.com/{owner}/{repo}/tree/{ref}")
    if host == "registry.npmjs.org":
        match = NPM_TARBALL.match(path)
        if not match:
            return None
        name, file = match["name"], match["file"]
        base = name.split("/")[-1]
        if not file.startswith(base + "-"):
            raise IntakeError("That npm download link doesn't match its package name.")
        return _npm(f"{name}@{file[len(base) + 1:]}")
    if host == "files.pythonhosted.org":
        match = PYPI_FILE.match(path)
        if not match:
            return None
        file = match["file"]
        if match["ext"] == ".whl":
            parts = file.split("-")
            if len(parts) < 5:
                raise IntakeError("That PyPI file name isn't a valid wheel.")
            name, version = parts[0], parts[1]
        else:
            name, _, version = file.rpartition("-")
        return _pip(f"{name.replace('_', '-')}=={version}")
    return None


def _github(path: str) -> Target:
    match = GITHUB.match(path)
    if not match:
        raise IntakeError("That GitHub link doesn't look like a repository.")
    owner, repo, ref = match["owner"], match["repo"], match["ref"]
    if ref and (".." in ref or ref.startswith("/")):
        raise IntakeError("That branch name isn't supported.")
    url = f"https://github.com/{owner}/{repo}" + (f"/tree/{ref}" if ref else "")
    return Target("github", f"{owner}/{repo}", ref, url)


def _npm(spec: str) -> Target:
    name, version = spec, None
    at = spec.rfind("@")
    if at > 0:
        name, version = spec[:at], spec[at + 1:]
    name = name.lower()
    if not NPM_NAME.match(name) or (version is not None and not NPM_VERSION.match(version)):
        raise IntakeError("That isn't a valid npm package name.")
    return Target("npm", name, version, f"https://www.npmjs.com/package/{name}" + (f"/v/{version}" if version else ""))


def _pip(spec: str) -> Target:
    name, _, version = spec.partition("==")
    name, version = name.strip(), (version.strip() or None)
    if not PIP_NAME.match(name) or (version is not None and not PIP_VERSION.match(version)):
        raise IntakeError("That isn't a valid PyPI package name.")
    return Target("pip", name, version, f"https://pypi.org/project/{name}/" + (f"{version}/" if version else ""))
