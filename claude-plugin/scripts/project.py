"""Find which public GitHub repo a folder came from, and whether its install files still match it.

Nothing here runs git: a folder from a stranger can carry git settings that start programs, so the
few files needed are read directly.
"""
from __future__ import annotations

import os
import re
import urllib.error
import urllib.request
from urllib.parse import quote

from commands import github

MANIFESTS = ("package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
             ".npmrc", ".yarnrc.yml", "requirements.txt", "pyproject.toml", "setup.py", "setup.cfg", "uv.lock",
             "poetry.lock", "Pipfile", "Pipfile.lock")


def _read(path: str, limit: int = 5_000_000) -> bytes | None:
    try:
        with open(path, "rb") as f:
            return f.read(limit)
    except OSError:
        return None


class Offline(Exception):
    """GitHub couldn't be reached, so the files couldn't be compared."""


def published(url: str) -> bytes | None:
    """The file on GitHub, or None if it isn't there (or the repo is private)."""
    try:
        with urllib.request.urlopen(url, timeout=10) as response:
            return response.read(5_000_000)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise Offline from error
    except Exception as error:  # noqa: BLE001 - offline, cut off or garbled
        raise Offline from error


REVIEW = "Look at which packages it lists before going on."


def source(folder: str, get=published) -> tuple[str | None, str, str]:
    """(target, "", "") when SafeRun can test this folder's published copy, else (None, why not, what to do)."""
    present = [name for name in MANIFESTS if os.path.isfile(os.path.join(folder, name))]
    if not present:
        return None, "SafeRun couldn't find which packages it would install", REVIEW
    config = (_read(os.path.join(folder, ".git", "config")) or b"").decode("utf-8", "replace")
    match = re.search(r'\[remote "origin"\][^\[]*?\burl\s*=\s*(\S+)', config)
    repo = github(match[1]) if match else None
    if not repo:
        return None, "this folder isn't the top of a public GitHub repo, so SafeRun has nothing to test it against", REVIEW
    head = (_read(os.path.join(folder, ".git", "HEAD")) or b"").decode("utf-8", "replace").strip()
    branch = head.removeprefix("ref: refs/heads/") if head.startswith("ref: refs/heads/") else ""
    if not branch:
        return None, "this folder isn't on a branch SafeRun can download", \
            "Switch to a branch that is on GitHub, then try again."
    repo = repo.split("/tree/")[0]
    base = repo.replace("https://github.com/", "https://raw.githubusercontent.com/") + "/" + quote(branch) + "/"
    for name in present:
        try:
            copy = get(base + name)
        except Offline:
            return None, "GitHub didn't answer, so SafeRun couldn't compare this folder with its published copy", \
                "Check your internet connection and try again."
        if copy is None:
            return None, f"{name} isn't on GitHub for this branch, or the repo is private", \
                "Push it to a public repo first, or look at which packages it lists."
        if copy != _read(os.path.join(folder, name)):
            return None, (f"{name} here differs from the copy on GitHub, so testing the GitHub copy wouldn't cover "
                          "what gets installed"), "Look at what changed in it before going on."
    return f"{repo}/tree/{branch}", "", ""
