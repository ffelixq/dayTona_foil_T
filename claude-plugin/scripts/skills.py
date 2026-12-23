"""Find a skill on this computer and collect its text for SafeRun's AI to read."""
from __future__ import annotations

import hashlib
import json
import os
import re

MAX_FILES = 40
MAX_FILE = 60_000
MAX_TOTAL = 200_000
SCRIPT_TYPES = (".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".ps1", ".bat", ".php")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def config_dir() -> str:
    return os.environ.get("CLAUDE_CONFIG_DIR") or os.path.expanduser("~/.claude")


def _parents(cwd: str):
    cwd = os.path.abspath(cwd or ".")
    while True:
        yield cwd
        up = os.path.dirname(cwd)
        if up == cwd:
            return
        cwd = up


def locate(name: str, cwd: str) -> str | None:
    """The skill's folder (or its single command file), or None if it isn't a file we can find."""
    plugin, _, short = name.rpartition(":")
    if not NAME.match(short) or (plugin and not NAME.match(plugin.split("/")[-1])):
        return None
    home = config_dir()
    places = []
    if plugin:
        places += _plugin_roots(plugin)
        places = [os.path.join(p, "skills", short) for p in places] + \
                 [os.path.join(p, "commands", short + ".md") for p in places]
    else:
        for folder in [home, *(os.path.join(p, ".claude") for p in _parents(cwd))]:
            places += [os.path.join(folder, "skills", short), os.path.join(folder, "commands", short + ".md")]
    for place in places:
        if os.path.isfile(place) or os.path.isfile(os.path.join(place, "SKILL.md")):
            return os.path.realpath(place)
    return None


def _plugin_roots(plugin: str) -> list[str]:
    try:
        with open(os.path.join(config_dir(), "plugins", "installed_plugins.json"), encoding="utf-8") as f:
            listed = json.load(f).get("plugins", {})
    except (OSError, ValueError, AttributeError):
        return []
    roots = []
    for key, entries in listed.items():
        if key.split("@")[0] == plugin and isinstance(entries, list):
            roots += [e["installPath"] for e in entries if isinstance(e, dict) and isinstance(e.get("installPath"), str)]
    return roots


def collect(path: str) -> tuple[dict, list, str, bool]:
    """(text files, scripts, fingerprint of everything, whether all text fitted)."""
    if os.path.isfile(path):
        names = [path]
        root = os.path.dirname(path)
    else:
        root = path
        names = []
        for folder, inside, files in os.walk(path):
            inside[:] = [d for d in inside if d not in (".git", "node_modules")]
            names += [os.path.join(folder, f) for f in files]
        names.sort(key=lambda p: (os.path.basename(p) != "SKILL.md", not p.endswith(".md"), p))
    digest, texts, scripts, total, complete = hashlib.sha256(), {}, [], 0, True
    for name in names:
        relative = os.path.relpath(name, root)
        try:
            with open(name, "rb") as f:
                data = f.read()
        except OSError:
            complete = False
            continue
        digest.update(relative.encode() + b"\0" + hashlib.sha256(data).digest())
        if name.endswith(SCRIPT_TYPES) or data.startswith(b"#!"):
            scripts.append(relative)
        if b"\0" in data[:4000]:
            continue
        if len(texts) >= MAX_FILES or len(data) > MAX_FILE or total + len(data) > MAX_TOTAL:
            complete = False
            continue
        texts[relative] = data.decode("utf-8", "replace")
        total += len(data)
    return texts, scripts, digest.hexdigest(), complete
