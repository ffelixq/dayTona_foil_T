"""The SafeRun pipeline: fetch, plant bait, install and run under watch, decide, explain.

It drives a sandbox through ``Box`` (a Daytona sandbox in production, a local
temp folder in tests) and reports progress through ``emit`` as it goes, so the
web page can show a live feed:

    {"type": "stage", "stage": "install", "state": "running" | "done" | "failed", "note": "..."}
    {"type": "event", "event": {...}}          # one observation, see saferun.trace
    {"type": "preview", "url": "...", "port": 3000}
    {"type": "promise", "promise": {...}}
    {"type": "verdict", "report": {...}}

Network plan (fail closed):
1. ``registries``: download the project and its dependencies with install
   scripts switched off. Nothing from the project runs yet.
2. ``blocked``: plant bait, start the egress trap, then run install scripts
   and the app under strace.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import re
import shlex
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Protocol

from . import start as starting
from . import trace as tracing
from .analyst import Analyst
from .bait import BaitKit, make_kit
from .intake import Target
from .verdict import decide

INBOX = Path(__file__).resolve().parent / "inbox"
WORK = "/tmp/saferun"
PROXY_PORT = 8899
POLL_S = 1.0
RUN_LIMIT_S = 300
CLI_LIMIT_S = 40
INSTALL_LIMIT_S = 240

Emit = Callable[[dict], Awaitable[None]]


class Box(Protocol):
    id: str

    async def exec(self, command: str, *, cwd: str | None = None, env: dict | None = None, timeout: int = 120) -> Any: ...
    async def upload(self, files: dict[str, bytes]) -> None: ...
    async def start_background(self, command: str, *, session: str | None = None) -> tuple[str, str]: ...
    async def set_network(self, mode: str) -> None: ...
    async def preview_url(self, port: int, seconds: int = 3600) -> str: ...
    async def download(self, path: str) -> bytes: ...


@dataclass
class Session:
    box: Box
    target: Target
    emit: Emit
    analyst: Analyst
    home: str = ""
    project: str = ""
    kit: BaitKit | None = None
    env: dict[str, str] = field(default_factory=dict)
    events: list[dict] = field(default_factory=list)
    transparent: bool = False
    network_mode: str = "unknown"
    visits: list = field(default_factory=list)
    proxy_offset: int = 0
    proxy_id: int = 1
    notes: list[str] = field(default_factory=list)
    fetch_error: str = ""
    trap_ok: bool = False
    timings: dict[str, float] = field(default_factory=dict)
    readme: str = ""
    manifests: str = ""
    listing: str = ""
    facts: dict = field(default_factory=dict)
    branch: str = ""
    allow_transparent: bool = True
    wrapped: set = field(default_factory=set)

    def env_prefix(self) -> str:
        return "env " + " ".join(f"{k}={shlex.quote(v)}" for k, v in self.env.items())

    async def background(self, command: str, log: str, done: str, out: str) -> None:
        """Run command under strace in the background; touch ``done`` when it exits."""
        traced = tracing.strace_command(command, log, cwd=self.project)
        self.wrapped.add(("bash -c " + command)[:400])
        await self.sh(f"rm -f {done} {log}")
        await self.box.start_background(
            f"{self.env_prefix()} bash -c {shlex.quote(traced)} > {out} 2>&1; touch {done}")

    async def stage(self, stage: str, state: str, note: str = "") -> None:
        await self.emit({"type": "stage", "stage": stage, "state": state, "note": note})

    async def sh(self, command: str, *, timeout: int = 120, cwd: str | None = None, env: dict | None = None):
        return await self.box.exec(command, cwd=cwd, env=env, timeout=timeout)


# ---------------------------------------------------------------------- setup

async def prepare(s: Session) -> None:
    s.home = (await s.sh('printf %s "$HOME"')).output.strip() or "/home/daytona"
    s.project = s.home.rstrip("/") + "/project"
    await s.sh(f"rm -rf {WORK} && mkdir -p {WORK}")
    files = {f"{WORK}/{name}": (INBOX / name).read_bytes() for name in
             ("egress.py", "setup.sh", "exercise.py", "look.py", "pyfetch.py", "load.py", "load.js")}
    await s.box.upload(files)
    bundle = (await s.sh(f"sh {WORK}/setup.sh {WORK}", timeout=60)).output.strip().splitlines()[-1:]
    bundle_path = bundle[0] if bundle and bundle[0].endswith(".crt") else ""
    root = (await s.sh("if [ $(id -u) = 0 ]; then echo root; elif sudo -n true 2>/dev/null; then echo sudo; else echo no; fi")).output.strip()
    s.transparent = root in ("root", "sudo") and s.allow_transparent
    s.env = {
        "HOME": s.home, "LANG": "C.UTF-8",
        "HTTP_PROXY": f"http://127.0.0.1:{PROXY_PORT}", "HTTPS_PROXY": f"http://127.0.0.1:{PROXY_PORT}",
        "http_proxy": f"http://127.0.0.1:{PROXY_PORT}", "https_proxy": f"http://127.0.0.1:{PROXY_PORT}",
        "NO_PROXY": "localhost,127.0.0.1", "no_proxy": "localhost,127.0.0.1", "NODE_USE_ENV_PROXY": "1",
        "npm_config_update_notifier": "false", "PIP_DISABLE_PIP_VERSION_CHECK": "1",
    }
    base_path = (await s.sh('printf %s "$PATH"')).output.strip() or "/usr/local/bin:/usr/bin:/bin"
    # Commands the AI suggests (e.g. "quick-stats sample.csv") should find what the install put in place.
    s.env["PATH"] = f"{s.home}/.venv-saferun/bin:{s.project}/node_modules/.bin:{base_path}"
    if bundle_path:
        s.env.update({"SSL_CERT_FILE": bundle_path, "REQUESTS_CA_BUNDLE": bundle_path, "CURL_CA_BUNDLE": bundle_path,
                      "NODE_EXTRA_CA_CERTS": f"{WORK}/ca/ca.crt", "PIP_CERT": bundle_path})
    else:
        s.notes.append("We couldn't set up HTTPS inspection, so encrypted traffic was only logged by destination.")


FIREWALL = r"""
set -e
ok=0
for t in iptables ip6tables; do
  command -v $t >/dev/null 2>&1 || continue
  $t -A OUTPUT -o lo -j ACCEPT
  $t -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || \
    $t -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
  $t -A OUTPUT -j REJECT
  ok=1
done
[ $ok = 1 ]
"""

EGRESS_CHECK = ("import socket,sys\n"
                "bad=[]\n"
                "for host in ('1.1.1.1','8.8.8.8','registry.npmjs.org','github.com','api.groq.com'):\n"
                "    try:\n"
                "        socket.create_connection((host,443),3).close(); bad.append(host)\n"
                "    except OSError:\n"
                "        pass\n"
                "print('OPEN '+','.join(bad) if bad else 'BLOCKED')\n")


async def egress_blocked(s: Session) -> bool:
    """True only if no outside address answers on port 443 from inside the sandbox."""
    await s.box.upload({f"{WORK}/egress_check.py": EGRESS_CHECK.encode()})
    out = (await s.sh(f"python3 {WORK}/egress_check.py", timeout=40)).output.strip()
    return out.endswith("BLOCKED")


async def lock_network(s: Session) -> str:
    """Cut the sandbox off from the internet and prove it. Returns how:
    "provider" (Daytona network policy), "firewall" (rules inside the sandbox) or "open" (failed)."""
    from .sandbox.daytona import NetworkPolicyUnavailable

    try:
        await asyncio.wait_for(s.box.set_network("blocked"), 20)
        if await egress_blocked(s):
            return "provider"
    except (NetworkPolicyUnavailable, asyncio.TimeoutError):
        pass  # Daytona Tier 1 and 2: no per-sandbox policy, so lock it from inside
    try:
        return await _firewall(s)
    except Exception:  # noqa: BLE001 - a lock we can't confirm counts as no lock
        return "open"


async def _firewall(s: Session) -> str:
    root = (await s.sh("id -u")).output.strip() == "0"
    sudo = "" if root else "sudo -n "
    await s.box.upload({f"{WORK}/firewall.sh": FIREWALL.encode()})
    await s.sh(f"{sudo}sh {WORK}/firewall.sh", timeout=30)
    alive = (await s.sh("echo alive", timeout=20)).output.strip() == "alive"
    if alive and await egress_blocked(s):
        return "firewall"
    return "open"


async def start_trap(s: Session) -> bool:
    sudo = "" if (await s.sh("id -u")).output.strip() == "0" else "sudo -n "
    args = f"{PROXY_PORT} {WORK}/egress.jsonl {WORK}/ca"
    if s.transparent:
        args += " --transparent 80,443 --dns 53"
        await s.sh(f"{sudo}sh -c 'cp /etc/resolv.conf {WORK}/resolv.conf.orig 2>/dev/null; "
                   f"echo nameserver 127.0.0.1 > /etc/resolv.conf'")
    await s.box.start_background(f"{sudo}python3 {WORK}/egress.py {args} > {WORK}/egress.out 2>&1")
    for _ in range(20):
        ready = (await s.sh(f"grep -c ready {WORK}/egress.jsonl 2>/dev/null || true")).output.strip()
        if ready and ready != "0":
            return True
        await asyncio.sleep(0.25)
    s.notes.append("The traffic trap didn't start, so SafeRun couldn't see what it tried to send.")
    return False


async def monitoring_works(s: Session, watcher: "Watcher") -> bool:
    """Checked at the end of a run: a trap that never started or died (the code under test might
    kill it) or a missing trace means SafeRun was partly blind, so the result can't be an all-clear."""
    ok = True
    if not s.trap_ok:
        ok = False
    elif not (await s.sh(f"pgrep -f '{WORK}/egress[.]py' >/dev/null && echo alive")).output.strip():
        s.notes.append("The traffic trap stopped during the run (the code may have stopped it), so SafeRun "
                       "couldn't see everything it tried to send.")
        ok = False
    for phase in watcher.parsers:
        log = f"{WORK}/trace-{phase}.log"
        if not (await s.sh(f"test -s {log} && echo yes")).output.strip():
            s.notes.append(f"SafeRun's activity recorder didn't capture the {phase} step, so it couldn't see "
                           "which files and programs that step used.")
            ok = False
    return ok


async def plant_bait(s: Session) -> None:
    s.kit = make_kit(s.home, s.project)
    await s.box.upload(s.kit.files())
    await s.sh("chmod 600 " + " ".join(shlex.quote(p) for p in s.kit.paths()) + " 2>/dev/null; true")


# ---------------------------------------------------------------------- fetch

MAX_PROJECT_MB = 300


def fetch_problem(kind: str, output: str, version: str | None = None) -> str:
    """Turn a failed download's output into a plain reason and what to do next."""
    o = (output or "").lower()
    if kind == "github":
        if "remote branch" in o and "not found" in o:
            return (f"Couldn't download it: the repository has no branch or tag called \"{version}\". "
                    "Check the spelling, or paste the repository's main page link.")
        if "repository not found" in o or "could not read username" in o or "authentication" in o:
            return ("Couldn't download it: that GitHub repository doesn't exist or is private. "
                    "SafeRun can only check public repositories. Check the link opens without signing in.")
        if "timed out" in o or "timeout" in o:
            return "Couldn't download it in time. The repository may be very large. Try a smaller repository."
        return "Couldn't download it from GitHub. Check the link is public and try again in a minute."
    if "notarget" in o or "could not find a version" in o and version:
        return f"Couldn't download it: version {version} doesn't exist. Check the version, or leave it out."
    if "404" in o or "no matching distribution" in o or "not found" in o or "could not find" in o:
        what = "npm" if kind == "npm" else "PyPI"
        ver = f" version {version}" if version else ""
        return f"Couldn't download it: {what} has no package with that name{ver}. Check the spelling."
    return f"Couldn't download it from {'npm' if kind == 'npm' else 'PyPI'}. Try again in a minute."


async def fetch(s: Session) -> bool:
    t, p = s.target, shlex.quote(s.project)
    if t.kind == "github":
        if not await clone(s):
            return False
        size = (await s.sh(f"du -sm {p} 2>/dev/null | cut -f1")).output.strip()
        if size.isdigit() and int(size) > MAX_PROJECT_MB:
            s.fetch_error = (f"It's too big to check: about {size} MB, and SafeRun's limit is {MAX_PROJECT_MB} MB. "
                             "Nothing was run. Try a smaller repository or a single package.")
            return False
    elif t.kind == "npm":
        spec = shlex.quote(t.name + (f"@{t.version}" if t.version else ""))
        # stderr apart: npm's notices ("new major version available") must not be read as the file name
        result = await s.sh(f"mkdir -p {p} && cd {p} && npm pack {spec} --loglevel error --no-update-notifier "
                            f">/tmp/pack.txt 2>/tmp/pack.err && tar xzf ./*.tgz --strip-components=1 && rm -f ./*.tgz; "
                            f"rc=$?; cat /tmp/pack.err; exit $rc", timeout=120)
        if result.exit_code != 0:
            s.fetch_error = fetch_problem("npm", result.output, t.version)
            return False
    elif t.kind == "pip":
        spec = shlex.quote(t.name + (f"=={t.version}" if t.version else ""))
        await s.sh(f"mkdir -p {p}")
        got = await fetch_python(s, [t.name + (f"=={t.version}" if t.version else "")])
        if got is None or got["missing"]:
            s.fetch_error = fetch_problem("pip", got["missing"][0]["why"] if got else "", t.version)
            return False
    elif t.kind == "bundle":  # a fixed version SafeRun made itself; t.url is the fix check's id
        kept = get_bundle(t.url)
        if not kept:
            s.fetch_error = ("The fixed version is no longer kept (SafeRun keeps it for an hour, and a restart "
                             "clears it). Go back to the original check and press Fix and re-run again.")
            return False
        await s.sh(f"mkdir -p {p} {WORK}")
        await s.box.upload({f"{WORK}/fixed.tgz": kept[1]})
        if (await s.sh(f"tar xzf {WORK}/fixed.tgz -C {p} --no-same-owner")).exit_code != 0:
            s.fetch_error = "The fixed version couldn't be unpacked, so nothing was run. Make the fix again."
            return False
    elif t.kind == "local":  # SafeRun's own demo projects, read from this server and uploaded
        root = Path(t.url)
        files = {f"{s.project}/{f.relative_to(root)}": f.read_bytes() for f in sorted(root.rglob("*"))
                 if f.is_file() and "node_modules" not in f.parts}
        await s.sh(f"mkdir -p {p}")
        await s.box.upload(files)
    # Dependencies, with install scripts off, while registries are reachable. Python
    # dependencies are read from pyproject.toml here on the server (tomllib), so no
    # project code runs to work them out.
    python_deps = ["setuptools", "wheel"]
    pyproject = (await s.sh(f"cat {p}/pyproject.toml 2>/dev/null | head -c 100000")).output
    if pyproject.strip():
        import tomllib

        try:
            data = tomllib.loads(pyproject)
            python_deps += [d for d in data.get("project", {}).get("dependencies", []) if isinstance(d, str)][:60]
            python_deps += [d for d in data.get("build-system", {}).get("requires", []) if isinstance(d, str)][:20]
        except (tomllib.TOMLDecodeError, AttributeError):
            pass
    # What a user of a published package gets doesn't include its development tools.
    omit = "--omit=dev " if t.kind == "npm" else ""
    await s.sh(f"cd {p} && if [ -f package.json ]; then npm install {omit}--ignore-scripts --no-audit --no-fund "
               f"--silent; fi; true", timeout=INSTALL_LIMIT_S)
    is_python = (await s.sh(f"cd {p} && ls pyproject.toml setup.py requirements.txt 2>/dev/null")).output.strip()
    if t.kind == "pip":
        await fetch_python(s, python_deps)
    elif is_python:
        got = await fetch_python(s, python_deps, project=True)
        if got is None:
            s.notes.append("Downloading its Python dependencies took too long, so some may be missing.")
        elif got["skipped"]:
            s.notes.append("Some Python dependencies are links or local folders, which SafeRun doesn't download: "
                           + ", ".join(got["skipped"][:3]))
    s.readme = (await s.sh(f"cd {p} && cat README* readme* 2>/dev/null | head -c 20000")).output
    s.manifests = (await s.sh(f"cd {p} && for f in package.json pyproject.toml setup.py setup.cfg requirements.txt; do "
                              f"[ -f $f ] && echo \"--- $f\" && head -c 4000 $f; done; true")).output
    s.listing = (await s.sh(f"cd {p} && find . -path ./node_modules -prune -o -path ./.git -prune -o "
                            f"-path ./.saferun-wheels -prune -o -type f -print | head -80")).output
    looked = (await s.sh(f"python3 {WORK}/look.py {p}" + (f" {shlex.quote(t.name)}" if t.kind == "pip" else ""),
                         timeout=60)).output
    try:
        s.facts = json.loads(looked.strip().splitlines()[-1])
    except (ValueError, IndexError):
        s.facts = {}
    wheel = s.facts.get("wheel") or {}
    if wheel.get("readme"):  # a PyPI package describes itself inside its wheel
        s.readme, s.listing = wheel["readme"][:20000], "\n".join(wheel.get("files") or [])
    return True


async def clone(s: Session) -> bool:
    """Clone a GitHub repository. In /tree/a/b/c the branch may be "a", "a/b" or "a/b/c"; the rest is a folder."""
    t, p = s.target, shlex.quote(s.project)
    repo = shlex.quote(t.url.split("/tree/")[0] + ".git")
    branch, folder = t.version, ""
    if t.version and "/" in t.version:
        listed = (await s.sh(f"GIT_TERMINAL_PROMPT=0 timeout 40 git ls-remote --heads --tags {repo} 2>&1", timeout=60)).output
        names = {line.split("\t", 1)[1].split("/", 2)[-1] for line in listed.splitlines() if "\trefs/" in line}
        parts = t.version.strip("/").split("/")
        for n in range(len(parts), 0, -1):
            if "/".join(parts[:n]) in names:
                branch, folder = "/".join(parts[:n]), "/".join(parts[n:])
                break
    ref = f"--branch {shlex.quote(branch)} " if branch else ""
    dest = f"{WORK}/clone" if folder else p
    result = await s.sh(f"GIT_TERMINAL_PROMPT=0 timeout 110 git clone --depth 1 --single-branch {ref}"
                        f"{repo} {dest} 2>&1", timeout=120)
    if result.exit_code != 0:
        out = result.output + (" timed out" if result.exit_code == 124 else "")
        s.fetch_error = fetch_problem("github", out, branch)
        return False
    s.branch = (await s.sh(f"git -C {dest} rev-parse --abbrev-ref HEAD 2>/dev/null")).output.strip()
    if folder:
        # realpath keeps a link inside the repository from pointing anywhere else in the sandbox.
        moved = await s.sh(f"src=$(realpath {dest}/{shlex.quote(folder)}) && [ -d \"$src\" ] && "
                           f"case \"$src\" in $(realpath {dest})/*) mv \"$src\" {p};; *) exit 1;; esac")
        if moved.exit_code != 0:
            s.fetch_error = (f"Couldn't check it: the repository has no folder called \"{folder}\" on the branch "
                             f"\"{branch}\". Open the folder on GitHub and copy the link from there.")
            return False
    return True


async def fetch_python(s: Session, specs: list[str], *, project: bool = False) -> dict | None:
    """Download Python packages without running any of their code. None if it didn't finish."""
    await s.box.upload({f"{WORK}/specs.json": json.dumps(specs).encode()})
    out = (await s.sh(f"python3 {WORK}/pyfetch.py {shlex.quote(s.project)}/.saferun-wheels {WORK}/specs.json"
                      + (f" {shlex.quote(s.project)}" if project else ""), timeout=INSTALL_LIMIT_S)).output
    try:
        got = json.loads(out.strip().splitlines()[-1])
        return got if isinstance(got, dict) and "missing" in got else None
    except (ValueError, IndexError):
        return None


READ_INSTRUCTIONS = r"""
import json, os, sys
names = {"skill.md", "claude.md", "agents.md", "gemini.md", ".cursorrules", "copilot-instructions.md"}
found, complete = {}, True
for folder, inside, files in os.walk(sys.argv[1]):
    inside[:] = [d for d in inside if d not in (".git", "node_modules", ".saferun-wheels")]
    for name in sorted(files):
        path = os.path.join(folder, name)
        if name.lower() not in names or os.path.islink(path):
            continue
        data = open(path, "rb").read(80001)
        if len(found) >= 25 or len(data) > 80000:
            complete = False
            continue
        found[os.path.relpath(path, sys.argv[1])] = data.decode("utf-8", "replace")
print(json.dumps({"files": found, "complete": complete}))
"""


async def read_instructions(s: Session) -> dict | None:
    """AI read of any text in the project that tells an AI assistant what to do. None if there is none.
    It is reported beside the verdict and never changes it."""
    await s.box.upload({f"{WORK}/instructions.py": READ_INSTRUCTIONS.encode()})
    out = (await s.sh(f"python3 {WORK}/instructions.py {shlex.quote(s.project)}", timeout=30)).output
    try:
        found = json.loads(out.strip().splitlines()[-1])
        files, complete = dict(found["files"]), bool(found["complete"])
    except (ValueError, IndexError, KeyError, TypeError):
        return {"files": 1, "reviewed": False, "concerns": []}  # couldn't look, so don't claim a clean read
    if not files and complete:
        return None
    review = await s.analyst.review_instructions(files)
    return {**review, "reviewed": review["reviewed"] and complete}


def install_command(s: Session) -> str:
    if s.target.kind == "pip":
        return (f"python3 -m venv {s.home}/.venv-saferun && . {s.home}/.venv-saferun/bin/activate && "
                f"pip install -q --no-index --find-links .saferun-wheels "
                + shlex.quote(s.target.name + (f"=={s.target.version}" if s.target.version else "")))
    # npm rebuild runs the install scripts of every dependency and of the project itself.
    return ("if [ -f package.json ]; then npm rebuild --foreground-scripts; fi; "
            "if [ -f pyproject.toml ] || [ -f setup.py ]; then python3 -m venv ~/.venv-saferun && "
            ". ~/.venv-saferun/bin/activate && pip install -q --no-index --find-links .saferun-wheels . ; "
            "elif [ -f requirements.txt ]; then python3 -m venv ~/.venv-saferun && . ~/.venv-saferun/bin/activate && "
            "pip install -q --no-index --find-links .saferun-wheels -r requirements.txt; fi; true")


INSTALL_RC = f"{WORK}/install.rc"


def with_exit_code(command: str) -> str:
    """Record whether installation itself failed, without hiding what it did before failing."""
    return f"set -o pipefail; ( set -e; {command.removesuffix('; true')} ); echo $? > {INSTALL_RC}"


# ---------------------------------------------------------------------- watching

class Watcher:
    """Polls the strace and trap logs in the sandbox and turns new lines into events."""

    def __init__(self, s: Session) -> None:
        self.s = s
        self.parsers: dict[str, tuple[tracing.TraceParser, int]] = {}
        self._next = len(s.events) + 1

    def add(self, phase: str) -> str:
        log = f"{WORK}/trace-{phase}.log"
        parser = tracing.TraceParser(kit=self.s.kit, home=self.s.home, project=self.s.project)
        self.parsers[phase] = (parser, 0)
        return log

    async def poll(self) -> list[dict]:
        new: list[dict] = []
        for phase, (parser, offset) in list(self.parsers.items()):
            chunk = (await self.s.sh(f"tail -c +{offset + 1} {WORK}/trace-{phase}.log 2>/dev/null | head -c 400000",
                                     timeout=30)).output
            if not chunk:
                continue
            self.parsers[phase] = (parser, offset + len(chunk.encode()))
            for event in parser.feed(chunk):
                event["phase"] = phase
                new.append(event)
        chunk = (await self.s.sh(f"tail -c +{self.s.proxy_offset + 1} {WORK}/egress.jsonl 2>/dev/null | head -c 400000",
                                 timeout=30)).output
        if chunk:
            complete = chunk[:chunk.rfind("\n") + 1]
            self.s.proxy_offset += len(complete.encode())
            phase = next(reversed(self.parsers), "run")
            for event in tracing.proxy_events(complete.splitlines(), kit=self.s.kit):
                event["phase"] = phase
                new.append(event)
        new = [e for e in new if not _wrapper_noise(e, self.s)]
        for event in new:
            if event["kind"] == "exec":
                event["target"] = event["target"].replace(self.s.home, "~")
        for event in new:
            event["id"] = f"E{self._next}"
            self._next += 1
            event["says"] = narrate(event, self.s.kit)
            self.s.events.append(event)
            await self.s.emit({"type": "event", "event": event})
        return new


BORING_PROGRAMS = {"cut", "tr", "uname", "getopt", "lsb_release", "rustc", "cat", "ls", "sed", "grep", "awk",
                   "head", "tail", "dirname", "basename", "readlink", "which", "env", "id", "mkdir", "cp", "mv",
                   "rm", "touch", "true", "sleep", "date", "git", "gcc", "cc", "ld", "make", "sort", "uniq"}


def _boring(event: dict, s: Session) -> bool:
    kind, target = event["kind"], str(event.get("target", ""))
    if kind in ("file_write", "file_delete") and not (event.get("bait") or event.get("sensitive")):
        if not target.startswith(("/", "~")) or target.startswith(("/tmp/", "~/.venv-saferun", "~/.cache", "<project>/")):
            return True
    if kind == "exec" and not event.get("leaks"):
        program = target.split(" ", 1)[0].rsplit("/", 1)[-1]
        from .verdict import SHELL_TRICKS, SUSPICIOUS_PROGRAMS
        if any(t in target for t in SHELL_TRICKS) or program in SUSPICIOUS_PROGRAMS:
            return False
        if program in BORING_PROGRAMS or "ensurepip" in target or "pip install" in target or "-m venv" in target:
            return True
        if "/.venv-saferun/bin/python" in target and " -c " not in target:
            return True
    return False


# The sandbox provider's own agent keeps talking to its home base; once the trap answers
# DNS for the whole sandbox, those lookups show up too. They are not the tested code.
INFRA_SUFFIXES = (".daytona.io", ".daytonaproxy01.net")


def _wrapper_noise(event: dict, s: Session) -> bool:
    if _boring(event, s):
        return True
    host = str(event.get("host") or "").lower().rstrip(".")
    if event["kind"] in ("dns", "connect", "send") and not event.get("leaks") and not event.get("pid") \
            and host.endswith(INFRA_SUFFIXES):
        return True
    if event["kind"] == "exec" and event["target"].startswith("node ") and (
            "/bin/npm " in event["target"] or "npm-cli.js" in event["target"]):
        return True  # npm's own launcher, already shown as "npm ..."
    if event["kind"] == "exec" and (event["target"] in s.wrapped or event["target"].startswith("strace ")):
        return True
    if event["kind"] in ("connect", "send") and event.get("via") != "proxy" and str(event.get("port")) == str(PROXY_PORT):
        return True
    if event["kind"] == "connect" and event.get("local") and event.get("port") in (53, 80, 443, PROXY_PORT):
        return True  # programs talking to our own traps; the trap log reports the real destination
    if event["kind"] == "dns" and event.get("via") != "dns trap" and s.transparent:
        return True  # the trap's own DNS log is the better record
    return False


def narrate(event: dict, kit: BaitKit | None) -> str:
    """One plain-English line for the live feed. Templates, so it is instant and free."""
    labels = {item.key: item.label for item in kit.items} if kit else {}
    kind, target = event["kind"], event["target"]
    if event.get("leaks"):
        what = " and ".join(labels.get(k, k) for k in event["leaks"])
        where = event.get("host") or target
        return f"🚨 Tried to send {what} to {where}"
    if kind == "file_read" and event.get("bait"):
        return f"⚠️ Opened {labels.get(event['bait'], target)} (bait)"
    if kind == "file_read":
        return f"⚠️ Opened a sensitive file: {target}"
    if kind == "file_delete":
        return (f"🗑️ Deleted {labels.get(event['bait'], target)} (bait)" if event.get("bait") else f"Deleted {target}")
    if kind == "file_write":
        return f"Wrote {target}"
    if kind == "connect":
        return f"🌐 Tried to connect to {event.get('host') or target}" + (" (blocked)" if not event.get("ok") else "")
    if kind == "dns":
        return f"🌐 Looked up {target}"
    if kind == "send":
        return f"📤 Tried to send {event.get('bytes', 0)} bytes to {event.get('host') or target} (blocked)"
    if kind == "exec":
        return f"▶ Ran {target[:90]}"
    return f"{kind} {target}"


async def watch_until(watcher: Watcher, done: Callable[[], Awaitable[bool]], limit: float) -> bool:
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        if await done():
            await watcher.poll()
            return True
        await watcher.poll()
        await asyncio.sleep(POLL_S)
    await watcher.poll()
    return False


# ---------------------------------------------------------------------- the scan

async def run_scan(box: Box, target: Target, analyst: Analyst, emit: Emit, *,
                   interactive: bool = False, stop: asyncio.Event | None = None,
                   network_ready: bool = True, allow_transparent: bool = True) -> dict:
    """Feature A: run a full check in an already created sandbox. Returns the report."""
    s = Session(box=box, target=target, emit=emit, analyst=analyst, allow_transparent=allow_transparent)
    started = time.monotonic()
    if not await setup_and_fetch(s):
        return await finish(s, run_completed=False, monitoring_ok=False, started=started)
    if nothing_to_run(s):
        why = starting.why_nothing(s.facts, s.target.url, s.branch)
        await s.stage("promise", "failed", why)
        s.notes.append(why)
        return await finish(s, run_completed=False, monitoring_ok=False, started=started)

    await s.stage("promise", "running", "Reading what it claims to do")
    promise, promise_ai = await analyst.promise(s.readme, s.manifests)
    await emit({"type": "promise", "promise": promise, "ai": promise_ai})
    instructions = await read_instructions(s)
    extra = {"instructions": instructions} if instructions else None
    await s.stage("promise", "done")

    if not await lockdown(s, network_ready):
        return await finish(s, run_completed=False, monitoring_ok=False, started=started, promise=promise,
                            promise_ai=promise_ai, extra=extra)
    watcher = Watcher(s)
    installed = await install(s, watcher)
    plan, plan_ai = default_plan(s), False
    if not plan:  # only then spend an AI request on it
        plan, plan_ai = await analyst.setup_plan(s.listing, s.readme, s.manifests)
    run_completed = await run_it(s, watcher, plan, installed, interactive=interactive, stop=stop)
    monitored = await monitoring_works(s, watcher)
    return await finish(s, run_completed=run_completed, monitoring_ok=monitored, started=started,
                        promise=promise, promise_ai=promise_ai, plan=plan, plan_ai=plan_ai, extra=extra)


def nothing_to_run(s: Session) -> bool:
    """No manifest to install from and nothing we know how to start."""
    return (s.target.kind == "github" and bool(s.facts) and not s.manifests.strip() and not default_plan(s)
            and not any(f.endswith((".py", ".js", ".mjs", ".cjs", ".ts", ".sh")) for f in s.facts.get("files") or []))


async def setup_and_fetch(s: Session) -> bool:
    await s.stage("prepare", "running", "Setting up the disposable sandbox")
    await prepare(s)
    await s.stage("prepare", "done")
    await s.stage("fetch", "running", f"Downloading {s.target.label} (nothing runs yet)")
    if not await fetch(s):
        await s.stage("fetch", "failed", s.fetch_error or "Couldn't download it. Check the link is public.")
        s.notes.append(s.fetch_error or "The code couldn't be downloaded, so nothing was run.")
        return False
    await s.stage("fetch", "done")
    return True


async def lockdown(s: Session, network_ready: bool) -> bool:
    """Cut the internet, plant bait, start the trap. False means stop: nothing may run."""
    await s.stage("lockdown", "running", "Cutting off the internet and planting fake secrets")
    s.network_mode = await lock_network(s) if network_ready else "local"
    if s.network_mode == "open":
        if s.target.kind != "local":
            await s.stage("lockdown", "failed", "We couldn't cut off the internet, so we stopped before "
                          "running anything. Nothing was executed.")
            s.notes.append("The sandbox's internet couldn't be locked, so the code was downloaded but never run.")
            return False
        s.notes.append("The internet couldn't be fully locked for this demo. It is SafeRun's own demo project "
                       "and only talks to made-up .example addresses, so it ran with the traffic trap only.")
    await plant_bait(s)
    s.trap_ok = await start_trap(s)
    await s.stage("lockdown", "done")
    return True


async def install(s: Session, watcher: "Watcher") -> bool:
    await s.stage("install", "running", "Installing it while we watch")
    log = watcher.add("install")
    await s.background(with_exit_code(install_command(s)), log, f"{WORK}/install.done", f"{WORK}/install.out")
    finished = await watch_until(watcher, lambda: _exists(s, f"{WORK}/install.done"), INSTALL_LIMIT_S)
    if not finished:
        why = (f"Installation was still going after {INSTALL_LIMIT_S // 60} minutes, so SafeRun stopped waiting. "
               "What it did until then is in the findings.")
        await s.stage("install", "failed", why)
        s.notes.append(why)
        return False
    rc = (await s.sh(f"cat {INSTALL_RC} 2>/dev/null")).output.strip()
    if rc not in ("", "0"):
        tail = (await s.sh(f"tail -c 1500 {WORK}/install.out 2>/dev/null")).output.strip().splitlines()
        noise = ("complete log", "trace-warnings", "Warning:", "npm error code", "npm error path")
        tail = [line for line in tail if line.strip() and not any(n in line for n in noise)]
        last = tail[-1].strip()[:160] if tail else ""
        why = ("Installation failed with an error, so some of its behaviour may not have shown up."
               + (f" Last message: {last}" if last else ""))
        wanted = sorted({str(e.get("host")) for e in s.events if e.get("phase") == "install" and not e.get("local")
                         and e["kind"] in ("connect", "send") and e.get("host")})
        if wanted:
            why += (f" It tried to download from {', '.join(wanted[:3])} while installing, and SafeRun keeps the "
                    "internet off at that point.")
        await s.stage("install", "failed", why)
        s.notes.append(why)
        return False
    await s.stage("install", "done")
    return True


async def run_it(s: Session, watcher: "Watcher", plan: dict, installed: bool, *, interactive: bool,
                 stop: asyncio.Event | None) -> bool:
    start = plan.get("start") or plan.get("try") or ""
    if not start:
        why = starting.why_nothing(s.facts, s.target.url, s.branch)
        if s.manifests.strip():
            why = ("We couldn't work out how to start it, so only its installation was watched. "
                   + (why if s.facts.get("projects") else "Its own page may say which package to check instead."))
        s.notes.append(why)
        await s.stage("run", "failed", why)
        return False
    await s.stage("run", "running", "Starting it")
    log = watcher.add("run")
    run_completed = installed
    if plan.get("static"):
        s.notes.append("This is a plain web page with nothing to install. SafeRun opened its pages, but scripts "
                       "on them only run in your browser during the live preview.")
    done, code = f"{WORK}/run.done", f"{WORK}/run.rc"
    if plan.get("kind") == "web" and plan.get("port"):
        s.env["PORT"] = str(plan["port"])
        before = await _listening(s)
        await s.background(_keep_code(start, code), log, done, f"{WORK}/run.out")
        found: list[int] = []

        async def up_or_over() -> bool:
            # Apps often pick their own port, so take any new one, preferring the expected port.
            ports = await _listening(s) - before
            if ports:
                found[:] = [plan["port"] if plan["port"] in ports else min(ports)]
            return bool(ports) or await _exists(s, done)
        await watch_until(watcher, up_or_over, START_LIMIT_S)
        if found:
            port = plan["port"] = found[0]
            await _use_app(s, watcher, port, interactive=interactive, stop=stop)
            if s.visits and not any(200 <= v.get("status", 0) < 500 for v in s.visits):
                run_completed = False
                last = await _last_line(s)
                s.notes.append("The app opened, but no page SafeRun tried would load, so it couldn't "
                               "really be tried. It may need a database, settings or a build step."
                               + (f" Its last message: {last}" if last else ""))
        else:
            run_completed = False
            last = await _last_line(s)
            stopped_early = await _exists(s, done)
            s.notes.append(("The app stopped before it opened a web page" if stopped_early else
                            f"The app started but didn't open a web page within {START_LIMIT_S} seconds")
                           + ", so SafeRun couldn't try it. It may need a database, an API key, a build step or "
                           "another start command. Only its start-up was watched."
                           + (f" Its last message: {last}" if last else ""))
    else:
        command = plan.get("try") or start
        before = await _listening(s)
        # No keyboard input: a program that asks a question gets an empty answer instead of hanging.
        await s.background(_keep_code(command, code) + " </dev/null", log, done, f"{WORK}/run.out")
        served: list[int] = []

        async def over_or_serving() -> bool:
            if await _exists(s, done):
                return True
            served[:] = sorted(await _listening(s) - before)
            return bool(served)
        finished = await watch_until(watcher, over_or_serving, CLI_LIMIT_S)
        if served:  # a command that turns out to be a web server, such as http-server
            plan.update({"kind": "web", "port": served[0], "start": command})
            await _use_app(s, watcher, served[0], interactive=interactive, stop=stop)
        elif not finished:
            run_completed = False
            s.notes.append(f"It was still running after {CLI_LIMIT_S} seconds (it may be waiting for input), "
                           "so SafeRun stopped watching. What it did until then is in the findings.")
        else:
            out = (await s.sh(f"cat {WORK}/run.out 2>/dev/null | head -c 4000")).output
            problem = re.search(r"^(?:Couldn't load it|Couldn't import \S+|The package isn't installed).*$", out, re.M)
            if problem and not re.search(r"^(?:Loaded|Imported) ", out, re.M):
                run_completed = False
                name = (s.facts.get("node") or {}).get("name") or ""
                s.notes.append(f"SafeRun couldn't load the package, so only its installation was watched. "
                               f"{problem.group(0)[:200]}" + (f". Source code often needs a build step first. "
                               f"If it's published, check npm:{name} instead." if s.target.kind == "github" and name else ""))
            elif (await s.sh(f"cat {code} 2>/dev/null")).output.strip() not in ("", "0"):
                last = await _last_line(s)
                s.notes.append("The command SafeRun tried ended with an error, so it may do more with real input."
                               + (f" Its last message: {last}" if last else ""))
    await s.stage("run", "done")
    return run_completed


START_LIMIT_S = 45


def _keep_code(command: str, path: str) -> str:
    return f"{{ ( {command} ); echo $? > {path}; }}"


async def _use_app(s: Session, watcher: "Watcher", port: int, *, interactive: bool, stop: asyncio.Event | None) -> None:
    url = None
    if interactive:
        try:
            url = await s.box.preview_url(port, seconds=RUN_LIMIT_S + 120)
        except Exception:  # noqa: BLE001 - the check still runs without a preview
            s.notes.append("The live preview link couldn't be made, so SafeRun clicked through the app itself.")
    if url:
        await s.emit({"type": "preview", "url": url, "port": port})
        await s.stage("run", "running", 'It\'s running. Try it, then press "I\'m done".')

        async def stopped() -> bool:
            return bool(stop and stop.is_set())
        if not await watch_until(watcher, stopped, RUN_LIMIT_S):
            s.notes.append(f"Nobody pressed \"I'm done\" within {RUN_LIMIT_S // 60} minutes, so SafeRun finished the check by itself.")
        # Whatever the person did or didn't click, also click through it once, so code
        # that only misbehaves on a click is still caught.
        await s.stage("run", "running", "Clicking through it once more like a first-time visitor")
    else:
        await s.stage("run", "running", "It's running. Clicking through it like a first-time visitor")
    await exercise(s, port)
    await watch_until(watcher, _never, 6)


async def _last_line(s: Session) -> str:
    """The most telling line of what the app printed: its error if there is one, else the last line."""
    out = (await s.sh(f"tail -c 4000 {WORK}/run.out 2>/dev/null")).output
    lines = [re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", line).strip() for line in out.splitlines()]
    lines = [line for line in lines if line and not line.startswith(("npm error", "at ", "Node.js v", "^", "}"))]
    named = [line for line in lines if re.match(r"^([\w.]+\.)?\w*(Error|Exception)\b.*:", line)]
    if named:
        return named[-1][:200]
    errors = [line for line in lines if re.search(r"(error|cannot find|not found|missing|refused|required)", line, re.I)]
    return (errors or lines or [""])[-1][:200]


async def _never() -> bool:
    return False


async def exercise(s: Session, port: int) -> list[dict]:
    """Visit the app's pages and submit its forms with sample values, from inside the sandbox."""
    out = (await s.sh(f"python3 {WORK}/exercise.py {int(port)} 8", timeout=90, env={"HOME": s.home})).output
    try:
        visits = json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        visits = []
    s.visits = visits
    await s.emit({"type": "visits", "visits": visits})
    return visits


# ---------------------------------------------------------------------- feature B: fix and prove

BUNDLE_MAX_BYTES = 15 * 1024 * 1024
BUNDLE_TTL_S = 3600
BUNDLES: dict[str, tuple[float, str, bytes]] = {}   # fix check id -> (kept at, project name, .tar.gz)


def keep_bundle(key: str, name: str, data: bytes) -> None:
    """Keep a fixed project for an hour, in memory only: a restart forgets it, on purpose."""
    now = time.time()
    for old in [k for k, (at, _, _) in BUNDLES.items() if now - at > BUNDLE_TTL_S]:
        BUNDLES.pop(old, None)
    while len(BUNDLES) >= 10:
        BUNDLES.pop(next(iter(BUNDLES)))
    BUNDLES[key] = (now, name, data)


def get_bundle(key: str) -> tuple[str, bytes] | None:
    kept = BUNDLES.get(key)
    if not kept or time.time() - kept[0] > BUNDLE_TTL_S:
        BUNDLES.pop(key, None)
        return None
    return kept[1], kept[2]


async def snapshot(s: Session) -> bytes | None:
    """The patched source, taken before anything of it runs (no installed packages, no .git)."""
    archive = f"{WORK}/fixed.tgz"
    made = await s.sh(f"mkdir -p {WORK} && cd {shlex.quote(s.project)} && tar czf {archive} --exclude=./.git "
                      f"--exclude=./node_modules --exclude=./.saferun-wheels . && stat -c %s {archive}", timeout=60)
    size = made.output.strip().splitlines()[-1] if made.output.strip() else ""
    if made.exit_code != 0 or not size.isdigit() or int(size) > BUNDLE_MAX_BYTES:
        return None
    try:
        return await s.box.download(archive)
    except Exception:  # noqa: BLE001 - the fix still gets proven, just without a download
        return None


async def run_fix(box: Box, target: Target, analyst: Analyst, emit: Emit, before: dict, *,
                  network_ready: bool = True, allow_transparent: bool = True,
                  keep: Callable[[bytes], None] | None = None) -> dict:
    """Feature B: ask the AI for a minimal patch, apply it in a fresh sandbox and re-run the same
    check with new fake secrets. The report's "fix" block compares before and after."""
    s = Session(box=box, target=target, emit=emit, analyst=analyst, allow_transparent=allow_transparent)
    started = time.monotonic()
    promise = before.get("promise") or {}
    plan = before.get("plan") or None
    if not await setup_and_fetch(s):
        return await finish(s, run_completed=False, monitoring_ok=False, started=started, promise=promise)

    await s.stage("patch", "running", "Asking the AI for the smallest fix")
    files = await suspect_files(s, before)
    bad = [f for f in before.get("findings", []) if f.get("severity") in ("malicious", "suspicious")]
    edits, patch_ai = await analyst.patch(files, bad) if files and bad else ([], False)
    if not edits:
        problem = ai_problem(analyst.calls) if not patch_ai else ""
        why = (f"{problem} So no fix could be made. Try again later." if problem else
               "The AI couldn't suggest a safe fix for this one, so the original code is still unsafe.")
        await s.stage("patch", "failed", why)
        s.notes.append(why + " No fix was applied, so there was nothing to prove.")
        return await finish(s, run_completed=False, monitoring_ok=True, started=started, promise=promise,
                            extra={"fix": {"applied": False, "edits": [], "ai": patch_ai}})
    changed = apply_edits(files, edits)
    await box.upload({f"{s.project}/{path}": text.encode() for path, text in changed.items()})
    broken = await syntax_errors(s, changed)
    for path in broken:  # never prove a "fix" that only works because it broke the file
        changed.pop(path)
        await box.upload({f"{s.project}/{path}": files[path].encode()})
    if broken:
        s.notes.append("The AI's change to " + ", ".join(broken) + " broke the file, so that change was undone.")
    if not changed:
        await s.stage("patch", "failed", "The AI's fix broke the code, so it wasn't applied.")
        return await finish(s, run_completed=False, monitoring_ok=True, started=started, promise=promise,
                            extra={"fix": {"applied": False, "edits": [], "ai": patch_ai, "broken": broken}})
    edits = [e for e in edits if e["path"] in changed]
    shown = []
    for path in dict.fromkeys(e["path"] for e in edits):
        why = "; ".join(dict.fromkeys(e["why"] for e in edits if e["path"] == path and e["why"]))
        shown.append({"path": path, "why": why, "diff": unified(files[path], changed[path], path)})
    await emit({"type": "patch", "edits": shown})
    await s.stage("patch", "done", f"Applied {len(edits)} change(s). Re-running with new fake secrets")
    bundle = await snapshot(s) if keep else None
    if bundle:
        keep(bundle)

    if not await lockdown(s, network_ready):
        return await finish(s, run_completed=False, monitoring_ok=False, started=started, promise=promise)
    watcher = Watcher(s)
    installed = await install(s, watcher)
    plan = plan or default_plan(s)
    run_completed = await run_it(s, watcher, plan, installed, interactive=False, stop=None)
    monitored = await monitoring_works(s, watcher)
    after = decide(s.events, promise, run_completed=run_completed, monitoring_ok=monitored,
                   labels={i.key: i.label for i in s.kit.items}).as_dict()
    comparison = compare(before, after, run_completed=run_completed)
    if not monitored:
        comparison["proved"] = False   # a re-run SafeRun couldn't fully watch proves nothing
    works = app_works(s)
    was_web = bool(before.get("visits")) or (before.get("plan") or {}).get("kind") == "web"
    if was_web and not (works and works["ok"] == works["total"] > 0):
        comparison["proved"] = False  # the app ran before the fix; it must still run after it
        s.notes.append("The patched app didn't work the way the original did, so the fix isn't proven.")
    comparison.update({"applied": True, "edits": shown, "ai": patch_ai, "download": bool(bundle),
                       "app_works": works or
                       ({"ok": 0, "total": max(1, len(before.get("visits") or []))} if was_web else None)})
    return await finish(s, run_completed=run_completed, monitoring_ok=monitored, started=started, promise=promise,
                        plan=plan, extra={"fix": comparison})


SCRIPT_ARG = re.compile(r"(?:^|\s)(?:node|python3?|sh|bash|deno|bun)\s+(?:-\S+\s+)*([A-Za-z0-9_./<>-]+\.(?:m?js|cjs|ts|py|sh))")


async def suspect_files(s: Session, before: dict, limit: int = 8) -> dict[str, str]:
    """The project files the AI needs to see: scripts the bad events ran, plus the manifests that run them."""
    paths: list[str] = []
    for event in before.get("events", []):
        if event.get("kind") == "exec":
            for match in SCRIPT_ARG.finditer(event.get("target", "")):
                path = match.group(1).replace("<project>/", "")
                if not path.startswith(("/", "~", "..")) and ".." not in path:
                    paths.append(path)
    paths += [p for p in (before.get("plan") or {}).get("files") or [] if not p.startswith("/") and ".." not in p]
    paths += ["package.json", "setup.py", "pyproject.toml"]
    files: dict[str, str] = {}
    for path in dict.fromkeys(paths):
        out = await s.sh(f"cd {shlex.quote(s.project)} && [ -f {shlex.quote(path)} ] && head -c 12000 {shlex.quote(path)}")
        if out.exit_code == 0 and out.output.strip():
            files[path] = out.output
        if len(files) >= limit:
            break
    return files


async def syntax_errors(s: Session, changed: dict[str, str]) -> list[str]:
    """Files the patch left unparseable: JSON checked here, JavaScript and Python in the sandbox."""
    broken = []
    for path, text in changed.items():
        if path.endswith(".json"):
            try:
                json.loads(text)
            except ValueError:
                broken.append(path)
            continue
        q = shlex.quote(path)
        check = (f"node --check {q}" if path.endswith((".js", ".cjs", ".mjs")) else
                 f"python3 -m py_compile {q}" if path.endswith(".py") else "")
        if check and (await s.sh(f"cd {shlex.quote(s.project)} && {check}")).exit_code not in (0, None):
            broken.append(path)
    return broken


def apply_edits(files: dict[str, str], edits: list[dict]) -> dict[str, str]:
    changed: dict[str, str] = {}
    for edit in edits:
        text = changed.get(edit["path"], files[edit["path"]])
        if text.count(edit["find"]) == 1:
            changed[edit["path"]] = text.replace(edit["find"], edit["replace"], 1)
    return changed


def unified(old: str, new: str, path: str) -> str:
    import difflib

    return "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True), f"a/{path}", f"b/{path}", n=2))[:6000]


def compare(before: dict, after: dict, *, run_completed: bool) -> dict:
    """Which of the original problems are gone, which remain, and anything new."""
    def bad(report: dict) -> list[dict]:
        return [f for f in report.get("findings", []) if f.get("severity") in ("malicious", "suspicious")]

    after_titles = {f["title"] for f in bad(after)}
    before_titles = {f["title"] for f in bad(before)}
    fixed = [f["title"] for f in bad(before) if f["title"] not in after_titles]
    remaining = [f["title"] for f in bad(before) if f["title"] in after_titles]
    new = [f["title"] for f in bad(after) if f["title"] not in before_titles]
    return {"before": before.get("status"), "after": after.get("status"), "fixed": fixed, "remaining": remaining,
            "new": new, "proved": bool(fixed) and not remaining and not new and run_completed}


def ai_problem(calls: list[dict]) -> str:
    """Why the AI couldn't help, in plain words. Empty if it wasn't asked."""
    reasons = [c.get("reason") or "" for c in calls if not c.get("ok")]
    if not reasons:
        return ""
    if any(r == "not configured" for r in reasons):
        return "The AI isn't set up on this server."
    if any(r in ("HTTP 401", "HTTP 403") for r in reasons):
        return "The AI service rejected SafeRun's key (the site owner needs to replace it)."
    if any(r == "HTTP 429" for r in reasons):
        return "The AI's free allowance is used up for now."
    return "The AI service didn't answer properly."


def app_works(s: Session) -> dict | None:
    visits = getattr(s, "visits", None)
    if not visits:
        return None
    ok = sum(1 for v in visits if 200 <= int(v.get("status") or 0) < 400)
    return {"ok": ok, "total": len(visits)}


def default_plan(s: Session) -> dict:
    """How to start it, worked out from its files without the AI. Empty if we can't tell."""
    return starting.plan(s.facts, kind=s.target.kind, work=WORK, project=s.project, name=s.target.name,
                         readme=s.readme)


async def _exists(s: Session, path: str) -> bool:
    return (await s.sh(f"[ -e {path} ] && echo y || echo n")).output.strip() == "y"


LISTENING = ("import re\n"
             "for f in ('/proc/net/tcp','/proc/net/tcp6'):\n"
             "    try: rows=open(f).read().splitlines()[1:]\n"
             "    except OSError: continue\n"
             "    for r in rows:\n"
             "        c=r.split()\n"
             "        if c[3]=='0A': print(int(c[1].rsplit(':',1)[1],16))\n")


async def _listening(s: Session) -> set[int]:
    """Ports something in the sandbox is listening on, without connecting to any of them."""
    out = (await s.sh(f"python3 -c {shlex.quote(LISTENING)}")).output
    return {int(p) for p in out.split() if p.isdigit()} - {PROXY_PORT, 53, 80, 443, 9229}   # 9229: Node's debugger


async def finish(s: Session, *, run_completed: bool, monitoring_ok: bool, started: float,
                 promise: dict | None = None, promise_ai: bool = False, plan: dict | None = None,
                 plan_ai: bool = False, extra: dict | None = None) -> dict:
    await s.stage("verdict", "running", "Deciding and explaining")
    labels = {item.key: item.label for item in s.kit.items} if s.kit else {}
    verdict = decide(s.events, promise, run_completed=run_completed, monitoring_ok=monitoring_ok, labels=labels)
    report = verdict.as_dict()
    explanation, explained_ai = await s.analyst.explain(report, promise or {}, s.events)
    if not explained_ai:
        problem = ai_problem(s.analyst.calls)
        if problem:
            s.notes.append(problem + " The verdict doesn't depend on the AI: SafeRun's own rules decided it, "
                           "and only the explanation is a simpler, prewritten one.")
    report.update({
        "target": {"kind": s.target.kind, "name": s.target.name, "version": s.target.version, "url": s.target.url},
        "promise": promise, "explanation": explanation, "events": s.events, "notes": s.notes,
        "ai": {"promise": promise_ai, "setup": plan_ai, "explanation": explained_ai, "calls": s.analyst.calls},
        "plan": plan, "sandbox_id": getattr(s.box, "id", None), "network": s.network_mode, "seconds": round(time.monotonic() - started, 1),
        "bait": [{"key": i.key, "label": i.label, "path": s.kit.resolve(i.path).replace(s.home, "~", 1)}
                 for i in s.kit.items] if s.kit else [],
    })
    report["logs"] = {}
    for name in ("install", "run"):
        with contextlib.suppress(Exception):
            out = (await s.sh(f"tail -c 3000 {WORK}/{name}.out 2>/dev/null", timeout=20)).output
            if out.strip():
                report["logs"][name] = out
    report.update(extra or {})
    if s.visits:
        report["visits"] = s.visits
    await s.stage("verdict", "done")
    await s.emit({"type": "verdict", "report": report})
    return report


def dumps(report: dict) -> str:
    return json.dumps(report, indent=2, default=str)


# ---------------------------------------------------------------------- feature C: release watch

def behaviours(report: dict) -> dict[str, dict]:
    """Reduce a run to version-independent behaviours, so two releases can be compared."""
    labels = {b["key"]: b["label"] for b in report.get("bait", [])}
    out: dict[str, dict] = {}

    def add(key: str, text: str, event: dict, level: str) -> None:
        if key not in out:
            out[key] = {"key": key, "text": text, "level": level, "phase": event.get("phase"), "evidence": []}
        out[key]["evidence"].append(event.get("id"))

    for e in report.get("events", []):
        kind, target = e.get("kind"), str(e.get("target", ""))
        host = (e.get("host") or target).split("://", 1)[-1].split("/", 1)[0].rsplit(":", 1)[0]
        for leak in e.get("leaks") or []:
            add(f"leak:{leak}:{host}", f"Sends {labels.get(leak, leak)} to {host}", e, "malicious")
        if kind == "file_read" and (e.get("bait") or e.get("sensitive")):
            name = labels.get(e.get("bait"), target)
            add(f"read:{name}", f"Opens {name}", e, "suspicious")
        elif kind == "file_delete" and e.get("bait"):
            add(f"delete:{e['bait']}", f"Deletes {labels.get(e['bait'], target)}", e, "malicious")
        elif kind in ("connect", "send", "dns") and not e.get("local") and not e.get("leaks"):
            add(f"net:{host}", f"Contacts {host}", e, "suspicious" if e.get("phase") == "install" else "info")
        elif kind == "exec":
            words = target.split()
            if len(words) > 2 and words[0].rsplit("/", 1)[-1] in ("sh", "bash") and words[1] == "-c":
                continue  # a shell wrapper; the command it runs is its own event
            program = words[0].rsplit("/", 1)[-1] if words else ""
            script = next((w for w in words[1:] if not w.startswith("-")), "")
            add(f"exec:{e.get('phase')}:{program} {script}".strip(),
                f"Runs {program} {script}".strip() + (" during install" if e.get("phase") == "install" else ""),
                e, "info")
    return out


def release_diff(old: dict, new: dict) -> dict:
    a, b = behaviours(old), behaviours(new)
    for found in (a, b):  # contact with a host already reported as a leak says nothing new
        leaked = {k.rsplit(":", 1)[-1] for k in found if k.startswith("leak:")}
        for k in [k for k in found if k.startswith("net:") and k[4:] in leaked]:
            del found[k]
    added = [b[k] for k in b if k not in a]
    removed = [a[k] for k in a if k not in b]
    order = {"malicious": 0, "suspicious": 1, "info": 2}
    added.sort(key=lambda x: order[x["level"]])
    removed.sort(key=lambda x: order[x["level"]])
    worse = any(x["level"] != "info" for x in added)
    unfinished = "incomplete" in (old.get("status"), new.get("status"))
    verdict = ("riskier" if worse else "incomplete" if unfinished else
               "safer" if any(x["level"] != "info" for x in removed) else "same")
    return {"old_status": old.get("status"), "new_status": new.get("status"), "added": added, "removed": removed,
            "same": len([k for k in b if k in a]), "verdict": verdict}
