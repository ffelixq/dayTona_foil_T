"""Talk to a SafeRun server. Standard library only, so the plugin needs nothing installed.

``check`` returns a Result whose state is one of:
  malicious | suspicious | clear | unchecked | running
"clear" means one sandbox run showed no concerns. Anything that isn't a finished, complete check is
"unchecked" or "running", never "clear", and carries a reason (what happened and why) and a next step.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass, field
from urllib.parse import urlsplit

try:
    import fcntl
except ImportError:   # Windows
    fcntl = None

DEFAULT_SERVER = "https://daytonafoilt-production.up.railway.app"
REMEMBER_S = 15 * 60   # reuse a finished check this long, so clone + install isn't tested twice
POLL_S = 1.0
PATIENCE_S = 45        # how long a hosted SafeRun may take to wake up, or stay silent mid-check
STATES = {"malicious": "malicious", "suspicious": "suspicious", "safe": "clear"}


@dataclass
class Result:
    target: str
    state: str
    reason: str = ""
    findings: list = field(default_factory=list)
    concerns: list = field(default_factory=list)   # worrying instructions in SKILL.md files
    scan: str = ""
    next: str = ""                                 # what the person can do about it

    def link(self, server: str) -> str:
        return f"{server}/?scan={self.scan}" if self.scan else ""


class Unavailable(Exception):
    """SafeRun gave no usable answer. kind: address | down | asleep | stranger | busy | refused | lost."""

    def __init__(self, message: str, next: str = "", *, kind: str = "refused") -> None:
        super().__init__(message)
        self.next, self.kind = next, kind


SETTINGS = "the plugin's settings (/plugin configure saferun@saferun), or SAFERUN_URL for the connector"
AGAIN = "Try again in a minute."


def server_url() -> str:
    return (os.environ.get("CLAUDE_PLUGIN_OPTION_SERVER_URL") or os.environ.get("SAFERUN_URL")
            or DEFAULT_SERVER).strip().rstrip("/")


def _valid(address: str) -> bool:
    try:
        parts = urlsplit(address)
        return parts.scheme in ("http", "https") and bool(parts.hostname) and (parts.port or 1) > 0
    except ValueError:
        return False


def clean(text: object, limit: int = 160) -> str:
    """One harmless line. Findings can contain names chosen by the code under test, and this text
    ends up in front of an AI, so control characters and line breaks are removed and it is kept short."""
    text = re.sub(r"[^\x20-\x7e\u00a0-\u024f\u2018-\u201d\u2026]", " ", str(text))
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit - 1] + "\u2026" if len(text) > limit else text


def sentence(text: str) -> str:
    return text if not text or text[-1] in ".!?\u2026" else text + "."


# ---------------------------------------------------------------------- small files shared by parallel hooks

@contextmanager
def locked(path: str, seconds: float = 5):
    """Hold path + ".lock" so hooks running at the same time don't undo each other. Gives up quietly:
    the worst outcome is testing something twice."""
    handle = None
    try:
        if path and fcntl:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            handle = open(path + ".lock", "w")
            end = time.monotonic() + seconds
            while True:
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() > end:
                        break
                    time.sleep(0.05)
    except OSError:
        pass
    try:
        yield
    finally:
        if handle:
            handle.close()   # also releases the lock


def load_json(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_json(path: str, data: dict) -> None:
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        handle, name = tempfile.mkstemp(dir=os.path.dirname(path))
        with os.fdopen(handle, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(name, path)
    except OSError:
        pass   # forgetting only means testing again


class SafeRun:
    def __init__(self, server: str | None = None, data_dir: str | None = None) -> None:
        self.server = server or server_url()
        self.valid = _valid(self.server)
        folder = data_dir or os.environ.get("CLAUDE_PLUGIN_DATA") or ""
        self.memory = os.path.join(folder, "checks.json") if folder else ""
        self.local = self.valid and urlsplit(self.server).hostname in ("localhost", "127.0.0.1", "::1")
        self.opener = urllib.request.build_opener(*([urllib.request.ProxyHandler({})] if self.local else []))
        self.threads = threading.Lock()

    # ------------------------------------------------------------------ requests

    def _down(self) -> Unavailable:
        if self.local:
            return Unavailable(f"SafeRun isn't running at {self.server}",
                               f"Start SafeRun on this computer, or change the address in {SETTINGS}.", kind="down")
        return Unavailable(f"SafeRun isn't answering at {self.server}. It may be offline or still waking up, or "
                           "this computer may be offline", f"Check your internet connection. {AGAIN}", kind="asleep")

    def call(self, path: str, body: dict | None = None, timeout: float = 15) -> dict:
        if not self.valid:
            raise Unavailable(f'the SafeRun address "{clean(self.server, 80)}" isn\'t a web address, so nothing was sent',
                              f"Set one that starts with https:// or http:// in {SETTINGS}.", kind="address")
        request = urllib.request.Request(self.server + path, method="POST" if body is not None else "GET",
                                         data=json.dumps(body).encode() if body is not None else None,
                                         headers={"Content-Type": "application/json"})
        try:
            with self.opener.open(request, timeout=max(timeout, 1)) as response:
                raw = response.read(20_000_000)
        except urllib.error.HTTPError as error:
            raise self._refusal(error) from error
        except OSError as error:
            raise self._down() from error
        except Exception as error:  # noqa: BLE001 - a cut-off or garbled reply raises http.client errors
            raise self._down() from error
        try:
            data = json.loads(raw)
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise Unavailable(f"something answered at {self.server}, but it isn't SafeRun",
                              f"Check the address in {SETTINGS}.", kind="stranger")
        return data

    def _refusal(self, error: urllib.error.HTTPError) -> Unavailable:
        try:
            detail = json.loads(error.read(10_000)).get("detail")
        except Exception:  # noqa: BLE001
            detail = None
        code = error.code
        if not isinstance(detail, str):
            if code in (502, 503, 504):
                return self._down()   # the host's own page while SafeRun starts, not SafeRun's answer
            if code >= 500:
                return Unavailable(f"SafeRun hit an internal error ({code})", AGAIN)
            if code == 422:
                return Unavailable("SafeRun didn't accept the request", "Update the SafeRun plugin, then try again.")
            return Unavailable(f"something at {self.server} answered with error {code}, which SafeRun doesn't send",
                               f"Check the address in {SETTINGS}.", kind="stranger")
        detail = clean(detail, 260)
        if code == 429:
            wait = error.headers.get("Retry-After") or ""
            if wait.isdigit() and int(wait) <= 60:
                return Unavailable(detail, AGAIN, kind="busy")
            return Unavailable(detail, "Wait for the limit to reset, or run your own copy of SafeRun.")
        if code == 404:
            return Unavailable("the check was lost because SafeRun restarted", AGAIN, kind="lost")
        if code == 503:
            return Unavailable(detail, "Try again later.")
        return Unavailable(detail, "Check the name or link, and use a public repo or package.")

    def wake(self, deadline: float) -> None:
        """Wait for a hosted SafeRun that was asleep or restarting. One on this computer is up or it isn't."""
        end = min(deadline, time.monotonic() + PATIENCE_S)
        while True:
            try:
                if "live" not in self.call("/api/config", timeout=min(15, end - time.monotonic())):
                    raise Unavailable(f"something answered at {self.server}, but it isn't SafeRun",
                                      f"Check the address in {SETTINGS}.", kind="stranger")
                return
            except Unavailable as error:
                if error.kind != "asleep" or time.monotonic() + 2 > end:
                    raise
                time.sleep(2)

    # ------------------------------------------------------------------ remembering finished checks

    def _recall(self, target: str) -> dict:
        known = load_json(self.memory).get(self._key(target)) if self.memory else None
        return known if isinstance(known, dict) and time.time() - known.get("at", 0) < REMEMBER_S else {}

    def _remember(self, target: str, entry: dict | None) -> None:
        if not self.memory:
            return
        now = time.time()
        with self.threads, locked(self.memory):
            data = {k: v for k, v in load_json(self.memory).items()
                    if isinstance(v, dict) and now - v.get("at", 0) < REMEMBER_S}
            data.pop(self._key(target), None)
            if entry is not None:
                data[self._key(target)] = {**entry, "at": now}
            save_json(self.memory, data)

    def _key(self, target: str) -> str:
        return f"{self.server} {target}"

    # ------------------------------------------------------------------ checks

    def start(self, target: str, deadline: float) -> str:
        self.wake(deadline)
        while True:
            try:
                answer = self.call("/api/scans", {"target": target, "interactive": False}, timeout=30)
                scan = str(answer.get("id", ""))
                if not re.fullmatch(r"[0-9a-f]{12}", scan):
                    raise Unavailable("SafeRun sent an answer this plugin doesn't understand",
                                      "Update the SafeRun plugin, then try again.")
                return scan
            except Unavailable as error:
                if error.kind != "busy" or time.monotonic() + 5 > deadline:
                    raise
                time.sleep(4)   # all sandboxes are busy; wait for one

    def result(self, scan: str, target: str = "") -> Result:
        """The state of a started check right now."""
        answer = self.call(f"/api/scans/{scan}")
        if not answer.get("done"):
            return Result(target, "running", "the check is still running", scan=scan, next=AGAIN)
        report = answer.get("report")
        if not isinstance(report, dict):
            return Result(target, "unchecked", clean(answer.get("error") or "", 300) or self._why_it_stopped(scan),
                          scan=scan, next=AGAIN)
        findings = [clean(f.get("title")) for f in report.get("findings") or []
                    if isinstance(f, dict) and f.get("severity") in ("malicious", "suspicious")][:6]
        state, reason, step = STATES.get(report.get("status"), "unchecked"), "", ""
        if state == "unchecked":
            why = [clean(n, 300) for n in report.get("notes") or [] if isinstance(n, str)]
            reason = why[0] if why else self._why_it_stopped(scan)
            step = "Check that the link is public and right, or look at the code yourself before going on."
        read = report.get("instructions") or {}
        concerns = [clean(c.get("quote"), 200) for c in read.get("concerns") or [] if isinstance(c, dict)][:4]
        if state == "clear" and read.get("files") and not read.get("reviewed"):
            state = "unchecked"
            reason = ("its code raised no concerns, but its instructions for AI assistants couldn't be read in full "
                      "(there is too much text, or the AI reader is out of requests)")
            step = "Try again later, or read its SKILL.md, CLAUDE.md or AGENTS.md yourself."
        plan, kind = report.get("plan") or {}, (report.get("target") or {}).get("kind")
        if state == "clear" and not (plan.get("start") or plan.get("try")):
            if kind == "github" and not (report.get("logs") or {}).get("install"):
                state, reason = "unchecked", "it has nothing SafeRun could install or start, so none of its code was run"
                step = "Look at the files yourself before running any of them."
            else:
                reason = "only its installation was watched, because there was no app or command to start"
        return Result(target, state, reason, findings, concerns, scan, step)

    def _why_it_stopped(self, scan: str) -> str:
        """The last error SafeRun showed for a finished check."""
        said = ""
        try:
            with self.opener.open(f"{self.server}/api/scans/{scan}/events", timeout=10) as response:
                for line in response.read(5_000_000).decode("utf-8", "replace").splitlines():
                    if line.startswith("data: "):
                        message = json.loads(line[6:])
                        if message.get("type") == "error":
                            said = message.get("message") or said
                        elif message.get("type") == "stage" and message.get("state") == "failed":
                            said = message.get("note") or said
        except Exception:  # noqa: BLE001 - this only adds detail
            pass
        return clean(said, 260) or "the sandbox check stopped before it finished"

    def _begin(self, target: str, deadline: float) -> str:
        """Start a check, or join one another hook just started for the same thing."""
        name = re.sub(r"[^A-Za-z0-9]+", "-", target)[:80]
        gate = os.path.join(os.path.dirname(self.memory), f"start-{name}") if self.memory else ""
        with locked(gate, max(0.0, deadline - time.monotonic())):
            scan = self._recall(target).get("scan")
            if not scan:
                scan = self.start(target, deadline)
                self._remember(target, {"scan": scan})
            return scan

    def check(self, target: str, seconds: float) -> Result:
        deadline = time.monotonic() + seconds
        saved = self._recall(target).get("result")
        if isinstance(saved, dict):
            return Result(**{**saved, "target": target})
        restarted, silent_since = False, 0.0
        try:
            scan = self._begin(target, deadline)
            while True:
                try:
                    result = self.result(scan, target)
                    silent_since = 0.0
                except Unavailable as error:
                    if error.kind == "lost" and not restarted:
                        restarted = True   # SafeRun forgot it in a restart: run it once more
                        self._remember(target, None)
                        scan = self._begin(target, deadline)
                        continue
                    silent_since = silent_since or time.monotonic()
                    if error.kind not in ("asleep", "down") or time.monotonic() - silent_since > PATIENCE_S \
                            or time.monotonic() > deadline:
                        raise
                    time.sleep(2)
                    continue
                if result.state != "running":
                    break
                if time.monotonic() > deadline:
                    result.reason = "the check is taking longer than usual and hasn't finished"
                    result.next = "Try again in a minute to pick up its result."
                    return result
                time.sleep(POLL_S)
        except Unavailable as error:
            self._remember(target, None)
            return Result(target, "unchecked", str(error), next=error.next)
        self._remember(target, None if result.state == "unchecked" else {"scan": scan, "result": {
            "state": result.state, "reason": result.reason, "findings": result.findings,
            "concerns": result.concerns, "scan": scan, "next": result.next}})
        return result

    def read_skill(self, name: str, files: dict) -> dict:
        """Ask SafeRun's AI to read a skill's instructions. The skill is not run."""
        self.wake(time.monotonic() + PATIENCE_S)
        try:
            return self.call("/api/skills/review", {"name": name[:200], "files": files}, timeout=60)
        except Unavailable as error:
            if error.kind == "lost":   # 404 on this address: an older SafeRun
                raise Unavailable("this SafeRun is too old to read skills", "Update SafeRun, then try again.") from error
            raise
