"""Talk to a SafeRun server. Standard library only, so the plugin needs nothing installed.

``check`` returns a Result whose state is one of:
  malicious | suspicious | clear | unchecked | running
"clear" means one sandbox run showed no concerns. Anything that isn't a finished, complete check is
"unchecked" or "running", never "clear".
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import urlsplit

DEFAULT_SERVER = "https://daytonafoilt-production.up.railway.app"
REMEMBER_S = 15 * 60   # reuse a finished check this long, so clone + install isn't tested twice
POLL_S = 1.0
STATES = {"malicious": "malicious", "suspicious": "suspicious", "safe": "clear"}


@dataclass
class Result:
    target: str
    state: str
    reason: str = ""
    findings: list = field(default_factory=list)
    concerns: list = field(default_factory=list)   # worrying instructions in SKILL.md files
    scan: str = ""

    def link(self, server: str) -> str:
        return f"{server}/?scan={self.scan}" if self.scan else ""


class Unavailable(Exception):
    def __init__(self, message: str, *, status: int = 0, retry: bool = False) -> None:
        super().__init__(message)
        self.status, self.retry = status, retry


def server_url() -> str:
    raw = (os.environ.get("CLAUDE_PLUGIN_OPTION_SERVER_URL") or os.environ.get("SAFERUN_URL") or DEFAULT_SERVER)
    raw = raw.strip().rstrip("/")
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return DEFAULT_SERVER
    return raw


def clean(text: object, limit: int = 160) -> str:
    """One harmless line. Findings can contain names chosen by the code under test, and this text
    ends up in front of an AI, so control characters and line breaks are removed and it is kept short."""
    text = re.sub(r"[^\x20-\x7e\u00a0-\u024f\u2018-\u201d\u2026]", " ", str(text))
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit - 1] + "\u2026" if len(text) > limit else text


class SafeRun:
    def __init__(self, server: str | None = None, data_dir: str | None = None) -> None:
        self.server = server or server_url()
        folder = data_dir or os.environ.get("CLAUDE_PLUGIN_DATA") or ""
        self.memory = os.path.join(folder, "checks.json") if folder else ""
        local = (urlsplit(self.server).hostname or "") in ("localhost", "127.0.0.1", "::1")
        self.opener = urllib.request.build_opener(*([urllib.request.ProxyHandler({})] if local else []))

    # ------------------------------------------------------------------ requests

    def call(self, path: str, body: dict | None = None, timeout: float = 15) -> dict:
        request = urllib.request.Request(self.server + path, method="POST" if body is not None else "GET",
                                         data=json.dumps(body).encode() if body is not None else None,
                                         headers={"Content-Type": "application/json"})
        try:
            with self.opener.open(request, timeout=timeout) as response:
                data = json.loads(response.read(20_000_000))
        except urllib.error.HTTPError as error:
            try:
                detail = clean(json.loads(error.read(10_000)).get("detail", ""), 200)
            except (ValueError, AttributeError, OSError):
                detail = ""
            raise Unavailable(detail or f"SafeRun answered with error {error.code}", status=error.code,
                              retry=error.code == 429 and bool(error.headers.get("Retry-After"))) from error
        except (OSError, ValueError) as error:
            raise Unavailable(f"SafeRun isn't answering at {self.server}") from error
        if not isinstance(data, dict):
            raise Unavailable("SafeRun sent an answer this plugin doesn't understand")
        return data

    # ------------------------------------------------------------------ remembering finished checks

    def _load(self) -> dict:
        try:
            with open(self.memory, encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _remember(self, target: str, entry: dict | None) -> None:
        if not self.memory:
            return
        now = time.time()
        data = {k: v for k, v in self._load().items() if isinstance(v, dict) and now - v.get("at", 0) < REMEMBER_S}
        if entry is None:
            data.pop(self._key(target), None)
        else:
            data[self._key(target)] = {**entry, "at": now}
        try:
            os.makedirs(os.path.dirname(self.memory), exist_ok=True)
            handle, name = tempfile.mkstemp(dir=os.path.dirname(self.memory))
            with os.fdopen(handle, "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.replace(name, self.memory)
        except OSError:
            pass   # forgetting only means testing again

    def _key(self, target: str) -> str:
        return f"{self.server} {target}"

    # ------------------------------------------------------------------ checks

    def start(self, target: str, deadline: float) -> str:
        while True:
            try:
                answer = self.call("/api/scans", {"target": target, "interactive": False})
                scan = str(answer.get("id", ""))
                if not re.fullmatch(r"[0-9a-f]{12}", scan):
                    raise Unavailable("SafeRun sent an answer this plugin doesn't understand")
                return scan
            except Unavailable as error:
                if not error.retry or time.monotonic() + 5 > deadline:
                    raise
                time.sleep(4)   # all sandboxes are busy; wait for one

    def result(self, scan: str, target: str = "") -> Result:
        """The state of a started check right now."""
        try:
            answer = self.call(f"/api/scans/{scan}")
        except Unavailable as error:
            if error.status == 404:   # the server restarted and lost it: never read that as a result
                return Result(target, "unchecked", "the check was lost because SafeRun restarted; try again", scan=scan)
            raise
        if not answer.get("done"):
            return Result(target, "running", "the check is still running", scan=scan)
        report = answer.get("report")
        if not isinstance(report, dict):
            why = clean(answer.get("error") or "", 300) or "the sandbox check stopped before it finished"
            return Result(target, "unchecked", why, scan=scan)
        findings = [clean(f.get("title")) for f in report.get("findings") or []
                    if isinstance(f, dict) and f.get("severity") in ("malicious", "suspicious")][:6]
        state = STATES.get(report.get("status"), "unchecked")
        notes = [clean(n, 300) for n in report.get("notes") or [] if isinstance(n, str)]
        reason = "" if state != "unchecked" else (notes[0] if notes else
                                                    "SafeRun couldn't download it or run it fully, so there is no result")
        read = report.get("instructions") or {}
        concerns = [clean(c.get("quote"), 200) for c in read.get("concerns") or [] if isinstance(c, dict)][:4]
        if state == "clear" and read.get("files") and not read.get("reviewed"):
            state, reason = "unchecked", "its code raised no concerns, but its instructions for AI assistants couldn't be read in full"
        plan, kind = report.get("plan") or {}, (report.get("target") or {}).get("kind")
        if state == "clear" and not (plan.get("start") or plan.get("try")):
            if kind == "github" and not (report.get("logs") or {}).get("install"):
                state, reason = "unchecked", "it has nothing SafeRun could install or start, so none of its code was run"
            else:
                reason = "only its installation was watched, because there was no app or command to start"
        return Result(target, state, reason, findings, concerns, scan)

    def check(self, target: str, seconds: float) -> Result:
        deadline = time.monotonic() + seconds
        known = self._load().get(self._key(target)) or {}
        scan = known.get("scan", "") if time.time() - known.get("at", 0) < REMEMBER_S else ""
        if known.get("result") and scan:
            saved = known["result"]
            return Result(target, saved.get("state", "unchecked"), saved.get("reason", ""),
                          saved.get("findings", []), saved.get("concerns", []), scan)
        try:
            if not scan:
                scan = self.start(target, deadline)
                self._remember(target, {"scan": scan})
            while True:
                result = self.result(scan, target)
                if result.state != "running":
                    break
                if time.monotonic() > deadline:
                    result.state, result.reason = "running", "the check is taking longer than usual and hasn't finished"
                    return result
                time.sleep(POLL_S)
        except Unavailable as error:
            self._remember(target, None)
            return Result(target, "unchecked", str(error))
        if result.state == "unchecked":
            self._remember(target, None)   # let the next try start a new check
        else:
            self._remember(target, {"scan": scan, "result": {
                "state": result.state, "reason": result.reason, "findings": result.findings,
                "concerns": result.concerns}})
        return result

    def read_skill(self, name: str, files: dict) -> dict:
        """Ask SafeRun's AI to read a skill's instructions. The skill is not run."""
        return self.call("/api/skills/review", {"name": name, "files": files}, timeout=90)
