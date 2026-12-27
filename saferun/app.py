"""SafeRun web API.

POST /api/scans            start a check   {"target": "<link or npm:/pip:/demo: spec>"}
GET  /api/scans/{id}/events Server-Sent Events: every stage, event, preview and the verdict
POST /api/scans/{id}/finish the person is done trying the app; wrap up and decide
GET  /api/scans/{id}        the report once it exists
GET  /api/config            what this server can do (live sandboxes, AI, demos)

Runners:
- live:  a fresh Daytona sandbox per check (SAFERUN_LIVE=true and DAYTONA_API_KEY set)
- local: SafeRun's own demo projects run on this machine, for development only
         (SAFERUN_LOCAL_DEMOS=true). Nothing a visitor pastes ever runs locally.
"""
from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import re
import tarfile
import tempfile
import time
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from dotenv import load_dotenv

from .analyst import Analyst, LLMConfig
from .intake import IntakeError, Target, parse

ROOT = Path(__file__).resolve().parents[1]
load_dotenv(ROOT / ".env")
DEMO_DIR = ROOT / "demo"
WEB_DIR = ROOT / "web"
REPLAY_DIR = ROOT / "replays"
REPLAY_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,80}$")
DEMO_NAME = re.compile(r"^demo:([a-z0-9-]{1,40})$")
# SafeRun's own demo downloads, so the browser extension has something harmful-looking to stop.
DEMO_DOWNLOAD = re.compile(r"^https?://([^/\s]+)/downloads/demo/([a-z0-9-]{1,40})\.zip$")
KEEP_SCANS = 50
HEARTBEAT_S = 15
LEFT_ALONE_S = 90   # an interactive check nobody is watching wraps up by itself after this long


def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def settings() -> dict[str, Any]:
    live = _flag("SAFERUN_LIVE") and bool(os.environ.get("DAYTONA_API_KEY"))
    return {
        "live": live,
        "local_demos": _flag("SAFERUN_LOCAL_DEMOS"),
        "disabled": _flag("SAFERUN_DISABLED"),
        "ai": LLMConfig.from_env() is not None,
        "max_running": int(os.environ.get("SAFERUN_MAX_RUNNING", "2")),
        "per_ip_per_hour": int(os.environ.get("SAFERUN_PER_IP_PER_HOUR", "6")),
        "per_day": int(os.environ.get("SAFERUN_PER_DAY", "60")),   # all visitors together
        "demos": sorted(p.name for p in DEMO_DIR.iterdir() if p.is_dir() and not p.name.startswith("_"))
        if DEMO_DIR.exists() else [],
    }


@dataclass
class Scan:
    id: str
    target: Target
    runner: str
    messages: list[dict] = field(default_factory=list)
    report: dict | None = None
    stop: asyncio.Event = field(default_factory=asyncio.Event)
    changed: asyncio.Condition = field(default_factory=asyncio.Condition)
    done: bool = False
    created: float = field(default_factory=time.time)
    mode: str = "scan"          # scan | fix | compare
    interactive: bool = True    # a person uses the live preview; False = SafeRun clicks through itself
    before: dict | None = None  # for a fix: the report being fixed
    parent: str | None = None
    versions: list = field(default_factory=list)  # for a compare: [(label, Target), (label, Target)]
    watchers: int = 0           # open event streams
    left_alone: bool = False    # stopped because every page following it was closed

    async def emit(self, message: dict) -> None:
        message = {"seq": len(self.messages), "t": round(time.time() - self.created, 2), **message}
        async with self.changed:
            self.messages.append(message)
            self.changed.notify_all()


class StartRequest(BaseModel):
    target: str
    interactive: bool = True   # False: SafeRun clicks through the app itself (the download check)


class SkillReviewRequest(BaseModel):
    name: str = Field(max_length=200)
    files: dict[str, str] = Field(max_length=40)


class CompareRequest(BaseModel):
    target: str
    old: str
    new: str


VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_/-]{0,63}$")


def demo_versions(name: str) -> dict[str, Path]:
    """A demo's releases: the main folder is its current version, older ones live in demo/_versions."""
    versions: dict[str, Path] = {}
    folder = DEMO_DIR / name
    with contextlib.suppress(OSError, ValueError, KeyError):
        versions[json.loads((folder / "package.json").read_text())["version"]] = folder
    old = DEMO_DIR / "_versions" / name
    if old.exists():
        versions.update({p.name: p for p in old.iterdir() if p.is_dir()})
    return versions


def resolve_versions(body: CompareRequest, cfg: dict) -> tuple[Target, str, list]:
    if body.old == body.new:
        raise IntakeError("Pick two different versions to compare.")
    for v in (body.old, body.new):
        if not VERSION.match(v or "") or ".." in v:
            raise IntakeError("That doesn't look like a version number or tag.")
    base, runner = resolve_target(body.target, cfg)
    if base.kind == "local":
        known = demo_versions(base.name)
        missing = [v for v in (body.old, body.new) if v not in known]
        if missing:
            raise IntakeError(f"This demo has versions {', '.join(sorted(known)) or 'none'}.")
        return base, runner, [(v, Target("local", base.name, v, str(known[v]))) for v in (body.old, body.new)]
    if base.kind == "github":
        url = base.url.split("/tree/")[0]
        return base, runner, [(v, Target("github", base.name, v, url)) for v in (body.old, body.new)]
    return base, runner, [(v, Target(base.kind, base.name, v, base.url)) for v in (body.old, body.new)]


TASKS: set[asyncio.Task] = set()   # running checks, so a shutdown can clean up their sandboxes


@contextlib.asynccontextmanager
async def lifespan(_app):
    yield
    # The host is stopping this server (a redeploy). Cancel running checks so each one deletes
    # its sandbox now instead of leaving it for Daytona's 30-minute time limit.
    for task in list(TASKS):
        task.cancel()
    if TASKS:
        await asyncio.wait(list(TASKS), timeout=20)


def _spawn(coro) -> None:
    task = asyncio.create_task(coro)
    TASKS.add(task)
    task.add_done_callback(TASKS.discard)


app = FastAPI(title="SafeRun", docs_url=None, redoc_url=None, lifespan=lifespan)
SCANS: dict[str, Scan] = {}
RECENT: dict[str, list[float]] = {}
DAILY: list[float] = []      # start times of checks in the last 24 hours, all visitors
_running = 0


LOOPBACK = {"127.0.0.1", "::1", "localhost", "testclient"}


def resolve_target(raw: str, cfg: dict, own_host: str | None = None) -> tuple[Target, str]:
    """Turn what the visitor typed into a target and pick the runner. Raises IntakeError."""
    raw = (raw or "").strip()
    zipped = DEMO_DOWNLOAD.match(raw)
    if zipped:
        # Only this server's own demo files are known to be the demo: the same path on any
        # other site could hold anything, so it must never be "checked" as our clean demo.
        if not own_host or zipped.group(1).lower() != own_host.lower():
            raise IntakeError("SafeRun can only check its own demo downloads at that address.")
        raw = f"demo:{zipped.group(2)}"
    demo = DEMO_NAME.match(raw)
    if demo:
        name = demo.group(1)
        if name not in cfg["demos"]:
            raise IntakeError("There's no demo project with that name.")
        if not (cfg["live"] or cfg["local_demos"]):
            raise IntakeError("Live checks are switched off on this server.")
        return Target("local", name, None, str(DEMO_DIR / name)), "live" if cfg["live"] else "local"
    target = parse(raw)
    if not cfg["live"]:
        raise IntakeError("Live checks are switched off on this server, so only the demo projects can run.")
    return target, "live"


def _rate_limited(ip: str, cfg: dict) -> bool:
    now = time.time()
    recent = [t for t in RECENT.get(ip, []) if now - t < 3600]
    RECENT[ip] = recent
    if len(recent) >= cfg["per_ip_per_hour"]:
        return True
    recent.append(now)
    return False


async def run(scan: Scan) -> None:
    global _running
    _running += 1
    analyst = Analyst(LLMConfig.from_env())
    try:
        if scan.mode == "compare":
            reports = []
            for label, target in scan.versions:
                async def tagged(message, label=label):
                    await scan.emit({**message, "version": label})
                report = await in_sandbox(scan, tagged, lambda box, emit, live, target=target: _run_scan(
                    box, target, analyst, emit, live, interactive=False, stop=None))
                if report is None:
                    return
                reports.append(report)
            from .scan import release_diff

            diff = release_diff(reports[0], reports[1])
            diff.update({"old": scan.versions[0][0], "new": scan.versions[1][0]})
            scan.report = {"mode": "compare", "target": scan.target.name, "diff": diff, "reports": reports}
            await scan.emit({"type": "compare", "diff": diff})
        elif scan.mode == "fix":
            from .scan import run_fix

            from .scan import keep_bundle

            def keep(data: bytes) -> None:
                keep_bundle(scan.id, scan.target.name, data)
            scan.report = await in_sandbox(scan, scan.emit, lambda box, emit, live: run_fix(
                box, scan.target, analyst, emit, scan.before or {}, network_ready=live, allow_transparent=live,
                keep=keep))
        else:
            scan.report = await in_sandbox(scan, scan.emit, lambda box, emit, live: _run_scan(
                box, scan.target, analyst, emit, live, interactive=scan.interactive, stop=scan.stop))
    except Exception as error:  # noqa: BLE001 - always tell the page something
        await scan.emit({"type": "error", "message": "The check stopped unexpectedly because of a problem on "
                         f"SafeRun's side ({type(error).__name__}). Nothing was decided about this code, so "
                         "don't treat it as safe. Run it again; if it keeps happening, try later."})
    finally:
        if isinstance(scan.report, dict):
            scan.report["id"] = scan.id   # lets the page offer the fixed version for this check
        _running -= 1
        scan.done = True
        await scan.emit({"type": "end"})
        record(scan)


def record(scan: Scan) -> None:
    """Save a finished run for replay mode, when SAFERUN_RECORD_DIR is set."""
    folder = os.environ.get("SAFERUN_RECORD_DIR")
    if not folder or not scan.report:
        return
    name = f"{scan.mode}-{scan.target.name.replace('/', '-').lower()}-{scan.id}"
    data = {"name": name, "mode": scan.mode, "target": scan.target.name, "runner": scan.runner,
            "parent": scan.parent, "recorded": time.strftime("%Y-%m-%d"), "messages": scan.messages}
    Path(folder).mkdir(parents=True, exist_ok=True)
    (Path(folder) / f"{name}.json").write_text(json.dumps(data, default=str))


async def _run_scan(box, target, analyst, emit, live, *, interactive, stop):
    from .scan import run_scan

    return await run_scan(box, target, analyst, emit, interactive=interactive, stop=stop,
                          network_ready=live, allow_transparent=live)


async def in_sandbox(scan: Scan, emit, work) -> dict | None:
    """Run ``work(box, emit, live)`` in a fresh sandbox that is deleted afterwards."""
    if scan.runner != "live":
        from .sandbox.local import LocalBox

        box = LocalBox(tempfile.mkdtemp(prefix="saferun-local-"))
        try:
            return await work(box, emit, False)
        finally:
            await box.close()
    from .sandbox.daytona import Daytona, NetworkPolicyUnavailable, SandboxError, explain

    try:
        daytona = Daytona()
    except Exception as error:  # noqa: BLE001 - a missing or malformed key
        await emit({"type": "stage", "stage": "sandbox", "state": "failed", "note": explain(error)})
        await emit({"type": "error", "message": explain(error)})
        return None
    report = None
    try:
        await emit({"type": "stage", "stage": "sandbox", "state": "running", "note": "Creating a fresh sandbox"})
        async with daytona.sandbox(label=scan.mode, network="registries",
                                   allow_provider_default=True) as (box, cleanup):
            await emit({"type": "stage", "stage": "sandbox", "state": "done", "note": ""})
            report = await work(box, emit, True)
        await emit({"type": "cleanup", "status": cleanup.status, "sandbox_id": cleanup.sandbox_id})
        if report is not None:
            report["cleanup"] = cleanup.status
    except NetworkPolicyUnavailable:
        await emit({"type": "error", "message": "The sandbox provider wouldn't lock the network down, "
                    "so we didn't run anything. Nothing was executed."})
    except SandboxError as error:
        message = error.detail if error.stage == "create" and error.detail else explain(error)
        await emit({"type": "stage", "stage": "sandbox", "state": "failed", "note": message})
        await emit({"type": "error", "message": message})
    finally:
        await daytona.close()
    return report


def _forget_old() -> None:
    finished = sorted((s for s in SCANS.values() if s.done), key=lambda s: s.created)
    for old in finished[:-KEEP_SCANS]:
        SCANS.pop(old.id, None)


def _replays() -> dict[str, dict]:
    out = {}
    for path in sorted(REPLAY_DIR.glob("*.json")) if REPLAY_DIR.exists() else []:
        with contextlib.suppress(OSError, ValueError):
            data = json.loads(path.read_text())
            if REPLAY_NAME.match(data.get("name", "")):
                out[data["name"]] = data
    return out


@app.get("/api/replays")
async def list_replays() -> dict:
    """Recorded real runs, for judges and for when live sandboxes are paused."""
    items = []
    for name, data in _replays().items():
        parent = next((n for n, d in _replays().items() if data.get("parent") and
                       n.endswith(str(data["parent"]))), None)
        versions = list(dict.fromkeys(m["version"] for m in data["messages"] if m.get("version")))
        items.append({"name": name, "mode": data["mode"], "target": data["target"], "runner": data["runner"],
                      "recorded": data.get("recorded"), "parent": parent, "versions": versions})
    return {"replays": items}


@app.get("/downloads/demo/{name}.zip")
async def demo_download(name: str) -> Response:
    """Zip of a demo project. With the extension installed, clicking this link gets checked first."""
    cfg = settings()
    if name not in cfg["demos"]:
        raise HTTPException(404, "There's no demo project with that name.")
    buffer = io.BytesIO()
    root = DEMO_DIR / name
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(root.rglob("*")):
            if path.is_file() and "node_modules" not in path.parts:
                archive.write(path, f"{name}/{path.relative_to(root)}")
    return Response(buffer.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{name}.zip"'})


EXTENSION_DIR = Path(__file__).resolve().parents[1] / "extension"


@app.get("/downloads/saferun-extension.zip")
async def extension_download() -> Response:
    """The Chrome extension as a ZIP that unzips to one folder for chrome://extensions > Load unpacked."""
    if not (EXTENSION_DIR / "manifest.json").is_file():
        raise HTTPException(404, "The extension isn't included on this server. Get it from the GitHub repository's extension folder.")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(EXTENSION_DIR.rglob("*")):
            if path.is_file() and not path.name.startswith("."):
                archive.write(path, f"saferun-extension/{path.relative_to(EXTENSION_DIR)}")
    return Response(buffer.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": 'attachment; filename="saferun-extension.zip"'})


CONNECTOR_DIR = Path(__file__).resolve().parents[1] / "claude-plugin" / "scripts"
CONNECTOR_README = """SafeRun connector for AI apps (MCP)

Needs Python 3 (python3 on Mac and Linux, python on Windows). Nothing else to install.

1. Keep this folder somewhere permanent, for example your home folder.
2. Add this to your app's MCP settings, with the real path to mcp_server.py.
   If the file already lists other servers, add only the "saferun" entry
   inside "mcpServers" and keep the rest:
   Claude Desktop: Settings > Developer > Edit Config
   Cursor: ~/.cursor/mcp.json

{
  "mcpServers": {
    "saferun": {
      "command": "python3",
      "args": ["/full/path/to/saferun-mcp/mcp_server.py"]
    }
  }
}

3. Quit the app completely and open it again.
4. Try it: ask "Check npm:left-pad with SafeRun before installing it."

Not yet tried inside Claude Desktop or Cursor; these steps follow their guides.
The AI decides when to call SafeRun, and it can't stop an install by itself.
To have installs blocked until they are checked, use the Claude Code guard.
"""


@app.get("/downloads/saferun-mcp.zip")
async def connector_download() -> Response:
    """The MCP connector for other AI apps: two standard-library Python files and a short guide."""
    files = ["mcp_server.py", "client.py"]
    if not all((CONNECTOR_DIR / name).is_file() for name in files):
        raise HTTPException(404, "The connector isn't included on this server. Get it from the GitHub repository's claude-plugin folder.")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in files:
            archive.write(CONNECTOR_DIR / name, f"saferun-mcp/{name}")
        archive.writestr("saferun-mcp/README.txt", CONNECTOR_README)
    return Response(buffer.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": 'attachment; filename="saferun-mcp.zip"'})


@app.get("/api/replays/{name}/events")
async def replay_events(name: str, request: Request, speed: float = 1.0, after: int = -1) -> StreamingResponse:
    data = _replays().get(name) if REPLAY_NAME.match(name) else None
    if not data:
        raise HTTPException(404, "No recording with that name.")
    speed = min(max(speed, 0.5), 20.0)
    seen = _resume_from(request, after)

    async def stream():
        last = 0.0
        for message in data["messages"]:
            gap = max(0.0, float(message.get("t", last)) - last)
            last = float(message.get("t", last))
            if message["seq"] <= seen:
                continue   # a page that reconnected already has this one
            await asyncio.sleep(min(gap, 1.5) / speed)
            message = {**message, "replay": {"recorded": data.get("recorded"), "runner": data["runner"]}}
            yield f"id: {message['seq']}\ndata: {json.dumps(message, default=str)}\n\n"

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/config")
async def get_config() -> dict:
    cfg = settings()
    return {k: cfg[k] for k in ("live", "local_demos", "disabled", "ai", "demos")} | {
        "running": _busy(), "replays": len(_replays())}


@app.post("/api/scans", status_code=201)
async def start_scan(body: StartRequest, request: Request) -> dict:
    cfg = settings()
    if cfg["disabled"]:
        raise HTTPException(503, "SafeRun is paused right now. Please try again later.")
    try:
        target, runner = resolve_target(body.target, cfg, request.headers.get("host"))
    except IntakeError as error:
        raise HTTPException(400, str(error)) from error
    _admit(request, cfg, runner)
    _forget_old()
    scan = Scan(uuid.uuid4().hex[:12], target, runner, interactive=body.interactive)
    SCANS[scan.id] = scan
    _spawn(run(scan))
    return {"id": scan.id, "target": {"kind": target.kind, "name": target.name, "url": target.url
                                       if target.kind != "local" else f"demo:{target.name}"}, "runner": runner}


def client_ip(request: Request) -> str:
    """The visitor's address. Behind a host's proxy (SAFERUN_PROXY_HOPS=1 on Render) it is the
    entry that proxy appended to X-Forwarded-For, counted from the right, because anything to its
    left was written by the visitor and can be faked. Railway's edge replaces the header with
    the visitor's address, and Render appends it, so counting one from the right works on both;
    it is switched on automatically there."""
    if os.environ.get("RAILWAY_ENVIRONMENT") and request.headers.get("x-real-ip"):
        return request.headers["x-real-ip"].strip()   # set by Railway's edge (its documented header)
    default = "1" if (os.environ.get("RAILWAY_ENVIRONMENT") or os.environ.get("RENDER")) else "0"
    hops = int(os.environ.get("SAFERUN_PROXY_HOPS", default) or 0)
    direct = request.client.host if request.client else "unknown"
    if hops <= 0:
        return direct
    chain = [part.strip() for part in request.headers.get("x-forwarded-for", "").split(",") if part.strip()]
    return chain[-hops] if len(chain) >= hops else direct


SKILL_READS: list[float] = []   # counted apart from sandbox checks, with the same daily cap


def _daily_cap_hit(cfg: dict, used: list[float] | None = None) -> bool:
    used = DAILY if used is None else used
    now = time.time()
    while used and now - used[0] > 86400:
        used.pop(0)
    if len(used) >= cfg["per_day"]:
        return True
    used.append(now)
    return False


def _busy() -> int:
    """Checks still running, counted from the moment they're accepted, so two that arrive
    together can't both slip past the limit."""
    return sum(1 for scan in SCANS.values() if not scan.done)


def _minutes_until_free(times: list[float], window: int) -> int:
    if not times:
        return 1
    return max(1, int((times[0] + window - time.time()) // 60) + 1)


def _admit(request: Request, cfg: dict, runner: str) -> None:
    host = client_ip(request)
    if runner == "local" and host not in LOOPBACK:
        raise HTTPException(403, "Local demo mode only works on the machine running SafeRun.")
    if cfg["disabled"]:
        raise HTTPException(503, "SafeRun is paused right now. Please try again later.")
    if _busy() >= cfg["max_running"]:
        raise HTTPException(429, f"All {cfg['max_running']} sandboxes are busy with other checks. "
                            "Please try again in a minute.", {"Retry-After": "20"})
    if _rate_limited(host, cfg):
        wait = _minutes_until_free(RECENT.get(host, []), 3600)
        raise HTTPException(429, f"You've used your {cfg['per_ip_per_hour']} checks for this hour. "
                            f"You can run another in about {wait} minute{'s' if wait != 1 else ''}. "
                            "Meanwhile, you can watch a recorded run.")
    if _daily_cap_hit(cfg):
        RECENT[host].pop()   # this attempt didn't run, so it doesn't use up the visitor's hour
        wait = _minutes_until_free(DAILY, 86400)
        hours = max(1, round(wait / 60))
        raise HTTPException(429, f"SafeRun has used all {cfg['per_day']} of today's free checks. "
                            f"More free up in about {hours} hour{'s' if hours != 1 else ''}. "
                            "Meanwhile, you can watch a recorded run.")


@app.post("/api/scans/{scan_id}/fix", status_code=201)
async def fix_scan(scan_id: str, request: Request) -> dict:
    """Feature B: patch what the check caught and re-run it in a fresh sandbox."""
    before = _get(scan_id)
    if not before.report or before.report.get("status") not in ("malicious", "suspicious"):
        raise HTTPException(400, "There's nothing to fix: the check found no problems.")
    cfg = settings()
    if not cfg["ai"]:
        raise HTTPException(503, "Fixing needs the AI, which isn't set up on this server.")
    _admit(request, cfg, before.runner)
    _forget_old()
    scan = Scan(uuid.uuid4().hex[:12], before.target, before.runner, mode="fix", before=before.report,
                parent=before.id)
    SCANS[scan.id] = scan
    _spawn(run(scan))
    return {"id": scan.id, "parent": before.id, "mode": "fix"}


@app.post("/api/skills/review")
async def review_skill(body: SkillReviewRequest, request: Request) -> dict:
    """An AI read of a skill's text for the Claude Code plugin. Nothing is run and nothing is stored."""
    cfg = settings()
    if cfg["disabled"]:
        raise HTTPException(503, "SafeRun is paused right now. Please try again later.")
    if not cfg["ai"]:
        raise HTTPException(503, "Reading skills needs the AI, which isn't set up on this server.")
    if sum(len(p) + len(t) for p, t in body.files.items()) > 250_000:
        raise HTTPException(413, "That skill is too big to read.")
    if _rate_limited(f"skills {client_ip(request)}", {"per_ip_per_hour": cfg["per_ip_per_hour"] * 3}):
        raise HTTPException(429, "You've hit the hourly limit for reading skills. Please try again later.")
    if _daily_cap_hit(cfg, SKILL_READS):
        raise HTTPException(429, "SafeRun has read as many skills as it can today. Please try again tomorrow.")
    analyst = Analyst(LLMConfig.from_env())
    review = await analyst.review_instructions(body.files)
    if not review["reviewed"] and not review["concerns"] and any(c["reason"] == "HTTP 429" for c in analyst.calls):
        raise HTTPException(503, "SafeRun's AI has reached its usage limit. Please try again later.")
    return review


@app.post("/api/compare", status_code=201)
async def compare_versions(body: CompareRequest, request: Request) -> dict:
    """Feature C: run two releases the same way and report what behaviour is new."""
    cfg = settings()
    if cfg["disabled"]:
        raise HTTPException(503, "SafeRun is paused right now. Please try again later.")
    try:
        target, runner, versions = resolve_versions(body, cfg)
    except IntakeError as error:
        raise HTTPException(400, str(error)) from error
    _admit(request, cfg, runner)
    _forget_old()
    scan = Scan(uuid.uuid4().hex[:12], target, runner, mode="compare", versions=versions)
    SCANS[scan.id] = scan
    _spawn(run(scan))
    return {"id": scan.id, "mode": "compare", "old": body.old, "new": body.new}


@app.get("/api/demos/{name}/versions")
async def list_demo_versions(name: str) -> dict:
    if not re.fullmatch(r"[a-z0-9-]{1,40}", name):
        raise HTTPException(404, "No such demo.")
    return {"versions": sorted(demo_versions(name))}


def _get(scan_id: str) -> Scan:
    scan = SCANS.get(scan_id)
    if not scan:
        raise HTTPException(404, "SafeRun doesn't know that check. It was probably lost when the site restarted, so run it again.")
    return scan


GONE = ("The fixed version is no longer kept. SafeRun keeps it for an hour after the fix, and a restart "
        "clears it. Go back to the check and press Fix and re-run to make it again.")


def _bundle(scan_id: str) -> tuple[str, bytes]:
    from .scan import get_bundle

    kept = get_bundle(scan_id)
    if not kept:
        raise HTTPException(404, GONE)
    return kept


@app.get("/api/scans/{scan_id}/fixed.zip")
async def fixed_zip(scan_id: str) -> Response:
    """The patched project as a ZIP: the original files plus the AI's proven changes."""
    if not re.fullmatch(r"[0-9a-f]{12}", scan_id):
        raise HTTPException(404, GONE)
    name, data = _bundle(scan_id)
    folder = re.sub(r"[^A-Za-z0-9._-]+", "-", name.split("/")[-1]).strip("-.") or "project"
    out = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar, \
            zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for member in tar.getmembers():
            path = member.name.removeprefix("./")
            if not member.isfile() or not path or path.startswith("/") or ".." in path.split("/"):
                continue   # plain files only: no links, devices or paths that climb out
            zf.writestr(f"{folder}-fixed/{path}", tar.extractfile(member).read())
    return Response(out.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{folder}-fixed.zip"'})


@app.post("/api/scans/{scan_id}/try", status_code=201)
async def try_fixed(scan_id: str, request: Request) -> dict:
    """Open the fixed version live in a fresh sandbox, watched like any other check."""
    fix = _get(scan_id)
    if fix.mode != "fix" or not fix.report or not (fix.report.get("fix") or {}).get("proved"):
        raise HTTPException(400, "Only a fix that passed the re-run can be tried.")
    _bundle(scan_id)
    cfg = settings()
    if cfg["disabled"]:
        raise HTTPException(503, "SafeRun is paused right now. Please try again later.")
    _admit(request, cfg, fix.runner)
    _forget_old()
    target = Target("bundle", f"{fix.target.name} (fixed)", None, scan_id)
    scan = Scan(uuid.uuid4().hex[:12], target, fix.runner, interactive=True)
    SCANS[scan.id] = scan
    _spawn(run(scan))
    return {"id": scan.id, "target": {"kind": "bundle", "name": target.name, "url": None}, "runner": fix.runner}


@app.post("/api/scans/{scan_id}/finish")
async def finish_scan(scan_id: str) -> dict:
    _get(scan_id).stop.set()
    return {"ok": True}


@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: str) -> JSONResponse:
    scan = _get(scan_id)
    error = next((m["message"] for m in reversed(scan.messages) if m.get("type") == "error"), None)
    target = (f"demo:{scan.target.name}" if scan.target.kind == "local" else
              None if scan.target.kind == "bundle" else scan.target.url)
    return JSONResponse({"id": scan.id, "mode": scan.mode, "parent": scan.parent, "done": scan.done,
                         "report": scan.report, "error": error, "target": target,
                         "versions": [label for label, _ in scan.versions]})


def _resume_from(request: Request, after: int) -> int:
    """The last message a reconnecting page already has: ?after=N, or the browser's own header."""
    header = request.headers.get("last-event-id", "")
    return max(-1, after, int(header) if header.isdecimal() and len(header) < 10 else -1)


def _stop_if_left(scan: Scan) -> None:
    if not scan.watchers and not scan.done and not scan.stop.is_set():
        scan.left_alone = True
        scan.stop.set()


@app.get("/api/scans/{scan_id}/events")
async def scan_events(scan_id: str, request: Request, after: int = -1) -> StreamingResponse:
    scan = _get(scan_id)
    start = _resume_from(request, after) + 1

    async def stream():
        scan.watchers += 1
        if scan.left_alone:   # they came back in time, so let them carry on
            scan.left_alone = False
            scan.stop.clear()
        try:
            async for chunk in messages():
                yield chunk
        finally:
            scan.watchers -= 1
            if not scan.watchers and scan.interactive and scan.mode == "scan" and not scan.done:
                asyncio.get_running_loop().call_later(LEFT_ALONE_S, _stop_if_left, scan)

    async def messages():
        sent = start
        while True:
            async with scan.changed:
                if sent >= len(scan.messages) and not scan.done:
                    with contextlib.suppress(asyncio.TimeoutError):
                        await asyncio.wait_for(scan.changed.wait(), HEARTBEAT_S)
                batch = scan.messages[sent:]
            if not batch:
                if scan.done:
                    return
                yield ": keep-alive\n\n"
                continue
            for message in batch:
                yield f"id: {message['seq']}\ndata: {json.dumps(message, default=str)}\n\n"
            sent += len(batch)
            if batch[-1]["type"] == "end":
                return

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Frame-Options", "DENY")
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        # Ask before reusing a saved copy, so a new page never runs with an old script after a deploy.
        response.headers.setdefault("Cache-Control", "no-cache")
    return response


if WEB_DIR.exists():
    app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(WEB_DIR / "index.html")
