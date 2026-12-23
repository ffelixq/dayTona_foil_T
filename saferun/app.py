"""SafeRun web API.

POST /api/scans             start a check   {"target": "<GitHub link, npm:name, pip:name or demo:name>"}
GET  /api/scans/{id}/events Server-Sent Events: every stage, event and the verdict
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
import json
import os
import re
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from dotenv import load_dotenv

from .analyst import Analyst, LLMConfig
from .intake import IntakeError, Target, parse

ROOT = Path(__file__).resolve().parents[1]
load_dotenv(ROOT / ".env")
DEMO_DIR = ROOT / "demo"
WEB_DIR = ROOT / "web"
DEMO_NAME = re.compile(r"^demo:([a-z0-9-]{1,40})$")
KEEP_SCANS = 50
HEARTBEAT_S = 15


def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def settings() -> dict[str, Any]:
    live = _flag("SAFERUN_LIVE") and bool(os.environ.get("DAYTONA_API_KEY"))
    return {
        "live": live,
        "local_demos": _flag("SAFERUN_LOCAL_DEMOS"),
        "disabled": _flag("SAFERUN_DISABLED"),
        "ai": LLMConfig.from_env() is not None,
        "max_running": int(os.environ.get("SAFERUN_MAX_RUNNING", "1")),
        "per_ip_per_hour": int(os.environ.get("SAFERUN_PER_IP_PER_HOUR", "3")),
        "per_day": int(os.environ.get("SAFERUN_PER_DAY", "8")),   # all visitors together
        "demos": sorted(p.name for p in DEMO_DIR.iterdir() if p.is_dir())
        if DEMO_DIR.exists() else [],
    }


@dataclass
class Scan:
    id: str
    target: Target
    runner: str
    messages: list[dict] = field(default_factory=list)
    report: dict | None = None
    changed: asyncio.Condition = field(default_factory=asyncio.Condition)
    done: bool = False
    created: float = field(default_factory=time.time)

    async def emit(self, message: dict) -> None:
        message = {"seq": len(self.messages), "t": round(time.time() - self.created, 2), **message}
        async with self.changed:
            self.messages.append(message)
            self.changed.notify_all()


class StartRequest(BaseModel):
    target: str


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


LOOPBACK = {"127.0.0.1", "::1", "localhost", "testclient"}


def resolve_target(raw: str, cfg: dict) -> tuple[Target, str]:
    """Turn what the visitor typed into a target and pick the runner. Raises IntakeError."""
    raw = (raw or "").strip()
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
    analyst = Analyst(LLMConfig.from_env())
    try:
        scan.report = await in_sandbox(scan, analyst)
    except Exception as error:  # noqa: BLE001 - always tell the page something
        await scan.emit({"type": "error", "message": "The check stopped unexpectedly because of a problem on "
                         f"SafeRun's side ({type(error).__name__}). Nothing was decided about this code, so "
                         "don't treat it as safe. Run it again; if it keeps happening, try later."})
    finally:
        scan.done = True
        await scan.emit({"type": "end"})


async def in_sandbox(scan: Scan, analyst: Analyst) -> dict | None:
    """Run the check in a fresh sandbox that is deleted afterwards."""
    from .scan import run_scan

    emit = scan.emit
    if scan.runner != "live":
        from .sandbox.local import LocalBox

        box = LocalBox(tempfile.mkdtemp(prefix="saferun-local-"))
        try:
            return await run_scan(box, scan.target, analyst, emit, network_ready=False, allow_transparent=False)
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
        async with daytona.sandbox(label="base", network="registries",
                                   allow_provider_default=True) as (box, cleanup):
            await emit({"type": "stage", "stage": "sandbox", "state": "done", "note": ""})
            report = await run_scan(box, scan.target, analyst, emit)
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


@app.get("/api/config")
async def get_config() -> dict:
    cfg = settings()
    return {k: cfg[k] for k in ("live", "local_demos", "disabled", "ai", "demos")} | {
        "running": _busy(), "edition": "base"}


@app.post("/api/scans", status_code=201)
async def start_scan(body: StartRequest, request: Request) -> dict:
    cfg = settings()
    if cfg["disabled"]:
        raise HTTPException(503, "SafeRun is paused right now. Please try again later.")
    try:
        target, runner = resolve_target(body.target, cfg)
    except IntakeError as error:
        raise HTTPException(400, str(error)) from error
    _admit(request, cfg, runner)
    _forget_old()
    scan = Scan(uuid.uuid4().hex[:12], target, runner)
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


def _daily_cap_hit(cfg: dict) -> bool:
    now = time.time()
    while DAILY and now - DAILY[0] > 86400:
        DAILY.pop(0)
    if len(DAILY) >= cfg["per_day"]:
        return True
    DAILY.append(now)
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
        raise HTTPException(429, "SafeRun is busy with another check. Please try again in a minute.", {"Retry-After": "20"})
    if _rate_limited(host, cfg):
        wait = _minutes_until_free(RECENT.get(host, []), 3600)
        raise HTTPException(429, f"You've used your {cfg['per_ip_per_hour']} checks for this hour. "
                            f"You can run another in about {wait} minute{'s' if wait != 1 else ''}.")
    if _daily_cap_hit(cfg):
        RECENT[host].pop()   # this attempt didn't run, so it doesn't use up the visitor's hour
        wait = _minutes_until_free(DAILY, 86400)
        hours = max(1, round(wait / 60))
        raise HTTPException(429, f"SafeRun has used all {cfg['per_day']} of today's free checks. "
                            f"More free up in about {hours} hour{'s' if hours != 1 else ''}.")


def _get(scan_id: str) -> Scan:
    scan = SCANS.get(scan_id)
    if not scan:
        raise HTTPException(404, "SafeRun doesn't know that check. It was probably lost when the site restarted, so run it again.")
    return scan


@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: str) -> JSONResponse:
    scan = _get(scan_id)
    error = next((m["message"] for m in reversed(scan.messages) if m.get("type") == "error"), None)
    target = f"demo:{scan.target.name}" if scan.target.kind == "local" else scan.target.url
    return JSONResponse({"id": scan.id, "done": scan.done, "report": scan.report, "error": error, "target": target})


def _resume_from(request: Request, after: int) -> int:
    """The last message a reconnecting page already has: ?after=N, or the browser's own header."""
    header = request.headers.get("last-event-id", "")
    return max(-1, after, int(header) if header.isdecimal() and len(header) < 10 else -1)


@app.get("/api/scans/{scan_id}/events")
async def scan_events(scan_id: str, request: Request, after: int = -1) -> StreamingResponse:
    scan = _get(scan_id)
    start = _resume_from(request, after) + 1

    async def stream():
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
