"""SafeRun's loopback-only Phase 1 API."""

from __future__ import annotations

import asyncio
import os
import re
import time
from collections.abc import Callable
from contextlib import asynccontextmanager
from copy import deepcopy
from ipaddress import ip_address
from pathlib import Path
from typing import Annotated, Literal

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StringConstraints, field_validator
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from api.jobs import AtCapacity, Job, JobStore, Providers, Settings, share_result


_ROOT = Path(__file__).resolve().parents[1]
_LOCAL_HOST = re.compile(r"(?:localhost|127\.0\.0\.1)(?::[0-9]{1,5})?", re.I)
_ASSET_SUFFIXES = {
    ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".webp", ".avif", ".gif",
    ".svg", ".ico", ".woff", ".woff2", ".ttf",
}
_BODY_LIMIT = 16_384
_CARD_KEYS = {"check_id", "verdict", "evidence_ids", "coverage_gaps", "question"}
_SENSITIVE_PURPOSE = re.compile(
    r"\.(?=\w)|(?<!\w)(?:gh[pousr]_|github_pat_|sk[-_]|bwh_|whsec_|xox[baprs]-)|"
    r"[a-z0-9]{32,}", re.I,
)


class CheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["sample"]
    value: Literal["basic", "extra"]
    purpose: Annotated[str, StringConstraints(strict=True, max_length=300)] | None = None
    consent: StrictBool = False

    @field_validator("purpose")
    @classmethod
    def plain_purpose(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if _SENSITIVE_PURPOSE.search(value) or any(
            not (character.isalnum() or character in " .,?!'’+-")
            for character in value
        ):
            raise ValueError("Use a plain description of the expected calculator behaviour.")
        return value.strip() or None


class PreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question: Annotated[str, StringConstraints(strict=True, max_length=500)] = ""
    evidence_ids: list[Annotated[str, StringConstraints(strict=True, min_length=1, max_length=64)]] = Field(
        default_factory=list, max_length=64,
    )


class SendRequest(PreviewRequest):
    confirmed: StrictBool
    card: dict


class LocalRequests:
    """Protect the local app and bound JSON bodies before parsing requests."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        hosts = headers.getlist("host")
        host = hosts[0] if len(hosts) == 1 else ""
        if not _LOCAL_HOST.fullmatch(host):
            await JSONResponse({"detail": "Untrusted host."}, 400)(scope, receive, send)
            return

        async def send_response(message: Message) -> None:
            if message["type"] == "http.response.start":
                response_headers = MutableHeaders(scope=message)
                response_headers["X-Content-Type-Options"] = "nosniff"
                response_headers["Referrer-Policy"] = "no-referrer"
                if scope["path"].startswith("/api/"):
                    response_headers["Cache-Control"] = "no-store"
            await send(message)

        client = scope.get("client")
        try:
            local_client = client is not None and ip_address(client[0]).is_loopback
        except ValueError:
            local_client = False
        if not local_client:
            await JSONResponse({"detail": "SafeRun accepts loopback requests only."}, 403)(
                scope, receive, send_response,
            )
            return

        if scope["method"] != "POST":
            await self.app(scope, receive, send_response)
            return

        origin = headers.get("origin")
        same_origin = f'{scope["scheme"]}://{host.lower()}'
        if (origin is not None and origin != same_origin) or headers.get("sec-fetch-site") in {
            "cross-site", "same-site",
        }:
            await JSONResponse({"detail": "Cross-origin requests are blocked."}, 403)(
                scope, receive, send_response,
            )
            return
        if headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
            await JSONResponse({"detail": "Send a JSON request."}, 422)(scope, receive, send_response)
            return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > _BODY_LIMIT:
                await JSONResponse({"detail": "Request body is too large."}, 422)(
                    scope, receive, send_response,
                )
                return
            body.extend(chunk)
            if not message.get("more_body"):
                break

        delivered = False

        async def replay_body() -> Message:
            nonlocal delivered
            if delivered:
                return await receive()
            delivered = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        await self.app(scope, replay_body, send_response)


def _get_job(store: JobStore, job_id: str, *, require_report: bool = False) -> Job:
    job = store.get(job_id)
    if job is None:
        raise HTTPException(404, "Check was not found or has expired.")
    if require_report and job.report is None:
        raise HTTPException(409, "The check report is not ready.")
    return job


def _preview(store: JobStore, job: Job, body: PreviewRequest) -> dict:
    valid_ids = {event["id"] for event in job.report["events"]}
    if not valid_ids.issuperset(body.evidence_ids):
        raise HTTPException(422, "Evidence IDs must refer to this report.")
    try:
        result = store.providers.preview(
            deepcopy(job.report), body.question, list(body.evidence_ids), live=job.live,
        )
        card = result["card"]
        if (
            card.keys() != _CARD_KEYS
            or card["check_id"] != job.id
            or card["verdict"] != job.report["status"]
            or not isinstance(card["evidence_ids"], list)
            or not valid_ids.issuperset(card["evidence_ids"])
            or not isinstance(card["coverage_gaps"], list)
            or not all(isinstance(item, str) for item in card["coverage_gaps"])
            or not isinstance(card["question"], str)
            or len(card["question"]) > 500
            or type(result["available"]) is not bool
        ):
            raise TypeError("Malformed provider preview")
    except ValueError:
        raise HTTPException(422, "Use a shareable question and evidence IDs from this report.") from None
    except Exception:
        raise HTTPException(503, "Alook preview is unavailable.") from None
    return {"card": card, "available": job.live and result["available"]}


def _static_file(web_root: Path, relative: str) -> FileResponse:
    try:
        path = (web_root / relative).resolve()
        if (
            not path.is_relative_to(web_root)
            or not path.is_file()
            or any(part.startswith(".") for part in path.relative_to(web_root).parts)
        ):
            raise HTTPException(404, "Web asset is unavailable.")
    except (OSError, RuntimeError, ValueError):
        raise HTTPException(404, "Web asset is unavailable.") from None
    return FileResponse(path)


def create_app(
    *,
    settings: Settings | None = None,
    providers: Providers | None = None,
    web_dir: Path | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> FastAPI:
    web_root = (web_dir if web_dir is not None else _ROOT / "web").absolute()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        active = settings
        if active is None:
            load_dotenv(dotenv_path=_ROOT / ".env", override=False, verbose=False)
            active = Settings(live=os.getenv("SAFERUN_LIVE", "").strip().lower() == "true")
        app.state.jobs = JobStore(active, providers or Providers(), clock)
        try:
            yield
        finally:
            await app.state.jobs.close()

    app = FastAPI(
        title="SafeRun", lifespan=lifespan, docs_url=None, redoc_url=None,
        openapi_url=None, redirect_slashes=False,
    )
    app.add_middleware(LocalRequests)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_: Request, __: RequestValidationError) -> JSONResponse:
        return JSONResponse({"detail": "Invalid request input."}, status_code=422)

    @app.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
    def index() -> FileResponse:
        return _static_file(web_root, "index.html")

    @app.api_route("/static/{asset:path}", methods=["GET", "HEAD"], include_in_schema=False)
    def static_asset(asset: str) -> FileResponse:
        asset_path = Path(asset)
        if (
            asset_path.is_absolute()
            or "\\" in asset
            or ":" in asset
            or asset_path.suffix.lower() not in _ASSET_SUFFIXES
            or any(part.startswith(".") for part in asset_path.parts)
        ):
            raise HTTPException(404, "Web asset is unavailable.")
        return _static_file(web_root, asset)

    @app.get("/api/health")
    async def health() -> dict:
        return {"ok": True}

    @app.post("/api/checks", status_code=202)
    async def create_check(body: CheckRequest, request: Request) -> dict:
        try:
            job = request.app.state.jobs.start(body.value, body.purpose, body.consent)
        except AtCapacity:
            raise HTTPException(429, "The check queue is full. Try again shortly.") from None
        return {"id": job.id}

    @app.get("/api/checks/{job_id}")
    async def check_status(job_id: str, request: Request) -> dict:
        return _get_job(request.app.state.jobs, job_id).snapshot()

    @app.post("/api/checks/{job_id}/alook/preview")
    async def preview(job_id: str, body: PreviewRequest, request: Request) -> dict:
        store = request.app.state.jobs
        return _preview(store, _get_job(store, job_id, require_report=True), body)

    @app.post("/api/checks/{job_id}/alook/send")
    async def send(job_id: str, body: SendRequest, request: Request) -> dict:
        if not body.confirmed:
            raise HTTPException(422, "Explicit confirmation is required.")
        store = request.app.state.jobs
        job = _get_job(store, job_id, require_report=True)
        try:
            fresh = _preview(store, job, body)
        except HTTPException as exc:
            if exc.status_code == 503:
                return share_result("unavailable")
            raise
        if body.card != fresh["card"]:
            raise HTTPException(409, "Preview changed. Review the card again before sending.")
        # An already-attempted card keeps its original outcome, even if availability changes.
        prior = store.previous_share(job, fresh["card"])
        if prior is not None:
            return await asyncio.shield(prior)
        if not fresh["available"]:
            if job.live:
                job.report["service_status"]["alook"] = "unavailable"
            return share_result("unavailable")
        try:
            task = store.share(job, fresh["card"])
        except AtCapacity:
            raise HTTPException(429, "Alook sharing is busy. Try again shortly.") from None
        return await asyncio.shield(task)

    return app


app = create_app()
