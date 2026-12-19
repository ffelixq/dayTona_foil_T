"""Temporary check jobs and provider orchestration."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import deque
from collections.abc import Awaitable, Callable
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Protocol
from uuid import uuid4


log = logging.getLogger("uvicorn.error")
_SERVICE_STATES = {"live", "unavailable", "disabled", "failed"}
_VERDICTS = {"clear", "info", "review", "avoid", "incomplete"}
_CLEANUP_STATES = {"deleted", "pending", "failed", "not_applicable"}
_EVENT_KEYS = {
    "id", "origin", "time", "action", "target_redacted", "outcome",
    "outcome_source", "related_ids", "byte_count", "source_ref",
}
_ASSESSMENT_FIELDS = {
    "verdict_label", "routine_activity", "expected_vs_observed", "explanation",
    "explanation_provider", "explanation_attempts",
}
_SHARE_MESSAGES = {
    "accepted": "Webhook accepted",
    "unavailable": "Alook sharing is unavailable.",
    "failed": "Alook could not accept the review card.",
    "uncertain": "Check the Alook room before trying again.",
}


class Runtime(Protocol):
    def __call__(self, sample_id: str, *, live: bool) -> Awaitable[dict]: ...


class Assess(Protocol):
    def __call__(self, check: dict, *, live: bool) -> Awaitable[dict]: ...


class Preview(Protocol):
    def __call__(
        self, report: dict, question: str, evidence_ids: list[str], *, live: bool,
    ) -> dict: ...


class Send(Protocol):
    def __call__(self, card: dict, *, live: bool) -> Awaitable[dict]: ...


async def _run_sample(sample_id: str, *, live: bool) -> dict:
    from runtime.daytona import run

    return await run(sample_id, live=live)


async def _assess_check(check: dict, *, live: bool) -> dict:
    from assessment.engine import assess

    return await assess(check, live=live)


def _preview_card(report: dict, question: str, evidence_ids: list[str], *, live: bool) -> dict:
    from handoff.alook import preview

    return preview(report, question, evidence_ids, live=live)


async def _send_card(card: dict, *, live: bool) -> dict:
    from handoff.alook import send

    return await send(card, live=live)


@dataclass(frozen=True)
class Providers:
    run: Runtime = _run_sample
    assess: Assess = _assess_check
    preview: Preview = _preview_card
    send: Send = _send_card


@dataclass(frozen=True)
class Settings:
    live: bool = False
    report_ttl: float = 600
    max_jobs: int = 64
    max_pending: int = 8
    concurrent_checks: int = 2
    runtime_deadline: float = 140
    assessment_deadline: float = 25  # 15s audit + two 4s explanation attempts + overhead
    send_deadline: float = 6
    shutdown_grace: float = 20
    max_sends_per_report: int = 8
    sends_per_minute: int = 10


@dataclass
class Job:
    id: str
    sample_id: str
    purpose: str | None
    live: bool
    state: str = "queued"
    stage: str = "queued"
    report: dict | None = None
    error: str | None = None
    expires_at: float | None = None
    shares: dict[str, asyncio.Task[dict]] = field(default_factory=dict)

    def snapshot(self) -> dict:
        return {"state": self.state, "stage": self.stage, "report": self.report, "error": self.error}


class AtCapacity(Exception):
    """The local queue or the webhook rate limit is full."""


def _service_state(value: object) -> str:
    if isinstance(value, dict):
        value = value.get("status")
    return value if isinstance(value, str) and value in _SERVICE_STATES else "unavailable"


def _missing_runtime(job: Job, state: str, limit: str, *, cleanup: str) -> dict:
    return {
        "id": job.id,
        "sample_id": job.sample_id,
        "purpose": job.purpose,
        "mode": "sandbox",
        "tested_action": None,
        "result": None,
        "coverage": [],
        "limitations": [limit],
        "sandbox_id": None,
        "started_at": None,
        "finished_at": None,
        "cleanup_status": cleanup,
        "events": [],
        "service_status": {"daytona": {"status": state}, "alook": "disabled"},
    }


def _text_list(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _runtime_check(job: Job, raw: dict) -> dict:
    if raw["sample_id"] != job.sample_id or raw["mode"] != "sandbox":
        raise ValueError("Invalid runtime report")
    if not all(_text_list(raw[name]) for name in ("coverage", "limitations")):
        raise ValueError("Invalid runtime coverage")
    if raw["cleanup_status"] not in _CLEANUP_STATES:
        raise ValueError("Invalid cleanup state")
    check = {
        name: raw[name]
        for name in (
            "sample_id", "mode", "tested_action", "result", "coverage", "limitations",
            "sandbox_id", "started_at", "finished_at", "cleanup_status",
        )
    }
    for name in ("tested_action", "sandbox_id", "started_at", "finished_at"):
        if check[name] is not None and not isinstance(check[name], str):
            raise ValueError("Invalid runtime metadata")
    if check["result"] is not None and type(check["result"]) not in (float, int):
        raise ValueError("Invalid calculator result")

    events = []
    seen = set()
    if not isinstance(raw["events"], list):
        raise ValueError("Invalid runtime events")
    for event in raw["events"]:
        if not isinstance(event, dict) or event.get("origin") != "observed":
            continue
        eid = event.get("id")
        if not isinstance(eid, str) or not 1 <= len(eid) <= 64 or eid in seen:
            continue
        seen.add(eid)
        events.append({name: value for name, value in event.items() if name in _EVENT_KEYS})
    if len(events) != len(raw["events"]):
        check["limitations"] = check["limitations"] + ["Some monitoring records could not be verified."]
    daytona = raw["service_status"]["daytona"]
    check.update(
        id=job.id, purpose=job.purpose, events=events,
        service_status={"daytona": daytona, "alook": "disabled"},
    )
    details = raw.get("runtime_details")
    if isinstance(details, dict):
        timings = details.get("timings_ms")
        if isinstance(timings, dict):
            check["runtime_details"] = {
                "timings_ms": {
                    name: value for name, value in timings.items()
                    if name in {"create", "upload", "execute", "collect", "cleanup"}
                    and type(value) is int and value >= 0
                },
            }
    # Providers return JSON-compatible data. Check it before passing facts across boundaries.
    return json.loads(json.dumps(check, allow_nan=False))


def _fallback_report(check: dict, reason: str, model_state: str) -> dict:
    return {
        **check,
        "limitations": [*check["limitations"], reason],
        "status": "incomplete",
        "summary": "SafeRun could not finish the check.",
        "impact": (
            "The report preserves the observations received from the test run."
            if check["events"] else "No calculator behaviour was confirmed."
        ),
        "next_step": "Retry the check when the test services are available.",
        "findings": [],
        "nosana_audit": [],
        "service_status": {
            "daytona": _service_state(check["service_status"]["daytona"]),
            "qwen": model_state,
            "nosana": model_state,
            "alook": "disabled",
        },
    }


def _assessed_report(check: dict, raw: dict, *, live: bool) -> dict:
    if raw["status"] not in _VERDICTS or not all(
        isinstance(raw.get(name), str) and raw[name].strip()
        for name in ("summary", "impact", "next_step")
    ):
        raise ValueError("Invalid assessment wording")

    # Assessment can discard invalid telemetry, but it cannot add or alter an event.
    original = {event["id"]: event for event in check["events"]}
    events = raw["events"]
    ids = {event["id"] for event in events}
    if len(ids) != len(events) or any(original.get(event["id"]) != event for event in events):
        raise ValueError("Assessment changed the evidence")
    findings = raw.get("findings", [])
    audit = raw.get("nosana_audit", [])
    for rows in (findings, audit):
        if not isinstance(rows, list) or any(
            not _text_list(row.get("evidence_ids")) or not ids.issuperset(row["evidence_ids"])
            for row in rows
        ):
            raise ValueError("Invalid assessment citations")

    daytona = _service_state(check["service_status"]["daytona"])
    if (daytona != "live" or check["result"] is None or not events) and raw["status"] in {"clear", "info"}:
        raise ValueError("Incomplete run returned a reassuring verdict")
    if not live and raw["status"] != "incomplete":
        raise ValueError("A disabled check must be incomplete")
    limitations = raw["limitations"]
    if not _text_list(limitations):
        raise ValueError("Invalid assessment coverage")
    states = raw["service_status"]
    report = {
        **check,
        **{name: raw[name] for name in _ASSESSMENT_FIELDS if name in raw},
        **{name: raw[name] for name in ("status", "summary", "impact", "next_step")},
        "events": events,
        "findings": findings,
        "nosana_audit": audit,
        "limitations": list(dict.fromkeys([*check["limitations"], *limitations])),
        "service_status": {
            "daytona": daytona,
            "qwen": _service_state(states.get("qwen")) if live else "disabled",
            "nosana": _service_state(states.get("nosana")) if live else "disabled",
            "alook": "disabled",
        },
    }
    return json.loads(json.dumps(report, allow_nan=False))


def share_result(status: str) -> dict:
    return {"status": status, "message": _SHARE_MESSAGES[status]}


class JobStore:
    def __init__(
        self, settings: Settings, providers: Providers, clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.settings = settings
        self.providers = providers
        self.clock = clock
        self.jobs: dict[str, Job] = {}
        self._jobs: set[asyncio.Task] = set()
        self._runtime: set[asyncio.Task] = set()
        self._shares: set[asyncio.Task] = set()
        self._check_slots = asyncio.Semaphore(settings.concurrent_checks)
        self._runtime_slots = asyncio.Semaphore(settings.concurrent_checks)
        self._send_times: deque[float] = deque()
        self._expiry_task = asyncio.create_task(self._expire_periodically())

    def _prune(self) -> None:
        now = self.clock()
        expired = [job.id for job in self.jobs.values() if job.expires_at is not None and job.expires_at <= now]
        for job_id in expired:
            del self.jobs[job_id]

    async def _expire_periodically(self) -> None:
        while True:
            await asyncio.sleep(min(30, self.settings.report_ttl))
            self._prune()

    def get(self, job_id: str) -> Job | None:
        self._prune()
        return self.jobs.get(job_id)

    def start(self, sample_id: str, purpose: str | None, consent: bool) -> Job:
        self._prune()
        if len(self.jobs) >= self.settings.max_jobs or len(self._jobs) >= self.settings.max_pending:
            raise AtCapacity
        job = Job(uuid4().hex, sample_id, purpose, self.settings.live and consent)
        self.jobs[job.id] = job
        task = asyncio.create_task(self._run(job))
        self._jobs.add(task)
        task.add_done_callback(self._jobs.discard)
        return job

    def _runtime_finished(self, task: asyncio.Task) -> None:
        self._runtime.discard(task)
        self._runtime_slots.release()
        if not task.cancelled():
            task.exception()

    async def _collect(self, job: Job) -> dict:
        if not job.live:
            job.state, job.stage = "running", "collecting"
            return _missing_runtime(
                job, "disabled", "The calculator was not run because live testing was disabled.",
                cleanup="not_applicable",
            )
        await self._runtime_slots.acquire()
        job.state, job.stage = "running", "collecting"
        task = asyncio.create_task(self._invoke_runtime(job))
        self._runtime.add(task)
        task.add_done_callback(self._runtime_finished)
        # Keep the provider running so its finally block can finish and verify cleanup.
        done, _ = await asyncio.wait({task}, timeout=self.settings.runtime_deadline)
        if not done:
            return _missing_runtime(
                job, "failed", "The runtime timed out. Sandbox cleanup could not be confirmed.",
                cleanup="pending",
            )
        if task.cancelled():
            return _missing_runtime(
                job, "failed", "The runtime stopped before returning a report.", cleanup="pending",
            )
        try:
            return _runtime_check(job, task.result())
        except ImportError:
            return _missing_runtime(
                job, "unavailable", "The Daytona runtime is unavailable.", cleanup="not_applicable",
            )
        except Exception:
            return _missing_runtime(
                job, "failed", "The runtime did not return a usable report.", cleanup="pending",
            )

    async def _invoke_runtime(self, job: Job) -> dict:
        return await self.providers.run(job.sample_id, live=job.live)

    async def _assess(self, check: dict, *, live: bool) -> dict:
        try:
            async with asyncio.timeout(self.settings.assessment_deadline):
                raw = await self.providers.assess(deepcopy(check), live=live)
            return _assessed_report(check, raw, live=live)
        except ImportError:
            return _fallback_report(
                check, "Assessment is unavailable.", "unavailable" if live else "disabled",
            )
        except TimeoutError:
            return _fallback_report(
                check, "Assessment timed out.", "failed" if live else "disabled",
            )
        except Exception:
            return _fallback_report(
                check, "Assessment could not be completed.", "failed" if live else "disabled",
            )

    async def _run(self, job: Job) -> None:
        enqueued_at = self.clock()
        try:
            async with self._check_slots:
                started_at = self.clock()
                check = await self._collect(job)
                collected_at = self.clock()
                job.stage = "assessing"
                job.report = await self._assess(check, live=job.live)
                job.state, job.stage = "done", "complete"
                finished_at = self.clock()
                log.info(
                    "SafeRun check timing (seconds) queue=%.3f collect=%.3f assess=%.3f total=%.3f",
                    started_at - enqueued_at, collected_at - started_at,
                    finished_at - collected_at, finished_at - enqueued_at,
                )
        except Exception:
            job.state, job.stage = "failed", "failed"
            job.error = "The check could not be completed."
        finally:
            job.expires_at = self.clock() + self.settings.report_ttl

    def previous_share(self, job: Job, card: dict) -> asyncio.Task[dict] | None:
        return job.shares.get(json.dumps(card, sort_keys=True, allow_nan=False))

    def share(self, job: Job, card: dict) -> asyncio.Task[dict]:
        now = self.clock()
        while self._send_times and self._send_times[0] <= now - 60:
            self._send_times.popleft()
        if len(job.shares) >= self.settings.max_sends_per_report or len(self._send_times) >= self.settings.sends_per_minute:
            raise AtCapacity
        self._send_times.append(now)
        task = asyncio.create_task(self._share(job, card))
        key = json.dumps(card, sort_keys=True, allow_nan=False)
        job.shares[key] = task
        self._shares.add(task)
        task.add_done_callback(self._shares.discard)
        return task

    async def _share(self, job: Job, card: dict) -> dict:
        start = self.clock()
        try:
            async with asyncio.timeout(self.settings.send_deadline):
                result = await self.providers.send(deepcopy(card), live=job.live)
            status = result["status"]
            if not isinstance(status, str) or status not in _SHARE_MESSAGES:
                status = "uncertain"
        except ImportError:
            status = "unavailable"
        except Exception:
            status = "uncertain"
        job.report["service_status"]["alook"] = {
            "accepted": "live", "failed": "failed",
            "unavailable": "unavailable", "uncertain": "unavailable",
        }[status]
        log.info("SafeRun Alook acknowledgement time (seconds) %.3f", self.clock() - start)
        return share_result(status)

    async def close(self) -> None:
        tasks = [self._expiry_task, *self._jobs]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        in_flight = self._runtime | self._shares
        if in_flight:
            await asyncio.wait(in_flight, timeout=self.settings.shutdown_grace)
        self.jobs.clear()
