"""Run one reviewed SafeRun calculator in a fresh, disposable Daytona sandbox.

Frozen interface (BUILD.md, Python boundary 1)::

    await runtime.daytona.run(sample_id: str, *, live: bool) -> dict

Only the two reviewed samples can run: "basic" (Calculator A) and "extra"
(Calculator B). No code, paths, URLs or commands are accepted.

Flow: create the sandbox (outbound block-all policy where the account allows
it, a lifetime limit that deletes it, bounded resources), copy in the driver,
audit wrapper, local services and the one reviewed sample, run the driver
once with a server-side deadline, correlate its records (runtime/monitor.py),
then delete the sandbox on every exit path and confirm the deletion with
Daytona before reporting ``cleanup_status: deleted``.

Daytona SDK: tested against the v2 API of ``daytona==2.17.0``
(``AsyncDaytona().v2``). The API key comes from DAYTONA_API_KEY.
"""
from __future__ import annotations

import asyncio
import datetime
import os
import time
import uuid
from pathlib import Path
from typing import Any

from . import monitor

SAMPLES = {"basic": "calculator_a.py", "extra": "calculator_b.py"}
TESTED_SDK = "daytona==2.17.0"
HERE = Path(__file__).resolve().parent
REMOTE_DIR = "/tmp"
DRIVER = REMOTE_DIR + "/saferun_driver.py"

SANDBOX_IMAGE = None  # Daytona's platform default image. It must provide python3 >= 3.8.
SANDBOX_TTL_S = 300
RUN_DEADLINE_S = 90
CREATE_WAIT_S = 45
EXEC_TIMEOUT_S = 30
DELETE_TIMEOUT_S = 30
CPU_MAX_CORES = 1
MEMORY_MAX_MIB = 1024
NETWORK_POLICY = {"block_all": True}
LIFECYCLE_POLICY = {"timeout_seconds": SANDBOX_TTL_S, "on_timeout": "delete"}

FAILURES = {
    "create": "Daytona could not create a sandbox, so nothing was run.",
    "upload": "The reviewed files could not be copied into the sandbox, so nothing was run.",
    "execute": "The sandbox run did not complete, so no evidence was collected.",
    "collect": "The sandbox returned no readable monitoring record, so no evidence was collected.",
}
POLICY_NOTES = {
    "block_all_applied": "Daytona confirmed a block-all outbound network policy for this sandbox.",
    "not_confirmed": ("Daytona outbound blocking was requested but not confirmed. The reviewed "
                      "calculators contact only fixed local services inside the sandbox."),
    "unavailable": ("Daytona outbound blocking was not available for this account. The reviewed "
                    "calculators contact only fixed local services inside the sandbox."),
}


class _StageError(Exception):
    """A step returned without raising but did not do its job."""


def _now() -> str:
    stamp = datetime.datetime.now(datetime.timezone.utc)
    return stamp.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (stamp.microsecond // 1000)


def _status_code(error: BaseException) -> int | None:
    code = getattr(error, "status_code", None)
    return code if isinstance(code, int) and not isinstance(code, bool) else None


def _error_info(stage: str, error: BaseException | None) -> dict:
    """Class name and Daytona error code only, never the message or response body."""
    code = getattr(error, "code", None)
    return {"stage": stage, "type": type(error).__name__ if error else None,
            "code": code if isinstance(code, str) else None}


def _check(sample_id: str, daytona_status: str, limitations: list[str]) -> dict:
    return {
        "sample_id": sample_id,
        "mode": "sandbox",
        "tested_action": monitor.TESTED_ACTION,
        "result": None,
        "coverage": monitor.not_checked(),
        "limitations": limitations,
        "sandbox_id": None,
        "started_at": None,
        "finished_at": None,
        "cleanup_status": "not_applicable",
        "events": [],
        "service_status": {"daytona": daytona_status},
        "runtime_details": {"sdk": None, "network_policy": None, "timings_ms": {}, "error": None},
    }


def _sdk_version() -> str | None:
    try:
        from importlib.metadata import version

        return "daytona==" + version("daytona")
    except Exception:  # noqa: BLE001 - metadata is informational only
        return None


async def run(sample_id: str, *, live: bool) -> dict:
    """Run a reviewed sample live in Daytona, or return an incomplete check when disabled."""
    if sample_id not in SAMPLES:
        raise ValueError("unknown sample")
    if not live:
        return _check(sample_id, "disabled", ["Live sandbox runs are disabled, so nothing was run."])
    if not os.environ.get("DAYTONA_API_KEY", "").strip():
        return _check(sample_id, "unavailable", ["Daytona is not configured, so nothing was run."])
    try:
        from daytona import AsyncDaytona
        from daytona.v2 import Resources
    except ImportError:
        return _check(sample_id, "unavailable", ["The Daytona SDK is not installed, so nothing was run."])

    try:
        root = AsyncDaytona()
        resources = Resources(cpu_max=CPU_MAX_CORES, memory_max_mib=MEMORY_MAX_MIB)
    except Exception as error:  # noqa: BLE001 - configuration errors must not leak details
        check = _check(sample_id, "failed", ["The Daytona client could not start, so nothing was run."])
        check["runtime_details"]["error"] = _error_info("client", error)
        return check
    async with root:
        check = await execute(sample_id, root.v2, resources=resources)
    check["runtime_details"]["sdk"] = _sdk_version()
    return check


async def execute(sample_id: str, client: Any, *, resources: Any = None,
                  deadline_s: float = RUN_DEADLINE_S) -> dict:
    """Run one reviewed sample with an already open Daytona v2 client.

    ``client`` is ``AsyncDaytona().v2`` in production and a fake in tests.
    Never raises for Daytona failures: they become an incomplete check. The
    sandbox is deleted and the deletion verified on every exit path,
    including cancellation, before this returns or re-raises.
    """
    if sample_id not in SAMPLES:
        raise ValueError("unknown sample")
    sample_file = SAMPLES[sample_id]
    check = _check(sample_id, "failed", [])
    details = check["runtime_details"]
    check["started_at"] = _now()
    name = "saferun-%s-%s" % (sample_id, uuid.uuid4().hex[:12])
    state: dict[str, Any] = {"stage": "create", "sandbox_id": None, "refused": False}
    clock = time.monotonic()

    def lap(label: str) -> None:
        nonlocal clock
        details["timings_ms"][label] = int((time.monotonic() - clock) * 1000)
        clock = time.monotonic()

    try:
        async with asyncio.timeout(deadline_s):
            sandbox = await _create(client, name, sample_id, resources, state, details)
            lap("create")
            state["stage"] = "upload"
            await _upload(sandbox, sample_file)
            lap("upload")
            state["stage"] = "execute"
            result = await sandbox.exec(argv=["python3", "-I", "-B", DRIVER, sample_file],
                                        execution_timeout=EXEC_TIMEOUT_S, timeout=EXEC_TIMEOUT_S + 5)
            lap("execute")
            state["stage"] = "collect"
            summary = monitor.parse_driver_output(getattr(result, "stdout", None))
            if summary is None:
                details["error"] = _error_info("collect", None)
                details["error"]["exit_code"] = getattr(result, "exit_code", None)
                raise _StageError("collect")
            observed = monitor.build_events(summary, sample_file)
            check.update({key: observed[key] for key in ("events", "result", "coverage", "limitations")})
            check["service_status"]["daytona"] = "live"
    except TimeoutError:
        check["limitations"] = ["The check did not finish within %g seconds. %s"
                                % (deadline_s, FAILURES[state["stage"]])]
        details["error"] = _error_info(state["stage"], None)
        details["error"]["type"] = "deadline"
    except Exception as error:  # noqa: BLE001 - every failure becomes an incomplete check
        sandbox_id = getattr(error, "sandbox_id", None)
        if state["sandbox_id"] is None and isinstance(sandbox_id, str) and sandbox_id:
            state["sandbox_id"] = sandbox_id
        status = _status_code(error)
        state["refused"] = (state["stage"] == "create" and state["sandbox_id"] is None
                            and status is not None and 400 <= status < 500 and status not in (408, 429))
        check["limitations"] = [FAILURES[state["stage"]]]
        if details["error"] is None:
            details["error"] = _error_info(state["stage"], error)
    finally:
        if state["stage"] not in details["timings_ms"]:
            lap(state["stage"])
        check["sandbox_id"] = state["sandbox_id"]
        cleanup = asyncio.ensure_future(_cleanup(client, name, state))
        check["cleanup_status"] = await asyncio.shield(cleanup)
        check["sandbox_id"] = state["sandbox_id"]
        lap("cleanup")
        note = POLICY_NOTES.get(details["network_policy"] or "")
        if note and check["service_status"]["daytona"] == "live":
            check["limitations"].append(note)
        if check["cleanup_status"] in ("pending", "failed"):
            check["limitations"].append(
                "Sandbox deletion was not confirmed. A %d-minute lifetime limit with automatic "
                "deletion was requested when the sandbox was created." % (SANDBOX_TTL_S // 60))
        check["finished_at"] = _now()
    return check


def _policy_refused(error: BaseException) -> bool:
    text = " ".join(str(getattr(error, attr, "") or "") for attr in ("code", "feature", "message"))
    return _status_code(error) in (400, 403) and "network" in text.lower()


async def _create(client: Any, name: str, sample_id: str, resources: Any,
                  state: dict, details: dict) -> Any:
    options: dict[str, Any] = {
        "name": name,
        "labels": {"app": "saferun", "sample": sample_id},
        "lifecycle_policy": dict(LIFECYCLE_POLICY),
        "wait_seconds": CREATE_WAIT_S,
        "create_timeout_seconds": CREATE_WAIT_S,
    }
    if resources is not None:
        options["resources"] = resources
    try:
        sandbox = await client.create(SANDBOX_IMAGE, network_policy=dict(NETWORK_POLICY),
                                      idempotency_key=uuid.uuid4().hex, **options)
        details["network_policy"] = "not_confirmed"
    except Exception as error:
        if not _policy_refused(error):
            raise
        details["network_policy"] = "unavailable"
        sandbox = await client.create(SANDBOX_IMAGE, idempotency_key=uuid.uuid4().hex, **options)
    state["sandbox_id"] = sandbox.id
    if getattr(sandbox, "state", None) != "started":
        await sandbox.wait(until="started", timeout=CREATE_WAIT_S)
    if getattr(sandbox, "state", None) != "started":
        raise _StageError("create")
    if details["network_policy"] == "not_confirmed":
        try:
            applied = getattr(await sandbox.get_network_policy(), "applied", None)
            if applied is not None and getattr(applied, "block_all", False) is True:
                details["network_policy"] = "block_all_applied"
        except Exception:  # noqa: BLE001 - an unreadable policy stays unconfirmed
            pass
    return sandbox


async def _upload(sandbox: Any, sample_file: str) -> None:
    files = {REMOTE_DIR + "/saferun_" + name: (HERE / "sandbox" / name).read_bytes()
             for name in ("driver.py", "wrapper.py", "services.py")}
    files[REMOTE_DIR + "/" + sample_file] = (HERE / "samples" / sample_file).read_bytes()
    written = await sandbox.fs.write_many(files)
    if getattr(written, "errors", None):
        raise _StageError("upload")


async def _cleanup(client: Any, name: str, state: dict) -> str:
    """Delete the run's sandbox and confirm with Daytona. Returns the cleanup_status."""
    try:
        async with asyncio.timeout(DELETE_TIMEOUT_S + 15):
            if state["sandbox_id"] is None:
                if state["refused"]:
                    return "not_applicable"  # Daytona refused the create: no sandbox exists.
                found = [s.id for s in await client.find_by_name(name)]
                if not found:
                    return "pending"  # The create outcome is unknown. The lifetime limit applies.
                state["sandbox_id"] = found[0]
                results = [await _delete_verified(client, sandbox_id) for sandbox_id in found]
            else:
                results = [await _delete_verified(client, state["sandbox_id"])]
    except Exception:  # noqa: BLE001 - including the cleanup deadline
        return "pending"
    for status in ("failed", "pending"):
        if status in results:
            return status
    return "deleted"


async def _delete_verified(client: Any, sandbox_id: str) -> str:
    requested = True
    try:
        await client.delete(sandbox_id, timeout=DELETE_TIMEOUT_S)
    except Exception as error:  # noqa: BLE001
        requested = _status_code(error) == 404
    try:
        sandbox = await client.get(sandbox_id)
    except Exception as error:  # noqa: BLE001
        if _status_code(error) == 404:
            return "deleted"
        return "pending" if requested else "failed"
    if getattr(sandbox, "state", None) == "destroyed":
        return "deleted"
    return "pending" if requested else "failed"
