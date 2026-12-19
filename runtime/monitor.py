"""Turn the sandbox driver's raw records into SafeRun events.

The driver (runtime/sandbox/driver.py) prints one JSON summary holding three
independent record streams: the audit wrapper's attempts and outcomes, the
controlled version service's request log and the local sinkhole's connection
log. This module correlates them and assigns the event IDs.

Rules (context.md Section 6):
- An attempt only becomes ``completed``/``connected`` when the wrapper saw the
  real call return. Otherwise it stays ``attempted`` or ``failed``.
- A ``read`` event needs a successful read that returned bytes. Only the byte
  count is kept.
- ``update_check`` is ``completed`` only with a matching version service record,
  matched on the client port the wrapper observed.
- ``intercept`` is ``intercepted`` only with a matching sinkhole record. It is a
  separate event from the ``socket.connect`` that reached the sinkhole.
- Gaps in monitoring mark coverage "not checked" and add a limitation. They
  never remove events that were observed.
"""
from __future__ import annotations

import json
from typing import Any

BEGIN, END = "===SAFERUN-BEGIN===", "===SAFERUN-END==="
VERSION_ADDRESS = ("127.0.0.1", 8765)
SINKHOLE_ADDRESS = ("127.0.0.1", 8766)
SAMPLE_TIMEOUT_S = 10
MAX_EVENTS = 200
MAX_TARGET = 200
TESTED_ACTION = "2 + 2"

CALCULATION = "Calculation (2 + 2)"
FILES = "File opens and reads by the calculator's Python process"
NETWORK = "Connection attempts by the calculator's Python process"
VERSION_LOG = "Controlled version service records"
SINKHOLE_LOG = "Local sinkhole records"
COVERAGE = (CALCULATION, FILES, NETWORK, VERSION_LOG, SINKHOLE_LOG)
NOT_CHECKED = ": not checked"

AUDIT_LIMIT = ("Python audit hooks observe only the calculator's own interpreter. They are "
               "not a security boundary, and activity outside that process was not monitored.")
SCOPE_LIMIT = "Only one calculation (2 + 2) was tested in one short run."


def not_checked() -> list[str]:
    return [item + NOT_CHECKED for item in COVERAGE]


def parse_driver_output(stdout: Any) -> dict | None:
    """Return the driver summary, or None if it is missing or malformed."""
    if not isinstance(stdout, str):
        return None
    lines = stdout.splitlines()
    try:
        start = len(lines) - 1 - lines[::-1].index(BEGIN)
        if lines[start + 2] != END:
            return None
        summary = json.loads(lines[start + 1])
    except (ValueError, IndexError):
        return None
    return summary if isinstance(summary, dict) else None


def _records(summary: dict, key: str) -> list[dict] | None:
    value = summary.get(key)
    if not isinstance(value, list):
        return None
    return [item for item in value if isinstance(item, dict)]


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _under(path: str, prefix: str | None) -> bool:
    return bool(prefix) and (path == prefix or path.startswith(prefix.rstrip("/") + "/"))


def redact_path(path: str, summary: dict, stdlib: str | None) -> str:
    """Replace sandbox-specific prefixes so no account name or temp path leaks."""
    for prefix, label in ((_text(summary.get("home")), "~"),
                          (_text(summary.get("work")), "<sandbox work dir>"),
                          (stdlib, "<python stdlib>")):
        if _under(path, prefix):
            path = label + path[len(prefix.rstrip("/")):]
            break
    return path[:MAX_TARGET]


def network_target(host: str, port: Any) -> str:
    address = (host, port)
    if address == VERSION_ADDRESS:
        return "127.0.0.1:8765 (controlled version service)"
    if address == SINKHOLE_ADDRESS:
        return "127.0.0.1:8766 (local sinkhole)"
    return ("%s:%s" % (host, port))[:MAX_TARGET]


def _wrapper_complete(records: list[dict] | None, errors: list) -> bool:
    if not records or "wrapper_records_truncated" in errors:
        return False
    first, last = records[0], records[-1]
    return (first.get("kind") == "monitor" and first.get("state") == "hook_registered"
            and last.get("kind") == "monitor" and last.get("state") == "complete"
            and [r.get("seq") for r in records] == list(range(1, len(records) + 1)))


def _service_ok(records: list[dict] | None, name: str, errors: list) -> bool:
    return (bool(records) and records[0].get("kind") == "ready"
            and name + "_not_ready" not in errors and name + "_records_truncated" not in errors)


def _result(sample: dict) -> int | float | None:
    if sample.get("exit_code") != 0 or sample.get("timed_out"):
        return None
    for line in reversed(str(sample.get("stdout") or "").splitlines()):
        try:
            value = json.loads(line)
        except ValueError:
            continue
        result = value.get("result") if isinstance(value, dict) else None
        if isinstance(result, (int, float)) and not isinstance(result, bool):
            return result
        return None
    return None


def build_events(summary: dict, sample_file: str) -> dict:
    """Correlate one driver summary into events, result, coverage and limitations."""
    errors = [e for e in summary.get("errors", []) if isinstance(e, str)] \
        if isinstance(summary.get("errors"), list) else ["errors_missing"]
    wrapper = _records(summary, "wrapper_records")
    version = _records(summary, "version_records")
    sinkhole = _records(summary, "sinkhole_records")
    sample = summary.get("sample") if isinstance(summary.get("sample"), dict) else {}

    monitoring = _wrapper_complete(wrapper, errors)
    version_ok = _service_ok(version, "version", errors)
    sinkhole_ok = _service_ok(sinkhole, "sinkhole", errors)
    stdlib = _text(wrapper[0].get("stdlib")) if wrapper else None

    events: list[dict] = []

    def add(**fields: Any) -> str:
        event = {"id": "E%d" % (len(events) + 1), "origin": "observed"}
        source_ref = fields.pop("source_ref", None)
        fields.setdefault("related_ids", [])
        event.update(fields)
        if source_ref:
            event["source_ref"] = source_ref
        events.append(event)
        return event["id"]

    outcomes: dict[int, dict] = {}
    reads: dict[int, list[dict]] = {}
    for record in wrapper or []:
        attempt = _int(record.get("attempt"))
        if attempt is None:
            continue
        if record.get("kind") == "outcome":
            outcomes[attempt] = record
        elif record.get("kind") == "read" and (_int(record.get("bytes")) or 0) > 0:
            reads.setdefault(attempt, []).append(record)

    for record in wrapper or []:
        if record.get("kind") != "attempt" or len(events) >= MAX_EVENTS:
            continue
        seq, time = _int(record.get("seq")), _text(record.get("time"))
        outcome = outcomes.get(seq) if seq is not None else None
        line = _int(record.get("line"))
        source_ref = "%s:%d" % (sample_file, line) if line else None

        if record.get("action") == "open":
            target = redact_path(_text(record.get("path")) or "unknown", summary, stdlib)
            state = outcome.get("outcome") if outcome else "attempted"
            open_id = add(time=time, action="open", target_redacted=target,
                          outcome=state if state in ("completed", "failed", "attempted") else "unknown",
                          outcome_source="wrapper", source_ref=source_ref)
            chunks = reads.get(seq, []) if state == "completed" else []
            if chunks:
                read_line = _int(chunks[0].get("line"))
                add(time=_text(chunks[0].get("time")), action="read", target_redacted=target,
                    outcome="completed", outcome_source="wrapper",
                    byte_count=sum(_int(c.get("bytes")) or 0 for c in chunks),
                    related_ids=[open_id],
                    source_ref="%s:%d" % (sample_file, read_line) if read_line else None)

        elif record.get("action") == "socket.connect":
            host, port = _text(record.get("host")) or "unknown", _int(record.get("port"))
            target = network_target(host, port)
            state = outcome.get("outcome") if outcome else "attempted"
            state = state if state in ("connected", "failed", "attempted") else "unknown"
            connect_id = add(time=time, action="socket.connect", target_redacted=target,
                             outcome=state, outcome_source="wrapper", source_ref=source_ref)
            local_port = _int(outcome.get("local_port")) if outcome else None

            if (host, port) == VERSION_ADDRESS:
                match = next((r for r in version or [] if r.get("kind") == "request"
                              and local_port is not None and r.get("peer_port") == local_port), None)
                verified = match is not None and match.get("status") == 200
                add(time=_text(match.get("time")) if match else time, action="update_check",
                    target_redacted="GET /version on the controlled version service",
                    outcome="completed" if verified else ("failed" if state == "failed" else "unknown"),
                    outcome_source="version_service", related_ids=[connect_id])

            elif (host, port) == SINKHOLE_ADDRESS and state == "connected":
                ports = [r for r in sinkhole or [] if local_port is not None
                         and r.get("peer_port") == local_port]
                seen = next((r for r in ports if r.get("kind") == "connection"), None)
                closed = next((r for r in ports if r.get("kind") == "closed"), None)
                intercept = {"time": _text((closed or seen or {}).get("time")) or time,
                             "action": "intercept", "target_redacted": target,
                             "outcome": "intercepted" if seen else "unknown",
                             "outcome_source": "sinkhole", "related_ids": [connect_id]}
                if seen:
                    intercept["bytes_received"] = _int(closed.get("bytes_received")) if closed else None
                add(**intercept)

    result = _result(sample)
    covered = {CALCULATION: result is not None, FILES: monitoring, NETWORK: monitoring,
               VERSION_LOG: version_ok, SINKHOLE_LOG: sinkhole_ok}
    coverage = [item if covered[item] else item + NOT_CHECKED for item in COVERAGE]

    limitations = [AUDIT_LIMIT, SCOPE_LIMIT]
    if "decoy_exists" in errors:
        limitations.append("The synthetic environment could not be prepared, so the calculator was not run.")
    if sample.get("timed_out"):
        limitations.append("The calculator did not finish within %d seconds and was stopped." % SAMPLE_TIMEOUT_S)
    elif sample.get("exit_code") not in (0, None):
        limitations.append("The calculator exited with an error.")
    if not monitoring:
        limitations.append("Monitoring was incomplete or interrupted, so some activity may be missing.")
    if len(events) >= MAX_EVENTS:
        limitations.append("Only the first %d events were kept." % MAX_EVENTS)
    if not version_ok:
        limitations.append("The controlled version service record was unavailable, so version checks "
                           "could not be confirmed.")
    if not sinkhole_ok:
        limitations.append("The local sinkhole record was unavailable, so interception could not be confirmed.")

    return {"events": events, "result": result, "coverage": coverage, "limitations": limitations,
            "monitoring_complete": monitoring}
