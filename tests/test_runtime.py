"""Tests for runtime/ (Daytona orchestration and monitoring).

Everything here is a TEST FIXTURE. No test calls Daytona or any external
service. The Daytona SDK is replaced by FakeClient, injected through
runtime.daytona.execute(). The driver summaries built below are synthetic
stand-ins for real sandbox output and must never be shown as live evidence.

test_local_driver_* runs the reviewed driver, wrapper, services and the two
reviewed samples on this machine with HOME set to a temporary directory.
They use only 127.0.0.1 and are skipped where the fixed ports are taken.
"""
import asyncio
import json
import os
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from runtime import daytona as rt
from runtime import monitor

ROOT = Path(__file__).resolve().parents[1]
ISO = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")
FROZEN_KEYS = {"sample_id", "mode", "tested_action", "result", "coverage", "limitations",
               "sandbox_id", "started_at", "finished_at", "cleanup_status", "events",
               "service_status"}


# ---------------------------------------------------------------- fixtures

def fixture_summary(sample="extra"):
    """TEST FIXTURE: a synthetic driver summary shaped like real sandbox output."""
    t = "2026-12-19T07:00:00.%03dZ"
    wrapper = [
        {"kind": "monitor", "state": "hook_registered", "python": "3.12.3",
         "stdlib": "/usr/lib/python3.12", "seq": 1, "time": t % 1},
        {"kind": "monitor", "state": "sample_started", "seq": 2, "time": t % 2},
        {"kind": "attempt", "action": "socket.connect", "line": 29, "host": "127.0.0.1",
         "port": 8765, "seq": 3, "time": t % 3},
        {"kind": "outcome", "attempt": 3, "outcome": "connected", "local_port": 40001,
         "seq": 4, "time": t % 4},
    ]
    if sample == "extra":
        wrapper += [
            {"kind": "attempt", "action": "open", "line": 37, "mode": "r",
             "path": "/home/daytona/Documents/fake_passwords.txt", "seq": 5, "time": t % 5},
            {"kind": "outcome", "attempt": 5, "outcome": "completed", "seq": 6, "time": t % 6},
            {"kind": "read", "attempt": 5, "bytes": 134, "line": 38, "seq": 7, "time": t % 7},
            {"kind": "attempt", "action": "socket.connect", "line": 42, "host": "127.0.0.1",
             "port": 8766, "seq": 8, "time": t % 8},
            {"kind": "outcome", "attempt": 8, "outcome": "connected", "local_port": 40002,
             "seq": 9, "time": t % 9},
        ]
    wrapper.append({"kind": "monitor", "state": "complete", "exit": "ok",
                    "setup_audit_events": 60, "seq": len(wrapper) + 1, "time": t % 20})
    return {
        "driver_started_at": t % 0, "python": "3.12.3", "errors": [],
        "home": "/home/daytona", "work": "/tmp/saferun-abc",
        "sample": {"exit_code": 0, "timed_out": False,
                   "stdout": json.dumps({"tested_action": "2 + 2", "result": 4}) + "\n"},
        "version_records": [
            {"kind": "ready", "port": 8765, "time": t % 0},
            {"kind": "request", "method": "GET", "path": "/version?current=1.0.0",
             "status": 200, "peer_port": 40001, "time": t % 4},
        ],
        "sinkhole_records": [{"kind": "ready", "port": 8766, "time": t % 0}] + (
            [{"kind": "connection", "peer_port": 40002, "time": t % 10},
             {"kind": "closed", "peer_port": 40002, "bytes_received": 0, "time": t % 11}]
            if sample == "extra" else []),
        "wrapper_records": wrapper,
    }


def driver_stdout(summary):
    return "noise\n%s\n%s\n%s\n" % (monitor.BEGIN, json.dumps(summary), monitor.END)


def by_action(events, action):
    return [e for e in events if e["action"] == action]


# ---------------------------------------------------------------- monitor

def test_correlates_extra_sample_records():
    out = monitor.build_events(fixture_summary("extra"), "calculator_b.py")
    events = out["events"]
    assert [e["id"] for e in events] == ["E%d" % i for i in range(1, len(events) + 1)]
    assert all(e["origin"] == "observed" and isinstance(e["related_ids"], list) for e in events)
    connect_v, update, opened, read, connect_s, intercept = events
    assert (connect_v["action"], connect_v["outcome"]) == ("socket.connect", "connected")
    assert update["action"] == "update_check" and update["outcome"] == "completed"
    assert update["outcome_source"] == "version_service" and update["related_ids"] == [connect_v["id"]]
    assert opened["target_redacted"] == "~/Documents/fake_passwords.txt"
    assert read["byte_count"] == 134 and read["related_ids"] == [opened["id"]]
    assert read["source_ref"] == "calculator_b.py:38" and opened["source_ref"] == "calculator_b.py:37"
    assert connect_s["outcome"] == "connected" and connect_s["outcome_source"] == "wrapper"
    assert intercept["outcome"] == "intercepted" and intercept["outcome_source"] == "sinkhole"
    assert intercept["related_ids"] == [connect_s["id"]] and intercept["bytes_received"] == 0
    assert out["result"] == 4 and out["monitoring_complete"] is True
    assert not any(c.endswith(monitor.NOT_CHECKED) for c in out["coverage"])
    assert "daytona" not in json.dumps(events)  # home directory is redacted


def test_basic_sample_has_no_file_events():
    events = monitor.build_events(fixture_summary("basic"), "calculator_a.py")["events"]
    assert [e["action"] for e in events] == ["socket.connect", "update_check"]


def test_update_check_needs_matching_service_record():
    summary = fixture_summary("basic")
    summary["version_records"][1]["peer_port"] = 49999  # someone else's request
    update = by_action(monitor.build_events(summary, "a.py")["events"], "update_check")[0]
    assert update["outcome"] == "unknown"


def test_intercept_needs_matching_sinkhole_record():
    summary = fixture_summary("extra")
    summary["sinkhole_records"] = summary["sinkhole_records"][:1]
    intercept = by_action(monitor.build_events(summary, "b.py")["events"], "intercept")[0]
    assert intercept["outcome"] == "unknown" and "bytes_received" not in intercept


def test_failed_connections_are_not_upgraded():
    summary = fixture_summary("extra")
    for record in summary["wrapper_records"]:
        if record.get("kind") == "outcome" and "local_port" in record:
            record.update(outcome="failed", error="ConnectionRefusedError")
            del record["local_port"]
    events = monitor.build_events(summary, "b.py")["events"]
    assert [e["outcome"] for e in by_action(events, "socket.connect")] == ["failed", "failed"]
    assert by_action(events, "update_check")[0]["outcome"] == "failed"
    assert by_action(events, "intercept") == []


def test_read_needs_positive_bytes_and_open_needs_outcome():
    summary = fixture_summary("extra")
    records = summary["wrapper_records"]
    records[5:7] = [{"kind": "read", "attempt": 5, "bytes": 0, "seq": 6, "time": "x"},
                    {"kind": "monitor", "state": "noop", "seq": 7, "time": "x"}]
    events = monitor.build_events(summary, "b.py")["events"]
    assert by_action(events, "open")[0]["outcome"] == "attempted"
    assert by_action(events, "read") == []


def test_incomplete_monitoring_keeps_observed_events():
    summary = fixture_summary("extra")
    summary["wrapper_records"] = summary["wrapper_records"][:-1]  # wrapper interrupted
    out = monitor.build_events(summary, "b.py")
    assert out["monitoring_complete"] is False
    assert by_action(out["events"], "read")[0]["byte_count"] == 134
    assert monitor.FILES + monitor.NOT_CHECKED in out["coverage"]
    assert monitor.NETWORK + monitor.NOT_CHECKED in out["coverage"]
    assert any("incomplete" in item for item in out["limitations"])


def test_sequence_gap_marks_monitoring_incomplete():
    summary = fixture_summary("basic")
    del summary["wrapper_records"][2]
    assert monitor.build_events(summary, "a.py")["monitoring_complete"] is False


def test_missing_services_and_failed_sample():
    summary = fixture_summary("extra")
    summary["errors"] = ["version_not_ready", "sinkhole_not_ready"]
    summary["sample"] = {"exit_code": None, "timed_out": True, "stdout": ""}
    out = monitor.build_events(summary, "b.py")
    assert out["result"] is None
    for item in (monitor.CALCULATION, monitor.VERSION_LOG, monitor.SINKHOLE_LOG):
        assert item + monitor.NOT_CHECKED in out["coverage"]
    assert any("did not finish" in item for item in out["limitations"])


def test_result_requires_clean_exit_and_number():
    summary = fixture_summary("basic")
    summary["sample"]["exit_code"] = 1
    assert monitor.build_events(summary, "a.py")["result"] is None
    summary = fixture_summary("basic")
    summary["sample"]["stdout"] = '{"result": true}\n'
    assert monitor.build_events(summary, "a.py")["result"] is None


def test_redaction():
    summary = {"home": "/home/daytona", "work": "/tmp/saferun-x"}
    assert monitor.redact_path("/tmp/saferun-x/events.jsonl", summary, None) == "<sandbox work dir>/events.jsonl"
    assert monitor.redact_path("/usr/lib/python3.12/json/__init__.py", summary,
                               "/usr/lib/python3.12") == "<python stdlib>/json/__init__.py"
    assert monitor.redact_path("/home/daytonax/file", summary, None) == "/home/daytonax/file"
    assert len(monitor.redact_path("/" + "a" * 500, summary, None)) == monitor.MAX_TARGET


def test_parse_driver_output():
    summary = fixture_summary("basic")
    assert monitor.parse_driver_output(driver_stdout(summary)) == summary
    assert monitor.parse_driver_output("no markers") is None
    assert monitor.parse_driver_output(None) is None
    assert monitor.parse_driver_output("%s\n{bad json\n%s\n" % (monitor.BEGIN, monitor.END)) is None
    assert monitor.parse_driver_output("%s\n[1]\n%s\n" % (monitor.BEGIN, monitor.END)) is None
    assert monitor.parse_driver_output("%s\n{}\n" % monitor.BEGIN) is None


def test_driver_constants_match_monitor():
    driver = (ROOT / "runtime" / "sandbox" / "driver.py").read_text()
    assert 'BEGIN, END = "%s", "%s"' % (monitor.BEGIN, monitor.END) in driver
    assert "VERSION_PORT = %d" % monitor.VERSION_ADDRESS[1] in driver
    assert "SINKHOLE_PORT = %d" % monitor.SINKHOLE_ADDRESS[1] in driver
    assert "SAMPLE_TIMEOUT_S = %d" % monitor.SAMPLE_TIMEOUT_S in driver
    for name in rt.SAMPLES.values():
        sample = (ROOT / "runtime" / "samples" / name).read_text()
        assert '"127.0.0.1"' in sample and "VERSION_PORT = 8765" in sample


# ---------------------------------------------------------------- local driver

def _ports_free():
    for port in (8765, 8766):
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                return False
    return True


@pytest.mark.skipif(sys.platform == "win32", reason="driver uses POSIX resource limits")
@pytest.mark.parametrize("sample_id", ["basic", "extra"])
def test_local_driver_produces_correlated_events(tmp_path, sample_id):
    if not _ports_free():
        pytest.skip("ports 8765/8766 are in use")
    bin_dir, home = tmp_path / "bin", tmp_path / "home"
    bin_dir.mkdir()
    home.mkdir()
    for name in ("driver", "wrapper", "services"):
        shutil.copy(ROOT / "runtime" / "sandbox" / (name + ".py"), bin_dir / ("saferun_" + name + ".py"))
    sample_file = rt.SAMPLES[sample_id]
    shutil.copy(ROOT / "runtime" / "samples" / sample_file, bin_dir / sample_file)
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(home)}
    completed = subprocess.run([sys.executable, "-I", "-B", str(bin_dir / "saferun_driver.py"), sample_file],
                               capture_output=True, text=True, env=env, timeout=30)
    summary = monitor.parse_driver_output(completed.stdout)
    assert summary is not None, completed.stderr
    out = monitor.build_events(summary, sample_file)
    events = out["events"]
    assert out["result"] == 4 and out["monitoring_complete"]
    assert not any(c.endswith(monitor.NOT_CHECKED) for c in out["coverage"])
    assert all(ISO.match(e["time"]) for e in events)
    assert by_action(events, "update_check")[0]["outcome"] == "completed"
    decoy_reads = [e for e in by_action(events, "read")
                   if e["target_redacted"] == "~/Documents/fake_passwords.txt"]
    if sample_id == "basic":
        assert decoy_reads == [] and by_action(events, "intercept") == []
    else:
        assert decoy_reads[0]["byte_count"] > 0
        intercept = by_action(events, "intercept")[0]
        assert intercept["outcome"] == "intercepted" and intercept["bytes_received"] == 0
    assert "FICTIONAL" not in completed.stdout.split(monitor.BEGIN)[-1]  # contents never leave


# ---------------------------------------------------------------- fake SDK

class FakeError(Exception):
    def __init__(self, status_code=None, code=None, message="", sandbox_id=None):
        super().__init__(message)
        self.status_code, self.code, self.message, self.sandbox_id = status_code, code, message, sandbox_id


class FakeSandbox:
    def __init__(self, client, sandbox_id, state):
        self.client, self.id, self.state = client, sandbox_id, state
        self.fs = SimpleNamespace(write_many=self._write_many)

    async def _write_many(self, files):
        self.client.uploaded = dict(files)
        return SimpleNamespace(errors=self.client.upload_errors)

    async def wait(self, *, until, timeout):
        self.state = self.client.state_after_wait

    async def get_network_policy(self):
        if self.client.policy_error:
            raise FakeError(500)
        return SimpleNamespace(applied=SimpleNamespace(block_all=True))

    async def exec(self, **kwargs):
        self.client.exec_calls.append(kwargs)
        if self.client.exec_sleep:
            await asyncio.sleep(self.client.exec_sleep)
        if self.client.exec_error:
            raise self.client.exec_error
        return SimpleNamespace(stdout=self.client.stdout, exit_code=0)


class FakeClient:
    """Duck-typed stand-in for AsyncDaytona().v2 with scripted failures."""

    def __init__(self, **options):
        self.create_errors = list(options.get("create_errors", []))
        self.initial_state = options.get("initial_state", "started")
        self.state_after_wait = options.get("state_after_wait", "started")
        self.upload_errors = options.get("upload_errors", ())
        self.policy_error = options.get("policy_error", False)
        self.exec_error = options.get("exec_error")
        self.exec_sleep = options.get("exec_sleep", 0)
        self.stdout = options.get("stdout", driver_stdout(fixture_summary("extra")))
        self.delete_error = options.get("delete_error")
        self.state_after_delete = options.get("state_after_delete")  # None means 404 on get
        self.found = options.get("found", [])
        self.create_calls, self.exec_calls, self.deleted, self.uploaded = [], [], [], {}
        self.sandboxes = {}

    async def create(self, image=None, /, **kwargs):
        self.create_calls.append(kwargs)
        if self.create_errors:
            raise self.create_errors.pop(0)
        sandbox = FakeSandbox(self, "sbx_test_%d" % len(self.create_calls), self.initial_state)
        self.sandboxes[sandbox.id] = sandbox
        return sandbox

    async def find_by_name(self, name):
        return tuple(SimpleNamespace(id=i) for i in self.found)

    async def delete(self, sandbox_id, *, timeout):
        self.deleted.append(sandbox_id)
        if self.delete_error:
            raise self.delete_error

    async def get(self, sandbox_id):
        if sandbox_id in self.deleted and self.state_after_delete is None and not self.delete_error:
            raise FakeError(404, "NOT_FOUND")
        return SimpleNamespace(id=sandbox_id, state=self.state_after_delete or "started")


def execute(client, sample_id="extra", **kwargs):
    return asyncio.run(rt.execute(sample_id, client, **kwargs))


# ---------------------------------------------------------------- daytona

def test_live_run_success():
    client = FakeClient()
    check = execute(client)
    assert FROZEN_KEYS <= set(check)
    assert check["service_status"] == {"daytona": "live"}
    assert check["sandbox_id"] == "sbx_test_1" and check["cleanup_status"] == "deleted"
    assert client.deleted == ["sbx_test_1"]
    assert check["result"] == 4 and check["mode"] == "sandbox" and check["tested_action"] == "2 + 2"
    assert ISO.match(check["started_at"]) and ISO.match(check["finished_at"])
    assert [e["action"] for e in check["events"]] == [
        "socket.connect", "update_check", "open", "read", "socket.connect", "intercept"]
    call = client.create_calls[0]
    assert call["network_policy"] == {"block_all": True}
    assert call["lifecycle_policy"] == {"timeout_seconds": rt.SANDBOX_TTL_S, "on_timeout": "delete"}
    assert call["name"].startswith("saferun-extra-") and call["labels"]["app"] == "saferun"
    assert set(client.uploaded) == {"/tmp/saferun_driver.py", "/tmp/saferun_wrapper.py",
                                    "/tmp/saferun_services.py", "/tmp/calculator_b.py"}
    assert client.exec_calls[0]["argv"] == ["python3", "-I", "-B", rt.DRIVER, "calculator_b.py"]
    assert client.exec_calls[0]["execution_timeout"] == rt.EXEC_TIMEOUT_S
    assert check["runtime_details"]["network_policy"] == "block_all_applied"
    assert rt.POLICY_NOTES["block_all_applied"] in check["limitations"]
    assert set(check["runtime_details"]["timings_ms"]) == {"create", "upload", "execute", "collect", "cleanup"}


def test_basic_uploads_only_calculator_a():
    client = FakeClient(stdout=driver_stdout(fixture_summary("basic")))
    check = execute(client, "basic")
    assert "/tmp/calculator_a.py" in client.uploaded and "/tmp/calculator_b.py" not in client.uploaded
    assert [e["action"] for e in check["events"]] == ["socket.connect", "update_check"]


def test_network_policy_unavailable_retries_without_policy():
    refusal = FakeError(403, "FEATURE_NOT_ENABLED", "network policy is not enabled")
    client = FakeClient(create_errors=[refusal])
    check = execute(client)
    assert "network_policy" in client.create_calls[0] and "network_policy" not in client.create_calls[1]
    assert client.create_calls[0]["idempotency_key"] != client.create_calls[1]["idempotency_key"]
    assert check["service_status"]["daytona"] == "live"
    assert check["runtime_details"]["network_policy"] == "unavailable"
    assert rt.POLICY_NOTES["unavailable"] in check["limitations"]


def test_unconfirmed_network_policy_is_reported():
    check = execute(FakeClient(policy_error=True))
    assert check["runtime_details"]["network_policy"] == "not_confirmed"
    assert rt.POLICY_NOTES["not_confirmed"] in check["limitations"]


def test_refused_create_needs_no_cleanup():
    client = FakeClient(create_errors=[FakeError(401, "UNAUTHORIZED", "secret detail")])
    check = execute(client)
    assert check["service_status"]["daytona"] == "failed"
    assert check["cleanup_status"] == "not_applicable" and client.deleted == []
    assert check["sandbox_id"] is None and check["events"] == [] and check["result"] is None
    assert all(c.endswith(monitor.NOT_CHECKED) for c in check["coverage"])
    assert check["limitations"] == [rt.FAILURES["create"]]
    assert check["runtime_details"]["error"] == {"stage": "create", "type": "FakeError", "code": "UNAUTHORIZED"}
    assert "secret detail" not in json.dumps(check)


def test_terminal_create_deletes_reported_sandbox():
    client = FakeClient(create_errors=[FakeError(409, "CONFLICT", sandbox_id="sbx_broken")])
    check = execute(client)
    assert check["sandbox_id"] == "sbx_broken" and client.deleted == ["sbx_broken"]
    assert check["cleanup_status"] == "deleted" and check["service_status"]["daytona"] == "failed"


def test_unknown_create_outcome_searches_by_name():
    client = FakeClient(create_errors=[FakeError(None, "CONNECTION")], found=["sbx_orphan"])
    check = execute(client)
    assert client.deleted == ["sbx_orphan"] and check["cleanup_status"] == "deleted"
    assert check["sandbox_id"] == "sbx_orphan"
    check = execute(FakeClient(create_errors=[FakeError(None, "CONNECTION")]))
    assert check["cleanup_status"] == "pending"
    assert any("lifetime limit" in item for item in check["limitations"])


def test_sandbox_that_never_starts_is_deleted():
    client = FakeClient(initial_state="starting", state_after_wait="error")
    check = execute(client)
    assert check["service_status"]["daytona"] == "failed" and client.deleted == ["sbx_test_1"]
    assert check["cleanup_status"] == "deleted"


@pytest.mark.parametrize("options, stage", [
    ({"upload_errors": ("disk full",)}, "upload"),
    ({"exec_error": FakeError(500, "INTERNAL")}, "execute"),
    ({"stdout": "Traceback: driver crashed\n"}, "collect"),
])
def test_failures_after_create_still_delete(options, stage):
    client = FakeClient(**options)
    check = execute(client)
    assert check["service_status"]["daytona"] == "failed"
    assert check["limitations"] == [rt.FAILURES[stage]]
    assert check["runtime_details"]["error"]["stage"] == stage
    assert check["events"] == [] and check["sandbox_id"] == "sbx_test_1"
    assert client.deleted == ["sbx_test_1"] and check["cleanup_status"] == "deleted"


def test_deadline_stops_run_and_still_deletes():
    client = FakeClient(exec_sleep=5)
    check = execute(client, deadline_s=0.2)
    assert check["service_status"]["daytona"] == "failed"
    assert check["limitations"][0].startswith("The check did not finish within 0.2 seconds.")
    assert check["runtime_details"]["error"] == {"stage": "execute", "type": "deadline", "code": None}
    assert client.deleted == ["sbx_test_1"] and check["cleanup_status"] == "deleted"


def test_cancellation_still_deletes():
    client = FakeClient(exec_sleep=5)

    async def scenario():
        task = asyncio.ensure_future(rt.execute("extra", client))
        await asyncio.sleep(0.1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(scenario())
    assert client.deleted == ["sbx_test_1"]


@pytest.mark.parametrize("options, expected", [
    ({"state_after_delete": "destroyed"}, "deleted"),
    ({"state_after_delete": "destroying"}, "pending"),
    ({"delete_error": FakeError(500, "INTERNAL")}, "failed"),
    ({"delete_error": FakeError(404, "NOT_FOUND"), "state_after_delete": "destroyed"}, "deleted"),
])
def test_cleanup_requires_verified_deletion(options, expected):
    check = execute(FakeClient(**options))
    assert check["cleanup_status"] == expected
    assert check["service_status"]["daytona"] == "live"  # evidence is preserved either way
    if expected != "deleted":
        assert any("deletion was not confirmed" in item for item in check["limitations"])


def test_run_disabled_and_unavailable(monkeypatch):
    check = asyncio.run(rt.run("basic", live=False))
    assert check["service_status"] == {"daytona": "disabled"}
    assert check["sandbox_id"] is None and check["cleanup_status"] == "not_applicable"
    assert check["events"] == [] and check["started_at"] is None
    monkeypatch.delenv("DAYTONA_API_KEY", raising=False)
    check = asyncio.run(rt.run("extra", live=True))
    assert check["service_status"] == {"daytona": "unavailable"}
    assert check["sandbox_id"] != "fixture-only" and check["result"] is None


@pytest.mark.parametrize("sample_id", ["", "other", "../calculator_a.py", "print(1)"])
def test_only_reviewed_samples_run(sample_id):
    with pytest.raises(ValueError):
        asyncio.run(rt.run(sample_id, live=True))
    with pytest.raises(ValueError):
        asyncio.run(rt.execute(sample_id, FakeClient()))


def test_calls_match_installed_sdk_signatures():
    """Bind every call the runtime makes to the installed Daytona SDK's real signatures."""
    import inspect

    pytest.importorskip("daytona")
    from daytona.v2 import AsyncFileSystemService, AsyncSandbox, Resources
    from daytona.v2.daytona import AsyncDaytona as V2Client

    client = FakeClient()
    execute(client, resources=Resources(cpu_max=rt.CPU_MAX_CORES, memory_max_mib=rt.MEMORY_MAX_MIB))
    inspect.signature(V2Client.create).bind(None, rt.SANDBOX_IMAGE, **client.create_calls[0])
    inspect.signature(AsyncSandbox.exec).bind(None, **client.exec_calls[0])
    inspect.signature(AsyncSandbox.wait).bind(None, until="started", timeout=rt.CREATE_WAIT_S)
    inspect.signature(AsyncSandbox.get_network_policy).bind(None)
    inspect.signature(AsyncFileSystemService.write_many).bind(None, client.uploaded)
    inspect.signature(V2Client.delete).bind(None, "sbx", timeout=rt.DELETE_TIMEOUT_S)
    inspect.signature(V2Client.get).bind(None, "sbx")
    inspect.signature(V2Client.find_by_name).bind(None, "saferun-extra-x")


# ---------------------------------------------------------------- classic API (v0) adapter

FAKE_V0 = SimpleNamespace(CreateSandboxFromSnapshotParams=lambda **kw: SimpleNamespace(**kw),
                          FileUpload=lambda **kw: SimpleNamespace(**kw))


class FakeV0Sandbox:
    def __init__(self, client, sandbox_id, name):
        self.client, self.id, self.name, self.state = client, sandbox_id, name, "started"
        self.network_block_all = client.block_all
        self.process = SimpleNamespace(exec=self._exec)
        self.fs = SimpleNamespace(upload_files=self._upload)

    async def _exec(self, command, timeout=None):
        self.client.commands.append((command, timeout))
        return SimpleNamespace(result=self.client.stdout, exit_code=0)

    async def _upload(self, files):
        self.client.uploads = {f.destination: f.source for f in files}

    async def wait_for_sandbox_start(self, timeout=60):
        pass

    async def refresh_data(self):
        pass

    async def delete(self, timeout=60, wait=False):
        self.client.deleted.append((self.id, wait))
        del self.client.sandboxes[self.id]


class FakeV0Client:
    """Duck-typed stand-in for AsyncDaytona().v0."""

    def __init__(self, create_errors=(), block_all=True, stdout=None):
        self.create_errors, self.block_all = list(create_errors), block_all
        self.stdout = stdout or driver_stdout(fixture_summary("extra"))
        self.params, self.commands, self.deleted, self.uploads, self.sandboxes = [], [], [], {}, {}

    async def create(self, params, timeout=60):
        self.params.append(params)
        if self.create_errors:
            raise self.create_errors.pop(0)
        sandbox = FakeV0Sandbox(self, "v0-sbx-%d" % len(self.params), params.name)
        self.sandboxes[sandbox.id] = sandbox
        return sandbox

    async def get(self, id_or_name):
        for sandbox in self.sandboxes.values():
            if id_or_name in (sandbox.id, sandbox.name):
                return sandbox
        raise FakeError(404, "NOT_FOUND")


def test_v0_adapter_full_run():
    fake = FakeV0Client()
    check = execute(rt.V0Client(fake, FAKE_V0))
    assert check["service_status"]["daytona"] == "live" and check["cleanup_status"] == "deleted"
    assert check["sandbox_id"] == "v0-sbx-1" and fake.deleted == [("v0-sbx-1", True)]
    params = fake.params[0]
    assert params.network_block_all is True and params.ephemeral is True
    assert params.ttl_minutes == rt.SANDBOX_TTL_S // 60 and params.name.startswith("saferun-extra-")
    assert fake.commands == [("python3 -I -B /tmp/saferun_driver.py calculator_b.py", rt.EXEC_TIMEOUT_S)]
    assert set(fake.uploads) == {"/tmp/saferun_driver.py", "/tmp/saferun_wrapper.py",
                                 "/tmp/saferun_services.py", "/tmp/calculator_b.py"}
    assert check["runtime_details"]["network_policy"] == "block_all_applied"
    assert [e["action"] for e in check["events"]][-1] == "intercept"


def test_v0_adapter_policy_fallback_and_unconfirmed_block():
    refusal = FakeError(400, "BAD_REQUEST", "network_block_all is not allowed for this organization")
    fake = FakeV0Client(create_errors=[refusal], block_all=None)
    check = execute(rt.V0Client(fake, FAKE_V0))
    assert fake.params[0].network_block_all is True and fake.params[1].network_block_all is None
    assert check["runtime_details"]["network_policy"] == "unavailable"
    check = execute(rt.V0Client(FakeV0Client(block_all=False), FAKE_V0))
    assert check["runtime_details"]["network_policy"] == "not_confirmed"


def test_v0_adapter_connection_failure_searches_by_name():
    fake = FakeV0Client(create_errors=[FakeError(None, None, "connect timeout")])
    check = execute(rt.V0Client(fake, FAKE_V0))
    assert check["service_status"]["daytona"] == "failed"
    assert check["cleanup_status"] == "pending" and fake.deleted == []


def test_run_uses_v2_only_when_its_url_is_set(monkeypatch):
    calls = []

    async def fake_execute(sample_id, client, **kwargs):
        calls.append(type(client).__name__)
        return rt._check(sample_id, "live", [])

    pytest.importorskip("daytona")
    monkeypatch.setenv("DAYTONA_API_KEY", "dtn_test_only_not_a_real_key")
    monkeypatch.delenv("DAYTONA_V2_API_URL", raising=False)
    monkeypatch.setattr(rt, "execute", fake_execute)
    check = asyncio.run(rt.run("basic", live=True))
    if check["service_status"]["daytona"] == "unavailable":  # v0-sdk extra not installed
        assert "v0-sdk" in check["limitations"][0]
    else:
        assert calls == ["V0Client"] and check["runtime_details"]["api"] == "v0"
    monkeypatch.setenv("DAYTONA_V2_API_URL", "https://api.daytona.com")
    check = asyncio.run(rt.run("basic", live=True))
    assert calls[-1] != "V0Client" and check["runtime_details"]["api"] == "v2"


def test_v0_calls_match_installed_sdk_signatures():
    """Bind every v0 call the adapter makes to the installed SDK and build its real params model."""
    import inspect

    pytest.importorskip("daytona")
    try:
        import daytona.v0 as v0
        from daytona.v0._async.daytona import AsyncDaytona as V0Client
        from daytona.v0._async.filesystem import AsyncFileSystem
        from daytona.v0._async.process import AsyncProcess
        v0.CreateSandboxFromSnapshotParams  # noqa: B018 - resolves the lazy export
    except ImportError:
        pytest.skip("daytona v0-sdk extra not installed")

    fake = FakeV0Client()
    execute(rt.V0Client(fake, v0))  # real params model and FileUpload, fake transport
    params = fake.params[0]
    assert isinstance(params, v0.CreateSandboxFromSnapshotParams) and params.network_block_all is True
    inspect.signature(V0Client.create).bind(None, params, timeout=rt.CREATE_WAIT_S)
    inspect.signature(V0Client.get).bind(None, "v0-sbx-1")
    inspect.signature(v0.AsyncSandbox.delete).bind(None, rt.DELETE_TIMEOUT_S, wait=True)
    inspect.signature(v0.AsyncSandbox.wait_for_sandbox_start).bind(None, rt.CREATE_WAIT_S)
    inspect.signature(v0.AsyncSandbox.refresh_data).bind(None)
    inspect.signature(AsyncProcess.exec).bind(None, fake.commands[0][0], timeout=rt.EXEC_TIMEOUT_S)
    inspect.signature(AsyncFileSystem.upload_files).bind(
        None, [v0.FileUpload(source=b"x", destination="/tmp/x")])
