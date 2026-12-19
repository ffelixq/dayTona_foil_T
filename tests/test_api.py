import asyncio
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.jobs import Providers, Settings
from api.main import create_app


BASE_URL = "http://127.0.0.1:8000"
FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "report.json"
RUNTIME_KEYS = (
    "sample_id", "mode", "tested_action", "result", "coverage", "limitations",
    "sandbox_id", "started_at", "finished_at", "cleanup_status", "events",
)


def runtime_result(sample_id):
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    result = {key: fixture[key] for key in RUNTIME_KEYS}
    result.update(
        sample_id=sample_id,
        sandbox_id="synthetic-sandbox",
        limitations=["Only one calculation covered."],
        service_status={"daytona": {"status": "live"}},
    )
    if sample_id == "basic":
        result["coverage"] = ["Calculation", "Controlled version check"]
        result["events"] = [{
            "id": "E1", "origin": "observed", "time": fixture["started_at"],
            "action": "update_check", "target_redacted": "local update service",
            "outcome": "completed", "outcome_source": "controlled_service", "related_ids": [],
        }]
    return result


async def sample_run(sample_id, *, live):
    assert live
    return runtime_result(sample_id)


async def assessment(check, *, live):
    state = "live" if live else "disabled"
    return {
        **check,
        "status": "info" if check["events"] else "incomplete",
        "summary": "Synthetic assessment summary.",
        "impact": "Synthetic assessment impact.",
        "next_step": "Review the synthetic evidence.",
        "findings": [],
        "nosana_audit": [],
        "service_status": {
            **check["service_status"], "qwen": state, "nosana": state, "alook": "live",
        },
    }


def build_preview(report, question, evidence_ids, *, live):
    if "private" in question:
        raise ValueError(question)
    return {
        "card": {
            "check_id": report["id"],
            "verdict": report["status"],
            "evidence_ids": evidence_ids or [event["id"] for event in report["events"]],
            "coverage_gaps": report["limitations"],
            "question": question,
        },
        "available": live,
    }


async def must_not_send(card, *, live):
    pytest.fail("Unexpected Alook send")


def make_client(settings=None, *, web_dir=None, clock=time.monotonic, peer="127.0.0.1", **doubles):
    providers = Providers(**{
        "run": sample_run, "assess": assessment, "preview": build_preview, "send": must_not_send,
        **doubles,
    })
    app = create_app(
        settings=settings or Settings(live=True), providers=providers, web_dir=web_dir, clock=clock,
    )
    return TestClient(app, base_url=BASE_URL, client=(peer, 50000))


def start(client, *, sample="extra", consent=True):
    response = client.post("/api/checks", json={
        "kind": "sample", "value": sample, "purpose": "Offline calculator", "consent": consent,
    })
    assert response.status_code == 202
    assert response.json().keys() == {"id"}
    return response.json()["id"]


def wait_for_stage(client, job_id, stage):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        response = client.get(f"/api/checks/{job_id}")
        assert response.status_code == 200
        state = response.json()
        if state["stage"] == stage:
            return state
        assert state["state"] not in ("done", "failed"), state
        time.sleep(0.005)
    pytest.fail(f"Check did not reach {stage}.")


def preview(client, job_id, question="What does E1 mean?", evidence_ids=None):
    payload = {"question": question, "evidence_ids": evidence_ids or []}
    response = client.post(f"/api/checks/{job_id}/alook/preview", json=payload)
    assert response.status_code == 200
    return response.json(), payload


@pytest.mark.parametrize(("sample", "expected_actions"), [
    ("basic", ["update_check"]),
    ("extra", ["open", "read", "socket.connect", "intercept"]),
])
def test_both_samples_return_flat_report(sample, expected_actions):
    with make_client() as client:
        job_id = start(client, sample=sample)
        job = wait_for_stage(client, job_id, "complete")
    assert job.keys() == {"state", "stage", "report", "error"}
    assert job["state"] == "done" and job["error"] is None
    report = job["report"]
    assert report["id"] == job_id
    assert report["sample_id"] == sample
    assert report["purpose"] == "Offline calculator"
    assert report["sandbox_id"] == "synthetic-sandbox"
    assert report["started_at"] and report["finished_at"]
    assert report["result"] == 4 and report["cleanup_status"] == "deleted"
    assert [event["action"] for event in report["events"]] == expected_actions
    assert report["service_status"] == {
        "daytona": "live", "nosana": "live", "qwen": "live", "alook": "disabled",
    }


@pytest.mark.parametrize(("global_live", "consent"), [(False, True), (True, False), (False, False)])
def test_external_services_are_gated_by_both_live_and_consent(global_live, consent):
    called = []

    async def disabled_assessment(check, *, live):
        called.append(live)
        return await assessment(check, live=live)

    async def must_not_run(sample_id, *, live):
        pytest.fail("Runtime started without consent or a live server")

    with make_client(Settings(live=global_live), run=must_not_run, assess=disabled_assessment) as client:
        job_id = start(client, consent=consent)
        report = wait_for_stage(client, job_id, "complete")["report"]
        result, request = preview(client, job_id, question="")
        send = client.post(f"/api/checks/{job_id}/alook/send", json={
            **request, "confirmed": True, "card": result["card"],
        })
    assert called == [False]
    assert report["status"] == "incomplete"
    assert report["events"] == [] and report["result"] is None and report["sandbox_id"] is None
    assert report["cleanup_status"] == "not_applicable"
    assert set(report["service_status"].values()) == {"disabled"}
    assert result["available"] is False
    assert send.json()["status"] == "unavailable"


def test_default_consent_is_false_and_purpose_is_optional():
    with make_client() as client:
        response = client.post("/api/checks", json={"kind": "sample", "value": "basic"})
        report = wait_for_stage(client, response.json()["id"], "complete")["report"]
    assert report["status"] == "incomplete"
    assert report["purpose"] is None


@pytest.mark.parametrize("changes", [
    {"kind": "github"},
    {"kind": "python"},
    {"value": "https://example.invalid/"},
    {"value": "../calculator.py"},
    {"value": "print(2 + 2)"},
    {"consent": "true"},
    {"consent": 1},
    {"consent": None},
    {"purpose": "C:/synthetic/private.txt"},
    {"purpose": "print('synthetic')"},
    {"purpose": "https://example.invalid/"},
    {"purpose": "x" * 301},
    {"code": "sensitive synthetic text"},
])
def test_invalid_submission_returns_a_safe_error(changes):
    with make_client() as client:
        response = client.post("/api/checks", json={
            "kind": "sample", "value": "basic", "consent": True, **changes,
        })
    assert response.status_code == 422
    assert response.json() == {"detail": "Invalid request input."}


def test_local_host_origin_and_json_guards():
    payload = {"kind": "sample", "value": "basic"}
    with make_client() as client:
        assert client.get("/api/health").json() == {"ok": True}
        assert client.get("/api/health", headers={"Host": "example.invalid"}).status_code == 400
        assert client.post("/api/checks", json=payload, headers={
            "Origin": "https://example.invalid",
        }).status_code == 403
        assert client.post("/api/checks", json=payload, headers={
            "Sec-Fetch-Site": "same-site",
        }).status_code == 403
        assert client.post("/api/checks", data=payload).status_code == 422
        assert client.post("/api/checks", json=payload, headers={"Origin": BASE_URL}).status_code == 202
        broken = client.post("/api/checks", content='{"kind":', headers={
            "Content-Type": "application/json",
        })
        assert broken.json() == {"detail": "Invalid request input."}
        large = client.post("/api/checks", json={**payload, "purpose": "x" * 20_000})
        assert large.status_code == 422 and large.json() == {"detail": "Request body is too large."}
        assert client.get("/api/checks/unknown").headers["cache-control"] == "no-store"
    with make_client(peer="192.0.2.1") as client:
        assert client.get("/api/health").status_code == 403


def test_serves_only_the_web_entry_and_web_assets(tmp_path):
    web = tmp_path / "web"
    web.mkdir()
    (web / "index.html").write_text("<main>SafeRun synthetic UI</main>", encoding="utf-8")
    (web / "ui.js").write_text("/* synthetic asset */", encoding="utf-8")
    (web / ".private.css").write_text("/* excluded */", encoding="utf-8")
    (tmp_path / "private.js").write_text("/* excluded */", encoding="utf-8")
    with make_client(web_dir=web) as client:
        assert client.get("/").text == "<main>SafeRun synthetic UI</main>"
        assert client.get("/static/ui.js").text == "/* synthetic asset */"
        assert client.head("/static/ui.js").status_code == 200
        for path in (
            "/static/.private.css", "/static/%2e%2e/private.js", "/static/index.html",
            "/context.md", "/fixtures/report.json", "/api/example",
        ):
            assert client.get(path).status_code == 404
    with make_client(web_dir=tmp_path / "missing") as client:
        assert client.get("/").status_code == 404
        assert client.get("/static/index.js").status_code == 404


def test_real_stages_and_bounded_queue():
    release_runtime = threading.Event()
    release_assessment = threading.Event()

    async def collect(sample_id, *, live):
        assert await asyncio.to_thread(release_runtime.wait, 2)
        return await sample_run(sample_id, live=live)

    async def assess(check, *, live):
        assert await asyncio.to_thread(release_assessment.wait, 2)
        return await assessment(check, live=live)

    with make_client(Settings(live=True, max_pending=2, concurrent_checks=1), run=collect, assess=assess) as client:
        try:
            first = start(client)
            assert wait_for_stage(client, first, "collecting") == {
                "state": "running", "stage": "collecting", "report": None, "error": None,
            }
            second = start(client)
            assert wait_for_stage(client, second, "queued")["state"] == "queued"
            rejected = client.post("/api/checks", json={"kind": "sample", "value": "basic"})
            assert rejected.status_code == 429
            assert client.post(f"/api/checks/{first}/alook/preview", json={}).status_code == 409
            release_runtime.set()
            assert wait_for_stage(client, first, "assessing")["report"] is None
            release_assessment.set()
            assert wait_for_stage(client, first, "complete")["state"] == "done"
            assert wait_for_stage(client, second, "complete")["state"] == "done"
        finally:
            release_runtime.set()
            release_assessment.set()


def test_report_expiry_releases_storage_and_all_routes_return_404():
    clock = [1000.0]
    with make_client(Settings(live=False, report_ttl=10, max_jobs=1), clock=lambda: clock[0]) as client:
        job_id = start(client)
        wait_for_stage(client, job_id, "complete")
        assert client.post("/api/checks", json={"kind": "sample", "value": "basic"}).status_code == 429
        clock[0] += 10
        resource = f"/api/checks/{job_id}"
        assert client.get(resource).status_code == 404
        assert client.post(f"{resource}/alook/preview", json={}).status_code == 404
        assert client.post(f"{resource}/alook/send", json={"card": {}, "confirmed": True}).status_code == 404
        assert start(client) != job_id


@pytest.mark.parametrize(("error", "state", "cleanup"), [
    (ModuleNotFoundError, "unavailable", "not_applicable"),
    (RuntimeError, "failed", "pending"),
])
def test_runtime_failures_still_run_assessment(error, state, cleanup):
    calls = []

    async def fail_run(sample_id, *, live):
        raise error("private synthetic runtime failure")

    async def assess_partial(check, *, live):
        calls.append((check["events"], check["cleanup_status"], live))
        return await assessment(check, live=live)

    with make_client(run=fail_run, assess=assess_partial) as client:
        report = wait_for_stage(client, start(client), "complete")["report"]
    assert calls == [([], cleanup, True)]
    assert report["status"] == "incomplete" and report["cleanup_status"] == cleanup
    assert report["service_status"]["daytona"] == state
    assert "private synthetic" not in json.dumps(report)


def test_runtime_timeout_keeps_cleanup_running_and_holds_runtime_slot():
    release_cleanup = threading.Event()
    cleanup_finished = threading.Event()
    cancelled = threading.Event()
    starts = []

    async def slow_runtime(sample_id, *, live):
        starts.append(sample_id)
        if sample_id == "basic":
            try:
                assert await asyncio.to_thread(release_cleanup.wait, 3)
            except asyncio.CancelledError:
                cancelled.set()
                raise
            finally:
                cleanup_finished.set()
        return runtime_result(sample_id)

    settings = Settings(live=True, runtime_deadline=0.08, concurrent_checks=1)
    with make_client(settings, run=slow_runtime) as client:
        try:
            report = wait_for_stage(client, start(client, sample="basic"), "complete")["report"]
            assert report["status"] == "incomplete" and report["cleanup_status"] == "pending"
            second = start(client)
            assert wait_for_stage(client, second, "queued")["state"] == "queued"
            assert starts == ["basic"] and not cancelled.is_set()
            release_cleanup.set()
            assert cleanup_finished.wait(2)
            assert wait_for_stage(client, second, "complete")["report"]["cleanup_status"] == "deleted"
        finally:
            release_cleanup.set()


@pytest.mark.parametrize("failure", ["missing", "error", "timeout", "tamper"])
def test_assessment_failure_preserves_runtime_facts(failure):
    async def broken_assessment(check, *, live):
        if failure == "missing":
            raise ModuleNotFoundError("private synthetic module")
        if failure == "error":
            raise RuntimeError("private synthetic response")
        if failure == "timeout":
            await asyncio.sleep(10)
        check["events"][0]["target_redacted"] = "private synthetic target"
        return await assessment(check, live=live)

    with make_client(Settings(live=True, assessment_deadline=0.06), assess=broken_assessment) as client:
        report = wait_for_stage(client, start(client), "complete")["report"]
    assert report["status"] == "incomplete"
    assert report["cleanup_status"] == "deleted"
    assert report["events"] == runtime_result("extra")["events"]
    assert report["service_status"]["daytona"] == "live"
    assert report["service_status"]["qwen"] == ("unavailable" if failure == "missing" else "failed")
    assert "private synthetic" not in json.dumps(report)


def test_preview_and_send_validate_confirmation_ids_and_stale_cards():
    with make_client() as client:
        job_id = start(client)
        wait_for_stage(client, job_id, "complete")
        base = f"/api/checks/{job_id}/alook"
        result, request = preview(client, job_id, evidence_ids=["E1"])
        assert result["available"] is True
        assert result["card"].keys() == {"check_id", "verdict", "evidence_ids", "coverage_gaps", "question"}
        assert result["card"]["evidence_ids"] == ["E1"]
        for body in (
            {"evidence_ids": ["E404"]},
            {"question": "private synthetic question"},
            {"question": "a" * 501},
        ):
            response = client.post(f"{base}/preview", json=body)
            assert response.status_code == 422
            assert "private synthetic question" not in response.text
        for confirmed in (False, 1, "true"):
            response = client.post(f"{base}/send", json={**request, "confirmed": confirmed, "card": result["card"]})
            assert response.status_code == 422
        stale = client.post(f"{base}/send", json={
            **request, "confirmed": True, "card": {**result["card"], "verdict": "clear"},
        })
        assert stale.status_code == 409


def test_concurrent_and_repeated_sends_use_the_server_card_once():
    started = threading.Event()
    release = threading.Event()
    calls = []

    async def send(card, *, live):
        calls.append((card, live))
        started.set()
        assert await asyncio.to_thread(release.wait, 3)
        return {"status": "accepted", "message": "private synthetic provider response"}

    with make_client(send=send) as client, ThreadPoolExecutor(max_workers=2) as pool:
        job_id = start(client)
        wait_for_stage(client, job_id, "complete")
        result, request = preview(client, job_id)
        data = {**request, "confirmed": True, "card": result["card"]}
        url = f"/api/checks/{job_id}/alook/send"
        initial = pool.submit(client.post, url, json=data)
        try:
            assert started.wait(2)
            duplicate = pool.submit(client.post, url, json=data)
        finally:
            release.set()
        expected = {"status": "accepted", "message": "Webhook accepted"}
        assert initial.result(timeout=3).json() == duplicate.result(timeout=3).json() == expected
        assert client.post(url, json=data).json() == expected
        assert client.get(f"/api/checks/{job_id}").json()["report"]["service_status"]["alook"] == "live"
    assert calls == [(result["card"], True)]


@pytest.mark.parametrize(("provider_result", "expected", "service_state"), [
    ("failed", "failed", "failed"), ("unavailable", "unavailable", "unavailable"),
    ("timeout", "uncertain", "unavailable"), ("error", "uncertain", "unavailable"),
])
def test_send_failures_are_safe_and_duplicate_outcomes_are_stable(provider_result, expected, service_state):
    calls = []

    async def send(card, *, live):
        calls.append(card)
        if provider_result == "timeout":
            await asyncio.sleep(10)
        if provider_result == "error":
            raise RuntimeError("private synthetic endpoint")
        return {"status": provider_result, "message": "private synthetic endpoint"}

    with make_client(Settings(live=True, send_deadline=0.06, sends_per_minute=1), send=send) as client:
        job_id = start(client)
        wait_for_stage(client, job_id, "complete")
        url = f"/api/checks/{job_id}/alook/send"
        result, request = preview(client, job_id)
        body = {**request, "confirmed": True, "card": result["card"]}
        first = client.post(url, json=body)
        assert first.status_code == 200 and first.json()["status"] == expected
        assert "private synthetic" not in first.text
        assert client.post(url, json=body).json() == first.json()
        changed, new_request = preview(client, job_id, question="Why does it matter?")
        assert client.post(url, json={
            **new_request, "confirmed": True, "card": changed["card"],
        }).status_code == 429
        report = client.get(f"/api/checks/{job_id}").json()["report"]
        assert report["service_status"]["alook"] == service_state
    assert len(calls) == 1
