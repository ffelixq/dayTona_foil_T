import json

import pytest
from fastapi.testclient import TestClient

from saferun import app as appmod


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("SAFERUN_LOCAL_DEMOS", "true")
    monkeypatch.delenv("SAFERUN_LIVE", raising=False)
    monkeypatch.delenv("SAFERUN_DISABLED", raising=False)
    appmod.SCANS.clear()
    appmod.RECENT.clear()
    appmod.DAILY.clear()

    async def fake_run(scan):
        await scan.emit({"type": "stage", "stage": "fetch", "state": "running", "note": "x"})
        await scan.emit({"type": "event", "event": {"id": "E1", "kind": "exec", "target": "<script>", "says": "Ran"}})
        scan.report = {"status": "safe"}
        await scan.emit({"type": "verdict", "report": scan.report})
        scan.done = True
        await scan.emit({"type": "end"})

    monkeypatch.setattr(appmod, "run", fake_run)
    with TestClient(appmod.app) as c:
        yield c


def test_config_lists_demos(client):
    cfg = client.get("/api/config").json()
    assert cfg["local_demos"] and "sunny-weather" in cfg["demos"] and cfg["live"] is False


def test_pasted_links_refused_without_live_sandboxes(client):
    r = client.post("/api/scans", json={"target": "https://github.com/a/b"})
    assert r.status_code == 400 and "switched off" in r.json()["detail"]


def test_bad_input_and_unknown_demo(client):
    assert client.post("/api/scans", json={"target": "rm -rf /"}).status_code == 400
    assert client.post("/api/scans", json={"target": "demo:nope"}).status_code == 400


def test_kill_switch(client, monkeypatch):
    monkeypatch.setenv("SAFERUN_DISABLED", "1")
    assert client.post("/api/scans", json={"target": "demo:tidy-todo"}).status_code == 503


def test_rate_limit(client, monkeypatch):
    monkeypatch.setenv("SAFERUN_PER_IP_PER_HOUR", "1")
    monkeypatch.setenv("SAFERUN_MAX_RUNNING", "10")
    assert client.post("/api/scans", json={"target": "demo:tidy-todo"}).status_code == 201
    assert client.post("/api/scans", json={"target": "demo:tidy-todo"}).status_code == 429


def messages(client, path, **kw):
    with client.stream("GET", path, **kw) as r:
        assert r.status_code == 200
        return [json.loads(line[6:]) for line in r.iter_lines() if line.startswith("data: ")]


def test_stream_report_and_reconnect(client):
    scan_id = client.post("/api/scans", json={"target": "demo:sunny-weather"}).json()["id"]
    url = f"/api/scans/{scan_id}/events"
    got = messages(client, url)
    assert [m["type"] for m in got] == ["stage", "event", "verdict", "end"]
    assert [m["seq"] for m in messages(client, url + "?after=1")] == [2, 3]      # only what it missed
    assert [m["seq"] for m in messages(client, url, headers={"Last-Event-ID": "2"})] == [3]
    assert client.get(f"/api/scans/{scan_id}").json()["report"]["status"] == "safe"


def test_only_the_base_routes_exist(client):
    paths = {r.path for r in appmod.app.routes}
    assert paths == {"/openapi.json", "/api/config", "/api/scans", "/api/scans/{scan_id}",
                     "/api/scans/{scan_id}/events", "/static", "/"}


def test_public_defaults_are_low(monkeypatch):
    for name in ("SAFERUN_MAX_RUNNING", "SAFERUN_PER_IP_PER_HOUR", "SAFERUN_PER_DAY"):
        monkeypatch.delenv(name, raising=False)
    cfg = appmod.settings()
    assert (cfg["max_running"], cfg["per_ip_per_hour"], cfg["per_day"]) == (1, 3, 8)


def test_security_headers(client):
    r = client.get("/")
    assert r.headers["x-frame-options"] == "DENY" and "SafeRun" in r.text


def test_local_demos_refused_for_remote_visitors(client):
    from starlette.testclient import TestClient as Raw

    remote = Raw(appmod.app, client=("203.0.113.9", 5000))
    r = remote.post("/api/scans", json={"target": "demo:tidy-todo"})
    assert r.status_code == 403


def test_proxy_address_and_daily_cap(client, monkeypatch):
    from starlette.requests import Request
    req = Request({"type": "http", "client": ("10.0.0.1", 1), "headers": [(b"x-forwarded-for", b"6.6.6.6, 1.2.3.4")]})
    assert appmod.client_ip(req) == "10.0.0.1"
    monkeypatch.setenv("SAFERUN_PROXY_HOPS", "1")
    assert appmod.client_ip(req) == "1.2.3.4"        # the visitor-written 6.6.6.6 is ignored
    monkeypatch.delenv("SAFERUN_PROXY_HOPS")
    monkeypatch.setenv("SAFERUN_PER_DAY", "1")
    assert client.post("/api/scans", json={"target": "demo:tidy-todo"}).status_code == 201
    r = client.post("/api/scans", json={"target": "demo:tidy-todo"})
    assert r.status_code == 429 and "today" in r.json()["detail"]


def test_proxy_address_on_railway(monkeypatch):
    from starlette.requests import Request
    monkeypatch.delenv("SAFERUN_PROXY_HOPS", raising=False)
    monkeypatch.setenv("RAILWAY_ENVIRONMENT", "production")
    req = Request({"type": "http", "client": ("10.0.0.1", 1), "headers": [(b"x-forwarded-for", b"1.2.3.4")]})
    assert appmod.client_ip(req) == "1.2.3.4"
    req = Request({"type": "http", "client": ("10.0.0.1", 1),
                   "headers": [(b"x-forwarded-for", b"6.6.6.6"), (b"x-real-ip", b"5.6.7.8")]})
    assert appmod.client_ip(req) == "5.6.7.8"


def test_unknown_check_says_it_was_lost(client):
    r = client.get("/api/scans/0123456789ab")
    assert r.status_code == 404 and "restarted" in r.json()["detail"]


def test_shutdown_cancels_running_checks(monkeypatch):
    import asyncio
    cleaned = []

    async def slow_run(scan):
        try:
            await asyncio.sleep(60)
        finally:
            cleaned.append(scan.id)

    monkeypatch.setenv("SAFERUN_LOCAL_DEMOS", "true")
    appmod.SCANS.clear(); appmod.RECENT.clear(); appmod.DAILY.clear()
    monkeypatch.setattr(appmod, "run", slow_run)
    with TestClient(appmod.app) as c:
        scan_id = c.post("/api/scans", json={"target": "demo:tidy-todo"}).json()["id"]
    assert cleaned == [scan_id]   # leaving the app cancelled the check, so its sandbox clean-up ran
