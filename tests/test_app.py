import asyncio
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
        await scan.stop.wait()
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


def test_stream_finish_and_report(client):
    scan_id = client.post("/api/scans", json={"target": "demo:sunny-weather"}).json()["id"]
    client.post(f"/api/scans/{scan_id}/finish")
    with client.stream("GET", f"/api/scans/{scan_id}/events") as r:
        messages = [json.loads(line[6:]) for line in r.iter_lines() if line.startswith("data: ")]
    assert [m["type"] for m in messages] == ["stage", "event", "verdict", "end"]
    assert [m["seq"] for m in messages] == [0, 1, 2, 3]
    assert client.get(f"/api/scans/{scan_id}").json()["report"]["status"] == "safe"
    assert client.get("/api/scans/missing").status_code == 404


def test_security_headers(client):
    r = client.get("/")
    assert r.headers["x-frame-options"] == "DENY" and "SafeRun" in r.text


def test_fix_needs_a_problem_and_the_ai(client, monkeypatch):
    scan_id = client.post("/api/scans", json={"target": "demo:tidy-todo"}).json()["id"]
    client.post(f"/api/scans/{scan_id}/finish")
    with client.stream("GET", f"/api/scans/{scan_id}/events") as r:
        list(r.iter_lines())
    assert client.post(f"/api/scans/{scan_id}/fix").status_code == 400  # status safe
    appmod.SCANS[scan_id].report = {"status": "malicious", "findings": []}
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    assert client.post(f"/api/scans/{scan_id}/fix").status_code == 503
    monkeypatch.setenv("LLM_API_KEY", "k")
    monkeypatch.setenv("SAFERUN_MAX_RUNNING", "10")
    r = client.post(f"/api/scans/{scan_id}/fix")
    assert r.status_code == 201 and r.json()["parent"] == scan_id


def test_replays_listed_and_streamed(client):
    listing = client.get("/api/replays").json()["replays"]
    assert listing, "recorded runs ship with the repo"
    fix = next(r for r in listing if r["mode"] == "fix")
    scan = next(r for r in listing if r["name"] == fix["parent"])
    with client.stream("GET", f"/api/replays/{scan['name']}/events?speed=20") as r:
        messages = [json.loads(line[6:]) for line in r.iter_lines() if line.startswith("data: ")]
    assert messages[-1]["type"] == "end" and all(m["replay"]["recorded"] for m in messages)
    assert any(m["type"] == "verdict" for m in messages)
    assert client.get("/api/replays/../etc/events").status_code == 404


def test_local_demos_refused_for_remote_visitors(client):
    from starlette.testclient import TestClient as Raw

    remote = Raw(appmod.app, client=("203.0.113.9", 5000))
    r = remote.post("/api/scans", json={"target": "demo:tidy-todo"})
    assert r.status_code == 403


def test_demo_download_and_its_check(client):
    import io, zipfile
    r = client.get("/downloads/demo/sunny-weather.zip")
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    names = zipfile.ZipFile(io.BytesIO(r.content)).namelist()
    assert "sunny-weather/package.json" in names and not any("node_modules" in n for n in names)
    assert client.get("/downloads/demo/nope.zip").status_code == 404
    body = client.post("/api/scans", json={"target": "http://testserver/downloads/demo/sunny-weather.zip",
                                           "interactive": False}).json()
    assert body["target"]["name"] == "sunny-weather"
    assert appmod.SCANS[body["id"]].interactive is False
    # the same path on another site could hold anything, so it is refused, not "checked" as the demo
    evil = client.post("/api/scans", json={"target": "https://evil.example/downloads/demo/sunny-weather.zip"})
    assert evil.status_code == 400 and "own demo downloads" in evil.json()["detail"]


def test_download_links_need_live_sandboxes(client):
    r = client.post("/api/scans", json={"target": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"})
    assert r.status_code == 400 and "switched off" in r.json()["detail"]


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


def test_skill_reading_has_its_own_limits(client, monkeypatch):
    async def read(self, files):
        return {"files": len(files), "reviewed": True, "concerns": []}
    monkeypatch.setattr(appmod.Analyst, "review_instructions", read)
    monkeypatch.setattr(appmod, "SKILL_READS", [])
    body = {"name": "x", "files": {"SKILL.md": "hi"}}
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    assert client.post("/api/skills/review", json=body).status_code == 503
    monkeypatch.setenv("LLM_API_KEY", "k")
    monkeypatch.setenv("SAFERUN_PER_DAY", "1")
    assert client.post("/api/skills/review", json=body).json()["reviewed"] is True
    assert client.post("/api/skills/review", json=body).status_code == 429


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


def test_extension_download_unzips_to_one_loadable_folder(client):
    import io, json as j, zipfile
    r = client.get("/downloads/saferun-extension.zip")
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    z = zipfile.ZipFile(io.BytesIO(r.content))
    names = z.namelist()
    assert all(n.startswith("saferun-extension/") for n in names)
    manifest = j.loads(z.read("saferun-extension/manifest.json"))
    for f in [manifest["background"]["service_worker"], *(manifest.get("icons") or {}).values()]:
        assert f"saferun-extension/{f}" in names


def test_connector_download_has_the_server_and_its_client():
    import io, zipfile
    from fastapi.testclient import TestClient
    from saferun.app import app
    response = TestClient(app).get("/downloads/saferun-mcp.zip")
    assert response.status_code == 200
    names = set(zipfile.ZipFile(io.BytesIO(response.content)).namelist())
    assert names == {"saferun-mcp/mcp_server.py", "saferun-mcp/client.py", "saferun-mcp/README.txt"}
