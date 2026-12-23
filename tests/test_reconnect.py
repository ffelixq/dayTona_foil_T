"""What the server does when a page drops its connection, comes back, or never does."""
import asyncio
import json

from saferun import app as appmod
from tests.test_app import client  # noqa: F401 - the shared fixture


def read(client, path, **kw):  # noqa: F811
    with client.stream("GET", path, **kw) as r:
        assert r.status_code == 200
        return [json.loads(line[6:]) for line in r.iter_lines() if line.startswith("data: ")]


def test_reconnecting_page_gets_only_what_it_missed(client):  # noqa: F811
    scan_id = client.post("/api/scans", json={"target": "demo:tidy-todo"}).json()["id"]
    client.post(f"/api/scans/{scan_id}/finish")
    url = f"/api/scans/{scan_id}/events"
    assert [m["seq"] for m in read(client, url + "?after=1")] == [2, 3]
    assert [m["seq"] for m in read(client, url, headers={"Last-Event-ID": "2"})] == [3]
    assert [m["seq"] for m in read(client, url, headers={"Last-Event-ID": "rubbish"})] == [0, 1, 2, 3]


def test_recording_resumes_where_it_was_cut(client):  # noqa: F811
    name = next(r["name"] for r in client.get("/api/replays").json()["replays"] if r["mode"] == "scan")
    total = len(appmod._replays()[name]["messages"])
    left = read(client, f"/api/replays/{name}/events?speed=20&after={total - 3}")
    assert [m["seq"] for m in left] == [total - 2, total - 1]


def test_comparison_can_be_reopened(client):  # noqa: F811
    body = {"target": "demo:sunny-weather", "old": "1.1.0", "new": "1.2.0"}
    scan_id = client.post("/api/compare", json=body).json()["id"]
    known = client.get(f"/api/scans/{scan_id}").json()
    assert (known["mode"], known["versions"], known["target"]) == ("compare", ["1.1.0", "1.2.0"], "demo:sunny-weather")


def test_new_page_never_runs_with_an_old_script(client):  # noqa: F811
    assert client.get("/").headers["cache-control"] == "no-cache"
    assert client.get("/static/app.js").headers["cache-control"] == "no-cache"


class FakeRequest:
    headers: dict = {}


def test_closed_page_frees_the_sandbox_unless_they_come_back(monkeypatch):
    monkeypatch.setattr(appmod, "LEFT_ALONE_S", 0.05)
    target = appmod.Target("local", "tidy-todo", None, "x")

    async def visit(scan):
        """Open the page, see the first message, then close it."""
        await scan.emit({"type": "stage"})
        stream = (await appmod.scan_events(scan.id, FakeRequest())).body_iterator
        await stream.__anext__()
        return stream

    async def go():
        scan = appmod.Scan("abcabcabcabc", target, "local")
        monkeypatch.setitem(appmod.SCANS, scan.id, scan)
        first = await visit(scan)
        await first.aclose()
        second = await visit(scan)          # a refresh: back before the time is up
        await asyncio.sleep(0.1)
        assert not scan.stop.is_set()
        await second.aclose()
        await asyncio.sleep(0.1)
        assert scan.stop.is_set() and scan.left_alone
        third = await visit(scan)           # back late, but before the app was reached
        assert not scan.stop.is_set()
        scan.stop.set()                     # they press "I'm done" themselves
        await third.aclose()
        fourth = await visit(scan)
        assert scan.stop.is_set()           # coming back must not undo that
        await fourth.aclose()

        unattended = appmod.Scan("abcabcabcabd", target, "local", interactive=False)
        monkeypatch.setitem(appmod.SCANS, unattended.id, unattended)
        await (await visit(unattended)).aclose()
        await asyncio.sleep(0.1)
        assert not unattended.stop.is_set()

    asyncio.run(go())
