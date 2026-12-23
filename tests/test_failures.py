"""Every way a check can fail must say what happened and what to do, and never read as safe.

Each failure is forced on purpose: with harmless throwaway projects run in the local
stand-in sandbox, with a fake Daytona, or with a fake AI service.
"""
import asyncio
import json
import tempfile
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from saferun import app as appmod
from saferun import scan as scanmod
from saferun.analyst import Analyst, LLMConfig
from saferun.intake import Target
from saferun.sandbox import daytona as daytonamod
from saferun.sandbox.local import LocalBox

DEMO = Path(__file__).resolve().parents[1] / "demo" / "tidy-todo"


def project(files: dict[str, str]) -> str:
    root = Path(tempfile.mkdtemp(prefix="saferun-fixture-"))
    for name, text in files.items():
        (root / name).write_text(text)
    return str(root)


def check(path: str, *, kind: str = "local", interactive: bool = False, stop=None, analyst=None) -> dict:
    async def go():
        messages = []

        async def emit(m):
            messages.append(m)
        box = LocalBox(tempfile.mkdtemp(prefix="saferun-box-"))
        try:
            report = await scanmod.run_scan(box, Target(kind, "fixture", None, path), analyst or Analyst(None), emit,
                                            interactive=interactive, stop=stop, network_ready=False,
                                            allow_transparent=False)
        finally:
            await box.close()
        return report, messages
    return asyncio.run(go())


# ---------------------------------------------------------------- links

@pytest.mark.parametrize("kind,output,version,expect", [
    ("github", "fatal: could not read Username for 'https://github.com': terminal prompts disabled", None,
     "doesn't exist or is private"),
    ("github", "fatal: Remote branch nope not found in upstream origin", "nope", 'no branch or tag called "nope"'),
    ("github", "Cloning... timed out", None, "very large"),
    ("npm", "npm error 404 Not Found - GET https://registry.npmjs.org/zz", None, "npm has no package with that name"),
    ("npm", "npm error notarget No matching version found for left-pad@99", "99", "version 99 doesn't exist"),
    ("pip", "ERROR: No matching distribution found for zz", None, "PyPI has no package with that name"),
    ("pip", "ERROR: Could not find a version that satisfies the requirement requests==99", "99", "version 99"),
])
def test_download_failures_say_why(kind, output, version, expect):
    assert expect in scanmod.fetch_problem(kind, output, version)


def test_a_repo_with_nothing_to_run_is_not_called_safe():
    s = scanmod.Session(box=None, target=Target("github", "a/b", None, "https://github.com/a/b"),
                        emit=None, analyst=None)
    s.facts = {"files": ["README.md", "docs"], "node": None, "python": {}, "projects": [], "languages": []}
    assert scanmod.nothing_to_run(s)
    s.facts["files"].append("main.py")
    assert not scanmod.nothing_to_run(s)


# ---------------------------------------------------------------- projects that misbehave

def test_install_that_fails_is_not_called_safe():
    path = project({"package.json": json.dumps({"name": "broken", "version": "1.0.0",
                                                "scripts": {"install": "echo this install is broken && exit 3"}})})
    report, _ = check(path)
    assert report["status"] == "incomplete"
    assert any("Installation failed" in n and "broken" in n for n in report["notes"])


def test_command_that_hangs_is_not_called_safe(monkeypatch):
    monkeypatch.setattr(scanmod, "CLI_LIMIT_S", 2)
    path = project({"package.json": json.dumps({"name": "hangs", "version": "1.0.0", "bin": {"hangs": "x.js"}}),
                    "x.js": "setTimeout(() => {}, 60000)\n"})
    monkeypatch.setattr(scanmod, "default_plan", lambda s: {"kind": "cli", "start": "", "try": "node x.js", "port": None})
    report, _ = check(path)
    assert report["status"] == "incomplete"
    assert any("still running after 2 seconds" in n for n in report["notes"])


def test_nobody_presses_done_still_clicks_through(monkeypatch):
    monkeypatch.setattr(scanmod, "RUN_LIMIT_S", 3)
    report, messages = check(str(DEMO), interactive=True, stop=asyncio.Event())
    assert any(m["type"] == "preview" for m in messages)
    assert any(m["type"] == "visits" for m in messages), "it should click through by itself"
    assert any("Nobody pressed" in n for n in report["notes"])
    assert report["status"] == "safe"


def test_done_pressed_still_clicks_through_once(monkeypatch):
    async def go():
        stop = asyncio.Event()
        stop.set()   # pressed straight away, before trying anything
        return await asyncio.to_thread(check, str(DEMO), interactive=True, stop=stop)
    report, messages = asyncio.run(go())
    assert any(m["type"] == "visits" for m in messages)
    assert not any("Nobody pressed" in n for n in report["notes"])


def test_preview_link_failing_falls_back_to_clicking(monkeypatch):
    async def broken(self, port, seconds=0):
        raise RuntimeError("preview service down")
    monkeypatch.setattr(LocalBox, "preview_url", broken)
    report, messages = check(str(DEMO), interactive=True, stop=asyncio.Event())
    assert not any(m["type"] == "preview" for m in messages)
    assert any(m["type"] == "visits" for m in messages)
    assert any("preview link couldn't be made" in n for n in report["notes"])


# ---------------------------------------------------------------- the AI service

def groq(status: int) -> Analyst:
    def handler(request):
        return httpx.Response(status, json={"error": {"message": "nope"}}, headers={"retry-after": "0"})
    return Analyst(LLMConfig(base_url="https://api.groq.test/openai/v1", api_key="k", model="m"),
                   transport=httpx.MockTransport(handler))


@pytest.mark.parametrize("status,expect", [(401, "rejected SafeRun's key"), (429, "free allowance is used up"),
                                           (500, "didn't answer properly")])
def test_ai_failures_explained_and_verdict_still_given(status, expect):
    report, _ = check(str(DEMO), analyst=groq(status))
    assert report["status"] == "safe"              # rules decide, so the verdict still stands
    assert any(expect in n and "doesn't depend on the AI" in n for n in report["notes"])
    assert report["explanation"]["headline"]


def test_ai_fix_failing_says_why():
    assert "free allowance" in scanmod.ai_problem([{"ok": False, "reason": "HTTP 429"}] * 2)
    assert scanmod.ai_problem([{"ok": True, "reason": None}]) == ""


def test_update_comparison_with_an_unchecked_version_is_not_an_all_clear():
    d = scanmod.release_diff({"status": "safe", "findings": []}, {"status": "incomplete", "findings": []})
    assert d["verdict"] == "incomplete"


# ---------------------------------------------------------------- the sandbox service

@pytest.mark.parametrize("error,expect", [
    (RuntimeError("401 Unauthorized: invalid API key"), "rejected SafeRun's key"),
    (RuntimeError("Total CPU quota exceeded"), "full right now"),
    (TimeoutError("timed out"), "took too long"),
    (RuntimeError("boom"), "didn't respond properly"),
])
def test_sandbox_failures_explained(error, expect):
    assert expect in daytonamod.explain(error)


@pytest.fixture
def live(monkeypatch):
    monkeypatch.setenv("SAFERUN_LIVE", "true")
    monkeypatch.setenv("DAYTONA_API_KEY", "fake")
    monkeypatch.delenv("SAFERUN_DISABLED", raising=False)
    for store in (appmod.SCANS, appmod.RECENT, appmod.DAILY):
        store.clear()
    with TestClient(appmod.app) as c:
        yield c


def finished(client, scan_id):
    for _ in range(100):
        body = client.get(f"/api/scans/{scan_id}").json()
        if body["done"]:
            return body
        asyncio.run(asyncio.sleep(0.05))
    raise AssertionError("never finished")


def test_sandbox_service_rejecting_the_key(live, monkeypatch):
    class Refuses:
        def __init__(self):
            raise RuntimeError("401 Unauthorized")
    monkeypatch.setattr(daytonamod, "Daytona", Refuses)
    scan_id = live.post("/api/scans", json={"target": "https://github.com/a/b"}).json()["id"]
    body = finished(live, scan_id)
    assert body["report"] is None and "rejected SafeRun's key" in body["error"]


def test_sandbox_service_full(live, monkeypatch):
    class Full:
        def __init__(self):
            pass

        def sandbox(self, **kw):
            raise daytonamod.SandboxError("create", daytonamod.explain(RuntimeError("quota exceeded")))

        async def close(self):
            pass
    monkeypatch.setattr(daytonamod, "Daytona", Full)
    scan_id = live.post("/api/scans", json={"target": "npm:left-pad"}).json()["id"]
    body = finished(live, scan_id)
    assert body["report"] is None and "full right now" in body["error"]


def test_crash_mid_check_is_never_safe(live, monkeypatch):
    async def crash(*a, **kw):
        raise ValueError("unexpected")
    monkeypatch.setattr(appmod, "in_sandbox", crash)
    scan_id = live.post("/api/scans", json={"target": "npm:left-pad"}).json()["id"]
    body = finished(live, scan_id)
    assert body["report"] is None and "don't treat it as safe" in body["error"]


# ---------------------------------------------------------------- limits

def test_limits_say_when_to_come_back(live, monkeypatch):
    async def parked(scan):
        await scan.stop.wait()
        scan.done = True
    monkeypatch.setattr(appmod, "run", parked)
    monkeypatch.setenv("SAFERUN_MAX_RUNNING", "1")
    assert live.post("/api/scans", json={"target": "npm:a"}).status_code == 201
    busy = live.post("/api/scans", json={"target": "npm:b"})       # sent while the first still runs
    assert busy.status_code == 429 and "busy" in busy.json()["detail"]
    for s in appmod.SCANS.values():
        s.done = True
    monkeypatch.setenv("SAFERUN_MAX_RUNNING", "5")
    monkeypatch.setenv("SAFERUN_PER_IP_PER_HOUR", "2")
    assert live.post("/api/scans", json={"target": "npm:c"}).status_code == 201
    hourly = live.post("/api/scans", json={"target": "npm:d"})
    assert hourly.status_code == 429 and "about 60 minutes" in hourly.json()["detail"]


def test_daily_limit_does_not_use_up_the_hour(live, monkeypatch):
    monkeypatch.setenv("SAFERUN_PER_DAY", "0")
    r = live.post("/api/scans", json={"target": "npm:a"})
    assert r.status_code == 429 and "today's free checks" in r.json()["detail"] and "hour" in r.json()["detail"]
    assert all(not v for v in appmod.RECENT.values())


def test_ai_answers_are_reused_and_an_empty_allowance_is_not_asked_again():
    asked = []

    def handler(request):
        asked.append(json.loads(request.content)["model"])
        if len(asked) == 1:
            return httpx.Response(429, json={}, headers={"retry-after": "3600"})   # small model out for the day
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"headline": "x"}'}}]})
    config = LLMConfig(base_url="https://api.groq.test/openai/v1", api_key="k", model="big", fallback_model="small")
    a = Analyst(config, transport=httpx.MockTransport(handler))
    first = asyncio.run(a._chat("sys", "same question", light=True))
    again = asyncio.run(a._chat("sys", "same question", light=True))
    other = asyncio.run(a._chat("sys", "new question", light=True))
    assert first == again == other == {"headline": "x"}
    assert asked == ["small", "big", "big"]     # no retry on the empty one, reused answer, small skipped


def test_fixed_version_download_and_when_it_is_gone(live):
    import io, tarfile, zipfile
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as tar:
        for name, text in {"./package.json": b"{}", "./server.js": b"ok"}.items():
            info = tarfile.TarInfo(name); info.size = len(text); tar.addfile(info, io.BytesIO(text))
        link = tarfile.TarInfo("./evil"); link.type = tarfile.SYMTYPE; link.linkname = "/etc/passwd"; tar.addfile(link)
    scanmod.keep_bundle("abcdef123456", "ffelixq/weather", raw.getvalue())
    r = live.get("/api/scans/abcdef123456/fixed.zip")
    assert r.status_code == 200 and "weather-fixed.zip" in r.headers["content-disposition"]
    assert sorted(zipfile.ZipFile(io.BytesIO(r.content)).namelist()) == ["weather-fixed/package.json", "weather-fixed/server.js"]
    gone = live.get("/api/scans/0123456789ab/fixed.zip")
    assert gone.status_code == 404 and "no longer kept" in gone.json()["detail"]
    scanmod.BUNDLES.clear()


def test_only_a_proven_fix_can_be_tried(live):
    scan = appmod.Scan("feedfeedfeed", Target("github", "a/b", None, "https://github.com/a/b"), "live", mode="fix")
    scan.report, scan.done = {"fix": {"proved": False}}, True
    appmod.SCANS[scan.id] = scan
    assert live.post("/api/scans/feedfeedfeed/try", json={}).status_code == 400
    scan.report = {"fix": {"proved": True}}
    gone = live.post("/api/scans/feedfeedfeed/try", json={})
    assert gone.status_code == 404 and "no longer kept" in gone.json()["detail"]


def test_a_trap_that_cannot_listen_is_never_an_all_clear():
    import socket
    blocker = socket.socket()
    blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blocker.bind(("127.0.0.1", scanmod.PROXY_PORT))
    blocker.listen(1)
    try:
        report, _ = check(str(DEMO))
    finally:
        blocker.close()
    assert report["status"] == "incomplete"
    assert any("traffic trap didn't start" in n for n in report["notes"])


def test_summary_sentence_survives_wrapped_lines_and_links():
    from saferun.analyst import _first_sentence
    readme = ("# todo-react\n\nSample todo app built with React. For the docs, see\n[Understanding frameworks\n"
              ": React](https://example.org/x).\n")
    assert _first_sentence(readme) == "Sample todo app built with React."
    assert _first_sentence("Wraps a sentence\nacross [two lines](https://x.example) without a stop") == \
        "Wraps a sentence across two lines without a stop."


def test_reading_its_own_env_is_described_the_same_everywhere():
    from saferun.analyst import template_explanation
    from saferun.verdict import decide
    events = [{"id": "E1", "kind": "file_read", "ok": True, "bait": "env", "phase": "run",
               "target": "<project>/.env", "time": "1"}]
    verdict = decide(events, {"network": "internet"}).as_dict()
    assert verdict["status"] == "safe"
    row = next(r for r in verdict["promise_table"] if r["aspect"] == "Your secret files")
    assert row["observed"] == "Read only its own .env settings file, sent nothing" and row["match"]
    summary = template_explanation(verdict, {"summary": "A todo app."})["summary"]
    assert "read its own .env settings file" in summary and "didn't touch the fake secrets" not in summary
