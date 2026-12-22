"""Run a feature end to end on real Daytona and the configured LLM, from the command line.

Usage: python scripts/live_run.py scan demo:sunny-weather
       python scripts/live_run.py fix demo:sunny-weather      (scan, then fix and prove)
       python scripts/live_run.py compare demo:sunny-weather 1.1.0 1.2.0
Set SAFERUN_RECORD_DIR to keep the runs for replay mode.
"""
import asyncio
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["SAFERUN_LIVE"] = "true"
os.environ.setdefault("DAYTONA_API_KEY", "set-by-network-secret")
os.environ.setdefault("LLM_API_KEY", "set-by-network-secret")  # in cloud sessions the proxy adds the real keys

from saferun import app as appmod  # noqa: E402


async def show(scan):
    seen = 0
    while True:
        while seen < len(scan.messages):
            m = scan.messages[seen]
            seen += 1
            tag = f"[{m['version']}] " if m.get("version") else ""
            if m["type"] == "stage":
                print(f"{tag}[{m['stage']}] {m['state']} {m.get('note', '')}", flush=True)
            elif m["type"] == "event":
                print(f"{tag}   {m['event']['id']} {m['event']['says']}", flush=True)
            elif m["type"] in ("error", "cleanup", "visits", "preview"):
                print(tag + m["type"].upper(), json.dumps({k: v for k, v in m.items() if k not in ("seq", "type")})[:400])
            elif m["type"] == "end":
                return
        await asyncio.sleep(0.3)


async def run(scan):
    appmod.SCANS[scan.id] = scan
    task = asyncio.create_task(appmod.run(scan))
    await show(scan)
    await task
    return scan.report


async def main(mode, raw, *versions):
    cfg = appmod.settings()
    target, runner = appmod.resolve_target(raw, cfg)
    if mode == "compare":
        body = appmod.CompareRequest(target=raw, old=versions[0], new=versions[1])
        target, runner, pairs = appmod.resolve_versions(body, cfg)
        report = await run(appmod.Scan("cmp" + os.urandom(4).hex(), target, runner, mode="compare", versions=pairs))
        print(json.dumps({k: v for k, v in report["diff"].items()}, indent=1, default=str)[:3000])
        return
    scan = appmod.Scan("scan" + os.urandom(4).hex(), target, runner)
    scan.interactive = False  # no one is clicking, so SafeRun clicks through the app itself
    report = await run(scan)
    print(json.dumps({k: report.get(k) for k in ("status", "findings", "explanation", "ai", "network", "cleanup", "notes", "plan", "logs")},
                     indent=1, default=str)[:4000])
    if mode == "fix" and report.get("status") in ("malicious", "suspicious"):
        fix = appmod.Scan("fix" + os.urandom(4).hex(), target, runner, mode="fix", before=report, parent=scan.id)
        out = await run(fix)
        print(json.dumps(out.get("fix"), indent=1, default=str)[:4000])


asyncio.run(main(*sys.argv[1:]))
