"""Run one check end to end on real Daytona and the configured LLM, from the command line.

Usage: python scripts/live_run.py demo:sunny-weather
       python scripts/live_run.py https://github.com/owner/repo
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


class Printed(appmod.Scan):
    async def emit(self, message):
        await super().emit(message)
        if message["type"] == "stage":
            print(f"[{message['stage']}] {message['state']} {message.get('note', '')}", flush=True)
        elif message["type"] == "event":
            print("  ", message["event"]["id"], message["event"]["says"], flush=True)
        elif message["type"] in ("error", "cleanup"):
            print(message["type"].upper(), json.dumps(message), flush=True)


async def main(raw):
    target, runner = appmod.resolve_target(raw, appmod.settings())
    scan = Printed("live" + os.urandom(4).hex(), target, runner)
    await appmod.run(scan)
    report = scan.report or {}
    print(json.dumps({k: report.get(k) for k in ("status", "findings", "explanation", "ai", "network", "cleanup", "notes", "seconds")},
                     indent=1, default=str))


asyncio.run(main(sys.argv[1]))
