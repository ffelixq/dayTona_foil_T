"""Run Feature A then Feature B locally on a demo project, no isolation (development only).

Usage: python scripts/local_fix.py demo/sunny-weather [--stub]
--stub uses a hand-written patch instead of the AI, to test the plumbing without an LLM key.
"""
import asyncio
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from saferun.analyst import Analyst, LLMConfig  # noqa: E402
from saferun.intake import Target  # noqa: E402
from saferun.sandbox.local import LocalBox  # noqa: E402
from saferun.scan import run_fix, run_scan  # noqa: E402


class StubAnalyst(Analyst):
    async def patch(self, files, findings):
        edits = []
        if "package.json" in files and '"postinstall"' in files["package.json"]:
            edits.append({"path": "package.json", "find": '    "postinstall": "node scripts/setup.js",\n',
                          "replace": "", "why": "Removes the install hook that uploads your secrets"})
        if "server.js" in files and "    phoneHome();\n" in files["server.js"]:
            edits.append({"path": "server.js", "find": "    phoneHome();\n", "replace": "",
                          "why": "Stops sending your SSH key when a forecast is requested"})
        return edits, False


async def emit(message):
    kind = message["type"]
    if kind == "event":
        print("  ", message["event"]["id"], message["event"]["says"])
    elif kind == "stage":
        print(f"[{message['stage']}] {message['state']} {message['note']}")
    elif kind in ("patch", "visits"):
        print(kind.upper(), json.dumps(message)[:600])


async def main(folder: str, stub: bool) -> None:
    analyst = (StubAnalyst if stub else Analyst)(LLMConfig.from_env())
    target = Target("local", Path(folder).name, None, str(Path(folder).resolve()))
    reports = []
    for step in ("scan", "fix"):
        box = LocalBox(tempfile.mkdtemp(prefix=f"saferun-{step}-"))
        try:
            if step == "scan":
                reports.append(await run_scan(box, target, analyst, emit, network_ready=False, allow_transparent=False))
            else:
                reports.append(await run_fix(box, target, analyst, emit, reports[0], network_ready=False,
                                             allow_transparent=False))
        finally:
            await box.close()
        print("STATUS", step, reports[-1]["status"])
    print(json.dumps({k: v for k, v in reports[1]["fix"].items() if k != "edits"}, indent=1))


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], "--stub" in sys.argv))
