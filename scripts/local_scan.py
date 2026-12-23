"""Run the SafeRun pipeline locally against one of SafeRun's own demo projects (no isolation!)."""
import asyncio
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from saferun.analyst import Analyst, LLMConfig  # noqa: E402
from saferun.intake import Target  # noqa: E402
from saferun.sandbox.local import LocalBox  # noqa: E402
from saferun.scan import run_scan  # noqa: E402


async def main(folder: str) -> None:
    box = LocalBox(tempfile.mkdtemp(prefix="saferun-local-"))
    target = Target("local", Path(folder).name, None, str(Path(folder).resolve()))

    async def emit(message):
        if message["type"] == "event":
            print("  ", message["event"]["id"], message["event"]["says"])
        elif message["type"] == "stage":
            print(f"[{message['stage']}] {message['state']} {message['note']}")
        elif message["type"] == "preview":
            print("PREVIEW", message["url"])
            if len(sys.argv) > 2:
                import urllib.request
                await asyncio.sleep(1)
                urllib.request.urlopen(message["url"] + sys.argv[2], timeout=5).read()

    try:
        report = await run_scan(box, target, Analyst(LLMConfig.from_env()), emit, network_ready=False,
                                allow_transparent=False)
    finally:
        await box.close()
    print(json.dumps({k: report[k] for k in ("status", "findings", "promise_table", "explanation", "notes")}, indent=1))


asyncio.run(main(sys.argv[1]))
