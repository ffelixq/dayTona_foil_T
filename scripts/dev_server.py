"""Development server: local demo mode, with the stub patch writer when no LLM key is set.

Usage: python scripts/dev_server.py [port]    (never expose this; demo code runs unisolated)
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("SAFERUN_LOCAL_DEMOS", "true")

import uvicorn  # noqa: E402

from saferun import app as appmod  # noqa: E402
from saferun import analyst as analystmod  # noqa: E402

if not os.environ.get("LLM_API_KEY"):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    os.environ["LLM_API_KEY"] = "offline-stub"  # makes the fix button available; calls fail and fall back
    # Nowhere: some networks add a real key to anything sent to the AI service, which would spend
    # its free allowance on local testing.
    os.environ.setdefault("LLM_BASE_URL", "http://127.0.0.1:9/v1")
    from local_fix import StubAnalyst  # noqa: E402
    appmod.Analyst = StubAnalyst

uvicorn.run(appmod.app, host="127.0.0.1", port=int(sys.argv[1]) if len(sys.argv) > 1 else 8765,
            timeout_graceful_shutdown=10)
