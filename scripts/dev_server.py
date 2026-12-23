"""Development server: local demo mode.

Usage: python scripts/dev_server.py [port]    (never expose this; demo code runs unisolated)
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("SAFERUN_LOCAL_DEMOS", "true")

# Nowhere: some networks add a real key to anything sent to the AI service, which would spend its free
# allowance on local testing. Set LLM_BASE_URL yourself to use a real or fake AI.
os.environ.setdefault("LLM_BASE_URL", "http://127.0.0.1:9/v1")

import uvicorn  # noqa: E402

from saferun import app as appmod  # noqa: E402

uvicorn.run(appmod.app, host="127.0.0.1", port=int(sys.argv[1]) if len(sys.argv) > 1 else 8765,
            timeout_graceful_shutdown=10)
