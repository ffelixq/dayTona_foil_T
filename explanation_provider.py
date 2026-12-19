"""SafeRun explanation transport. No provider decides the verdict."""
import asyncio
import os

import httpx

QWEN = "https://ap-southeast-1.maas.qwencloudapi.com/compatible-mode/v1"
NOSANA = "https://inference.nosana.com/v1"


async def explain(messages, validate, *, live, transport=None):
    """Pass only redacted messages, after the audit. validate(text) returns
    approved explanation fields or None. None result means keep local wording.
    """
    attempts = {}
    if live:
        for name, base, default_model in (
            ("QWEN", QWEN, "qwen-flash"), ("NOSANA", NOSANA, "")
        ):
            key = os.getenv(name + "_API_KEY", "").strip()
            model = os.getenv(name + "_MODEL", default_model).strip()
            provider = name.lower()
            if not key or not model:
                attempts[provider] = "unavailable"
                continue
            if os.getenv(name + "_BASE_URL", base).rstrip("/") != base:
                attempts[provider] = "check_endpoint"
                continue
            try:
                async with asyncio.timeout(4), httpx.AsyncClient(
                    transport=transport, follow_redirects=False, trust_env=False
                ) as client:
                    body = {"model": model, "messages": messages, "max_tokens": 400}
                    if name == "QWEN":
                        body["enable_thinking"] = False
                    response = await client.post(
                        base + "/chat/completions", json=body,
                        headers={"Authorization": "Bearer " + key}
                    )
                    response.raise_for_status()
                    raw = response.json()["choices"][0]["message"]["content"]
                    approved = validate(raw) if isinstance(raw, str) and raw.strip() else None
                    if approved:
                        attempts[provider] = "live"
                        return approved, provider, attempts
                    attempts[provider] = "invalid_output"
            except httpx.HTTPStatusError as error:
                attempts[provider] = f"http_{error.response.status_code}"
            except (TimeoutError, httpx.TimeoutException):
                attempts[provider] = "timeout"
            except (httpx.HTTPError, ValueError, TypeError, KeyError, IndexError):
                attempts[provider] = "failed"
    return None, "template", attempts


async def check():
    from dotenv import load_dotenv
    load_dotenv()
    if os.getenv("SAFERUN_LIVE", "").lower() != "true":
        raise SystemExit("Live mode disabled. No requests made.")
    # Synthetic connectivity check only. No report, billing data or keys printed.
    _, provider, attempts = await explain(
        [{"role": "user", "content": "Reply with only OK."}],
        lambda text: text.strip().upper() == "OK", live=True
    )
    print("Connection check only:", attempts, "Selected:", provider)


if __name__ == "__main__":
    import sys
    if sys.argv[1:] != ["--check"]:
        raise SystemExit("Use --check for a live probe that may spend provider credits.")
    asyncio.run(check())
