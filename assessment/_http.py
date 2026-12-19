"""Shared OpenAI-compatible chat client used by the Nosana and Qwen modules.

Both providers expose ``POST {base_url}/chat/completions`` with a Bearer key and
return ``choices[0].message.content``. Errors follow the OpenAI shape
``{"error": {"code": ..., "message": ...}}``. We never surface raw provider
bodies or exception text; only a short, validated error code.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

MAX_BODY_BYTES = 200_000
MAX_TEXT_CHARS = 4_000
_SAFE_CODE = re.compile(r"^[a-z0-9_.-]{1,64}$")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


@dataclass
class ChatResult:
    status: str  # live, unavailable, disabled or failed
    http_status: int | None = None
    model: str | None = None
    content: str | None = None
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "http_status": self.http_status,
            "model": self.model,
            "response_text": self.content,
            "error": self.error,
        }


@dataclass
class ProviderConfig:
    api_key: str
    base_url: str
    model: str


def load_config(prefix: str) -> ProviderConfig | None:
    """Read ``{prefix}_API_KEY``, ``_BASE_URL`` and ``_MODEL``. Missing means unavailable."""
    key = os.environ.get(prefix + "_API_KEY", "").strip().strip("'\"")
    base = os.environ.get(prefix + "_BASE_URL", "").strip().strip("'\"")
    model = os.environ.get(prefix + "_MODEL", "").strip().strip("'\"")
    if not (key and base and model):
        return None
    try:
        parts = urlsplit(base)
    except ValueError:
        return None
    if parts.scheme != "https" or not parts.netloc or parts.query or parts.fragment:
        return None
    if not re.fullmatch(r"[\w./:+-]{1,128}", model):
        return None
    return ProviderConfig(api_key=key, base_url=base.rstrip("/"), model=model)


def clean_text(value: Any, limit: int = MAX_TEXT_CHARS) -> str | None:
    if not isinstance(value, str):
        return None
    return _CONTROL.sub("", value)[:limit]


def _error_code(response: httpx.Response) -> str | None:
    try:
        body = response.json()
    except ValueError:
        return None
    error = body.get("error") if isinstance(body, dict) else None
    code = None
    if isinstance(error, dict):
        code = error.get("code") or error.get("type")
    elif isinstance(body, dict):
        code = body.get("code")
    if isinstance(code, str) and _SAFE_CODE.fullmatch(code.lower()):
        return code.lower()
    return None


async def post_chat(
    config: ProviderConfig,
    body: dict[str, Any],
    *,
    timeout: float,
    client: httpx.AsyncClient | None = None,
) -> ChatResult:
    url = config.base_url + "/chat/completions"
    headers = {"Authorization": "Bearer " + config.api_key, "Content-Type": "application/json"}
    payload = dict(body, model=config.model)
    owns_client = client is None
    if client is None:
        client = httpx.AsyncClient(follow_redirects=False, timeout=timeout)
    try:
        response = await client.post(url, json=payload, headers=headers, timeout=timeout)
    except httpx.TimeoutException:
        return ChatResult("failed", model=config.model, error="timeout")
    except httpx.HTTPError:
        return ChatResult("failed", model=config.model, error="network_error")
    finally:
        if owns_client:
            await client.aclose()

    result = ChatResult("failed", http_status=response.status_code, model=config.model)
    if response.is_redirect or 300 <= response.status_code < 400:
        result.error = "unexpected_redirect"
        return result
    if response.status_code != 200:
        code = _error_code(response)
        result.error = "http_" + str(response.status_code) + (":" + code if code else "")
        return result
    if len(response.content) > MAX_BODY_BYTES:
        result.error = "response_too_large"
        return result
    try:
        data = response.json()
        message = data["choices"][0]["message"]
        content = message.get("content")
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        result.error = "malformed_response"
        return result
    if not isinstance(content, str) or not content.strip():
        result.error = "empty_response"
        return result
    result.status = "live"
    result.content = clean_text(content)
    return result


def extract_json_object(text: str | None) -> dict[str, Any] | None:
    """Return the first JSON object inside ``text`` (tolerates code fences and preambles)."""
    if not text:
        return None
    decoder = json.JSONDecoder()
    start = text.find("{")
    while start != -1:
        try:
            value, _ = decoder.raw_decode(text, start)
        except ValueError:
            start = text.find("{", start + 1)
            continue
        if isinstance(value, dict):
            return value
        start = text.find("{", start + 1)
    return None
