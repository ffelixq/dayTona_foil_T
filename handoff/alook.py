"""Prepare and submit redacted Phase 1 review cards to Alook."""

import asyncio
import json
import os
import re

import httpx


_TRIGGER_URL = re.compile(
    r"https://alook\.ai/api/webhooks/bot/(?:bwh_[a-f0-9]{64}|trk_[A-Za-z0-9_-]{12,96})"
)
_CHECK_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_SECRET_PREFIX = re.compile(r"(?:bwh_|trk_|whsec_|sk[-_]|gh[pousr]_|github_pat_|xox[baprs]-)", re.I)
_EVIDENCE_ID = re.compile(r"E[1-9][0-9]{0,5}")
_VERDICTS = {"clear", "info", "review", "avoid", "incomplete"}
_CARD_FIELDS = {"check_id", "verdict", "evidence_ids", "coverage_gaps", "question"}
_DEFAULT_QUESTION = "What should I do next based on this report?"
_WITHHELD_GAP = "[Coverage detail withheld]"
_UNSAFE_QUESTION = "Rephrase the question using report terms and evidence IDs only."
_INVALID_IDS = "Invalid evidence IDs for this report."
_TIMEOUT_SECONDS = 5.0
_RESPONSE_LIMIT = 4096
_MAX_GAPS = 16

# Phase 1 covers two fixed calculators. A small vocabulary allows ordinary questions
# while declining unknown text that could be a name, credential, path, code, or log.
_REVIEW_WORDS = frozenset("""
    a able about access accessed accesses accessing account accounts action actions actually
    add address affected after again all allow allowed also always am an and any apparent
    api app application are as ask at attempt attempted attempts audit available avoid away
    based basic because been before behavior behaviour being better between block blocked
    blocking both bound browser but by byte bytes calculator calculation calculations can
    can't cannot card case cause change changed changes check checked checking checks chose
    cleanup clear clue clues code compare complete completed completion concern concerns
    confirm confirmed connect connected connection connections consider consent contain contents
    context controlled correct could couldn't coverage covered creator data daytona decoy
    decision deleted deletion denied deny describe details determine device did didn't
    difference different direct distinguish dns do document documents does doesn't done down
    draw during each else end ended enough environment error event events evidence exact
    egress example expected explain explanation external extra fact facts fail failed failure false
    file files finding findings fix fixed fixture focus for from further gap gaps get gives go good
    happened happens has have help here high how http https i id ids if impact implemented
    imply important in incomplete information input inside instead intended intercept
    intercepted interception interpret involved is isn't it its just key known lacks last
    leave leaves left likely limit limited limitation limitations live local logs look made
    make matters matter may me mean meaning means measure might missing monitor monitored
    mitigate mitigation monitoring more most my need needed needs network next no nosana not note observed
    occurred of offline often okay on one only open opened operation operations or other
    outcome outcomes outbound outside over owner part parts path pending permission
    permissions personal plain please point policy positive possible potentially prevent privacy
    private prove proves proving purpose qwen read reads reading reason recommend
    recommendation record recorded references related reliable remain remains remediation
    remove report request requested required result results review risk room routine run
    running safe safer saferun sample samples sandbox saw see seen send sending sent
    separate separately server service services set settings share short should show shows simpler
    sign sinkhole simulated simulation single socket socket.connect some source spoofing
    specifically state status step steps still stop suggest support supported synthetic
    take taken tcp tell term terminology terms test tested testing tests than that the
    their them then there there's these they thing things this those time timeout timed
    timestamp tls to tool trace track traffic transfer transferred trigger tried trust try
    two unconfirmed understand unexpected unknown unrelated unsafe until unsupported
    update updated upload uploaded uploads use used user using value verdict verification
    verified verify version visibility want was wasn't way we were what what's when where
    whether which while who why will with without work worked worth would yes yet you your
""".split())
_QUESTION_START = re.compile(
    r"(?:what|which|why|where|when|who|how|can|could|does|did|do|is|are|was|were|"
    r"should|would|will|please|explain|help|describe|compare|show|tell)\b", re.I
)
_PROSE = re.compile(r"[A-Za-z0-9 ,?.'’-]+")
_WORD = re.compile(r"socket\.connect|[A-Za-z0-9]+(?:'[A-Za-z]+)?", re.I)
_LOG_PREFIX = re.compile(r"^(?:DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|TRACEBACK)\b")


def _safe_prose(value: str, *, limit: int) -> bool:
    if not value or len(value) > limit or not _PROSE.fullmatch(value) or _LOG_PREFIX.match(value.lstrip()):
        return False
    if re.search(r"\.(?=\S)", re.sub(r"\bsocket\.connect\b", "socket", value, flags=re.I)):
        return False
    words = _WORD.findall(value.replace("’", "'"))
    return bool(words) and all(
        word.lower() in _REVIEW_WORDS or _EVIDENCE_ID.fullmatch(word)
        for word in words
    )


def _question(value: str) -> str:
    if not isinstance(value, str) or len(value) > 500:
        raise ValueError("Question must be at most 500 characters.")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ValueError(_UNSAFE_QUESTION)
    value = value.strip()
    if not value:
        return _DEFAULT_QUESTION
    if not _QUESTION_START.match(value) or not _safe_prose(value, limit=500):
        raise ValueError(_UNSAFE_QUESTION)
    return value


def _is_evidence_id(value: object) -> bool:
    return isinstance(value, str) and _EVIDENCE_ID.fullmatch(value) is not None


def _valid_check_fields(check_id: object, verdict: object) -> bool:
    return (
        isinstance(check_id, str)
        and _CHECK_ID.fullmatch(check_id) is not None
        and not _SECRET_PREFIX.search(check_id)
        and isinstance(verdict, str)
        and verdict in _VERDICTS
    )


def _coverage_gaps(limitations: list) -> list[str]:
    if not isinstance(limitations, list) or len(limitations) > _MAX_GAPS:
        raise ValueError("Invalid report coverage limits.")
    return [
        item if isinstance(item, str) and _safe_prose(item, limit=240) else _WITHHELD_GAP
        for item in limitations
    ]


def _configuration(live: bool) -> tuple[str | None, str, str]:
    if not live:
        return None, "", "Live Alook sharing is disabled."
    url = os.environ.get("ALOOK_WEBHOOK_URL", "").strip()
    if not _TRIGGER_URL.fullmatch(url):
        return None, "", "Configure a hosted Alook Custom App trigger."
    key = os.environ.get("ALOOK_VERIFICATION_KEY", "")
    if key and not re.fullmatch(r"[!-~]{1,512}", key):
        return None, "", "Check the Alook Custom App verification key configuration."
    return url, key, ""


def preview(report: dict, question: str, evidence_ids: list[str], *, live: bool) -> dict:
    """Build a local preview from the API's stored report."""
    check_id, verdict = report.get("id"), report.get("status")
    if not _valid_check_fields(check_id, verdict):
        raise ValueError("Invalid report identifier or verdict.")

    question = _question(question)
    mentioned = {word for word in _WORD.findall(question) if _is_evidence_id(word)}
    events = list(dict.fromkeys(
        event["id"] for event in report["events"] if _is_evidence_id(event.get("id"))
    ))
    if not isinstance(evidence_ids, list) or any(
        not _is_evidence_id(eid) or eid not in events for eid in evidence_ids
    ):
        raise ValueError(_INVALID_IDS)
    selected = list(dict.fromkeys(evidence_ids)) if evidence_ids else events
    if not mentioned.issubset(selected):
        raise ValueError(_INVALID_IDS)

    card = {
        "check_id": check_id,
        "verdict": verdict,
        "evidence_ids": selected,
        "coverage_gaps": _coverage_gaps(report["limitations"]),
        "question": question,
    }
    url, _, _ = _configuration(live)
    return {"card": card, "available": url is not None}


def _valid_card(card: dict) -> bool:
    if not isinstance(card, dict) or card.keys() != _CARD_FIELDS:
        return False
    if not _valid_check_fields(card["check_id"], card["verdict"]):
        return False
    ids, gaps = card["evidence_ids"], card["coverage_gaps"]
    if not isinstance(ids, list) or not all(_is_evidence_id(eid) for eid in ids):
        return False
    if not isinstance(gaps, list) or len(gaps) > _MAX_GAPS or not all(
        isinstance(gap, str) and (gap == _WITHHELD_GAP or _safe_prose(gap, limit=240))
        for gap in gaps
    ):
        return False
    try:
        question = _question(card["question"])
    except ValueError:
        return False
    mentioned = {word for word in _WORD.findall(question) if _is_evidence_id(word)}
    return question == card["question"] and mentioned.issubset(ids)


async def _acknowledgement(response: httpx.Response) -> dict:
    if response.headers.get("content-encoding", "identity").lower() != "identity":
        return {}
    body = bytearray()
    chunks = response.aiter_bytes() if response.is_stream_consumed else response.aiter_raw()
    async for chunk in chunks:
        if len(body) + len(chunk) > _RESPONSE_LIMIT:
            return {}
        body.extend(chunk)
    try:
        value = json.loads(body)
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


async def send(card: dict, *, live: bool) -> dict:
    """Send the API's recomputed card after the API validates explicit confirmation."""
    url, key, configuration_error = _configuration(live)
    if url is None:
        return {"status": "unavailable", "message": configuration_error}
    if not _valid_card(card):
        return {"status": "failed", "message": "Invalid redacted review card."}

    headers = {"Accept": "application/json", "Accept-Encoding": "identity"}
    if key:
        headers["X-Webhook-Secret"] = key
    request = httpx.Request(
        "POST", url, json=card, headers=headers,
        extensions={"timeout": httpx.Timeout(_TIMEOUT_SECONDS).as_dict()},
    )
    uncertain = {"status": "uncertain", "message": "Check the Alook room before trying again."}
    try:
        async with asyncio.timeout(_TIMEOUT_SECONDS):
            # The transport neither follows redirects nor logs the full URL at INFO.
            async with httpx.AsyncHTTPTransport(trust_env=False, retries=0) as transport:
                response = await transport.handle_async_request(request)
                try:
                    if response.status_code in {408, 500, 502, 504}:
                        return uncertain
                    if response.status_code in {401, 403}:
                        return {
                            "status": "failed",
                            "message": "Alook rejected authentication. Check the Custom App trigger configuration.",
                        }
                    if not response.is_success:
                        return {"status": "failed", "message": "Alook rejected the webhook request."}
                    ack = await _acknowledgement(response)
                finally:
                    await response.aclose()
    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout):
        return {"status": "failed", "message": "Could not connect to the Alook trigger."}
    except (TimeoutError, httpx.RequestError):
        return uncertain

    if ack.get("ok") is False or ack.get("ignored"):
        return {"status": "failed", "message": "Alook did not queue the review card."}
    if ack.get("ok") is True and any(
        ack.get(field) is True for field in ("queued", "delivered", "duplicate")
    ):
        return {"status": "accepted", "message": "Webhook accepted"}
    return uncertain
