import asyncio
import json
import logging
from pathlib import Path

import httpx
import pytest

from handoff import alook


TRIGGER = "https://alook.ai/api/webhooks/bot/bwh_" + "a" * 64
VERIFICATION_KEY = "synthetic-verification-key"
ACCEPTED = {"status": "accepted", "message": "Webhook accepted"}


@pytest.fixture
def report():
    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "report.json"
    return json.loads(fixture.read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def mock_http(monkeypatch):
    state = {"requests": [], "respond": None}

    async def intercept(request):
        state["requests"].append(request)
        if state["respond"] is None:
            pytest.fail("Unexpected Alook HTTP request")
        return state["respond"](request)

    def transport(*, trust_env, retries):
        assert trust_env is False
        assert retries == 0
        return httpx.MockTransport(intercept)

    monkeypatch.delenv("ALOOK_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("ALOOK_VERIFICATION_KEY", raising=False)
    monkeypatch.setattr(alook.httpx, "AsyncHTTPTransport", transport)
    return state


@pytest.fixture
def configured(monkeypatch):
    monkeypatch.setenv("ALOOK_WEBHOOK_URL", TRIGGER)


@pytest.fixture
def card(report):
    return alook.preview(report, "What does E2 mean?", ["E2"], live=False)["card"]


def test_preview_uses_exact_contract_without_network(report, configured, mock_http):
    question = "What is an outbound socket connection and why does it matter?"
    result = alook.preview(report, question, [], live=True)
    assert result == {
        "available": True,
        "card": {
            "check_id": "test-only-B",
            "verdict": "review",
            "evidence_ids": ["E1", "E2", "E3", "E4"],
            "coverage_gaps": ["TEST FIXTURE ONLY. No live run.", "Only one calculation covered."],
            "question": question,
        },
    }
    assert mock_http["requests"] == []
    assert TRIGGER not in json.dumps(result)


def test_developer_question_keeps_report_evidence_ids(report):
    question = "Which event proves the read, and what remediation should we consider for E4?"
    result = alook.preview(report, question, ["E2", "E4"], live=False)
    assert result["card"]["evidence_ids"] == ["E2", "E4"]
    assert result["card"]["question"] == question


def test_explicit_selection_deduplicates_and_preserves_order(report):
    result = alook.preview(report, "What does E1 show?", ["E4", "E1", "E4"], live=False)
    assert result["card"]["evidence_ids"] == ["E4", "E1"]


def test_default_without_findings_uses_available_events(report):
    report["findings"] = []
    result = alook.preview(report, "", [], live=False)
    assert result["card"]["evidence_ids"] == ["E1", "E2", "E3", "E4"]
    assert result["card"]["question"] == "What should I do next based on this report?"
    report["events"] = []
    assert alook.preview(report, "", [], live=False)["card"]["evidence_ids"] == []


@pytest.mark.parametrize(("question", "evidence_ids"), [
    ("Why does this matter?", ["E404"]),
    ("Why does this matter?", ["https://example.invalid/"]),
    ("Why does this matter?", [1]),
    ("What does E404 mean?", []),
    ("What does E4 mean?", ["E2"]),
])
def test_preview_rejects_ids_outside_report_or_selection(report, question, evidence_ids):
    with pytest.raises(ValueError, match="Invalid evidence IDs"):
        alook.preview(report, question, evidence_ids, live=False)


@pytest.mark.parametrize("question", [
    "Why did it read C:\\Users\\Fictional\\example.txt?",
    "Why did it read ~/Documents/example.txt?",
    "What does example.invalid mean?",
    "What does example@example.invalid mean?",
    "Can you ask FictionalPerson why it read a file?",
    "Why is the key synthetic_secret here?",
    "Why is the key " + ("a" * 70) + " here?",
    "Why did it fail?\nERROR raw log text",
    "What does print('data') do?",
    "Why\u200b does this matter?",
    "What does " + "read " * 100 + "mean?",
])
def test_preview_rejects_unsafe_questions_without_echoing_them(report, question):
    with pytest.raises(ValueError) as error:
        alook.preview(report, question, [], live=False)
    assert question not in str(error.value)


def test_redacts_unsafe_limits_and_excludes_all_other_report_data(report):
    report["purpose"] = "private-submission"
    report["summary"] = "raw synthetic log"
    report["sandbox_id"] = "internal-sandbox-id"
    report["limitations"] += [
        "No access to C:\\Users\\Fictional\\private.txt",
        "Traceback from open('private')",
        "Check https://example.invalid/private?key=synthetic",
        "ERROR read failed",
        "Monitoring failed.",
    ]
    result = alook.preview(report, "", [], live=False)
    assert result["card"]["coverage_gaps"][2:] == [
        "[Coverage detail withheld]",
        "[Coverage detail withheld]",
        "[Coverage detail withheld]",
        "[Coverage detail withheld]",
        "Monitoring failed.",
    ]
    serialized = json.dumps(result)
    for private in ["private", "raw synthetic log", "internal-sandbox-id", "fake_passwords.txt"]:
        assert private not in serialized


@pytest.mark.parametrize("url", [
    "",
    TRIGGER.replace("https:", "http:"),
    TRIGGER.replace("alook.ai", "alook.ai.example.invalid"),
    TRIGGER.replace("alook.ai", "alook.ai@example.invalid"),
    TRIGGER.replace("alook.ai", "local.alook.ai"),
    TRIGGER + "?secret=synthetic",
    TRIGGER + "#fragment",
    "https://alook.ai/sign-in",
    "https://alook.ai/api/webhooks/bot/../alternate",
])
def test_unavailable_if_trigger_url_is_missing_or_invalid(report, card, url, monkeypatch, mock_http):
    monkeypatch.setenv("ALOOK_WEBHOOK_URL", url)
    assert alook.preview(report, "", [], live=True)["available"] is False
    assert asyncio.run(alook.send(card, live=True))["status"] == "unavailable"
    assert mock_http["requests"] == []


def test_live_false_falls_back_even_if_configured(report, card, configured, mock_http):
    assert alook.preview(report, "", [], live=False)["available"] is False
    assert asyncio.run(alook.send(card, live=False))["status"] == "unavailable"
    assert mock_http["requests"] == []


def test_invalid_key_fails_closed(report, card, configured, monkeypatch, mock_http):
    monkeypatch.setenv("ALOOK_VERIFICATION_KEY", "synthetic\ninvalid")
    assert alook.preview(report, "", [], live=True)["available"] is False
    result = asyncio.run(alook.send(card, live=True))
    assert result["status"] == "unavailable"
    assert "verification key" in result["message"]
    assert mock_http["requests"] == []


@pytest.mark.parametrize("key", [None, VERIFICATION_KEY])
def test_sends_only_exact_card_using_documented_auth(
    card, configured, key, monkeypatch, mock_http, caplog,
):
    if key:
        monkeypatch.setenv("ALOOK_VERIFICATION_KEY", key)
    mock_http["respond"] = lambda _: httpx.Response(
        202, json={"ok": True, "queued": True, "deliveryId": "synthetic-delivery"},
    )
    with caplog.at_level(logging.INFO):
        assert asyncio.run(alook.send(card, live=True)) == ACCEPTED
    request, = mock_http["requests"]
    assert request.method == "POST"
    assert str(request.url) == TRIGGER
    assert request.headers["content-type"] == "application/json"
    assert request.headers.get("x-webhook-secret") == key
    assert "authorization" not in request.headers
    assert json.loads(request.content) == card
    assert request.extensions["timeout"]["read"] == 5
    assert TRIGGER not in caplog.text
    assert VERIFICATION_KEY not in caplog.text


@pytest.mark.parametrize("update", [
    {"raw_log": "synthetic raw log"},
    {"question": "What does E4 mean?"},
    {"question": "Why does the key ghp_synthetic exist?"},
    {"coverage_gaps": ["See /private/log.txt"]},
    {"check_id": "bwh_synthetic-private"},
])
def test_send_rejects_unsafe_card_even_with_valid_config(card, configured, mock_http, update):
    assert asyncio.run(alook.send({**card, **update}, live=True))["status"] == "failed"
    assert mock_http["requests"] == []


@pytest.mark.parametrize(("code", "body", "status"), [
    (200, {"ok": True, "delivered": True}, "accepted"),
    (200, {"ok": True, "duplicate": True}, "accepted"),
    (200, {"ok": True, "ignored": "disabled"}, "failed"),
    (202, {"ok": False, "error": "synthetic provider detail"}, "failed"),
    (202, {"ok": True}, "uncertain"),
    (202, {"ok": True, "queued": True, "extra": "x" * 5000}, "uncertain"),
    (204, None, "uncertain"),
    (302, None, "failed"),
    (401, {"error": "synthetic provider detail"}, "failed"),
    (429, None, "failed"),
    (503, None, "failed"),
    (504, None, "uncertain"),
])
def test_reports_honest_webhook_status(card, configured, mock_http, code, body, status):
    mock_http["respond"] = lambda _: httpx.Response(
        code, json=body, headers={"Location": "https://example.invalid/"},
    )
    result = asyncio.run(alook.send(card, live=True))
    assert result["status"] == status
    assert "synthetic provider detail" not in result["message"]
    assert TRIGGER not in result["message"]
    assert len(mock_http["requests"]) == 1


@pytest.mark.parametrize(("error", "status"), [
    (httpx.ConnectError, "failed"),
    (httpx.ReadTimeout, "uncertain"),
    (httpx.WriteTimeout, "uncertain"),
    (httpx.RemoteProtocolError, "uncertain"),
])
def test_does_not_retry_or_expose_request_errors(card, configured, mock_http, error, status):
    def respond(request):
        raise error(TRIGGER, request=request)

    mock_http["respond"] = respond
    result = asyncio.run(alook.send(card, live=True))
    assert result["status"] == status
    assert TRIGGER not in result["message"]
    assert len(mock_http["requests"]) == 1
    if status == "uncertain":
        assert "Check the Alook room" in result["message"]
