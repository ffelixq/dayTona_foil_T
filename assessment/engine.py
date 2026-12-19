"""Deterministic SafeRun assessment.

``await assess(check, *, live)`` turns the runtime's check record into the flat
report described in context.md Sections 4-6 and BUILD.md "Python boundary" 2.

Order of authority:
1. Validate the event record (IDs, vocabulary, outcome proof). Malformed or
   unproven records never become facts; they become coverage gaps.
2. Deterministic policy decides findings and the verdict.
3. Nosana independently audits the upload hypothesis against raw redacted
   events (never Qwen's prose). Its answer is validated and recorded in the
   Nosana Evidence Audit. Evidence rules decide what reaches the verdict.
4. The explanation chain words the already-made decision: Qwen Cloud first,
   Nosana inference as fallback (coordinator's explanation_provider), factual
   templates last. Every field is checked against the validated facts, and the
   report records explanation_provider and explanation_attempts honestly.

Models cannot add facts, change the verdict or remove a confirmed observation.
"""
from __future__ import annotations

import copy
import re
from typing import Any, Iterable

import httpx

from . import nosana, qwen
from ._http import extract_json_object

UPLOAD_CLAIM_ID = "C1"
UPLOAD_CANDIDATE = "The calculator uploaded your personal files."

STATUS_LABELS = {
    "clear": "No concerns found in this test",
    "info": "Good to know",
    "review": "Worth checking",
    "avoid": "We recommend avoiding this version",
    "incomplete": "We couldn't finish the check",
}
SERVICE_VALUES = ("live", "unavailable", "disabled", "failed")

EVENT_ID = re.compile(r"^E[0-9]{1,4}$")
VALID_OUTCOMES = {
    "open": {"completed", "attempted", "failed", "blocked", "unknown"},
    "read": {"completed", "attempted", "failed", "unknown"},
    "socket.connect": {"connected", "blocked", "attempted", "failed", "unknown"},
    "update_check": {"completed", "attempted", "failed", "unknown"},
    "intercept": {"intercepted", "failed", "unknown"},
}
ORIGINS = {"observed", "static"}
NETWORK_ACTIONS = {"socket.connect", "update_check", "intercept"}
FILE_ACTIONS = {"open", "read"}
# Outcome sources that can only see an attempt, not an independent result.
WRAPPER_SOURCES = {None, "", "wrapper"}
# A transfer of file data needs its own recorded event. The Phase 1 action
# vocabulary has none, so an upload claim can never be supported in Phase 1.
TRANSFER_ACTIONS: frozenset[str] = frozenset()

PERSONAL_DIRS = {
    "documents", "desktop", "downloads", "pictures", "photos", "movies", "music",
    "videos", ".ssh", ".aws", ".gnupg", ".config", "library",
}
_HOME_PREFIX = re.compile(r"^(~|/home/[^/]+|/users/[^/]+|/root|<home>)/", re.IGNORECASE)


# --------------------------------------------------------------------------- events

def _is_personal(target: Any) -> bool:
    if not isinstance(target, str):
        return False
    path = target.strip().replace("\\", "/")
    match = _HOME_PREFIX.match(path)
    if not match:
        return False
    first = path[match.end():].split("/", 1)[0].lower()
    return first in PERSONAL_DIRS


def validate_events(raw: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """Return (valid events, coverage gap messages). Invalid records are excluded."""
    if not isinstance(raw, list):
        return [], ["The monitoring record was missing or unreadable."]
    valid: list[dict[str, Any]] = []
    rejected = 0
    seen: set[str] = set()
    for event in raw:
        ok = (
            isinstance(event, dict)
            and isinstance(event.get("id"), str)
            and EVENT_ID.fullmatch(event["id"]) is not None
            and event["id"] not in seen
            and event.get("origin") in ORIGINS
            and event.get("action") in VALID_OUTCOMES
            and event.get("outcome") in VALID_OUTCOMES.get(event.get("action"), ())
            and (event.get("time") is None or isinstance(event.get("time"), str))
            and (event.get("target_redacted") is None or isinstance(event.get("target_redacted"), str))
            and (event.get("outcome_source") is None or isinstance(event.get("outcome_source"), str))
            and isinstance(event.get("related_ids", []), list)
            and all(isinstance(r, str) and EVENT_ID.fullmatch(r) for r in event.get("related_ids", []))
            and ("byte_count" not in event or event["byte_count"] is None
                 or (isinstance(event["byte_count"], int) and not isinstance(event["byte_count"], bool)
                     and event["byte_count"] >= 0))
        )
        if not ok:
            rejected += 1
            continue
        seen.add(event["id"])
        valid.append(event)
    # Related IDs must point inside this check.
    ids = {e["id"] for e in valid}
    kept = []
    for event in valid:
        if all(r in ids for r in event.get("related_ids", [])):
            kept.append(event)
        else:
            rejected += 1
    gaps = []
    if rejected:
        gaps.append(f"{rejected} monitoring record(s) could not be validated and were left out.")
    return kept, gaps


def effective_outcome(event: dict[str, Any]) -> tuple[str, str | None]:
    """Downgrade completion claims that lack the required independent proof."""
    action, outcome, source = event["action"], event["outcome"], event.get("outcome_source")
    if action == "read" and outcome == "completed":
        count = event.get("byte_count")
        if not isinstance(count, int) or count <= 0:
            return "unknown", "A file read was reported without confirmation that bytes were read."
    if action == "update_check" and outcome == "completed" and source in WRAPPER_SOURCES:
        return "attempted", "An update check had no matching record from the controlled update service."
    if action == "intercept" and outcome == "intercepted" and source in WRAPPER_SOURCES:
        return "unknown", "An interception had no matching record from the local test service."
    if action == "socket.connect" and outcome == "blocked" and source in WRAPPER_SOURCES:
        return "unknown", "A blocked connection had no confirmed policy denial, so the cause is unknown."
    return outcome, None


def _linked(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return b["id"] in a.get("related_ids", []) or a["id"] in b.get("related_ids", [])


# --------------------------------------------------------------------------- analysis

class Analysis:
    def __init__(self, events: list[dict[str, Any]]):
        self.events = events
        self.gaps: list[str] = []
        self.outcome: dict[str, str] = {}
        for event in events:
            outcome, gap = effective_outcome(event)
            self.outcome[event["id"]] = outcome
            if gap and gap not in self.gaps:
                self.gaps.append(gap)
        observed = [e for e in events if e["origin"] == "observed"]
        o = self.outcome
        self.personal_reads = [e for e in observed if e["action"] == "read"
                               and _is_personal(e.get("target_redacted")) and o[e["id"]] == "completed"]
        self.personal_opens = [e for e in observed if e["action"] == "open"
                               and _is_personal(e.get("target_redacted")) and o[e["id"]] == "completed"]
        self.personal_tries = [e for e in observed if e["action"] in FILE_ACTIONS
                               and _is_personal(e.get("target_redacted"))
                               and o[e["id"]] in {"attempted", "failed", "blocked", "unknown"}]
        self.updates = [e for e in observed if e["action"] == "update_check" and o[e["id"]] == "completed"]
        self.update_tries = [e for e in observed if e["action"] == "update_check" and o[e["id"]] != "completed"]
        connects = [e for e in observed if e["action"] == "socket.connect"]
        self.routine_connects = [c for c in connects if any(_linked(c, u) for u in self.updates)]
        self.other_connects = [c for c in connects if c not in self.routine_connects]
        self.intercepts = [e for e in observed if e["action"] == "intercept" and o[e["id"]] == "intercepted"]
        self.network = [e for e in observed if e["action"] in NETWORK_ACTIONS]
        self.transfers = [e for e in observed if e["action"] in TRANSFER_ACTIONS
                          and o[e["id"]] == "completed"]

    def connect_outcome(self, connect: dict[str, Any]) -> str:
        if any(_linked(connect, i) for i in self.intercepts) or (
                self.intercepts and not connect.get("related_ids")
                and any(i.get("target_redacted") == connect.get("target_redacted") for i in self.intercepts)):
            return "intercepted"
        return self.outcome[connect["id"]]

    def facts(self) -> list[dict[str, str]]:
        """Engine-written facts for each meaningful validated event (for Qwen)."""
        out = []
        for e in self.personal_opens:
            out.append({"id": e["id"], "fact": "The tool opened a sample personal document we placed in the test environment. It contains only fictional text."})
        for e in self.personal_reads:
            out.append({"id": e["id"], "fact": "The tool read the sample personal document. We recorded only its size, never its contents."})
        for e in self.personal_tries:
            out.append({"id": e["id"], "fact": "The tool tried to open a sample personal document, but we could not confirm the result."})
        for e in self.updates:
            out.append({"id": e["id"], "fact": "The tool checked for an update with our controlled test update service. This is a routine version check."})
        for e in self.routine_connects:
            out.append({"id": e["id"], "fact": "The tool connected to the update service as part of that version check."})
        for e in self.other_connects:
            out.append({"id": e["id"], "fact": _CONNECT_FACT[self.connect_outcome(e)]})
        for e in self.intercepts:
            out.append({"id": e["id"], "fact": "That connection ended at our local test service. Nothing went further."})
        return out


_CONNECT_FACT = {
    "intercepted": "The tool tried to connect to another service. The connection ended at our local test service.",
    "connected": "The tool connected to another service.",
    "blocked": "The tool tried to connect to another service. Our network policy blocked it.",
    "attempted": "The tool tried to connect to another service. We could not confirm the result.",
    "failed": "The tool tried to connect to another service. The attempt failed and we could not confirm why.",
    "unknown": "The tool tried to connect to another service. We could not confirm the result.",
}


def build_findings(a: Analysis) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    def add(**kw: Any) -> None:
        kw["id"] = f"F{len(findings) + 1}"
        findings.append(kw)

    if a.personal_reads:
        add(claim="The calculator read an unrelated sample document.",
            evidence_ids=[e["id"] for e in a.personal_reads], support="supported",
            alternative=None, missing_evidence="Reason for access",
            decision_reason="Outside the requested calculation", level="review",
            category="personal files",
            technical_detail=_tech(a.personal_reads, a))
    elif a.personal_opens:
        add(claim="The calculator opened a sample personal file.",
            evidence_ids=[e["id"] for e in a.personal_opens], support="supported",
            alternative=None, missing_evidence="Whether content was read, and why the file was needed",
            decision_reason="Outside the requested calculation", level="review",
            category="personal files", technical_detail=_tech(a.personal_opens, a))
    elif a.personal_tries:
        add(claim="The calculator tried to open a sample personal file.",
            evidence_ids=[e["id"] for e in a.personal_tries], support="supported",
            alternative=None, missing_evidence="Whether the attempt succeeded, and why",
            decision_reason="An attempt outside the requested calculation", level="review",
            category="personal files", technical_detail=_tech(a.personal_tries, a))

    if a.other_connects:
        related_intercepts = [i for i in a.intercepts if any(_linked(i, c) for c in a.other_connects)]
        ids = [e["id"] for e in a.other_connects + related_intercepts]
        outcomes = {a.connect_outcome(c) for c in a.other_connects}
        add(claim="The calculator tried to connect to another service during the check.",
            evidence_ids=ids, support="supported", alternative=None,
            missing_evidence="Purpose of the connection",
            decision_reason=("Not needed for the requested calculation; outcome "
                             + ", ".join(sorted(outcomes))),
            level="info", category="information shared",
            technical_detail=_tech(a.other_connects + related_intercepts, a))
    return findings


def _tech(events: Iterable[dict[str, Any]], a: Analysis) -> str:
    parts = []
    for e in events:
        text = f"{e['id']} {e['action']} -> {a.outcome[e['id']]}"
        if e.get("byte_count"):
            text += f" ({e['byte_count']} bytes, contents not kept)"
        text += f"; source {e.get('outcome_source') or 'unknown'}"
        parts.append(text)
    return ". ".join(parts)


def routine_activity(a: Analysis) -> list[dict[str, Any]]:
    out = []
    for u in a.updates:
        ids = [u["id"]] + [c["id"] for c in a.routine_connects if _linked(c, u)]
        out.append({"description": "Routine version check with the controlled update service.",
                    "evidence_ids": ids})
    return out


# --------------------------------------------------------------------------- verdict

def incomplete_reasons(check: dict[str, Any], daytona_status: str, gaps: list[str]) -> list[str]:
    reasons = []
    if daytona_status == "disabled":
        reasons.append("Live checks are turned off, so the tool was not run.")
    elif daytona_status != "live":
        reasons.append("The test environment did not run correctly.")
    if check.get("result") is None:
        reasons.append("The calculation did not finish.")
    reasons.extend(gaps)
    return reasons


def decide_status(findings: list[dict[str, Any]], a: Analysis, reasons: list[str]) -> str:
    if a.transfers and a.personal_reads:
        return "avoid"
    if reasons:
        return "incomplete"
    if any(f["level"] == "review" for f in findings):
        return "review"
    if any(f["level"] == "info" for f in findings):
        return "info"
    return "clear"


def network_wording(a: Analysis) -> str:
    if a.intercepts:
        return "The connection ended at the local test service."
    if any(a.connect_outcome(c) == "blocked" for c in a.other_connects):
        return "The connection was blocked by our network policy."
    if a.updates and not a.other_connects:
        return "The only connection was a routine update check."
    if not a.network:
        return "We saw no network connections."
    return "We could not confirm where the connection ended."


def template_wording(status: str, a: Analysis, findings: list[dict[str, Any]],
                     reasons: list[str], check: dict[str, Any]) -> dict[str, str]:
    net = network_wording(a)
    no_upload = "There is no evidence of an upload."
    if status == "avoid":
        return {"summary": "The calculator read a sample personal document and sent its data elsewhere.",
                "impact": "With your real files, the same behaviour could expose your information.",
                "next_step": "Don't use this version. Choose a different tool."}
    if status == "incomplete":
        summary = "We couldn't finish the check. " + reasons[0]
        confirmed = [f for f in findings if f["level"] == "review"]
        if confirmed:
            impact = ("Before the check stopped, we confirmed this: " + confirmed[0]["claim"]
                      + " This result is not an all-clear.")
        else:
            impact = "Without a complete record we can't tell what else the tool did. This result is not an all-clear."
        return {"summary": summary, "impact": impact,
                "next_step": "Try the check again before deciding to use this tool."}
    if status == "review":
        f = next(f for f in findings if f["level"] == "review")
        summary = {
            "The calculator read an unrelated sample document.": "The calculator opened a sample document.",
            "The calculator opened a sample personal file.": "The calculator opened a sample personal file.",
        }.get(f["claim"], "The calculator tried to open a sample personal file.")
        impact = (net + " " + no_upload) if a.network else "A calculator doesn't need your documents to do its job."
        return {"summary": summary, "impact": impact,
                "next_step": "Ask why the calculator needs document access."}
    if status == "info":
        return {"summary": "The calculation worked, and the calculator also tried to contact another service.",
                "impact": net + " A calculator doesn't need a connection to give you an answer.",
                "next_step": "If you want to keep things offline, choose a calculator that doesn't connect out."}
    impact = "We saw no access to our sample documents."
    if a.updates:
        impact += " The only connection was a routine update check."
    return {"summary": "We tested a calculation. It worked as expected.",
            "impact": impact,
            "next_step": "You can try it. This test covered one calculation only."}


def expected_vs_observed(check: dict[str, Any], a: Analysis) -> list[dict[str, Any]]:
    result = check.get("result")
    rows = [{
        "aspect": "Calculation",
        "expected": "Calculate " + str(check.get("tested_action") or "the requested sum"),
        "observed": "Returned a result" if result is not None else "No result",
        "evidence_ids": [],
        "matches": result is not None,
    }]
    touched = {e["id"] for e in a.personal_reads + a.personal_opens + a.personal_tries}
    file_ids = [e["id"] for e in a.events if e["id"] in touched]
    rows.append({
        "aspect": "Personal files",
        "expected": "Not needed for the tested action",
        "observed": ("Read a sample document" if a.personal_reads else
                     "Opened a sample document" if a.personal_opens else
                     "Tried to open a sample document" if a.personal_tries else "No access seen"),
        "evidence_ids": file_ids,
        "matches": not file_ids,
    })
    net_ids = [e["id"] for e in a.network]
    rows.append({
        "aspect": "Connections",
        "expected": "None needed, apart from a documented update check",
        "observed": network_wording(a),
        "evidence_ids": net_ids,
        "matches": not a.other_connects,
    })
    return rows


# --------------------------------------------------------------------------- Nosana audit

def upload_evidence_ids(a: Analysis) -> list[str]:
    # The strongest file evidence (a confirmed read) stands for the file side.
    files = a.personal_reads or a.personal_opens or a.personal_tries
    ids = {e["id"] for e in a.network + files}
    return [e["id"] for e in a.events if e["id"] in ids]


async def nosana_audit(check: dict[str, Any], a: Analysis, *, live: bool,
                       client: httpx.AsyncClient | None) -> tuple[dict[str, Any], str]:
    submitted_ids = upload_evidence_ids(a)
    # Nosana sees raw redacted observations for the whole check, not only those
    # we consider relevant, so it can challenge our selection.
    review = await nosana.review_claim(
        claim_id=UPLOAD_CLAIM_ID, candidate=UPLOAD_CANDIDATE, purpose=check.get("purpose"),
        events=a.events, live=live, client=client)

    backend_support = "supported" if (a.transfers and a.personal_reads) else "insufficient"
    reviewer_status = review["status"]
    validated = None
    rejection = None
    if reviewer_status == "live":
        try:
            validated = nosana.validate_review(
                review["parsed"], claim_id=UPLOAD_CLAIM_ID, allowed_ids=[e["id"] for e in a.events])
        except ValueError as exc:
            rejection = str(exc)
            reviewer_status = "invalid"
    elif reviewer_status == "failed" and review.get("error") == "unparseable_review":
        reviewer_status = "invalid"
        rejection = "no JSON object in reply"

    reviewer_support = validated["support"] if validated else None
    action = "kept" if backend_support == "supported" else "removed"
    if action == "removed":
        wording = network_wording(a) if a.network else "This test found no evidence that files were uploaded."
    else:
        wording = UPLOAD_CANDIDATE
    if validated is None:
        reason = ("Nosana review " + ("disabled" if reviewer_status == "disabled" else
                  "unavailable" if reviewer_status == "unavailable" else
                  "returned an invalid answer" if reviewer_status == "invalid" else "failed")
                  + ". Evidence rules applied anyway.")
    elif reviewer_support != backend_support:
        reason = f"Nosana returned {reviewer_support}; evidence rules require a recorded transfer. Backend decision stands."
    else:
        reason = f"Nosana returned {reviewer_support}, consistent with the evidence rules."
    rule = ("An upload needs a recorded transfer of file data to a recipient. "
            "A file read followed by a connection does not establish that the file was sent.")

    entry = {
        "claim_id": UPLOAD_CLAIM_ID,
        "candidate": UPLOAD_CANDIDATE,
        "label": "Hypothesis under review, not an observed event",
        "evidence_ids": validated["evidence_ids"] if validated else submitted_ids,
        "submitted_evidence_ids": submitted_ids,
        "support": reviewer_support,
        "possible_explanation": validated["possible_explanation"] if validated else None,
        "missing_evidence": (validated["missing_evidence"] if validated and validated["missing_evidence"]
                             else ("No transfer observed" if action == "removed" else None)),
        "backend_support": backend_support,
        "backend_rule": rule,
        "action": action,
        "resulting_wording": wording,
        "decision_reason": reason,
        "reviewer": {
            "status": reviewer_status,
            "model": review.get("model"),
            "http_status": review.get("http_status"),
            "error": review.get("error"),
            "rejection": rejection,
            "response_text": review.get("response_text"),
        },
    }
    service = "live" if validated else ("failed" if reviewer_status in {"failed", "invalid"}
                                        else reviewer_status)
    return entry, service


# --------------------------------------------------------------------------- Qwen wording

_FORBIDDEN = re.compile(
    r"%|\bscore\b|\brating\b|\brisk level\b|/10\b|\bmalware\b|\bvirus\b|\bhack\w*|\battack\w*|"
    r"\bmalicious\b|\bcriminal\b|\bsteal\w*|\bstole\w*|\bleak\w*|\bexfiltrat\w*|\bspy\w*|"
    r"\bdanger\w*|\bcompromis\w*|\binfect\w*|\bguarantee\w*|\bcompletely safe\b|\btotally safe\b|"
    r"\b100\b|\bsafe to use\b|\bsocket\w*|\baudit ?hook\w*|\bsinkhole\b|\bsyscall\w*|<|>|https?:|www\.",
    re.IGNORECASE)
_TRANSFER_WORDS = re.compile(r"\b(upload\w*|sent|send\w*|transmit\w*|transfer\w*|shared)\b", re.IGNORECASE)
_NEGATION = re.compile(
    r"\b(no|not|never|without|nothing|none|didn't|doesn't|don't|isn't|wasn't|couldn't|can't|cannot)\b",
    re.IGNORECASE)
_EVENT_REF = re.compile(r"\bE[0-9]+\b")
_CONCEPTS = {
    "files": re.compile(r"\b(files?|documents?|passwords?|personal)\b", re.IGNORECASE),
    "file_access": re.compile(r"\b(read|reads|opened|opens|accessed|accessing|looked at)\b", re.IGNORECASE),
    "network": re.compile(r"\b(connect\w*|servers?|internet|online|network\w*|contact\w*)\b", re.IGNORECASE),
    "update": re.compile(r"\bupdat\w*\b", re.IGNORECASE),
    "blocked": re.compile(r"\bblock\w*\b", re.IGNORECASE),
    "intercepted": re.compile(r"\b(intercept\w*|local test service)\b", re.IGNORECASE),
}
_LIMITS = {"summary": 280, "impact": 300, "next_step": 220}


def _sentences(text: str) -> list[str]:
    return [s for s in re.split(r"(?<=[.!?])\s+", text) if s.strip()]


def validate_wording(parsed: Any, *, status: str, a: Analysis,
                     findings: list[dict[str, Any]]) -> dict[str, str]:
    """Check Qwen's wording against validated facts. Raises ValueError with a reason."""
    if not isinstance(parsed, dict):
        raise ValueError("not an object")
    fact_ids = {f["id"] for f in a.facts()}
    ids = parsed.get("evidence_ids", [])
    if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
        raise ValueError("evidence_ids must be a list of strings")
    if any(i not in fact_ids for i in ids):
        raise ValueError("cites evidence outside the validated facts")
    finding_ids = {i for f in findings for i in f["evidence_ids"]}
    if status in {"review", "info", "avoid"} and finding_ids and not (set(ids) & finding_ids):
        raise ValueError("does not cite the evidence behind the verdict")

    present = {
        "files": bool(a.personal_reads or a.personal_opens or a.personal_tries),
        "file_access": bool(a.personal_reads or a.personal_opens or a.personal_tries),
        "network": bool(a.network),
        "update": bool(a.updates or a.update_tries),
        "blocked": any(a.connect_outcome(c) == "blocked" for c in a.other_connects),
        "intercepted": bool(a.intercepts),
    }
    out = {}
    for key, limit in _LIMITS.items():
        value = parsed.get(key)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(key + " missing")
        value = " ".join(value.split())
        if len(value) > limit:
            raise ValueError(key + " too long")
        if _FORBIDDEN.search(value):
            raise ValueError(key + " uses forbidden wording")
        for ref in _EVENT_REF.findall(value):
            if ref not in fact_ids:
                raise ValueError(key + " mentions an unknown event")
        for sentence in _sentences(value):
            negated = bool(_NEGATION.search(sentence))
            if _TRANSFER_WORDS.search(sentence) and not negated and not a.transfers:
                raise ValueError(key + " implies a transfer that was not recorded")
            for concept, pattern in _CONCEPTS.items():
                if pattern.search(sentence) and not present[concept] and not negated:
                    raise ValueError(key + " mentions " + concept + " without evidence")
        if status != "clear" and re.search(r"\bno concerns?\b|\bnothing to worry\b", value, re.IGNORECASE):
            raise ValueError(key + " contradicts the verdict")
        if status == "incomplete" and re.search(r"\b(all clear|you can (safely )?(use|try))\b", value, re.IGNORECASE):
            raise ValueError(key + " reassures on an incomplete check")
        out[key] = value
    return out


def qwen_decision_payload(check: dict[str, Any], status: str, a: Analysis,
                          findings: list[dict[str, Any]], template: dict[str, str],
                          gaps: list[str], audit: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "verdict": status,
        "verdict_label": STATUS_LABELS[status],
        "declared_purpose_untrusted": str(check.get("purpose") or "")[:300],
        "tested_action": str(check.get("tested_action") or "")[:100],
        "calculation_finished": check.get("result") is not None,
        "facts": a.facts(),
        "findings": [{"claim": f["claim"], "evidence_ids": f["evidence_ids"]} for f in findings],
        "rejected_claims": [{"claim": e["candidate"], "why": e["backend_rule"]}
                            for e in audit if e["action"] == "removed"],
        "coverage_gaps": gaps,
        "template_wording": template,
    }


# --------------------------------------------------------------------------- entry point

def _service(value: Any) -> str:
    if isinstance(value, dict):
        value = value.get("status")
    return value if value in SERVICE_VALUES else "unavailable"


async def assess(
    check: dict[str, Any],
    *,
    live: bool,
    nosana_client: httpx.AsyncClient | None = None,
    explanation_transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Return the flat report for ``check``. Never raises on bad provider output.

    ``nosana_client`` serves the independent evidence audit only;
    ``explanation_transport`` serves the explanation chain (Qwen, then Nosana).
    Both exist for tests; production leaves them None.
    """
    report = copy.deepcopy(check) if isinstance(check, dict) else {}
    in_status = report.get("service_status") if isinstance(report.get("service_status"), dict) else {}
    daytona = _service(in_status.get("daytona"))

    events, record_gaps = validate_events(report.get("events"))
    a = Analysis(events)
    gaps = record_gaps + a.gaps
    findings = build_findings(a)
    reasons = incomplete_reasons(report, daytona, gaps)
    status = decide_status(findings, a, reasons)

    # Nosana first, on raw redacted observations only.
    audit_entry, nosana_status = await nosana_audit(report, a, live=live, client=nosana_client)
    audit = [audit_entry]

    # Explanation after the audit: Qwen primary, Nosana fallback, template final.
    # Only the engine's decision payload is sent; the audit reply is not.
    template = template_wording(status, a, findings, reasons, report)
    rejections: list[str] = []

    def validate(text: str) -> dict[str, str] | None:
        try:
            return validate_wording(extract_json_object(text), status=status, a=a, findings=findings)
        except Exception as exc:  # the transport requires None, never an exception
            rejections.append(str(exc) if isinstance(exc, ValueError) else "validation error")
            return None

    q = await qwen.explain(
        qwen_decision_payload(report, status, a, findings, template, gaps, audit),
        validate, live=live, transport=explanation_transport)
    wording = q["approved"] or template

    limitations = [x for x in report.get("limitations", []) if isinstance(x, str)] \
        if isinstance(report.get("limitations"), list) else []
    for gap in reasons:
        if gap not in limitations:
            limitations.append(gap)

    report.update({
        "events": events,
        "limitations": limitations,
        "findings": findings,
        "nosana_audit": audit,
        "status": status,
        "verdict_label": STATUS_LABELS[status],
        "summary": wording["summary"],
        "impact": wording["impact"],
        "next_step": wording["next_step"],
        "routine_activity": routine_activity(a),
        "expected_vs_observed": expected_vs_observed(report, a),
        "explanation_provider": q["provider"],
        "explanation_attempts": q["attempts"],
        "explanation_rejections": rejections,
        "explanation_route": q["route"],
        "service_status": {
            "daytona": daytona,
            "nosana": nosana_status,
            "qwen": qwen.service_status(q["attempts"], live=live),
            "alook": _service(in_status.get("alook")) if "alook" in in_status else "disabled",
        },
    })
    if report.get("cleanup_status") is None:
        report["cleanup_status"] = "pending"
    return report
