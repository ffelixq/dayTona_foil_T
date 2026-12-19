# SafeRun | Five parallel workstreams

Read [AGENTS.md](AGENTS.md), [context.md](context.md), this guide and [the test fixture](fixtures/report.json). These instructions replace the original branch prompts. Build Phase 1 only. Everyone works now with isolated tests. No waiting for credentials or sibling code. Only the coordinator changes shared contracts and releases the next phase.

## Start safely

Use a separate checkout per worker. Replace BRANCH and DIRECTORY with your assignment and a unique local path.

```sh
git clone --branch BRANCH https://github.com/ffelixq/dayTona_foil_T.git DIRECTORY
cd DIRECTORY
git status -sb
python3 -m venv .venv
source .venv/bin/activate
python -m pip install pytest httpx
```

For an existing clean checkout fetch origin, switch to the assigned branch and run git pull --ff-only origin BRANCH. Preserve any local work. Never reset, overwrite or force push. Windows can use py -3.12 and .venv/Scripts/Activate.ps1. The web worker needs only a browser and a local test server.

Use Python 3.11 or 3.12 with regular packages and async I/O. Each Python owner creates __init__.py only inside their own package. Run python -m pytest -q followed by your own test file path. Keep stubs inside owned tests and inject dependencies. No global module replacements that leak across tests. No live calls in automated tests. Do not open .env. Use the variable names in .env.example. Central integration will run setup_env.py privately.

## Exclusive ownership and agent prompts

Each agent implements its entire assignment, tests it and opens one PR to main. Never edit another row's files, shared docs, fixture, .env files, setup script, root README, tests/__init__.py, conftest.py or CI. No added dependencies outside the list below without coordination. If blocked by an interface gap, report the precise change to the coordinator. Do not implement the sibling module yourself.

### 1. Claude API

Branch `agent/claude-api` owns **api/**, **requirements.txt**, **tests/test_api.py**. Build api/main.py with FastAPI, Pydantic validation, the routes below, bounded temporary jobs, safe errors, progress, timeouts and same-origin web serving. Bind to loopback, reject cross-origin mutations and untrusted hosts. Serve only web assets. Load settings server-side. Use lazy imports and injected doubles for absent siblings. Merge provider states, preserve runtime facts on model failure, track timings and avoid cancelling disposal on timeout. Own the root dependencies fastapi, uvicorn, python-dotenv, httpx, pytest and daytona. Coordinate the tested SDK version with runtime. Test both flows, disabled live mode, invalid consent, failures, expiry and duplicate sends.

### 2. Claude Daytona

Branch `agent/claude-daytona` owns **runtime/** and **tests/test_runtime.py**. Implement runtime/daytona.py and runtime/monitor.py following context Sections 2 and 6. Only fixed reviewed basic and extra scripts. Real isolated calculator runs, timestamped audit attempts and correlated outcomes. A checks a controlled local version service. B reads only the fictional decoy and independently contacts a fixed loopback sinkhole with no file data. Prove interception separately from connection success. No arbitrary targets, external recipients or secret mounts. Include deadline, bounded resources, TTL, finally cleanup and verified deletion. Test with a fake SDK, including failed creation, incomplete monitoring, errors and unconfirmed cleanup. Report the tested Daytona package version to API.

### 3. Claude assessment

Branch `agent/claude-assessment` owns **assessment/** and **tests/test_assessment.py**. Implement assessment/engine.py, assessment/nosana.py and assessment/qwen.py with httpx. Follow context Sections 4–6. Nosana receives the hypothesis and redacted observations before Qwen. Validate real reviewer output against the source IDs. Deterministic policy decides, Qwen explains. Include evidence-bound wording, coverage limits and honest fallbacks. Test unsupported upload, verified routine update, unrelated read, partial evidence, malformed IDs, prompt injection in untrusted text and provider outages.

### 4. Antigravity web

Branch `agent/antigravity-web` owns **web/** only. Build web/index.html with plain CSS and browser JS, no build step. Design a calm, polished, accessible mobile and desktop experience. Offer the two calculators, consent, actual progress, calculation result, concise next step, coverage, live sandbox proof, expandable events and Nosana Evidence Audit. Include an optional question field for Alook, redacted preview, explicit send and failure-only fallback. Render untrusted data as text. Use the fixture only in isolated browser tests with mocked routes. Test keyboard, phone, unavailable, timeout and success states. Never present a fixture as a live report.

### 5. GPT Alook

Branch `agent/gpt-intake` owns **handoff/** and **tests/test_handoff.py**. Build handoff/alook.py first. No static intake until Phase 3. Implement the server-side preview and actual Custom app trigger POST with httpx. Accept only the configured HTTPS Alook bot endpoint, no redirects. Never expose the trigger URL or verification secret. Verify the account-specific authentication scheme before enabling signed sends. If unknown and required, fail closed. Do not invent a signature header. Test redaction, invalid IDs, uncertain delivery, non-2xx, missing configuration and exact payload with mocked HTTP. Document operator checks in handoff/README.md.

## Frozen Phase 1 interfaces

All functions below take and return JSON-compatible dictionaries unless otherwise indicated. API owns HTTP endpoints. Only API reads the live flag. Pass live explicitly. Require consent and SAFERUN_LIVE=true for external calls. Provider modules read their own credentials from process environment. Missing settings mean unavailable. No external calls when disabled. A disabled sandbox produces an incomplete report, never a fixture.

### Browser to API

- GET / serves web/index.html. Use /static/ for assets under web/. GET /api/health returns {"ok":true}.
- POST /api/checks accepts only {"kind":"sample","value":"basic","purpose":"Offline calculator","consent":true} or the same with value "extra". Purpose is optional, max 300 characters. Return HTTP 202 {"id":"..."}. Never accept code, paths, URLs or commands.
- GET /api/checks/{id} returns {"state":"running","stage":"collecting","report":null,"error":null}. Poll once per second until done or failed. States queued, running, done, failed. Stages queued, collecting, assessing, complete, failed. A done job includes the flat report, even when incomplete. No fake progress or placeholder IDs.
- POST /api/checks/{id}/alook/preview accepts {"question":"Why does this matter?","evidence_ids":["E2"]}. Return {"card":{...},"available":true}. Preview is local only. Empty selection means all relevant IDs. Limit question to 500 characters. Prevent disclosure of private text.
- POST /api/checks/{id}/alook/send takes the same question and IDs plus "confirmed":true and "card" containing the exact preview object. API recomputes preview from its stored report, requires equality and explicit confirmation, and sends only that server-built card. Reject stale previews with 409. Suppress duplicate submissions. Return {"status":"accepted","message":"Webhook accepted"} or status unavailable, failed or uncertain. Never claim delivery or a reply on HTTP acceptance alone. Offer Copy Redacted Review Card only on unavailable or failed. For uncertain, check the room first.
- 404 for unknown/expired IDs, 422 for invalid input, 409 for unfinished reports. Error body {"detail":"short safe message"}. No secret values or raw exception bodies.

### Python boundary

1. `await runtime.daytona.run(sample_id: str, *, live: bool) -> dict` returns sample_id, mode ("sandbox"), tested_action, result (number or null), coverage and limitations (string lists), sandbox_id, started_at, finished_at, cleanup_status, events, service_status.daytona (nested object). UTC ISO timestamps, null if unavailable. Cleanup deleted, pending, failed or not_applicable. Use the fixture's event shape. Runtime owns all event IDs. Action vocabulary open, read, socket.connect, update_check, intercept. A completed update_check requires the controlled service record. A completed read requires positive byte_count. B's local socket can be connected and the separate intercept event intercepted. A verified policy block can instead have socket.connect outcome blocked. Use attempted, failed or unknown where completion lacks proof.
2. API adds id and purpose. `await assessment.engine.assess(check: dict, *, live: bool) -> dict` returns the entire flat report, preserving input fields and merging service_status. Match fixtures/report.json types. Use empty arrays for missing findings or nosana_audit. Status clear, info, review, avoid or incomplete. Service keys daytona, nosana, qwen, alook. Values live, unavailable, disabled or failed. API sets Alook status separately based on actual send results. Never infer findings from sample ID. Exact candidate text is “The calculator uploaded your personal files.” Keep unsupported hypotheses in the audit only.
3. `handoff.alook.preview(report: dict, question: str, evidence_ids: list[str], *, live: bool) -> dict` is synchronous and returns the preview response above. Raise ValueError for invalid IDs or unsafe redaction. Card keys exactly check_id, verdict, evidence_ids, coverage_gaps and question. Use report.id, status and limitations. `await handoff.alook.send(card: dict, *, live: bool) -> dict` returns the send response above. No posting from preview, no browser secrets.

## Integration gate

Commit only owned files and push the assigned branch. Open a PR to main without merging. Return branch, commit SHA, PR URL, tests, pending live checks and blockers. If push is unavailable, supply a patch. No force pushes. Central review verifies ownership, cross-module contracts and combined tests. After integration run:

```sh
python -m pip install -r requirements.txt
python -m pytest -q
python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

Central owns the judging README and live rehearsal. Verify both real runs, Nosana's actual audit, Qwen wording, confirmed deletion and a user-authorised Alook handoff before unlocking Phase 2. No static review, live snippets, follow-up Qwen chat or animated diff in Phase 1.
