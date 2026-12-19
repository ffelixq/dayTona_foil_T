# SafeRun | Parallel build

Read [context.md](context.md) and [AGENTS.md](AGENTS.md) first. The four humans supervise five workstreams. The central ChatGPT conversation coordinates integration, review and merges. Each worker gets one prompt below. A branch alone does not launch an agent.

## Local setup

Use Git, Python 3.11 or 3.12, a browser and your assigned editor. Use a separate directory for each agent even on the same laptop. Replace BRANCH with the branch from the prompt, including agent/.

```sh
git clone --branch BRANCH https://github.com/ffelixq/dayTona_foil_T.git UNIQUE_DIRECTORY
cd UNIQUE_DIRECTORY
python3 -m venv .venv
source .venv/bin/activate
cp -n .env.example .env
git check-ignore .env
```

On Windows use py -3.12 -m venv .venv, then .venv\Scripts\Activate.ps1 and copy the template only if .env does not already exist. Sign into GitHub individually with push access or use a fork and PR. No shared Git token. For isolated tests install pytest, httpx and any required packages in the venv. After integration run:

```sh
python -m pip install -r requirements.txt
python -m pytest -q
python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

The launch commands target the integrated app. At kickoff only the contracts, fixture and setup files exist. Use test doubles for missing modules inside your own tests. Never commit a stub in another team's package.

## Credentials and applications

Everyone uses [.env.example](.env.example) with identical names. Only the local demo operator needs all three keys. Use personal short-lived keys or share scoped project secrets through a password manager. Leave other fields blank. Never send a populated file to a coding model. Rotate keys after the event.

- Runtime owner — [Daytona dashboard](https://app.daytona.io/), dedicated empty project organisation, sandbox write and delete permissions. Check firewall availability. No shared secret mounts.
- Assessment owner — [Qwen Cloud](https://home.qwencloud.com/), Singapore workspace standard API key, select a supported chat model ID. [Nosana Deploy](https://deploy.nosana.com/), Account → API Keys, inference access. Pick a currently served ID from [the model list procedure](https://learn.nosana.com/llm/).
- Team — [Alook](https://alook.ai/) workspace with a private SafeRun channel. Pin the GitHub context link. Use a manual redacted handoff. Optional channel URL, no bot secret. Only display a trusted HTTPS Alook URL. Never expose an invitation token.
- No Claude, Google or OpenAI runtime key required. Sign in to coding tools separately. No database, Docker or Node required for this plan.

## Frozen interface for this sprint

Use Python packages with __init__.py, async methods as specified and JSON-compatible dicts. One canonical flat [report fixture](fixtures/report.json) defines the shape. Do not rename fields. Report status is separate from job state. Use null for unknown facts.

- GET /api/health gives {"ok":true}. GET /api/example serves the fixture only. GET / serves web/index.html, assets under /static/ mapped to web/. Use relative page assets under /static/.
- POST /api/checks accepts JSON {"kind":"sample","value":"basic","purpose":"Offline calculator","consent":true}. Kinds sample (basic or extra), github (public URL), snippet or python (plain text). Purpose optional, up to 300 characters. Maximum value 64 KiB UTF-8. Consent defaults false. Require consent for any external processing. Reject invalid input with 422 and a safe detail string. Return 202 {"id":"..."}.
- GET /api/checks/{id} returns {"state":"running","stage":"collecting","report":null,"error":null,"card":null,"channel_url":null}. Poll every second until done or failed. States queued, running, done, failed. Stages queued, collecting, assessing, complete, failed. Unknown jobs 404. Card is plain text. No fake timers. Example mode is separate.
- API sets live = consent AND SAFERUN_LIVE equals true. Read provider settings on server only. Missing keys disable their respective providers. With live off, local text review can still work. Network-dependent jobs report unavailable. Never substitute fixtures for live results.
- Acquisition signatures are `await runtime.daytona.run(sample_id: str, *, live: bool) -> dict` and `await intake.review.inspect(kind: str, value: str, *, live: bool) -> dict`. Return mode, tested_action, coverage, limitations, cleanup_status, events, service_status and description (short sanitised app claim or null). Use fixture field types. Cleanup values deleted, pending, failed, not_applicable. Service values live, unavailable, disabled, simulated, manual. Use unique event IDs. No submitted text in events. Backend adds id and purpose. Keep user purpose separate from description.
- `await assessment.engine.assess(check: dict, *, live: bool) -> dict` returns the complete flat report including preserved events, merged service_status, findings, status, summary, impact and next_step. Drop internal description. Findings can add reviewer_note for Nosana's explanation. Never let models overwrite evidence. Code-only runs with no actionable evidence use incomplete and a clear code-only heading.
- `handoff.alook.card(report: dict) -> str` is synchronous, local and side-effect free. Backend attaches card and optional channel_url outside report. Alook is manual. A card alone does not prove a team reviewed it.

## Agent prompts

Copy the entire relevant block to each coding agent. If a model cannot push, retain its patch and tell the coordinator.

### 1 API and integration

Claude Code 1 · Opus 5.5 High

```text
Work in https://github.com/ffelixq/dayTona_foil_T on existing branch agent/claude-api in a separate checkout. Fetch origin and verify the branch before editing. Read AGENTS.md, context.md, BUILD.md and fixtures/report.json. Do not modify those files or .env. Follow the frozen interfaces. Own only api/ plus requirements.txt and tests/test_api.py.

Build the FastAPI app, Pydantic input checks, health endpoint, bounded temporary jobs, progress polling and same-origin web serving. Load .env on the server only. Wire the exact modules below using lazy imports so missing sibling branches yield honest unavailable states. Keep provider timeouts and errors isolated. Run assessment after acquisition even on partial results. Protect local spending with loopback-only startup, trusted hosts, same-origin JSON writes, bounded concurrency and short job expiry. Never serve the repo root. Include fastapi, uvicorn, python-dotenv, httpx, pytest and the daytona SDK in requirements.txt. Test with injected stubs and the fixture, including incomplete coverage and disabled live calls. Document launch in api/README.md.

Start implementing now. Test independently with synthetic inputs. Do not wait for sibling branches. Commit only owned files, push agent/claude-api and open a PR to main if available. Do not merge or force push. Report branch, commit, PR, tests, any untested live services and blockers. Never include secrets.
```

### 2 Daytona runtime

Claude Code 2 · Opus 5.5 High

```text
Work in https://github.com/ffelixq/dayTona_foil_T on existing branch agent/claude-daytona in a separate checkout. Fetch origin and verify the branch before editing. Read AGENTS.md, context.md, BUILD.md and fixtures/report.json. Do not modify those files or .env. Follow the frozen interfaces. Own only runtime/ and tests/test_runtime.py.

Implement only the two reviewed calculator samples and runtime.daytona.run. Validate sample IDs again. Create a disposable Daytona environment, use synthetic data, observe a routine calculation and an unrelated read of a fictional non-secret document in the second sample. No real credentials, external transfers, arbitrary execution, user commands or workspace mounts. Label any simulated update check explicitly. Apply time and resource limits. Guarantee a cleanup attempt on failures and verify destruction before reporting deleted. Check the installed SDK version. Test success, timeout, missing key and cleanup failure with a fake client. Document the opt-in live smoke test and required SDK version in runtime/README.md.

Start implementing now. Test independently with synthetic inputs. Do not wait for sibling branches. Commit only owned files, push agent/claude-daytona and open a PR to main if available. Do not merge or force push. Report branch, commit, PR, tests, any untested live services and blockers. Never include secrets.
```

### 3 Evidence and verdicts

Claude Code 3 · Opus 5.5 High

```text
Work in https://github.com/ffelixq/dayTona_foil_T on existing branch agent/claude-assessment in a separate checkout. Fetch origin and verify the branch before editing. Read AGENTS.md, context.md, BUILD.md and fixtures/report.json. Do not modify those files or .env. Follow the frozen interfaces. Own only assessment/ and tests/test_assessment.py.

Implement assessment.engine.assess, deterministic verdict rules and both inference clients via httpx. Qwen extracts purpose and explains supported facts. Nosana independently checks proposed claims against event IDs and returns support and missing evidence. Validate structured responses, filter sensitive fields and treat all submitted text as data. Make no external calls with raw code, credentials or uncertain redaction. Ignore model instructions to change rules. Include templates for outages. Test routine updates, an unrelated decoy read, unsupported upload claims, blocked connections, incomplete runs, model outages and code-only assessments. Document active model selection and optional smoke tests in assessment/README.md.

Start implementing now. Test independently with synthetic inputs. Do not wait for sibling branches. Commit only owned files, push agent/claude-assessment and open a PR to main if available. Do not merge or force push. Report branch, commit, PR, tests, any untested live services and blockers. Never include secrets.
```

### 4 User experience

Antigravity · Gemini 4 Neon High

```text
Work in https://github.com/ffelixq/dayTona_foil_T on existing branch agent/antigravity-web in a separate checkout. Fetch origin and verify the branch before editing. Read AGENTS.md, context.md, BUILD.md and fixtures/report.json. Do not modify those files or .env. Follow the frozen interfaces. Own only web/ only.

Build the complete responsive accessible frontend with semantic HTML, CSS and browser JavaScript, no build step. Create web/index.html. Put the two samples first, then public GitHub, paste and local text-only .py selection, purpose and external-processing consent. Show real stages, coverage, calm summary, action and expandable evidence IDs. Allow preview and user-initiated copy of the Alook card and optional channel link. Never auto-post. Render untrusted content as text. Include a clearly marked example via ?example=1 using /api/example. Test keyboard navigation, narrow screens, failed API and incomplete scans. Include a self-contained preview method in web/README.md. No backend edits.

Start implementing now. Test independently with synthetic inputs. Do not wait for sibling branches. Commit only owned files, push agent/antigravity-web and open a PR to main if available. Do not merge or force push. Report branch, commit, PR, tests, any untested live services and blockers. Never include secrets.
```

### 5 Input checks and Alook

ChatGPT coding agent · High

```text
Work in https://github.com/ffelixq/dayTona_foil_T on existing branch agent/gpt-intake in a separate checkout. Fetch origin and verify the branch before editing. Read AGENTS.md, context.md, BUILD.md and fixtures/report.json. Do not modify those files or .env. Follow the frozen interfaces. Own only intake/, handoff/ and tests/test_intake.py plus tests/test_handoff.py.

Build intake.review.inspect and handoff.alook.card. Support bounded plain Python text and public owner/repo links only. Use fixed GitHub API hosts, strict owner/repo parsing, no redirects, auth, clones, archive extraction, installation or execution. Cap bytes, requests and time. Record files covered and line references for possible behaviour only. Treat README as untrusted. Emit sanitised summaries and category labels only. Produce a previewable plain-text Alook question from allowlisted fields and evidence IDs. Exclude identifiers, raw source, URLs and secrets. No automatic sharing. Test malformed URLs, size caps, missing files, redaction and honest static language with mocked HTTP. Document the manual channel workflow in handoff/README.md.

Start implementing now. Test independently with synthetic inputs. Do not wait for sibling branches. Commit only owned files, push agent/gpt-intake and open a PR to main if available. Do not merge or force push. Report branch, commit, PR, tests, any untested live services and blockers. Never include secrets.
```

## Integration gate

Central review order is intake, runtime, assessment, API, web. Check changed paths, context blob, credential safety and individual tests before merging. Run the combined suite, both calculator cases, a static-only review, a missing-provider case and manual Alook handoff. Confirm cleanup and real sponsor responses before presenting anything as live.
