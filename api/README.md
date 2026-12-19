# SafeRun API

Use Python 3.11 or 3.12. From the repository root, install the dependencies and start the server on loopback.

```sh
python -m pip install -r requirements.txt
python -m uvicorn api.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers
```

Backend startup loads the root `.env` if present. Existing process settings take precedence. Keep `SAFERUN_LIVE` off until the operator has configured the provider settings in `.env.example`. A check must also carry explicit user consent before it can use external providers. Keep the app on loopback and run one Uvicorn worker because check state and the Alook duplicate-send guard live in memory.

The Daytona SDK pin matches the v2 SDK used by the runtime. The API deadline gives the runtime's own run and cleanup deadlines time to return a verified result.

The frontend is served from `web/index.html` at `/`, with web assets under `/static/`. While the frontend branch is pending, `/api/health` can be used to verify startup. The API does not expose a fixture or the repository directory.

## Job and sharing behaviour

- Submit `kind: "sample"` with `value: "basic"` or `"extra"`, then poll `GET /api/checks/{id}`. The collecting and assessing stages correspond to actual provider work. The report appears at completion and expires after ten minutes.
- The API can finish an incomplete report after a runtime timeout while Daytona finishes its own cleanup. The report records cleanup as pending in that case. Uvicorn logs durations for collecting, assessment, total time and Alook acknowledgement without logging payloads or credentials.
- Alook preview runs locally. Submit the exact `card` returned by preview with the same question and evidence IDs and `confirmed: true` to send. Re-preview a stale card. Repeat submissions of an already attempted card return its original outcome. An uncertain send requires checking the Alook room before another attempt.
- The merged runtime, assessment and handoff modules must export the functions in BUILD.md. Missing modules produce safe unavailable states. Use Alook's private operator settings for the trigger. The frozen HTTP response has no destination-room URL field.

## Tests

```sh
python -m pytest -q
python -m pytest -q tests/test_api.py
```

API tests inject providers and settings. Live validation requires the integrated sibling modules, local operator configuration and explicit consent for both calculator checks and an Alook handoff.
