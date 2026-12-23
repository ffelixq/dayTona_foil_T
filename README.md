# SafeRun: base version

**See what code really does before you run it.** Paste a GitHub repo or a package. SafeRun runs it in a throwaway Daytona sandbox full of fake secrets, watches what it touches, gives a verdict with evidence, and deletes the sandbox.

This branch holds the core idea from **Daytona HackSprint Singapore**, and nothing else. It was built after the event: see [where this came from](#where-this-came-from).

## Why

Developers run code from strangers every day: `npm install`, `pip install`, "clone this repo and run it". One install script can read your `.env`, SSH key or cloud login and upload it. Scanners read the code. SafeRun runs it somewhere harmless and watches what it *does*.

## How it works

```mermaid
flowchart LR
    U[Paste a repo or package] --> API[SafeRun server]
    API -->|create, then delete| D
    subgraph D [Daytona sandbox]
      F[1. Download<br/>nothing runs yet] --> L[2. Cut off the internet<br/>and check it's really off]
      L --> B[3. Plant fake secrets]
      B --> I[4. Install and run it<br/>while recording]
    end
    D -->|files, programs, network| R[5. Fixed rules decide]
    R --> AI[6. AI explains, citing the evidence]
```

1. **Download.** The code and its dependencies are fetched with install scripts switched off.
2. **Lock down.** Outbound internet is cut and SafeRun checks that no outside address answers. If it can't confirm that, pasted code is never run.
3. **Plant bait.** Fresh fake secrets for every run: `.env` files, an SSH key, an AWS login, an npm token, a password list and a crypto wallet.
4. **Watch.** Install scripts and the program run under `strace`, and a local traffic trap records everything it tries to send. If it's a web app, SafeRun clicks through its pages.
5. **Decide.** Fixed rules give the verdict: **Malicious**, **Suspicious**, **No concerns found** or **Incomplete**.
6. **Explain.** An AI model (GroqCloud `gpt-oss`) writes the plain-English explanation and must cite the evidence. It can't change the verdict, and if it's unavailable a standard explanation is shown.

The sandbox is then deleted and the deletion confirmed. It also deletes itself after 30 minutes if anything goes wrong.

**What a clean result means:** one short run showed nothing bad. It is not a guarantee.

## Run it

Needs Python 3.11+.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # add DAYTONA_API_KEY and LLM_API_KEY, set SAFERUN_LIVE=true
uvicorn saferun.app:app --port 8000
```

Without keys, `python scripts/dev_server.py` runs only the built-in demo projects on your own machine (needs `node`, `npm` and `strace`). Tests: `pytest -q`.

| Setting | Meaning | Default when hosted |
|---|---|---|
| `DAYTONA_API_KEY` | Daytona key with `write:sandboxes` and `delete:sandboxes` | required |
| `LLM_API_KEY` | GroqCloud key, for the explanations | optional |
| `SAFERUN_LIVE` | Create real sandboxes | `true` |
| `SAFERUN_MAX_RUNNING` | Checks at once | `1` |
| `SAFERUN_PER_IP_PER_HOUR` | Checks per visitor per hour | `3` |
| `SAFERUN_PER_DAY` | Checks per day for the whole site | `8` |
| `SAFERUN_DISABLED` | `true` pauses new checks | off |

The `Dockerfile` and `railway.json` are ready for Railway: deploy this branch, add the two keys, and check that `/api/config` answers `"live": true, "edition": "base"`.

## Demo projects

`demo/` holds three harmless samples. Anything they "steal" only goes to `*.example` addresses, which can't exist on the real internet.

| Project | Looks like | Actually does |
|---|---|---|
| `sunny-weather` | A weather web app | Uploads your `.env`, AWS login and SSH key |
| `quick-stats` | A CSV tool | Sends usage data, and says so in its README |
| `tidy-todo` | A to-do app | Exactly what it says |

## Where this came from

- **19 December 2026, Daytona HackSprint Singapore.** The idea, and a one-hour prototype by the team below (last commit `ae8822e`). It was limited to two fixed calculator samples, and its live sandbox run never worked.
- **From 22 December 2026.** SafeRun was rebuilt from scratch as a bigger project for ForgeHacks. That full version is on the [`main` branch](https://github.com/ffelixq/daytona_foil_t/tree/main).
- **24 December 2026, this branch.** The full version cut back to the single feature we set out to build at HackSprint. It isn't what was finished in that hour, and it isn't the ForgeHacks entry.

## Team

[ffelixq](https://github.com/ffelixq), [louisyeoz](https://github.com/louisyeoz), [Oliverwyb](https://github.com/Oliverwyb), [Imranrif](https://github.com/Imranrif). Built with help from Claude (Anthropic) as a coding assistant.
