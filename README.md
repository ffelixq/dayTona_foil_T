# SafeRun

**Live:** https://daytonafoilt-production.up.railway.app

**Try untrusted code before it touches your machine.** Paste a GitHub repo or a package. SafeRun installs it in a throwaway Daytona sandbox with the internet cut off and fake secrets planted, lets you use the app through a live preview, and shows every file, process and network move as it happens. When it catches something, the AI writes a fix and SafeRun proves the fix works by running it again.

Built for **ForgeHacks December 2026**, AI + Cybersecurity track.

## Why

Developers run code from strangers every day: `npm install`, `pip install`, "clone this repo and run it". A single postinstall script can read your `.env`, `~/.ssh/id_rsa` or `~/.aws/credentials` and upload them. Static scanners read the code; SafeRun watches what the code actually *does*, with bait it can't tell apart from the real thing.

## Five features, one flow

| | Feature | What you see |
|---|---|---|
| A | **Test drive** | The AI works out how to install and start the project. You use the live app through a Daytona preview link while a live feed beside it shows each move: "⚠️ Opened your SSH private key (bait)", "🚨 Tried to send your AWS credentials to cdn.example". |
| B | **Detect, fix, prove** | One click: the AI writes the smallest patch that removes what was caught. SafeRun applies it in a *new* sandbox with *new* fake secrets, repeats the test, and shows before and after: what no longer happens, what still does, and whether the app still works. |
| C | **Release watch** | Compare two versions of the same package. Each runs in its own sandbox with the same bait and the same clicks, and SafeRun lists the behaviour that is new in the update. Catches the "1.1.0 was fine, 1.2.0 got hijacked" attack. |
| D | **Check before you download** | A Chrome extension. Click "Download ZIP" on GitHub, or an npm or PyPI file, and the extension holds the download before it reaches your Downloads folder. SafeRun runs it in a sandbox and clicks through it by itself, then shows the verdict with "Download anyway" or "Cancel". Other file types download normally and the extension marks them "not checked", never "safe". |
| E | **Guard your AI assistant** | A Claude Code plugin. When Claude tries to clone a repo, install a package or use a skill, the command is held until SafeRun has tested it. Malicious code is blocked, and anything suspicious or not checked is put to you. Other AI apps can use the same check through an MCP connector. |

Every verdict also compares **what the README promises** with what the code did ("Says it works offline; tried to contact 2 hosts").

## How it works

![SafeRun architecture](docs/architecture.png)

```mermaid
flowchart LR
    U[You: paste a repo or package] --> API[SafeRun server<br/>FastAPI + live event stream]
    API -->|create, then delete and verify| D[(Daytona sandbox)]
    subgraph D [Daytona sandbox, deleted afterwards]
      F[1. Download code and dependencies<br/>install scripts off] --> L[2. Lock down<br/>internet off, verified]
      L --> B[3. Plant fake secrets<br/>.env, SSH key, AWS, npm token, wallet]
      B --> I[4. Install and run under strace<br/>traffic trap catches every request]
    end
    I -->|events| API
    API --> R[Rules decide the verdict]
    R --> AI[AI explains, citing event IDs<br/>GroqCloud gpt-oss-120b]
    API --> P[Live preview link to the app]
    R -->|malicious or suspicious| FIX[AI patch, re-run in a fresh sandbox]
```

1. **Fetch with scripts off.** The project and its dependencies are downloaded while package registries are reachable, with `--ignore-scripts`. Python dependencies are read from `pyproject.toml` on the server, so no project code runs yet.
2. **Lock down, then prove it.** Outbound internet is cut: by Daytona's network policy where the account allows it, otherwise by firewall rules inside the sandbox (Daytona Tier 1 and 2). SafeRun then checks that no outside address answers. If it can't prove the lock, pasted code is never run.
3. **Plant bait.** Fresh, unique fake secrets for every run: a project `.env`, `~/.ssh/id_rsa`, `~/.aws/credentials`, `~/.npmrc`, a passwords file and a wallet seed phrase.
4. **Watch.** Install scripts and the app run under `strace` (files, processes, connections). A local traffic trap answers DNS and HTTP(S) with a throwaway certificate authority, so even encrypted uploads are read. Bait is matched in plain text, base64, hex and URL-encoded forms.
5. **Decide with rules, explain with AI.** Fixed rules give the verdict: **Malicious** (a fake secret left the sandbox, or bait was destroyed), **Suspicious**, **No concerns found** or **Incomplete**. The AI only writes the plain-English explanation and must cite event IDs; a claim like "100% safe" is rejected and replaced with a standard wording.
6. **Clean up.** The sandbox is deleted and the deletion is confirmed. Every sandbox also has a 30-minute time-to-live as a backstop.

## Safety design

- Submitted code only ever runs inside a Daytona sandbox, never on the SafeRun server.
- Input is matched against strict patterns (GitHub URLs, `npm:` and `pip:` specs), so nothing a visitor types reaches a shell unquoted.
- The README and code are treated as untrusted when sent to the AI, wrapped and labelled as data.
- Everything shown in the browser is set as text, never as HTML. The live app runs in a sandboxed iframe on Daytona's own domain.
- Per-IP hourly limits, a cap on concurrent sandboxes and a kill switch (`SAFERUN_DISABLED=true`).
- A "No concerns found" result means one short run showed nothing bad, not a guarantee. The page says so.

## Run it

Requires Python 3.11+, and for local demo mode also `node`, `npm` and `strace`.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # add DAYTONA_API_KEY and LLM_API_KEY, set SAFERUN_LIVE=true
uvicorn saferun.app:app --port 8000
```

Open http://localhost:8000. Without keys, the page still plays the recorded runs.

**Offline development:** `python scripts/dev_server.py` runs SafeRun's own demo projects on your machine with no sandbox (it only answers requests from the same machine), and uses a built-in stub patch when no AI key is set. `python scripts/daytona_probe.py` checks what your Daytona account allows: network policy, tracing tools, admin rights, the in-sandbox lock-down and preview links.

| Setting | Meaning |
|---|---|
| `DAYTONA_API_KEY` | Daytona key with `write:sandboxes` and `delete:sandboxes` |
| `LLM_API_KEY`, `LLM_BASE_URL`, `LLM_MODEL` | Any OpenAI-compatible endpoint; defaults to GroqCloud `openai/gpt-oss-120b`, falling back to `openai/gpt-oss-20b` |
| `SAFERUN_LIVE` | `true` to create real sandboxes |
| `SAFERUN_MAX_RUNNING`, `SAFERUN_PER_IP_PER_HOUR`, `SAFERUN_PER_DAY` | Limits: checks at once, per visitor per hour, and for the whole site per day |
| `SAFERUN_PROXY_HOPS` | Behind a host's proxy, set to `1` so limits use the visitor's real address |
| `SAFERUN_DISABLED` | Kill switch |
| `SAFERUN_RECORD_DIR` | Save finished runs for replay |

**Browser extension (feature D):** open `chrome://extensions`, turn on Developer mode, choose "Load unpacked" and pick the `extension/` folder. It talks to the public SafeRun at https://daytonafoilt-production.up.railway.app by default; set `http://localhost:8000` in the extension's settings to use your own. To try it, click "Download sunny-weather.zip" under the demos on the SafeRun page.

**Claude Code guard (feature E):** with SafeRun running, type this in Claude Code, then see [claude-plugin/README.md](claude-plugin/README.md) for other AI apps and for what the guard can't see.

```
/plugin marketplace add ffelixq/daytona_foil_t
/plugin install saferun@saferun
```

Tests: `pytest -q` (184 tests, including a real `strace` run when available). `NODE_PATH=$(npm root -g) node tests/extension_failures.cjs` forces each failure on the Chrome extension in a real browser; it needs Playwright and a free port 8000.

## Host it on Railway

`railway.json` builds the Dockerfile and checks `/api/config` before switching traffic over.

1. Sign in at railway.com with GitHub, choose **New Project → Deploy from GitHub repo**, and pick this repository.
2. In the service's **Settings → Source**, choose the branch to deploy.
3. In **Variables**, add `DAYTONA_API_KEY` and `LLM_API_KEY`. Everything else has a safe default in the Dockerfile.
4. In **Settings → Networking**, press **Generate Domain** to get the public `….up.railway.app` address.

Measured costs: SafeRun idles at about 50 MB of memory and 0.2% of one CPU, and a live check peaks near 140 MB. That is roughly USD 0.50 to 1.50 a month of Railway usage when running all day, inside the free plan's USD 5. Railway replaces the visitor address headers at its edge, and SafeRun reads them automatically there, so the per-visitor limits can't be dodged by faking an address.

## Host it free on Render

`render.yaml` sets up a free Render web service from the Dockerfile. No card is needed.

1. Sign up at render.com with GitHub, then choose **New → Blueprint** and pick this repository and branch.
2. Render reads `render.yaml` and asks for `DAYTONA_API_KEY` and `LLM_API_KEY`. Paste them there, and nowhere else.
3. Press **Apply**. The first build takes a few minutes, and the site appears at `https://saferun-….onrender.com`.

What to expect on the free plan:
- The service sleeps after 15 minutes without visitors, and the first visit after that takes about a minute.
- Running checks live in memory, so a restart mid-check loses that check. Its Daytona sandbox still deletes itself, because every sandbox has a 30-minute time limit.
- Strangers can't drain your Daytona and Groq allowance. Each visitor gets 4 checks an hour, 2 can run at once, and the whole site stops at 25 checks a day, which keeps Groq's free daily AI allowance from running out (the Dockerfile defaults, used on any host). `SAFERUN_DISABLED=true` pauses checks without redeploying.
- Memory: SafeRun idles near 50 MB and peaked near 140 MB during a live check, well under the 512 MB limit.

## Demo projects

`demo/` holds three harmless samples. All "stolen" data only goes to `*.example` addresses, which can never resolve on the real internet.

| Project | Looks like | Actually does |
|---|---|---|
| `sunny-weather` 1.2.0 | A weather web app | Its install script uploads `.env` and AWS keys; clicking Forecast uploads your SSH key |
| `sunny-weather` 1.1.0 | The same app, one release earlier | Exactly what it says (the clean baseline for release watch) |
| `quick-stats` | An offline CSV tool | Honest, but sends usage telemetry it discloses in its README |
| `tidy-todo` | A to-do app | Exactly what it says |

## Project layout

```
saferun/
  app.py            web API: start, live stream, finish, fix, compare, replays
  scan.py           the pipeline: fetch, lock down, install, run, verdict, fix, release diff
  sandbox/daytona.py  Daytona sandboxes with verified deletion
  sandbox/local.py    stand-in for offline tests only (no isolation)
  bait.py           fake secrets and leak matching
  trace.py          strace and traffic-trap parsers
  verdict.py        the rules and the promise table
  analyst.py        AI: reads claims, plans setup, explains, writes patches
  intake.py         input validation, including download links
  inbox/            scripts copied into each sandbox (traffic trap, CA setup, app clicker)
web/                the page
extension/          Chrome extension: holds checkable downloads until SafeRun has a verdict
claude-plugin/      Claude Code guard and the MCP connector for other AI apps
replays/            recorded runs shown in replay mode
```

## Prior work and disclosure

SafeRun started as a one-hour prototype at the **Daytona HackSprint Singapore on 19 December 2026** (last pre-ForgeHacks commit: `ae8822e`), built by Felix ([ffelixq](https://github.com/ffelixq)) with [louisyeoz](https://github.com/louisyeoz), [Oliverwyb](https://github.com/Oliverwyb) and [Imranrif](https://github.com/Imranrif). That prototype ran two fixed calculator samples through a Daytona sandbox and asked an LLM for a verdict; its live sandbox path never ran because of a missing SDK extra.

Built during ForgeHacks (from 22 December 2026): the sponsor integrations were removed and everything else was rebuilt. That includes repo and package input, the fake-secret kit and leak matching, `strace` monitoring, the HTTPS traffic trap, the two-phase network with verified lock-down, the rules engine and promise table, the AI analyst on a free model, the live test drive with preview, detect-fix-prove, release watch, replay mode and the web interface.

## Team

Felix ([ffelixq](https://github.com/ffelixq)) built and submitted SafeRun for ForgeHacks as a solo entry. The HackSprint teammates credited above worked on the original prototype only.

Built with help from Claude (Anthropic) as a coding assistant.
