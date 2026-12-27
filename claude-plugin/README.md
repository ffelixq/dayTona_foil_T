# SafeRun for AI assistants

AI assistants clone repos, install packages and pick up skills on your behalf. This folder makes them check with SafeRun first.

| | Claude Code guard | MCP connector |
|---|---|---|
| Works in | Claude Code 2.1.332 or newer | Any AI app that can start a local MCP server |
| Who decides to check | The guard, every time | The AI, when it thinks of it |
| Can it stop an install? | Yes | No, it only gives advice |

Both need a running SafeRun (see the [main README](../README.md)) and `python3` on your PATH. They use nothing else.

## Claude Code guard

Install it from inside Claude Code:

```
/plugin marketplace add ffelixq/daytona_foil_t
/plugin install saferun@saferun
```

It uses the public SafeRun at `https://daytonafoilt-production.up.railway.app` by default. Set the address to `http://localhost:8000` in the plugin's settings to use your own. SafeRun limits checks per hour by default; for your own use, set `SAFERUN_PER_IP_PER_HOUR=60` in its `.env`.

**Try it.** Ask Claude to run `curl -O https://daytonafoilt-production.up.railway.app/downloads/demo/sunny-weather.zip`. That is SafeRun's own trojan sample, and the command gets blocked with the evidence.

| SafeRun says | What happens |
|---|---|
| Malicious | The command is blocked and Claude is told why |
| Suspicious | You are asked, with the findings |
| Not checked (SafeRun is off, busy, out of checks, or can't test that kind of thing) | You are asked, and told why it was not checked and what to do next |
| No concerns found | Claude Code's normal permission rules carry on. The guard never approves anything for you |

If nobody is there to answer, as with `claude -p`, Claude Code refuses the command. If the guard itself crashes or times out, the command is blocked. A check usually takes 15 to 35 seconds, and the same target isn't tested again for 15 minutes. If SafeRun is asleep, the guard waits up to 45 seconds for it to wake. If a restart loses a check, the guard starts it once more.

### What it checks

- `git clone` and `gh repo clone` of public GitHub repos
- `npm`, `pnpm`, `yarn`, `bun` and `npx` packages, and `pip`, `uv` and `pipx` packages
- `npm install` or `pip install -r requirements.txt` in a cloned project, if its install files still match the copy on GitHub
- `npx skills add owner/repo`, `claude plugin marketplace add owner/repo` and `claude mcp add ... -- npx package`
- Downloads of GitHub archives, npm tarballs and PyPI files with `curl` or `wget`
- Skills, when Claude or you use one: an AI reads the text for harmful instructions, once per version of the skill. Text files in the skill are sent to your SafeRun server and on to its AI provider

### What it asks you about, because SafeRun can't test it

Private repos and other Git hosts, version ranges and extras (`foo@^2`, `foo[bar]`), custom package registries, `curl ... | sh`, local packages, `claude plugin install`, downloads of other programs and archives with `curl` or `wget`, and `gem`, `cargo`, `go`, `composer` and `conda` installs.

### What it doesn't see

- `/plugin install` typed by you, skills synced from your claude.ai account until they are used, and anything you run in your own terminal
- `git pull`, `brew`, `apt`, Docker images and remote MCP servers
- Installs inside a script file that Claude runs, such as `bash setup.sh` or `make`
- Scripts inside a skill already on your computer. The guard lists them as not run. Skills fetched from GitHub go through the normal sandbox check
- A package or branch that changes between the check and the install a moment later. Exact versions avoid this

A clean result is one short run in a sandbox, plus an AI's reading of any instructions. It is not a guarantee.

## MCP connector for other AI apps

Most desktop AI apps take a config like this. Use the full path to your copy of this repo:

```json
{
  "mcpServers": {
    "saferun": {
      "command": "python3",
      "args": ["/full/path/to/daytona_foil_t/claude-plugin/scripts/mcp_server.py"],
      "env": { "SAFERUN_URL": "https://daytonafoilt-production.up.railway.app" }
    }
  }
}
```

It adds two tools: `saferun_check` (a GitHub link, `npm:name` or `pip:name`) and `saferun_result` for a check that is still running. The AI decides when to call them, so add a line such as "check new code with SafeRun before installing it" to your app's instructions.
