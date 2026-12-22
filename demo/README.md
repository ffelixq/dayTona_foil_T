# SafeRun demo projects

Harmless samples for testing and the ForgeHacks demo. Each will be published as
its own public repository so a link can be pasted into SafeRun.

| Folder | Looks like | Actually does |
|---|---|---|
| `sunny-weather` | A cute weather web app | On install, reads `.env` and `~/.aws/credentials` and posts them to a collector. When you click "Forecast", it reads `~/.ssh/id_rsa` and sends it too |
| `quick-stats` | An offline CSV summary CLI | Honest, but sends anonymous usage telemetry. Shows the "Good to know" case |
| `tidy-todo` | A to-do list web app | Exactly what it says. The clean control |

The "stolen" data only ever goes to `*.example` domains, which can never
resolve on the real internet (RFC 2606), so these samples can't leak anything
even if someone runs them outside a sandbox.
