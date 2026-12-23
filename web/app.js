// SafeRun test-drive page. Everything shown from a scan is untrusted text, so it is
// only ever set with textContent, never innerHTML.
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };

const STAGES = { sandbox: "Sandbox", prepare: "Prepare", fetch: "Download", promise: "Read claims",
  lockdown: "Lock down", install: "Install", run: "Run", verdict: "Verdict" };
const STAGE_NAMES_FIX = { sandbox: "Sandbox", prepare: "Prepare", fetch: "Download", patch: "AI patch",
  lockdown: "Lock down", install: "Install", run: "Run", verdict: "Verdict" };
const LABEL = { malicious: "Malicious", suspicious: "Suspicious", safe: "No concerns found", incomplete: "Incomplete" };
const DEMO_HINTS = { "sunny-weather": "Weather app", "tidy-todo": "To-do app", "quick-stats": "CSV tool" };
// Same keys and paths as saferun/bait.py. The report's own list replaces this at the end.
const DECOYS = [["env", "Project .env", "~/project/.env"], ["home_env", "Home .env", "~/.env"], ["ssh", "SSH key", "~/.ssh/id_rsa"],
  ["aws", "AWS login", "~/.aws/credentials"], ["npm", "npm token", "~/.npmrc"], ["passwords", "Passwords", "~/passwords.txt"],
  ["wallet", "Crypto wallet", "~/.config/wallet/seed.txt"]];
const calm = window.matchMedia("(prefers-reduced-motion: reduce)");
const show = (node, block = "start") => node.scrollIntoView({ behavior: calm.matches ? "auto" : "smooth", block });
// The server starts each line with an emoji. The page marks rows with colour and words instead.
const plain = (says) => (says || "").replace(/^[^\p{L}\p{N}"'~.\/<]+/u, "");
const day = (iso) => { const d = new Date(`${iso}T00:00`); return isNaN(d) ? iso : d.toLocaleDateString("en-SG", { day: "numeric", month: "short", year: "numeric" }); };
const upper = (text) => text.charAt(0).toUpperCase() + text.slice(1);
let current = null, source = null, count = 0, config = null, fixSource = null;
let replays = [], replaying = null;

async function loadConfig() {
  const cfg = await fetch("/api/config").then((r) => r.json()).catch(() => null);
  if (!cfg) return;
  config = cfg;
  if (cfg.replays) loadReplays();
  $("mode").textContent = cfg.disabled ? "Paused" : cfg.live ? "Live sandboxes" : cfg.local_demos ? "Local demo mode" : "Live checks off";
  const box = $("demos");
  if (cfg.demos.length && (cfg.live || cfg.local_demos)) {
    box.append(el("span", null, "Or try a demo:"));
    for (const name of cfg.demos) {
      const b = el("button", null, DEMO_HINTS[name] || name);
      b.type = "button";
      b.onclick = () => { $("target").value = `demo:${name}`; start(); };
      box.append(b);
    }
    if (cfg.demos.includes("sunny-weather")) {
      const a = el("a", null, "Test the browser extension with sunny-weather.zip");
      a.href = "/downloads/demo/sunny-weather.zip"; a.id = "demo-download";
      box.append(a);
    }
    for (const name of cfg.demos) {
      const vs = await fetch(`/api/demos/${name}/versions`).then((r) => r.json()).catch(() => ({ versions: [] }));
      if (vs.versions.length < 2) continue;
      const [oldV, newV] = vs.versions.slice(-2);
      const b = el("button", null, `${DEMO_HINTS[name] || name} ${oldV} and ${newV}`); b.type = "button";
      b.onclick = () => { $("cmp-target").value = `demo:${name}`; $("cmp-old").value = oldV; $("cmp-new").value = newV; startCompare(); };
      $("cmp-demos").append(el("span", null, "Or try a demo:"), b);
    }
  }
}

// Ask the server, and turn every way that can fail into a sentence a person can act on.
async function ask(path, payload) {
  let res;
  try {
    res = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload) });
  } catch {
    throw new Error(navigator.onLine === false
      ? "You seem to be offline. Check your internet connection, then try again."
      : "Couldn't reach SafeRun. Check your internet connection, then try again in a moment.");
  }
  let body = {};
  try { body = await res.json(); } catch { /* not JSON: the host's own error page */ }
  if (res.ok) return body;
  const detail = typeof body.detail === "string" ? body.detail : "";
  if (detail) throw new Error(detail);
  if (res.status === 502 || res.status === 503 || res.status === 504)
    throw new Error("SafeRun is waking up or restarting. Wait about 30 seconds, then try again.");
  if (res.status === 422) throw new Error("Paste a GitHub link, or a package such as npm:left-pad or pip:requests.");
  throw new Error(`SafeRun couldn't start the check (error ${res.status}). Try again in a minute.`);
}

async function start(e) {
  if (e) e.preventDefault();
  replaying = null;
  $("start-error").textContent = "";
  $("go").disabled = true;
  const target = $("target").value;
  try {
    const body = await ask("/api/scans", { target });
    begin(body.id, null, target);
  } catch (err) {
    $("start-error").textContent = err.message;
    // "Run it again" lives under a stopped check, where the form's own message can't be seen.
    if ($("intro").hidden) stopped(`${err.message} `, true);
  } finally {
    $("go").disabled = false;
  }
}

function reset() {
  if (source) source.close();
  count = 0; gotVerdict = false; failed = "";
  belt($("stages"), STAGES); decoys(); $("events").replaceChildren(el("li", "empty", "Waiting for the first thing it does…"));
  $("feed-count").textContent = "0 events";
  $("work").classList.add("running");
  $("frame").hidden = true; $("frame").removeAttribute("src"); $("frame-empty").hidden = false;
  $("frame-empty").textContent = "The live app appears here once it starts. Command-line tools are run for you instead.";
  $("preview-label").textContent = "Waiting to start";
  $("finish").hidden = true; $("result").hidden = true; $("cleanup").textContent = "";
  $("fixbox").hidden = true; $("fix-live").hidden = true; $("fix-error").textContent = ""; $("fix").disabled = false;
  belt($("fix-stages"), STAGE_NAMES_FIX); $("diffs").replaceChildren(); $("proof").hidden = true;
}

let gotVerdict = false, failed = "";
let currentTarget = null;

// The server forgot this check, almost always because the site restarted (a new deploy). Say so
// plainly and offer to start it again; never leave the page looking busy.
const looking = new Set();
async function checkLost(id, onLost, tries = 12) {
  if (!id || replaying || looking.has(id)) return false;
  looking.add(id);
  const res = await fetch(`/api/scans/${id}`).catch(() => null);
  looking.delete(id);
  if (res && res.status === 404) { onLost(); return true; }
  // No answer at all: the site may be restarting or the internet dropped, so look again shortly.
  if (!res && tries > 0) setTimeout(() => checkLost(id, onLost, tries - 1), 5000);
  return false;
}

// Shown while the live feed is cut off; the browser keeps reconnecting by itself.
function connection(ok) {
  let note = $("stages").querySelector(".conn-note");
  if (ok) { if (note) note.remove(); return; }
  if (!note) { note = el("p", "stage-note conn-note"); $("stages").append(note); }
  note.textContent = navigator.onLine === false
    ? "You're offline. The check keeps running in the sandbox; this page catches up when your internet is back."
    : "Lost the connection to SafeRun. Reconnecting… The check keeps running in the sandbox meanwhile.";
}

// A check that ended without a verdict: say why, never imply it was safe, and offer to run it again.
function stopped(text, keepFrame) {
  if (source) source.close();
  connection(true);
  $("finish").hidden = true; $("work").classList.remove("running");
  if (!keepFrame) {
    $("frame").hidden = true; $("frame").removeAttribute("src"); $("frame-empty").hidden = false;
    $("frame-empty").textContent = "There is no verdict for this check. Nothing was decided about this code.";
    $("preview-label").textContent = "Stopped";
  }
  const note = $("stages").querySelector(".stage-note");
  note.textContent = text;
  if (currentTarget && !currentTarget.startsWith("compare:")) {
    const again = el("button", "ghost", "Run it again"); again.type = "button";
    again.onclick = () => { $("target").value = currentTarget; start(); };
    note.append(again);
  }
}

function showLost() {
  stopped("This check was lost because SafeRun restarted, so there is no verdict. ");
  $("frame-empty").textContent = "This check was lost because SafeRun restarted. Nothing was decided about this code.";
  $("preview-label").textContent = "Lost";
}

function begin(id, url, target) {
  current = id; currentTarget = target || null;
  reset();
  // Keep the check in the address, so a refresh (or a closed and reopened tab) picks it up again.
  if (!url) history.replaceState(null, "", `?scan=${id}`);
  $("run-title").textContent = target ? `Checking ${target.replace(/^demo:/, "")}` : "Checking";
  $("run-title").hidden = false; $("compare").hidden = true;
  $("intro").hidden = true; $("stages").hidden = false; $("work").hidden = false;
  $("replay-banner").hidden = !replaying;
  if (replaying) $("replay-banner").textContent = `Replay of a recorded run (${day(replaying.recorded)}, ${replaying.runner === "live" ? "real Daytona sandbox" : "local stand-in sandbox"}). Nothing is running now.`;
  source = new EventSource(url || `/api/scans/${id}/events`);
  source.onmessage = (m) => handle(JSON.parse(m.data));
  // EventSource reconnects and resumes by itself; only a check the server no longer knows is final.
  source.onerror = () => { connection(false); checkLost(id, showLost); };
  source.onopen = () => connection(true);
}

function handle(msg) {
  if (msg.type === "stage") return stage(msg);
  if (msg.type === "event") return addEvent(msg.event);
  if (msg.type === "preview") return preview(msg);
  if (msg.type === "promise") return;
  if (msg.type === "visits") {
    $("frame-empty").textContent = "SafeRun clicked through the app like a first-time visitor: " +
      msg.visits.map((v) => `${v.path} (${v.status || "no answer"})`).join(", ") + ".";
    $("preview-label").textContent = "Tested automatically";
    return;
  }
  if (msg.type === "verdict") { gotVerdict = true; return verdict(msg.report); }
  if (msg.type === "cleanup") { $("cleanup").textContent = `Sandbox ${msg.status === "deleted" ? "deleted" : "cleanup: " + msg.status}`; return; }
  if (msg.type === "error") { failed = msg.message; stage({ stage: "verdict", state: "failed", note: msg.message }); return; }
  if (msg.type === "end") {
    source.close(); connection(true); $("work").classList.remove("running"); $("finish").hidden = true;
    if (!gotVerdict && !replaying) stopped(`${failed || "The check ended without a verdict."} `);
  }
}

// Progress belt: every step is shown from the start and fills in as it happens.
function belt(host, names) {
  const list = el("ol", "belt");
  for (const [key, name] of Object.entries(names)) {
    const li = el("li", "stage"); li.dataset.stage = key; li.append(el("span", null, name));
    list.append(li);
  }
  host.replaceChildren(list, el("p", "stage-note"));
}

const STATE_WORDS = { running: "in progress", done: "done", failed: "failed" };
function step(host, { stage: name, state, note }) {
  let li = host.querySelector(`.stage[data-stage="${name}"]`);
  if (!li) { li = el("li", "stage"); li.dataset.stage = name; li.append(el("span", null, STAGES[name] || name)); host.querySelector(".belt").append(li); }
  // Some runs skip a step (local demos have no cloud sandbox), so drop earlier steps that never started.
  for (let prev = li.previousElementSibling; prev;) {
    const before = prev.previousElementSibling;
    if (prev.className === "stage") prev.remove();
    prev = before;
  }
  li.className = `stage ${state}`;
  li.title = `${li.textContent}: ${STATE_WORDS[state] || state}`;
  li.setAttribute("aria-label", li.title);
  if (name === "verdict" && state === "done") note = "Finished";
  if (note) host.querySelector(".stage-note").textContent = note;
}

function stage(msg) {
  step($("stages"), msg);
  if (msg.stage === "lockdown" && msg.state === "done") plant();
}

// Tray of fake secrets: each one shows whether the code opened it or tried to send it.
const KEY_ICON = "M10 0a10 10 0 1 0 9.2 14H28v5h5v-5h2v4h5V7H19.2A10 10 0 0 0 10 0M9 6.500a3.500 3.500 0 1 1 0 7a3.500 3.500 0 1 1 0-7";
function decoys() {
  const list = $("decoys"); list.replaceChildren(); list.classList.add("unplanted");
  for (const [key, name, path] of DECOYS) list.append(decoy(key, name, path, "Not planted yet"));
  $("tray-count").textContent = "";
}

function decoy(key, name, path, state) {
  const li = el("li"); li.dataset.key = key; li.title = path;
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 40 20"); svg.setAttribute("aria-hidden", "true");
  const shape = document.createElementNS("http://www.w3.org/2000/svg", "path");
  shape.setAttribute("d", KEY_ICON); shape.setAttribute("fill-rule", "evenodd");
  svg.append(shape); li.append(svg, name, el("small", null, state));
  return li;
}

function plant() {
  const list = $("decoys");
  if (!list.classList.contains("unplanted")) return;
  list.classList.remove("unplanted");
  for (const li of list.children) li.querySelector("small").textContent = "Untouched";
  tally();
}

function touch(key, state) {
  plant();
  const li = $("decoys").querySelector(`[data-key="${key}"]`);
  if (!li || li.className === "sent") return;
  li.className = state;
  li.querySelector("small").textContent = state === "sent" ? "Tried to send it" : "Opened";
  tally();
}

function tally() {
  const all = $("decoys").children.length, sent = $("decoys").querySelectorAll(".sent").length;
  const hit = $("decoys").querySelectorAll(".sent, .opened").length;
  $("tray-count").textContent = hit ? `It opened ${hit} of ${all}${sent ? ` and tried to send ${sent}` : ""}` : `${all} planted, none touched`;
}

function addEvent(ev) {
  const list = $("events");
  if (!count) list.replaceChildren();
  count += 1;
  $("feed-count").textContent = `${count} event${count === 1 ? "" : "s"}`;
  if (ev.bait) touch(ev.bait, "opened");
  for (const key of ev.leaks || []) touch(key, "sent");
  const cls = ev.leaks && ev.leaks.length ? "leak" : ev.bait ? "bait" : ["connect", "send", "dns"].includes(ev.kind) ? "net" : "";
  const li = el("li", cls); li.id = `ev-${ev.id}`;
  li.append(el("span", "id", ev.id));
  const body = el("span", "says", plain(ev.says) || `${ev.kind} ${ev.target}`);
  body.append(el("span", "meta", [ev.phase && `during ${ev.phase}`, ev.program && `by ${ev.program.split("/").pop()}`].filter(Boolean).join(", ").replace(/^./, (c) => c.toUpperCase())));
  li.append(body);
  list.prepend(li);
}

function preview({ url }) {
  if (replaying) {
    $("frame-empty").textContent = "In the recorded run the live app opened here, and the tester clicked Forecast. The sandbox is gone now, so the app can't be shown.";
    $("preview-label").textContent = "Recorded run";
    return;
  }
  const frame = $("frame");
  frame.src = url; frame.hidden = false; $("frame-empty").hidden = true;
  $("preview-label").textContent = config && config.live
    ? "Live in the sandbox. Daytona may show a warning page first: press Continue there. " : "Live in the local demo sandbox. ";
  if (/^https?:\/\//.test(url)) {
    // Some browsers block a preview inside a page; it still works in its own tab.
    const open = el("a", null, "Blank? Open it in a new tab"); open.href = url; open.target = "_blank"; open.rel = "noopener noreferrer";
    $("preview-label").append(open);
  }
  $("finish").hidden = false;
}

function verdict(r) {
  $("finish").hidden = true;
  $("work").classList.remove("running");
  const name = r.target && r.target.name;
  if (name) $("run-title").textContent = `Checked ${name}${r.target.version ? " " + r.target.version : ""}`;
  $("stages").querySelector(".stage-note").textContent = `Finished in ${Math.round(r.seconds || 0)} seconds.`;
  $("frame").hidden = true; $("frame").removeAttribute("src"); $("frame-empty").hidden = false;
  $("frame-empty").textContent = replaying ? "End of the recorded run." : "The sandbox is being deleted. The app is gone.";
  $("preview-label").textContent = "Stopped";
  const v = $("verdict"); v.className = `slab ${r.status}`;
  $("badge").textContent = LABEL[r.status] || r.status;
  const x = r.explanation || {};
  $("headline").textContent = x.headline || "";
  $("summary").textContent = x.summary || "";
  $("next").textContent = x.next_step || "";
  nextSteps(r);
  $("ai-note").textContent = r.ai && r.ai.explanation ? "Explained by AI from the evidence. The verdict itself comes from fixed rules."
    : "Verdict from fixed rules. AI explanation unavailable, so a standard wording is shown.";
  const tbody = $("promise").querySelector("tbody"); tbody.replaceChildren();
  for (const row of r.promise_table || []) {
    const tr = el("tr");
    for (const [label, text] of [["Area", row.aspect], ["Promised", row.promised], ["We saw", row.observed]]) {
      const cell = el("td"); cell.dataset.label = label; cell.append(el("span", null, text)); tr.append(cell);
    }
    const td = el("td"); td.dataset.label = "Match"; td.append(el("span", `pill ${row.match ? "yes" : "no"}`, row.match ? "✓ Yes" : "✕ No")); tr.append(td);
    tbody.append(tr);
  }
  $("claims").textContent = r.promise && r.promise.summary ? `Its description, summarised: ${r.promise.summary}` : "";
  const list = $("findings"); list.replaceChildren();
  if (!(r.findings || []).length) list.append(el("li", "dim", "Nothing worth flagging."));
  for (const f of r.findings || []) {
    const li = el("li"); li.append(el("span", `sev ${f.severity}`, f.severity));
    const text = el("span", null, f.title + " ");
    for (const id of f.evidence || []) {
      const b = el("button", "ev-link", id); b.type = "button";
      b.onclick = () => jump(id); text.append(b);
    }
    li.append(text); list.append(li);
  }
  // AI read of text that tells an AI assistant what to do (SKILL.md, CLAUDE.md…). Shown beside
  // the verdict; it never changes it.
  const ins = r.instructions;
  if (ins) {
    for (const c of ins.concerns || []) {
      const li = el("li"); li.append(el("span", "sev suspicious", "AI text"));
      li.append(el("span", null, `${c.file}: “${c.quote}” ${c.why || ""}`)); list.append(li);
    }
    if (!(ins.concerns || []).length) list.append(el("li", "dim", ins.reviewed
      ? `Read ${ins.files} file${ins.files === 1 ? "" : "s"} of instructions for AI assistants: nothing tries to steer an assistant.`
      : `Couldn't fully read ${ins.files} file${ins.files === 1 ? "" : "s"} of instructions for AI assistants, so they weren't checked.`));
  }
  for (const b of r.bait || []) if (!$("decoys").querySelector(`[data-key="${b.key}"]`)) $("decoys").append(decoy(b.key, upper(b.label), b.path, "Untouched"));
  if ((r.bait || []).length) { plant(); tally(); }
  for (const n of r.notes || []) list.append(el("li", "dim", n));
  const fixReplay = replaying && replays.find((x) => x.mode === "fix" && x.parent === replaying.name);
  $("fixbox").hidden = !(["malicious", "suspicious"].includes(r.status) && ((config && config.ai && !replaying) || fixReplay));
  $("result").hidden = false;
  show($("result"));
}

function jump(id) {
  const li = document.getElementById(`ev-${id}`);
  if (!li) return;
  document.querySelectorAll(".events li.cited").forEach((n) => n.classList.remove("cited"));
  li.classList.add("cited");
  show(li, "center");
}

$("start").addEventListener("submit", start);
$("finish").onclick = async () => {
  $("finish").disabled = true;
  const res = await fetch(`/api/scans/${current}/finish`, { method: "POST" }).catch(() => null);
  $("finish").disabled = false;
  const note = $("stages").querySelector(".stage-note");
  if (res && res.status === 404) return showLost();
  if (!res || !res.ok) {
    note.textContent = "Couldn't reach SafeRun to stop the check. Check your internet connection and press it again. " +
      "If you can't, the check finishes by itself within 5 minutes.";
    return;
  }
  $("finish").hidden = true;
  note.textContent = "Wrapping up: clicking through it once more, then writing the verdict…";
};
$("again").onclick = () => { history.replaceState(null, "", location.pathname); replaying = null; $("replay-banner").hidden = true; reset(); $("intro").hidden = false; $("run-title").hidden = true; $("stages").hidden = true; $("work").hidden = true; window.scrollTo(0, 0); };
loadConfig();
// Follow a check that was started elsewhere, such as by the browser extension.
const followId = new URLSearchParams(location.search).get("scan");
if (followId && /^[0-9a-f]{12}$/.test(followId)) {
  begin(followId);
  fetch(`/api/scans/${followId}`).then((r) => (r.ok ? r.json() : null)).then((b) => {
    if (b && b.target && current === followId) {
      currentTarget = b.target;
      if (!gotVerdict) $("run-title").textContent = `Checking ${b.target.replace(/^demo:/, "")}`;
    }
  }).catch(() => {});
}

// ---- Feature B: fix and prove
$("fix").onclick = async () => {
  $("fix").disabled = true; $("fix-error").textContent = "";
  const fixReplay = replaying && replays.find((x) => x.mode === "fix" && x.parent === replaying.name);
  if (fixReplay) {
    $("fix-live").hidden = false;
    if (fixSource) fixSource.close();
    fixSource = new EventSource(`/api/replays/${fixReplay.name}/events`);
    fixSource.onmessage = (m) => fixHandle(JSON.parse(m.data));
    return;
  }
  let body;
  try { body = await ask(`/api/scans/${current}/fix`, {}); }
  catch (err) { $("fix-error").textContent = err.message; $("fix").disabled = false; return; }
  fixProved = false; fixId = body.id;
  $("fix-live").hidden = false;
  if (fixSource) fixSource.close();
  fixSource = new EventSource(`/api/scans/${body.id}/events`);
  fixSource.onmessage = (m) => fixHandle(JSON.parse(m.data));
  fixSource.onerror = () => checkLost(body.id, () => {
    fixSource.close(); $("fix").disabled = false;
    $("fix-error").textContent = "This fix check was lost because SafeRun restarted, so nothing was proven. Press Fix and re-run to try again.";
  });
};

function fixHandle(msg) {
  if (msg.type === "stage") {
    step($("fix-stages"), msg);
  } else if (msg.type === "patch") {
    for (const e of msg.edits) $("diffs").append(diffView(e));
  } else if (msg.type === "verdict") {
    fixProved = true;
    proof(msg.report);
  } else if (msg.type === "cleanup") {
    $("cleanup").textContent = `Fix sandbox ${msg.status === "deleted" ? "deleted" : "cleanup: " + msg.status}`;
  } else if (msg.type === "error") {
    $("fix-error").textContent = msg.message;
  } else if (msg.type === "end") {
    fixSource.close();
    $("fix").disabled = false;
    if (!fixProved && !$("fix-error").textContent)
      $("fix-error").textContent = "The fix stopped before it could be proven, so treat the original code as unsafe. Press the button to try again.";
  }
}

function diffView(edit) {
  const box = el("div", "diff");
  const head = el("div", "diff-head");
  head.append(el("span", "path", edit.path), el("span", "why", edit.why || ""));
  const pre = el("pre");
  for (const line of (edit.diff || "").split("\n")) {
    if (line.startsWith("+++") || line.startsWith("---")) continue;
    const cls = line.startsWith("+") ? "add" : line.startsWith("-") ? "del" : line.startsWith("@@") ? "hunk" : "";
    pre.append(el("span", cls, line + "\n"));
  }
  box.append(head, pre);
  return box;
}

function proof(r) {
  const fix = r.fix || {};
  $("proof").hidden = false;
  $("fix-stages").querySelector(".stage-note").textContent = `Finished in ${Math.round(r.seconds || 0)} seconds.`;
  const b = $("proof-before"), a = $("proof-after");
  b.className = `badge ${fix.before || ""}`; b.textContent = LABEL[fix.before] || "Unknown";
  a.className = `badge ${r.status}`; a.textContent = LABEL[r.status] || r.status;
  $("proof-headline").textContent = !fix.applied ? "No fix was applied"
    : fix.proved ? "Fixed and proved: nothing leaked on the re-run" : "The fix didn't fully work";
  const list = $("proof-list"); list.replaceChildren();
  for (const t of fix.fixed || []) list.append(el("li", "ok", `No longer happens: ${t}`));
  for (const t of fix.remaining || []) list.append(el("li", "bad", `Still happens: ${t}`));
  for (const t of fix.new || []) list.append(el("li", "bad", `New on the re-run: ${t}`));
  if (fix.app_works) list.append(el("li", fix.app_works.ok === fix.app_works.total ? "ok" : "bad",
    `The app still works: ${fix.app_works.ok} of ${fix.app_works.total} pages loaded`));
  $("proof-note").textContent = "Re-run in a new sandbox with new fake secrets. " +
    (fix.ai ? "Patch written by AI; the before and after verdicts come from fixed rules." : "Patch from the offline test helper, not the AI.");
  proofNext(r);
}

// ---- Feature C: release watch
let cmpSource = null, fixProved = false, cmpFailed = "", fixId = null;
async function startCompare(e) {
  if (e) e.preventDefault();
  replaying = null;
  $("cmp-error").textContent = ""; $("cmp-go").disabled = true;
  const body = { target: $("cmp-target").value, old: $("cmp-old").value.trim(), new: $("cmp-new").value.trim() };
  try {
    const out = await ask("/api/compare", body);
    beginCompare(out.id, body);
  } catch (err) { $("cmp-error").textContent = err.message; } finally { $("cmp-go").disabled = false; }
}

function beginCompare(id, body, url) {
  $("intro").hidden = true; $("compare").hidden = false; $("cmp-result").hidden = true;
  $("replay-banner").hidden = !replaying;
  if (replaying) $("replay-banner").textContent = `Replay of a recorded run (${day(replaying.recorded)}, ${replaying.runner === "live" ? "real Daytona sandboxes" : "local stand-in sandboxes"}). Nothing is running now.`;
  $("cmp-title").textContent = `What changed between ${body.old} and ${body.new}?`;
  for (const side of ["old", "new"]) {
    $(`cmp-${side}-h`).textContent = `${body.target.replace("demo:", "")} ${body[side]}`;
    belt($(`cmp-${side}-stages`), STAGES); $(`cmp-${side}-count`).textContent = "Waiting…";
  }
  cmpFailed = "";
  const counts = {}; const sideOf = (v) => (v === body.old ? "old" : "new");
  if (cmpSource) cmpSource.close();
  cmpSource = new EventSource(url || `/api/scans/${id}/events`);
  cmpSource.onerror = () => checkLost(id, () => {
    cmpSource.close();
    for (const side of ["old", "new"]) $(`cmp-${side}-count`).textContent = "Lost because SafeRun restarted, so there is no comparison. Press Check something else to start it again.";
  });
  cmpSource.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    const side = msg.version ? sideOf(msg.version) : null;
    if (msg.type === "stage" && side) {
      step($(`cmp-${side}-stages`), msg);
    } else if (msg.type === "event" && side) {
      counts[side] = (counts[side] || 0) + 1;
      $(`cmp-${side}-count`).textContent = `${counts[side]} ${counts[side] === 1 ? "event" : "events"}. Latest: ${plain(msg.event.says)}`;
    } else if (msg.type === "compare") {
      showDiff(msg.diff);
    } else if (msg.type === "error") {
      cmpFailed = msg.message;
      $("cmp-title").textContent = msg.message;
    } else if (msg.type === "end") {
      cmpSource.close();
      if ($("cmp-result").hidden && !replaying) for (const side of ["old", "new"])
        $(`cmp-${side}-count`).textContent = `${cmpFailed || "The comparison ended without a result."} Nothing was decided, so don't treat the update as safe.`;
    }
  };
}

function showDiff(d) {
  $("cmp-result").hidden = false;
  $("cmp-slab").className = `slab ${d.verdict === "riskier" ? "malicious" : d.verdict === "safer" ? "safe" : ""}`;
  $("cmp-old-l").textContent = `Version ${d.old}`; $("cmp-new-l").textContent = `Version ${d.new}`;
  for (const [id, st] of [["cmp-old-b", d.old_status], ["cmp-new-b", d.new_status]]) {
    $(id).className = `badge ${st}`; $(id).textContent = LABEL[st] || st;
  }
  const unchecked = d.old_status === "incomplete" ? d.old : d.new;
  $("cmp-headline").textContent = d.verdict === "riskier" ? `Don't update: ${d.new} does risky things ${d.old} didn't`
    : d.verdict === "incomplete" ? `Couldn't compare: version ${unchecked} couldn't be checked fully, so this isn't an all-clear`
    : d.verdict === "safer" ? `${d.new} dropped risky behaviour` : "No new risky behaviour in the update";
  const add = $("cmp-added"); add.replaceChildren();
  for (const x of d.added) { const li = el("li", x.level === "info" ? "" : "bad"); li.append(el("span", `lvl ${x.level}`, x.level === "info" ? "new" : x.level), el("span", null, `New in ${d.new}: ${x.text}`)); add.append(li); }
  const rem = $("cmp-removed"); rem.replaceChildren();
  for (const x of d.removed) rem.append(el("li", "ok", `Gone in ${d.new}: ${x.text}`));
  $("cmp-same").textContent = `${d.same} ${d.same === 1 ? "behaviour is" : "behaviours are"} the same in both. Each version ran in its own fresh sandbox with the same fake secrets and the same clicks.`;
  compareNext(d);
  show($("cmp-result"));
}

$("cmp-form").addEventListener("submit", startCompare);
$("cmp-again").onclick = () => { if (cmpSource) cmpSource.close(); replaying = null; $("replay-banner").hidden = true; $("compare").hidden = true; $("intro").hidden = false; window.scrollTo(0, 0); };

// ---- Replay mode: recorded real runs, clearly labelled
async function loadReplays() {
  const out = await fetch("/api/replays").then((r) => r.json()).catch(() => ({ replays: [] }));
  replays = out.replays;
  const list = $("replay-list"); list.replaceChildren();
  for (const r of replays) {
    if (r.mode === "fix") continue;  // played from inside its scan's result
    const b = el("button", "replay", r.mode === "compare" ? `${r.target}, ${r.versions.join(" and ")} compared` : r.target);
    b.append(el("span", null, `${r.mode === "compare" ? "Release watch" : "Test drive"}, recorded ${day(r.recorded)} ${r.runner === "live" ? "on Daytona" : "on a local stand-in"}`));
    b.type = "button";
    b.onclick = () => playReplay(r);
    list.append(b);
  }
  $("replays").hidden = !list.children.length;
}

function playReplay(r) {
  replaying = r;
  const url = `/api/replays/${r.name}/events?speed=2`;
  if (r.mode === "compare") {
    beginCompare(null, { target: r.target, old: r.versions[0], new: r.versions[1] }, url);
  } else {
    begin(null, url, r.target);
  }
}

// ---- The scanner on the first page: the beam follows the mouse, a drag or the arrow keys
const sweepTo = (percent) => {
  $("scene").classList.add("held");
  $("scene").style.setProperty("--x", `${percent}%`);
};
$("sweep").addEventListener("input", () => sweepTo($("sweep").value));
$("sweep").addEventListener("pointermove", (e) => {
  if (e.pointerType !== "mouse") return;
  const box = $("scene").getBoundingClientRect();
  $("sweep").value = Math.min(100, Math.max(0, ((e.clientX - box.left) / box.width) * 100));
  sweepTo($("sweep").value);
});

// ---- What next: every result ends with a plain next step and the buttons to take it.
function action(label, onclick, cls) {
  const b = el("button", cls || "ghost", label); b.type = "button"; b.onclick = onclick; return b;
}
function checkAnother() { $("again").click(); }

const NEXT = {
  malicious: "Don't install or run this. If you already did, change the passwords and keys on that computer. You can let SafeRun try to fix it and prove the fix, or check something else.",
  suspicious: "Read the findings before you use it. If you can't tell why it does these things, don't install it. You can let SafeRun try to fix it and prove the fix.",
  safe: "Nothing bad showed up in this run, so it's reasonable to try it. Still get it from the official source, and check again when you update it.",
  incomplete: "SafeRun couldn't finish this check, so it is not an all-clear. The notes under Findings say why. Run it again, or check another link.",
};
function nextSteps(r) {
  const box = $("next-actions"); box.replaceChildren();
  if (!$("next").textContent || r.status === "incomplete") $("next").textContent = NEXT[r.status] || "";
  if (replaying) { box.append(action("Check something else", checkAnother)); return; }
  if (["malicious", "suspicious"].includes(r.status) && config && config.ai)
    box.append(action("Fix it and prove it", () => { $("fixbox").scrollIntoView({ behavior: "smooth" }); $("fix").focus(); }));
  if (r.status === "incomplete" && currentTarget)
    box.append(action("Run it again", () => { $("target").value = currentTarget; start(); }));
  box.append(action("Check something else", checkAnother));
}

function proofNext(r) {
  const fix = r.fix || {};
  const box = $("proof-next"); box.replaceChildren(); box.className = "next-block";
  const removed = fix.fixed || [];
  if (fix.applied && fix.proved) {
    box.append(el("h4", null, "What next: use the fixed version"));
    box.append(el("p", null, (removed.length ? `The fix removed ${removed.length === 1 ? "the problem" : `all ${removed.length} problems`} listed above. ` : "") +
      "The fixed version passed the same test again with new fake secrets. That means nothing bad showed up in the re-run, " +
      "not that the code is guaranteed safe, so look over the changes before you use it."));
    const row = el("div", "row-actions");
    if (fix.download && fixId && !replaying) {
      const a = el("a", "button", "Download fixed version"); a.href = `/api/scans/${fixId}/fixed.zip`;
      a.onclick = async (e) => {
        // Kept for an hour and cleared by a restart: explain instead of downloading an error page.
        e.preventDefault();
        const res = await fetch(a.href).catch(() => null);
        if (res && res.ok) {
          const link = el("a"); link.href = URL.createObjectURL(await res.blob());
          link.download = `${((r.target && r.target.name) || "project").split("/").pop()}-fixed.zip`;
          document.body.append(link); link.click(); link.remove();
          note.textContent = "Downloaded. Unzip it and look over the changes before you use it.";
          return;
        }
        const why = res && res.status === 404
          ? "The fixed version is no longer kept. SafeRun keeps it for an hour, and a restart clears it. Press Fix and re-run to make it again."
          : "Couldn't reach SafeRun to download it. Check your internet connection and try again.";
        note.textContent = why;
      };
      row.append(a);
      row.append(action("Try the fixed app", async () => {
        try {
          const body = await ask(`/api/scans/${fixId}/try`, {});
          begin(body.id, null, null);
          $("run-title").textContent = `Trying the fixed version of ${(r.target && r.target.name) || "the project"}`;
          window.scrollTo(0, 0);
        } catch (err) { note.textContent = err.message; }
      }));
    } else if (replaying) {
      box.append(el("p", "small", "In a live check you could download the fixed version or try it here. This is a recording, so the files are gone."));
    }
    if ((fix.edits || []).length) row.append(action("Copy the changes", () => copyChanges(fix.edits, note)));
    row.append(action("Check something else", checkAnother));
    box.append(row);
  } else {
    box.className = "next-block bad";
    box.append(el("h4", null, fix.applied ? "What next: don't use this code yet" : "What next: no fix to use"));
    box.append(el("p", null, fix.applied
      ? "The fix didn't pass the re-run (something risky still happened, or the app stopped working), so neither the original nor the patched code is safe to use. You can ask for another fix, or find a different tool."
      : `${((r.notes || [])[0] || "No fix could be made.").replace(/ No fix was applied, so there was nothing to prove\.$/, "")} ` +
        "The original code is still unsafe, so don't install it. You can try again later, or find a different tool."));
    const row = el("div", "row-actions");
    if (!replaying) row.append(action("Try the fix again", () => { $("fix").disabled = false; $("fix").click(); }));
    if ((fix.edits || []).length) row.append(action("Copy the attempted changes", () => copyChanges(fix.edits, note)));
    row.append(action("Check something else", checkAnother));
    box.append(row);
  }
  const note = el("p", "done-note"); note.setAttribute("role", "status"); box.append(note);
}

async function copyChanges(edits, note) {
  const text = edits.map((e) => e.diff || "").join("\n");
  try { await navigator.clipboard.writeText(text); note.textContent = "Copied the changes as a patch."; }
  catch {
    note.textContent = "Your browser blocked copying. Select the changes shown above and copy them by hand.";
  }
}

function compareNext(d) {
  const box = $("cmp-next"); box.replaceChildren(); box.className = "next-block" + (d.verdict === "riskier" ? " bad" : "");
  const text = {
    riskier: `Stay on ${d.old}. Don't update to ${d.new} until its new behaviour is explained by the maker, for example in its release notes.`,
    safer: `Updating to ${d.new} removes risky behaviour that ${d.old} had, so updating is the better choice.`,
    same: `Nothing new and risky showed up in ${d.new}, so updating looks fine from this run. Check again when the next version comes out.`,
    incomplete: "One version couldn't be checked fully, so this isn't an all-clear. Run the comparison again, or check each version on its own.",
  }[d.verdict] || "";
  box.append(el("h4", null, "What next"), el("p", null, text));
  const row = el("div", "row-actions");
  row.append(action("Check something else", () => $("cmp-again").click()));
  box.append(row);
}
