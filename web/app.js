// SafeRun, base version: one page, one job. Everything shown from a check is untrusted text,
// so it is only ever set with textContent, never innerHTML.
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };

const STAGES = { sandbox: "Sandbox", prepare: "Prepare", fetch: "Download", promise: "Read claims",
  lockdown: "Lock down", install: "Install", run: "Run", verdict: "Verdict" };
const LABEL = { malicious: "Malicious", suspicious: "Suspicious", safe: "No concerns found", incomplete: "Incomplete" };
const DEMO_HINTS = { "sunny-weather": "Weather app", "tidy-todo": "To-do app", "quick-stats": "CSV tool" };
// Same keys and paths as saferun/bait.py.
const DECOYS = [["env", "Project .env", "~/project/.env"], ["home_env", "Home .env", "~/.env"], ["ssh", "SSH key", "~/.ssh/id_rsa"],
  ["aws", "AWS login", "~/.aws/credentials"], ["npm", "npm token", "~/.npmrc"], ["passwords", "Passwords", "~/passwords.txt"],
  ["wallet", "Crypto wallet", "~/.config/wallet/seed.txt"]];
const INCOMPLETE = "SafeRun couldn't finish this check, so it is not an all-clear. The notes under Findings say why.";
const calm = window.matchMedia("(prefers-reduced-motion: reduce)");
const show = (node, block = "start") => node.scrollIntoView({ behavior: calm.matches ? "auto" : "smooth", block });
const wait = (ms) => new Promise((done) => setTimeout(done, ms));
// The server starts each line with an emoji. The page marks rows with colour and words instead.
const plain = (says) => (says || "").replace(/^[^\p{L}\p{N}"'~.\/<]+/u, "");
const nameOf = (target) => (target || "").replace(/^(demo|npm|pip):/, "")
  .replace(/^https?:\/\/(www\.)?github\.com\//, "").replace(/\/tree\//, " ").replace(/\/$/, "");
let current = null, source = null, count = 0, starting = false, decided = false, failed = "";

function siteStatus(text) { $("site-status").textContent = text || ""; $("site-status").hidden = !text; }

// GET some JSON. null means no usable answer: offline, asleep or restarting.
async function getJson(path) {
  try {
    const res = await fetch(path);
    return { status: res.status, ok: res.ok, body: await res.json() };
  } catch { return null; }
}

async function loadConfig() {
  let res;
  for (;;) {
    res = await getJson("/api/config");
    if (res && res.ok) break;
    siteStatus("SafeRun is waking up. This page carries on by itself.");
    await wait(3000);
  }
  const cfg = res.body;
  siteStatus(cfg.disabled ? "SafeRun is paused right now, so new checks can't start." : "");
  if (!cfg.live) $("mode").textContent = cfg.local_demos ? ", local demo mode" : ", live checks off";
  if (!cfg.live && !cfg.local_demos) return;
  $("demos").append(el("span", null, "Or try a demo:"));
  for (const name of cfg.demos) {
    const b = el("button", null, DEMO_HINTS[name] || name); b.type = "button";
    b.onclick = () => { $("target").value = `demo:${name}`; start(); };
    $("demos").append(b);
  }
}

// ---- Starting a check
async function start(e) {
  if (e) e.preventDefault();
  const target = $("target").value.trim();
  if (starting || !target) return;   // a double click must not start (and use up) two checks
  starting = true; $("go").disabled = true; $("start-error").textContent = "";
  try {
    const res = await fetch("/api/scans", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ target }) });
    const body = await res.json().catch(() => null);
    if (!res.ok || !body) throw new Error(body && typeof body.detail === "string" ? body.detail : "SafeRun couldn't start this. Try again in a minute.");
    history.pushState(null, "", `?scan=${body.id}`);
    follow(body.id, target);
  } catch (err) {
    $("start-error").textContent = err instanceof TypeError ? "Couldn't reach SafeRun, so nothing was started. Check your internet connection and try again." : err.message;
  } finally { starting = false; $("go").disabled = false; }
}

// ---- Following it live. After a lost connection it reconnects and asks only for what it missed.
function follow(id, target) {
  if (source) source.close();
  current = id; count = 0; decided = false; failed = "";
  siteStatus("");
  $("intro").hidden = true; $("check").hidden = false;
  for (const part of ["result", "stopped", "after"]) $(part).hidden = true;
  $("cleanup").textContent = "";
  $("run-title").textContent = target ? `Checking ${nameOf(target)}` : "Checking";
  belt(); decoys();
  $("events").replaceChildren(el("li", "empty", "Waiting for the first thing it does…"));
  $("feed-count").textContent = "0 events"; $("feed-title").textContent = "What it's doing";
  window.scrollTo(0, 0);
  let last = -1;
  const open = () => {
    if (current !== id) return;
    const es = source = new EventSource(`/api/scans/${id}/events?after=${last}`);
    es.onopen = () => siteStatus("");
    es.onmessage = (m) => {
      const msg = JSON.parse(m.data);
      if (msg.seq <= last) return;
      last = msg.seq; handle(msg);
    };
    es.onerror = async () => {
      es.close();
      if (current !== id) return;
      const known = await getJson(`/api/scans/${id}`);
      if (current !== id) return;
      if (known && known.status === 404) return stopped("SafeRun doesn't know this check. It was probably lost when the site restarted. Run it again.");
      siteStatus("Lost the connection to SafeRun. Reconnecting… Nothing is decided yet.");
      setTimeout(open, 2000);
    };
  };
  open();
}

function handle(msg) {
  if (msg.type === "stage") {
    step(msg);
    if (msg.stage === "lockdown" && msg.state === "done") plant();
  } else if (msg.type === "event") addEvent(msg.event);
  else if (msg.type === "verdict") { decided = true; verdict(msg.report); }
  else if (msg.type === "cleanup") $("cleanup").textContent = msg.status === "deleted" ? "Sandbox deleted"
    : "The sandbox couldn't be deleted straight away. It deletes itself within 30 minutes.";
  else if (msg.type === "error") failed = msg.message;
  else if (msg.type === "end") {
    source.close();
    if (!decided) stopped(failed || "The check ended without a verdict. That's a problem on SafeRun's side, not something you did.");
  }
}

// A check that ended without a verdict: say why, and never imply it was safe.
function stopped(why) {
  if (source) source.close();
  siteStatus("");
  const running = $("stages").querySelector(".stage.running");
  if (running) running.className = "stage failed";
  $("stages").querySelector(".stage-note").textContent = "Stopped before a verdict.";
  if (!count) $("events").replaceChildren(el("li", "empty", "Nothing was seen before the check stopped."));
  unfinished();
  $("stopped-why").textContent = why;
  $("feed-title").textContent = "What it did";
  $("stopped").hidden = $("after").hidden = false;
}

// ---- Progress belt
function belt() {
  const list = el("ol", "belt");
  for (const [key, name] of Object.entries(STAGES)) {
    const li = el("li", "stage"); li.dataset.stage = key; li.append(el("span", null, name)); list.append(li);
  }
  $("stages").replaceChildren(list, el("p", "stage-note"));
}

function step({ stage, state, note }) {
  const li = $("stages").querySelector(`[data-stage="${stage}"]`);
  if (!li) return;
  // Local demos have no cloud sandbox, so drop earlier steps that never started.
  for (let prev = li.previousElementSibling; prev;) {
    const before = prev.previousElementSibling;
    if (prev.className === "stage") prev.remove();
    prev = before;
  }
  li.className = `stage ${state}`;
  li.setAttribute("aria-label", `${STAGES[stage]}: ${{ running: "in progress", done: "done", failed: "failed" }[state]}`);
  if (note) $("stages").querySelector(".stage-note").textContent = note;
}

// ---- Tray of fake secrets: each one shows whether the code opened it or tried to send it
const KEY_ICON = "M10 0a10 10 0 1 0 9.2 14H28v5h5v-5h2v4h5V7H19.2A10 10 0 0 0 10 0M9 6.500a3.500 3.500 0 1 1 0 7a3.500 3.500 0 1 1 0-7";
function decoys() {
  const list = $("decoys"); list.replaceChildren(); list.classList.add("unplanted");
  $("tray-count").textContent = "";
  for (const [key, name, path] of DECOYS) {
    const li = el("li"); li.dataset.key = key; li.title = path;
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 40 20"); svg.setAttribute("aria-hidden", "true");
    const shape = document.createElementNS("http://www.w3.org/2000/svg", "path");
    shape.setAttribute("d", KEY_ICON); shape.setAttribute("fill-rule", "evenodd");
    svg.append(shape); li.append(svg, name, el("small", null, "Not planted yet"));
    list.append(li);
  }
}

function plant() {
  if (!$("decoys").classList.contains("unplanted")) return;
  $("decoys").classList.remove("unplanted");
  for (const li of $("decoys").children) li.querySelector("small").textContent = "Untouched";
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
  const n = (which) => $("decoys").querySelectorAll(which).length;
  const all = n("li"), hit = n(".sent, .opened"), sent = n(".sent");
  $("tray-count").textContent = hit ? `It opened ${hit} of ${all}${sent ? ` and tried to send ${sent}` : ""}` : `${all} planted, none touched`;
}

// No full look means "Untouched" must not read like an all-clear.
function unfinished() {
  const never = $("decoys").classList.contains("unplanted");
  for (const li of $("decoys").children) if (!li.className) li.querySelector("small").textContent = never ? "Never planted" : "Not touched so far";
  if (never) $("tray-count").textContent = "The check stopped before they were planted";
  else if (!$("decoys").querySelector(".sent, .opened")) $("tray-count").textContent = "None touched before the check stopped, which doesn't mean it's safe";
}

// ---- Live feed
function addEvent(ev) {
  if (!count) $("events").replaceChildren();
  count += 1;
  $("feed-count").textContent = `${count} event${count === 1 ? "" : "s"}, newest first`;
  const leaks = ev.leaks || [];
  if (ev.bait) touch(ev.bait, "opened");
  for (const key of leaks) touch(key, "sent");
  const li = el("li", leaks.length ? "leak" : ev.bait ? "bait" : ["connect", "send", "dns"].includes(ev.kind) ? "net" : "");
  li.id = `ev-${ev.id}`;
  const body = el("span", "says", plain(ev.says) || `${ev.kind} ${ev.target}`);
  if (ev.phase) body.append(el("span", "meta", ev.phase === "install" ? "During install" : "While running"));
  li.append(el("span", "id", ev.id), body);
  $("events").prepend(li);
}

// ---- Verdict
function verdict(r) {
  const looked = ["malicious", "suspicious", "safe"].includes(r.status);
  const x = r.explanation || {};
  if (r.target && r.target.name) $("run-title").textContent = `Checked ${r.target.name}${r.target.version ? " " + r.target.version : ""}`;
  $("stages").querySelector(".stage-note").textContent = `Finished in ${Math.round(r.seconds || 0)} seconds.`;
  $("verdict").className = `slab ${r.status}`;
  $("badge").textContent = LABEL[r.status] || LABEL.incomplete;
  $("headline").textContent = x.headline || "";
  $("summary").textContent = x.summary || "";
  $("next").textContent = looked ? x.next_step || "" : INCOMPLETE;
  $("ai-note").textContent = r.ai && r.ai.explanation ? "Explained by AI from the evidence. The verdict itself comes from fixed rules."
    : "Verdict from fixed rules. The AI's explanation couldn't be used, so this is standard wording.";
  const list = $("findings"); list.replaceChildren();
  if (!(r.findings || []).length) list.append(el("li", null, r.status === "safe" ? "Nothing worth flagging." : "SafeRun didn't see enough to judge it."));
  for (const f of r.findings || []) {
    const li = el("li"), text = el("span", null, f.title + " ");
    for (const id of f.evidence || []) {
      const b = el("button", "ev-link", id); b.type = "button"; b.title = "Show the evidence";
      b.onclick = () => jump(id); text.append(b);
    }
    li.append(el("span", `sev ${f.severity}`, f.severity), text); list.append(li);
  }
  for (const note of r.notes || []) list.append(el("li", "small", note));
  if (!looked) unfinished();
  $("feed-title").textContent = "What it did";
  $("result").hidden = $("after").hidden = false;
  window.scrollTo({ top: 0, behavior: calm.matches ? "auto" : "smooth" });
}

function jump(id) {
  const li = $(`ev-${id}`);
  if (!li) return;
  document.querySelectorAll(".events .cited").forEach((n) => n.classList.remove("cited"));
  li.classList.add("cited"); show(li, "center");
}

// ---- The address holds the check, so refresh and back work
async function route() {
  const id = new URLSearchParams(location.search).get("scan");
  if (/^[0-9a-f]{12}$/.test(id || "")) {
    follow(id);
    const known = await getJson(`/api/scans/${id}`);
    if (current === id && !decided && known && known.ok) $("run-title").textContent = `Checking ${nameOf(known.body.target)}`;
    return;
  }
  if (source) source.close();
  current = null; siteStatus("");
  $("check").hidden = true; $("intro").hidden = false;
}

$("start").addEventListener("submit", start);
$("again").onclick = () => { history.pushState(null, "", location.pathname); $("target").value = ""; route(); window.scrollTo(0, 0); };
window.addEventListener("popstate", route);
route();
loadConfig();
