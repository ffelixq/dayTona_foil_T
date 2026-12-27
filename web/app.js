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
let replays = [], replaying = null, cmpSource = null, fixProved = false, cmpFailed = "", fixId = null;

// One line at the top of the page for trouble with the site itself, as opposed to one check.
function siteStatus(text) { $("site-status").textContent = text || ""; $("site-status").hidden = !text; }

const OFFLINE = "You're offline. Check your internet connection. This page picks up again by itself when it's back.";
const WAKING = "SafeRun is waking up or restarting. This usually takes less than a minute, and this page carries on by itself.";
const wait = (ms) => new Promise((done) => setTimeout(done, ms));

// GET some JSON. null means no usable answer: offline, asleep, restarting, or the host's own error page.
async function getJson(path, ms = 15000) {
  const stop = new AbortController(); const timer = setTimeout(() => stop.abort(), ms);
  try {
    const res = await fetch(path, { signal: stop.signal });
    const body = await res.json();
    return { status: res.status, ok: res.ok, body };
  } catch { return null; } finally { clearTimeout(timer); }
}

let gotConfig; const configReady = new Promise((done) => { gotConfig = done; });
async function loadConfig() {
  let cfg = null;
  for (let tries = 0; !cfg; tries++) {
    const slow = setTimeout(() => siteStatus(navigator.onLine === false ? OFFLINE : WAKING), 4000);
    const res = await getJson("/api/config");
    clearTimeout(slow);
    if (res && res.ok && Array.isArray(res.body.demos)) cfg = res.body;
    else {
      siteStatus(navigator.onLine === false ? OFFLINE : tries < 20 ? WAKING
        : "SafeRun still isn't answering. It may be down for now. Leave this page open to keep trying, or come back later.");
      await wait(tries < 20 ? 3000 : 15000);
    }
  }
  siteStatus("");
  config = cfg; gotConfig();
  if (cfg.replays) loadReplays(); else gotReplays([]);
  if (cfg.disabled) siteStatus("SafeRun is paused right now, so new checks can't start. You can still watch a recorded run.");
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
      const res = await getJson(`/api/demos/${name}/versions`);
      const vs = res && res.ok ? res.body : { versions: [] };
      if (vs.versions.length < 2) continue;
      const [oldV, newV] = vs.versions.slice(-2);
      const b = el("button", null, `${DEMO_HINTS[name] || name} ${oldV} and ${newV}`); b.type = "button";
      b.onclick = () => { $("cmp-target").value = `demo:${name}`; $("cmp-old").value = oldV; $("cmp-new").value = newV; startCompare(); };
      $("cmp-demos").append(el("span", null, "Or try a demo:"), b);
    }
  }
}

// Ask the server to start something, and turn every way that can fail into a sentence a person can
// act on. While the site is waking up it keeps trying for a minute; `say` shows what it's waiting for.
async function ask(path, payload, say = () => {}) {
  const until = Date.now() + 60000;
  for (;;) {
    const stop = new AbortController();
    const slow = setTimeout(() => say("Still waiting for SafeRun to answer. It may be waking up."), 5000);
    const timer = setTimeout(() => stop.abort(), 60000);
    let res, body = null;
    try {
      res = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload), signal: stop.signal });
      body = await res.json().catch(() => null);
    } catch {
      throw new Error(stop.signal.aborted ? "SafeRun didn't answer within a minute. Reload the page and try again."
        : navigator.onLine === false ? "You're offline, so nothing was started. Check your internet connection, then try again."
          : "Couldn't reach SafeRun, so nothing was started. Check your internet connection, then try again in a moment.");
    } finally { clearTimeout(slow); clearTimeout(timer); }
    if (res.ok && body) return body;
    if (body && typeof body.detail === "string") throw Object.assign(new Error(body.detail), { status: res.status });
    if ([502, 503, 504].includes(res.status)) {
      if (Date.now() > until) throw new Error("SafeRun isn't answering right now, so nothing was started. Try again in a few minutes.");
      say("SafeRun is waking up or restarting. Your check starts by itself when it's ready.");
      await wait(3000);
      continue;
    }
    if (res.status === 422) throw new Error("SafeRun couldn't read that. Paste a GitHub link, or a package such as npm:left-pad or pip:requests.");
    throw new Error(`SafeRun couldn't start this (error ${res.status}). Try again in a minute.`);
  }
}

// The last check started in this browser, so closing the tab or going back doesn't lose it.
function remember(last) { try { localStorage.setItem("saferun-last", JSON.stringify(last)); } catch { /* private mode */ } }
function recall() { try { return JSON.parse(localStorage.getItem("saferun-last")) || {}; } catch { return {}; } }
// Same wording during and after a check: "owner/repo branch", "left-pad", "tidy-todo".
const nameOf = (target) => (target || "").replace(/^demo:/, "").replace(/^(npm|pip):/, "")
  .replace(/^https?:\/\/(www\.)?github\.com\//, "").replace(/\/tree\//, " ").replace(/\/$/, "");

let starting = false;
async function start(e) {
  if (e) e.preventDefault();
  if (starting) return;   // a double click must not start (and use up) two checks
  const target = $("target").value.trim();
  const again = $("intro").hidden;   // started from "Run it again", where the form can't be seen
  const say = (text) => { if (!again) $("start-error").textContent = text; else if ($("stopped").hidden) siteStatus(text); else $("stopped-why").textContent = text; };
  say(again ? "Starting it again…" : "");
  if (!target) { say("Paste a GitHub link, or a package such as npm:left-pad or pip:requests."); return; }
  starting = true; $("go").disabled = $("stopped-again").disabled = true;
  const from = location.href;
  try {
    const body = await ask("/api/scans", { target }, say);
    replaying = null;
    remember({ id: body.id, target, mode: "scan" });
    if (location.href !== from) return resume();   // they moved on while it was starting
    begin(body.id, null, target);
  } catch (err) {
    if (location.href === from) say(err.message);
  } finally {
    starting = false; $("go").disabled = $("stopped-again").disabled = false;
  }
}

function reset() {
  if (source) source.close();
  if (fixSource) fixSource.close();
  count = 0; gotVerdict = false; failed = ""; siteStatus(""); $("stopped").hidden = true; $("start-error").textContent = "";
  belt($("stages"), STAGES); decoys(); $("events").replaceChildren(el("li", "empty", "Waiting for the first thing it does…"));
  $("feed-count").textContent = "0 events";
  $("work").classList.add("running");
  setFrame(null); $("frame-empty").hidden = false;
  $("frame-empty").textContent = "The live app appears here once it starts. Command-line tools are run for you instead.";
  $("preview-label").textContent = "Waiting to start";
  $("finish").hidden = true; $("result").hidden = true; $("cleanup").textContent = "";
  $("fixbox").hidden = true; $("fix-live").hidden = true; $("fix-error").textContent = ""; $("fix").disabled = false;
  belt($("fix-stages"), STAGE_NAMES_FIX); $("diffs").replaceChildren(); $("proof").hidden = true;
}

let gotVerdict = false, failed = "";
let currentTarget = null;

// Follow a check's live feed until it ends, whatever happens to the connection. A plain
// EventSource gives up for good on an error page (a 502 while the site restarts) and can't tell a
// dead connection from a quiet one, so this reopens it itself and asks only for what's missing.
const feeds = new Set();
function follow(url, id, { message, lost, link }) {
  let es = null, last = -1, over = false, tries = 0, timer = null, quiet = null, heard = Date.now();
  const alive = () => { heard = Date.now(); clearTimeout(quiet); quiet = setTimeout(open, 45000); };
  const feed = {
    close() { over = true; clearTimeout(timer); clearTimeout(quiet); if (es) es.close(); feeds.delete(feed); },
    wake(force) { if (force || Date.now() - heard > 20000) open(); },
    offline() { link(false); },
  };
  function open() {
    if (over) return;
    clearTimeout(timer); if (es) es.close();
    es = new EventSource(`${url}${url.includes("?") ? "&" : "?"}after=${last}`);
    alive();
    es.onopen = () => { tries = 0; alive(); link(true); };
    es.onmessage = (m) => {
      alive();
      let msg; try { msg = JSON.parse(m.data); } catch { return; }
      if (typeof msg.seq === "number") { if (msg.seq <= last) return; last = msg.seq; }
      message(msg);
    };
    es.onerror = async () => {
      es.close(); clearTimeout(quiet);
      if (over) return;
      link(false);
      // Only SafeRun's own "I don't know that check" is final. Anything else is worth another try.
      const res = id ? await getJson(`/api/scans/${id}`) : null;
      if (over) return;
      if (res && res.status === 404 && res.body.detail) { feed.close(); link(true); lost(); return; }
      clearTimeout(timer); timer = setTimeout(open, Math.min(1000 * 2 ** tries++, 15000));
    };
  }
  feeds.add(feed); open();
  return feed;
}
window.addEventListener("online", () => { siteStatus(""); feeds.forEach((f) => f.wake(true)); });
window.addEventListener("offline", () => { if (feeds.size) feeds.forEach((f) => f.offline()); else siteStatus(OFFLINE); });
window.addEventListener("pageshow", (e) => { if (e.persisted) feeds.forEach((f) => f.wake(true)); });
document.addEventListener("visibilitychange", () => { if (!document.hidden) feeds.forEach((f) => f.wake()); });

// Shown at the top while the live feed is cut off.
let connTimer = null;
function connection(ok, recorded) {
  clearTimeout(connTimer); connTimer = null;
  if (ok) { siteStatus(""); return; }
  const offline = navigator.onLine === false;
  const say = () => siteStatus(recorded ? "Lost the connection. The recording carries on when it's back."
    : offline ? "You're offline. The check keeps running in the sandbox, and this page catches up when your internet is back."
      : "Lost the connection to SafeRun. Reconnecting… The check may still be running, and nothing is decided yet.");
  if (offline) say(); else connTimer = setTimeout(say, 1500);   // a blip that heals at once isn't worth a warning
}

// A check that ended without a verdict: say why, never imply it was safe, and offer to run it again.
function stopped(text) {
  if (source) source.close();
  connection(true);
  $("finish").hidden = true; $("work").classList.remove("running");
  setFrame(null); $("frame-empty").hidden = false;
  $("frame-empty").textContent = "The check stopped, so the app is gone.";
  $("preview-label").textContent = "Stopped";
  if (!count) $("events").replaceChildren(el("li", "empty", "Nothing was seen before the check stopped."));
  const running = $("stages").querySelector(".stage.running");
  if (running) running.className = "stage failed";
  $("stages").querySelector(".stage-note").textContent = "Stopped before a verdict.";
  settleTray(true);
  $("stopped-why").textContent = text.trim();
  $("stopped-again").hidden = !currentTarget;
  $("stopped").hidden = false;
  show($("run-title"));
}
$("stopped-again").onclick = () => { $("target").value = currentTarget; start(); };
$("stopped-other").onclick = () => goHome();

const showLost = () => stopped("SafeRun lost this check. That happens when the site restarts, or when the check is old.");

function begin(id, url, target) {
  const last = recall();
  current = id; currentTarget = target || (id && last.id === id && last.target) || null;
  reset();
  if (cmpSource) cmpSource.close();
  // Keep the check in the address, so refresh, back, forward and a reopened tab all find it again.
  setAddress(url ? `?replay=${replaying.name}` : `?scan=${id}`);
  $("run-title").textContent = currentTarget ? `Checking ${nameOf(currentTarget)}` : "Checking";
  $("run-title").hidden = false; $("compare").hidden = true;
  $("intro").hidden = true; $("stages").hidden = false; $("work").hidden = false;
  $("replay-banner").hidden = !replaying;
  if (replaying) $("replay-banner").textContent = `Replay of a recorded run (${day(replaying.recorded)}, ${replaying.runner === "live" ? "real Daytona sandbox" : "local stand-in sandbox"}). Nothing is running now.`;
  source = follow(url || `/api/scans/${id}/events`, id, { message: handle, lost: showLost, link: (ok) => connection(ok, !!url) });
  window.scrollTo(0, 0);
}

// ---- The address bar: /?scan=, /?compare= and /?replay= each reopen what they name
function setAddress(query) {
  const now = new URLSearchParams(location.search), next = new URLSearchParams(query);
  for (const key of ["scan", "compare", "replay"]) if (next.get(key) && next.get(key) === now.get(key)) return;
  history.pushState(null, "", query || location.pathname);
}

function showHome() {
  if (source) source.close();
  if (cmpSource) cmpSource.close();
  if (fixSource) fixSource.close();
  current = null; replaying = null; pendingFix = null;
  reset(); connection(true);
  $("work").classList.remove("running");
  for (const id of ["replay-banner", "run-title", "stages", "work", "compare", "stopped"]) $(id).hidden = true;
  $("intro").hidden = false;
  resume();
}

function goHome() {
  if (location.search) history.pushState(null, "", location.pathname);
  showHome(); window.scrollTo(0, 0);
}

// On the first page, offer the way back to the last check.
async function resume() {
  const last = recall();
  $("resume").hidden = true;
  if (!last.id) return;
  const res = await getJson(`/api/scans/${last.id}`);
  if (!res || $("intro").hidden) return;
  if (!res.ok) { if (res.status === 404) remember({}); return; }
  const open = el("button", null, res.body.done ? "See the result" : "Go back to it"); open.type = "button";
  open.onclick = () => { history.pushState(null, "", last.mode === "compare" ? `?compare=${last.id}` : `?scan=${last.id}`); route(); };
  $("resume").replaceChildren(`Your last ${last.mode === "compare" ? "comparison" : "check"}, ${nameOf(last.target)}, ${res.body.done ? "has finished." : "is still running."}`, open);
  $("resume").hidden = false;
}

let pendingFix = null, routing = 0;
async function route() {
  const turn = ++routing, query = new URLSearchParams(location.search);
  const scan = query.get("scan"), cmp = query.get("compare"), replay = query.get("replay"), id = scan || cmp;
  if (!id && !replay) return showHome();
  if (replay) {
    showHome();
    const list = await replaysReady;
    if (turn !== routing) return;
    const found = list.find((r) => r.name === replay && r.mode !== "fix");
    if (found) return playReplay(found);
    history.replaceState(null, "", location.pathname);
    $("start-error").textContent = "That recording isn't here any more. Pick one from the list below, or run a check.";
    return;
  }
  if (!/^[0-9a-f]{12}$/.test(id)) {
    history.replaceState(null, "", location.pathname);
    showHome();
    $("start-error").textContent = "That link doesn't point to a SafeRun check. It may have been cut off when it was copied. Start a new check here.";
    return;
  }
  replaying = null;
  const last = recall();
  if (scan) {
    pendingFix = /^[0-9a-f]{12}$/.test(query.get("fix") || "") ? query.get("fix") : null;
    begin(id);
    const known = await getJson(`/api/scans/${id}`);
    if (turn !== routing || current !== id || !known || !known.ok) return;
    if (known.body.mode === "compare") { history.replaceState(null, "", `?compare=${id}`); return route(); }
    if (known.body.mode === "fix" && known.body.parent) { history.replaceState(null, "", `?scan=${known.body.parent}&fix=${id}`); return route(); }
    if (known.body.target && !currentTarget) {
      currentTarget = known.body.target;
      if (!gotVerdict) $("run-title").textContent = `Checking ${nameOf(currentTarget)}`;
      $("stopped-again").hidden = false;
    }
    return;
  }
  // A comparison needs its versions before it can be drawn, so wait until the site answers.
  showHome(); $("intro").hidden = true;
  let known;
  for (;;) {
    siteStatus("Opening your comparison…");
    known = await getJson(`/api/scans/${id}`);
    if (turn !== routing) return;
    if (known && (known.ok || (known.status === 404 && known.body.detail))) break;
    siteStatus(navigator.onLine === false ? OFFLINE : WAKING);
    await wait(3000);
    if (turn !== routing) return;
  }
  siteStatus("");
  const mine = last.id === id ? last : null;
  if (known.ok) {
    beginCompare(id, { target: known.body.target || (mine && mine.target) || "", old: known.body.versions[0], new: known.body.versions[1] });
  } else {
    $("compare").hidden = false; $("cmp-title").textContent = "Compare two versions";
    cmpBody = mine ? { target: mine.target, old: mine.old, new: mine.new } : null;
    document.querySelector(".cmp-grid").hidden = true;
    cmpStopped(LOST_CMP);
  }
}
window.addEventListener("popstate", route);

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
  if (msg.type === "verdict") {
    try { verdict(msg.report); gotVerdict = true; } catch (err) {
      console.error(err); $("result").hidden = true;
      failed = "The check finished, but this page couldn't show the result. Reload the page to see it.";
    }
    // After a refresh the result can arrive before we know whether this server can offer a fix.
    if (gotVerdict && !config) { const id = current; configReady.then(() => { if (current === id && gotVerdict) verdict(msg.report); }); }
    if (gotVerdict && pendingFix) { const id = pendingFix; pendingFix = null; followFix(id); }
    return;
  }
  if (msg.type === "cleanup") { $("cleanup").textContent = cleaned(msg.status, "Sandbox"); return; }
  if (msg.type === "error") { failed = msg.message; return; }
  if (msg.type === "end") {
    source.close(); connection(true); $("work").classList.remove("running"); $("finish").hidden = true;
    if (!gotVerdict) stopped(failed || "The check ended without a verdict. That's a problem on SafeRun's side, not something you did.");
  }
}

const cleaned = (status, what) => status === "deleted" ? `${what} deleted`
  : `${what} couldn't be deleted straight away. It deletes itself within 30 minutes.`;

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
  if (msg.stage === "verdict" || /^Clicking/.test(msg.note || "")) $("finish").hidden = true;   // wrapping up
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

// The check is over without a full look: don't leave "Untouched" reading like an all-clear.
function settleTray(unfinished) {
  if (!unfinished) return;
  const never = $("decoys").classList.contains("unplanted");
  for (const li of $("decoys").children) if (!li.className) li.querySelector("small").textContent = never ? "Never planted" : "Not touched so far";
  if (never) $("tray-count").textContent = "The check stopped before they were planted";
  else if (!$("decoys").querySelector(".sent, .opened")) $("tray-count").textContent = "None touched before the check stopped, which doesn't mean it's safe";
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
  const frame = setFrame(url), label = $("preview-label");
  $("frame-empty").hidden = true;
  const link = (text) => { const a = el("a", null, text); a.href = url; a.target = "_blank"; a.rel = "noopener noreferrer"; return a; };
  const reload = el("button", null, "Reload it"); reload.type = "button"; reload.onclick = () => preview({ url });
  const tell = (text) => {
    label.replaceChildren(`${text} `);
    // Some browsers block a preview inside a page; it still works in its own tab.
    if (/^https?:\/\//.test(url)) label.append(reload, " or ", link("open it in a new tab"));
  };
  // Judged from the address, not the config: after a refresh the preview can replay before the config loads.
  const local = /^https?:\/\/(127\.0\.0\.1|localhost)[:/]/.test(url);
  tell(`Live in the sandbox for up to 5 minutes.${local ? "" : " If Daytona shows a warning page, press Continue there."} Blank or showing an error?`);
  slowFrame = setTimeout(() => { if (!frame.hidden) tell("The app hasn't appeared yet. The check is still watching it. If it stays blank, press \"I'm done\" for the verdict. You can also:"); }, 20000);
  frame.onload = () => clearTimeout(slowFrame);
  $("finish").hidden = false;
}
let slowFrame = null;

// A new frame each time: changing the address of an old one adds a step to the browser's history,
// which breaks the back and forward buttons.
function setFrame(url) {
  clearTimeout(slowFrame);
  const old = $("frame"), frame = old.cloneNode(false);
  frame.removeAttribute("src"); frame.hidden = !url;
  if (url) frame.src = url;
  old.replaceWith(frame);
  return frame;
}

const LOOKED = ["malicious", "suspicious", "safe"];
function verdict(r) {
  $("finish").hidden = true;
  $("work").classList.remove("running");
  const name = r.target && r.target.name;
  if (name) $("run-title").textContent = `Checked ${name}${r.target.version ? " " + r.target.version : ""}`;
  $("stages").querySelector(".stage-note").textContent = `Finished in ${Math.round(r.seconds || 0)} seconds.`;
  setFrame(null); $("frame-empty").hidden = false;
  $("frame-empty").textContent = replaying ? "End of the recorded run." : "The sandbox is being deleted. The app is gone.";
  $("preview-label").textContent = "Stopped";
  const v = $("verdict"); v.className = `slab ${r.status}`;
  $("badge").textContent = LABEL[r.status] || "Incomplete";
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
    const td = el("td"); td.dataset.label = "Match"; td.append(row.match && !LOOKED.includes(r.status) ? el("span", "pill unknown", "Not known") : el("span", `pill ${row.match ? "yes" : "no"}`, row.match ? "✓ Yes" : "✕ No")); tr.append(td);
    tbody.append(tr);
  }
  $("claims").textContent = r.promise && r.promise.summary ? `Its description, summarised: ${r.promise.summary}` : "";
  const list = $("findings"); list.replaceChildren();
  if (!(r.findings || []).length) list.append(el("li", "dim", r.status === "safe" ? "Nothing worth flagging." : "SafeRun didn't see enough to judge it."));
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
  settleTray(!LOOKED.includes(r.status));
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
  if ($("finish").disabled) return;
  const id = current;
  $("finish").disabled = true;
  const res = await fetch(`/api/scans/${id}/finish`, { method: "POST" }).catch(() => null);
  $("finish").disabled = false;
  if (current !== id || gotVerdict || !$("stopped").hidden) return;   // it ended, or they left, meanwhile
  const note = $("stages").querySelector(".stage-note");
  if (res && res.status === 404 && await res.json().then((b) => b.detail, () => null)) return showLost();
  if (!res || !res.ok) {
    note.textContent = "Couldn't reach SafeRun to stop the check. Check your internet connection and press it again. " +
      "If you can't, the check finishes by itself within 5 minutes.";
    return;
  }
  $("finish").hidden = true;
  note.textContent = "Wrapping up: clicking through it once more, then writing the verdict…";
};
$("again").onclick = () => goHome();

// ---- Feature B: fix and prove
$("fix").onclick = async () => {
  $("fix").disabled = true; $("fix-error").textContent = "";
  belt($("fix-stages"), STAGE_NAMES_FIX); $("diffs").replaceChildren(); $("proof").hidden = true;
  const fixReplay = replaying && replays.find((x) => x.mode === "fix" && x.parent === replaying.name);
  if (fixReplay) {
    $("fix-live").hidden = false;
    if (fixSource) fixSource.close();
    fixProved = false;
    fixSource = follow(`/api/replays/${fixReplay.name}/events`, null, { message: fixHandle, lost() {}, link: (ok) => connection(ok, true) });
    return;
  }
  let body; const parent = current;
  try { body = await ask(`/api/scans/${parent}/fix`, {}, (text) => { $("fix-error").textContent = text; }); }
  catch (err) {
    if (current !== parent) return;
    $("fix").disabled = false;
    if (err.status === 404) fixLost(); else $("fix-error").textContent = err.message;
    return;
  }
  if (current !== parent) return;
  history.replaceState(null, "", `?scan=${parent}&fix=${body.id}`);
  followFix(body.id);
};

// A restart loses the check the fix belongs to as well, so it has to run again first.
function fixLost() {
  const again = el("button", "ghost", "Run the check again"); again.type = "button"; again.hidden = !currentTarget;
  again.onclick = () => { $("target").value = currentTarget; start(); };
  $("fix-error").replaceChildren(el("span", null, "SafeRun restarted and lost this check, so the fix wasn't proven. Treat the original code as unsafe. Run the check again, then press Fix and re-run. "), again);
}

function followFix(id) {
  $("fix").disabled = true; $("fix-error").textContent = ""; fixProved = false; fixId = id;
  $("fix-live").hidden = false;
  if (fixSource) fixSource.close();
  fixSource = follow(`/api/scans/${id}/events`, id, { message: fixHandle, link: (ok) => connection(ok), lost() {
    $("fix").disabled = false; $("fix-live").hidden = true; fixLost();
  } });
}

function fixHandle(msg) {
  if (msg.type === "stage") {
    step($("fix-stages"), msg);
  } else if (msg.type === "patch") {
    for (const e of msg.edits) $("diffs").append(diffView(e));
  } else if (msg.type === "verdict") {
    fixProved = true;
    proof(msg.report);
  } else if (msg.type === "cleanup") {
    $("cleanup").textContent = cleaned(msg.status, "Fix sandbox");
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
  // The result and its next step, not the code changes, are what the person needs to see first.
  if (!$("fix-live").hidden) show($("proof"));
}

// ---- Feature C: release watch
let cmpBody = null;
const LOST_CMP = "SafeRun lost this comparison. That happens when the site restarts, or when the comparison is old.";
async function startCompare(e) {
  if (e) e.preventDefault();
  if (starting) return;
  const again = $("intro").hidden;
  const say = (text) => { if (!again) $("cmp-error").textContent = text; else if ($("cmp-stopped").hidden) siteStatus(text); else $("cmp-stopped-why").textContent = text; };
  const body = { target: $("cmp-target").value.trim(), old: $("cmp-old").value.trim(), new: $("cmp-new").value.trim() };
  say(again ? "Starting it again…" : "");
  if (!body.target || !body.old || !body.new) { say("Fill in the package or repo and both versions."); return; }
  starting = true; $("cmp-go").disabled = $("cmp-stopped-again").disabled = true;
  const from = location.href;
  try {
    const out = await ask("/api/compare", body, say);
    replaying = null;
    remember({ id: out.id, mode: "compare", ...body });
    if (location.href !== from) return resume();
    beginCompare(out.id, body);
  } catch (err) { if (location.href === from) say(err.message); } finally {
    starting = false; $("cmp-go").disabled = $("cmp-stopped-again").disabled = false;
  }
}

function cmpStopped(why) {
  if (cmpSource) cmpSource.close();
  connection(true);
  for (const side of ["old", "new"]) {
    const running = $(`cmp-${side}-stages`).querySelector(".stage.running");
    if (running) running.className = "stage failed";
    const note = $(`cmp-${side}-stages`).querySelector(".stage-note");
    if (note) note.textContent = "Stopped";
    if ($(`cmp-${side}-count`).textContent === "Waiting…") $(`cmp-${side}-count`).textContent = "Not checked";
  }
  $("cmp-stopped-why").textContent = why;
  $("cmp-stopped-again").hidden = !cmpBody || !cmpBody.target;
  $("cmp-stopped").hidden = false;
}
$("cmp-stopped-again").onclick = () => {
  $("cmp-target").value = cmpBody.target; $("cmp-old").value = cmpBody.old; $("cmp-new").value = cmpBody.new; startCompare();
};

function beginCompare(id, body, url) {
  if (source) source.close();
  cmpBody = body; siteStatus("");
  setAddress(url ? `?replay=${replaying.name}` : `?compare=${id}`);
  document.querySelector(".cmp-grid").hidden = false; $("cmp-stopped").hidden = true; $("cmp-error").textContent = "";
  $("intro").hidden = true; $("compare").hidden = false; $("cmp-result").hidden = true;
  $("replay-banner").hidden = !replaying;
  if (replaying) $("replay-banner").textContent = `Replay of a recorded run (${day(replaying.recorded)}, ${replaying.runner === "live" ? "real Daytona sandboxes" : "local stand-in sandboxes"}). Nothing is running now.`;
  $("cmp-title").textContent = `What changed between ${body.old} and ${body.new}?`;
  for (const side of ["old", "new"]) {
    $(`cmp-${side}-h`).textContent = `${nameOf(body.target)} ${body[side]}`;
    belt($(`cmp-${side}-stages`), STAGES); $(`cmp-${side}-count`).textContent = "Waiting…";
  }
  cmpFailed = "";
  const counts = {}; const sideOf = (v) => (v === body.old ? "old" : "new");
  if (cmpSource) cmpSource.close();
  cmpSource = follow(url || `/api/scans/${id}/events`, id, { lost: () => cmpStopped(LOST_CMP), link: (ok) => connection(ok, !!url), message(msg) {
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
    } else if (msg.type === "end") {
      cmpSource.close();
      if ($("cmp-result").hidden) cmpStopped(cmpFailed || "The comparison ended without a result. That's a problem on SafeRun's side, not something you did.");
    }
  } });
  window.scrollTo(0, 0);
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
$("cmp-again").onclick = () => goHome();

// ---- Replay mode: recorded real runs, clearly labelled
let gotReplays; const replaysReady = new Promise((done) => { gotReplays = done; });
async function loadReplays() {
  const res = await getJson("/api/replays");
  replays = res && res.ok ? res.body.replays : [];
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
  gotReplays(replays);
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
  const b = el("button", cls || "ghost", label); b.type = "button";
  b.onclick = async () => { b.disabled = true; try { await onclick(); } finally { b.disabled = false; } };   // one press, one action
  return b;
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

// Last, once everything above exists: show what the address names, then ask what this server can do.
route();
loadConfig();

// ---- Get SafeRun: copy the Claude Code install commands
for (const [button, source, note] of [["copy-plugin", "plugin-cmd", "copy-note"], ["copy-mcp", "mcp-cmd", "copy-mcp-note"]]) {
  $(button).onclick = async () => {
    try { await navigator.clipboard.writeText($(source).textContent); $(note).textContent = "Copied."; }
    catch { $(note).textContent = "Your browser blocked copying. Select the text and copy it by hand."; }
  };
}
