// SafeRun test-drive page. Everything shown from a scan is untrusted text, so it is
// only ever set with textContent, never innerHTML.
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };

const STAGES = { sandbox: "Sandbox", prepare: "Prepare", fetch: "Download", promise: "Read claims",
  lockdown: "Lock down", install: "Install", run: "Run", verdict: "Verdict" };
const DEMO_HINTS = { "sunny-weather": "weather app", "tidy-todo": "to-do app", "quick-stats": "CSV tool" };
let current = null, source = null, count = 0, config = null, fixSource = null;
let replays = [], replaying = null;

async function loadConfig() {
  const cfg = await fetch("/api/config").then((r) => r.json()).catch(() => null);
  if (!cfg) return;
  config = cfg;
  if (cfg.replays) loadReplays();
  $("mode").textContent = cfg.disabled ? "paused" : cfg.live ? "live sandboxes" : cfg.local_demos ? "local demo mode" : "live checks off";
  const box = $("demos");
  if (cfg.demos.length && (cfg.live || cfg.local_demos)) {
    box.append(el("span", "mono dim", "Or try a demo:"));
    for (const name of cfg.demos) {
      const b = el("button", null, `${name} · ${DEMO_HINTS[name] || "demo"}`);
      b.type = "button";
      b.onclick = () => { $("target").value = `demo:${name}`; start(); };
      box.append(b);
    }
    if (cfg.demos.includes("sunny-weather")) {
      const a = el("a", "mono dim", "Testing the browser extension? Download sunny-weather.zip");
      a.href = "/downloads/demo/sunny-weather.zip"; a.id = "demo-download";
      box.append(a);
    }
    for (const name of cfg.demos) {
      const vs = await fetch(`/api/demos/${name}/versions`).then((r) => r.json()).catch(() => ({ versions: [] }));
      if (vs.versions.length < 2) continue;
      const [oldV, newV] = vs.versions.slice(-2);
      const b = el("button", null, `${name} ${oldV} → ${newV}`); b.type = "button";
      b.onclick = () => { $("cmp-target").value = `demo:${name}`; $("cmp-old").value = oldV; $("cmp-new").value = newV; startCompare(); };
      $("cmp-demos").append(el("span", "mono dim", "Or try a demo:"), b);
    }
  }
}

async function start(e) {
  if (e) e.preventDefault();
  replaying = null;
  $("start-error").textContent = "";
  $("go").disabled = true;
  try {
    const res = await fetch("/api/scans", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target: $("target").value }) });
    const body = await res.json();
    if (!res.ok) throw new Error(body.detail || "Couldn't start the check.");
    begin(body.id);
  } catch (err) {
    $("start-error").textContent = err.message;
  } finally {
    $("go").disabled = false;
  }
}

function reset() {
  if (source) source.close();
  count = 0;
  $("stages").replaceChildren(); $("events").replaceChildren(el("li", "empty", "Waiting for the first thing it does…"));
  $("feed-count").textContent = "0 events";
  $("frame").hidden = true; $("frame").removeAttribute("src"); $("frame-empty").hidden = false;
  $("frame-empty").textContent = "The live app appears here once it starts. Command-line tools are run for you instead.";
  $("preview-label").textContent = "waiting to start";
  $("finish").hidden = true; $("result").hidden = true; $("cleanup").textContent = "";
  $("fixbox").hidden = true; $("fix-live").hidden = true; $("fix-error").textContent = ""; $("fix").disabled = false;
  $("fix-stages").replaceChildren(); $("diffs").replaceChildren(); $("proof").hidden = true;
}

function begin(id, url) {
  current = id;
  reset();
  $("intro").hidden = true; $("stages").hidden = false; $("work").hidden = false;
  $("replay-banner").hidden = !replaying;
  if (replaying) $("replay-banner").textContent = `Replay of a recorded run (${replaying.recorded}, ${replaying.runner === "live" ? "real Daytona sandbox" : "local stand-in sandbox"}). Nothing is running now.`;
  source = new EventSource(url || `/api/scans/${id}/events`);
  source.onmessage = (m) => handle(JSON.parse(m.data));
  source.onerror = () => { /* EventSource reconnects and resumes from the last id */ };
}

function handle(msg) {
  if (msg.type === "stage") return stage(msg);
  if (msg.type === "event") return addEvent(msg.event);
  if (msg.type === "preview") return preview(msg);
  if (msg.type === "promise") return;
  if (msg.type === "visits") {
    $("frame-empty").textContent = "SafeRun clicked through the app like a first-time visitor: " +
      msg.visits.map((v) => `${v.path} (${v.status || "no answer"})`).join(", ");
    $("preview-label").textContent = "auto-tested";
    return;
  }
  if (msg.type === "verdict") return verdict(msg.report);
  if (msg.type === "cleanup") { $("cleanup").textContent = `Sandbox ${msg.status === "deleted" ? "deleted" : "cleanup: " + msg.status}`; return; }
  if (msg.type === "error") { stage({ stage: "verdict", state: "failed", note: msg.message }); return; }
  if (msg.type === "end") { source.close(); $("finish").hidden = true; }
}

function stage({ stage: name, state, note }) {
  let pill = $("stages").querySelector(`.stage[data-stage="${name}"]`);
  if (!pill) { pill = el("span", "stage", STAGES[name] || name); pill.dataset.stage = name; $("stages").append(pill); }
  pill.className = `stage ${state}`;
  let line = $("stage-note");
  if (!line) { line = el("div", "stage-note"); line.id = "stage-note"; $("stages").append(line); }
  $("stages").append(line);
  if (note) line.textContent = note;
}

function addEvent(ev) {
  const list = $("events");
  if (!count) list.replaceChildren();
  count += 1;
  $("feed-count").textContent = `${count} event${count === 1 ? "" : "s"}`;
  const cls = ev.leaks && ev.leaks.length ? "leak" : ev.bait ? "bait" : ["connect", "send", "dns"].includes(ev.kind) ? "net" : "";
  const li = el("li", cls); li.id = `ev-${ev.id}`;
  li.append(el("span", "id", ev.id));
  const body = el("span", "says", ev.says || `${ev.kind} ${ev.target}`);
  body.append(el("span", "meta", [ev.phase, ev.program, ev.kind].filter(Boolean).join(" · ")));
  li.append(body);
  list.prepend(li);
}

function preview({ url }) {
  if (replaying) {
    $("frame-empty").textContent = "In the recorded run the live app opened here, and the tester clicked Forecast. The sandbox is gone now, so the app can't be shown.";
    $("preview-label").textContent = "recorded";
    return;
  }
  const frame = $("frame");
  frame.src = url; frame.hidden = false; $("frame-empty").hidden = true;
  $("preview-label").textContent = "live in the sandbox · Daytona may show a warning page first, press Continue";
  $("finish").hidden = false;
}

function verdict(r) {
  $("finish").hidden = true;
  const note = $("stage-note"); if (note) note.textContent = `Finished in ${Math.round(r.seconds || 0)} seconds.`;
  $("frame").hidden = true; $("frame").removeAttribute("src"); $("frame-empty").hidden = false;
  $("frame-empty").textContent = replaying ? "End of the recorded run." : "The sandbox is being deleted. The app is gone.";
  $("preview-label").textContent = "stopped";
  const v = $("verdict"); v.className = `verdict ${r.status}`;
  $("badge").textContent = { malicious: "Malicious", suspicious: "Suspicious", safe: "No concerns found", incomplete: "Incomplete" }[r.status] || r.status;
  const x = r.explanation || {};
  $("headline").textContent = x.headline || "";
  $("summary").textContent = x.summary || "";
  $("next").textContent = x.next_step || "";
  $("ai-note").textContent = r.ai && r.ai.explanation ? "Explained by AI from the evidence. The verdict itself comes from fixed rules."
    : "Verdict from fixed rules. AI explanation unavailable, so a standard wording is shown.";
  const tbody = $("promise").querySelector("tbody"); tbody.replaceChildren();
  for (const row of r.promise_table || []) {
    const tr = el("tr");
    tr.append(el("td", null, row.aspect), el("td", null, row.promised), el("td", null, row.observed));
    const td = el("td"); td.append(el("span", `pill ${row.match ? "yes" : "no"}`, row.match ? "✓ matches" : "✕ doesn't")); tr.append(td);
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
  const bait = $("bait"); bait.replaceChildren();
  for (const b of r.bait || []) bait.append(el("li", null, `${b.label} · ${b.path}`));
  for (const n of r.notes || []) list.append(el("li", "dim", n));
  const fixReplay = replaying && replays.find((x) => x.mode === "fix" && x.parent === replaying.name);
  $("fixbox").hidden = !(["malicious", "suspicious"].includes(r.status) && ((config && config.ai && !replaying) || fixReplay));
  $("result").hidden = false;
  $("result").scrollIntoView({ behavior: "smooth", block: "start" });
}

function jump(id) {
  const li = document.getElementById(`ev-${id}`);
  if (!li) return;
  document.querySelectorAll(".events li.cited").forEach((n) => n.classList.remove("cited"));
  li.classList.add("cited");
  li.scrollIntoView({ behavior: "smooth", block: "center" });
}

$("start").addEventListener("submit", start);
$("finish").onclick = async () => { $("finish").disabled = true; await fetch(`/api/scans/${current}/finish`, { method: "POST" }); $("finish").disabled = false; };
$("again").onclick = () => { replaying = null; $("replay-banner").hidden = true; reset(); $("intro").hidden = false; $("stages").hidden = true; $("work").hidden = true; window.scrollTo(0, 0); };
loadConfig();
// Follow a check that was started elsewhere, such as by the browser extension.
const followId = new URLSearchParams(location.search).get("scan");
if (followId && /^[0-9a-f]{12}$/.test(followId)) begin(followId);

// ---- Feature B: fix and prove
const STAGE_NAMES_FIX = { ...STAGES, patch: "AI patch" };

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
  const res = await fetch(`/api/scans/${current}/fix`, { method: "POST" });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) { $("fix-error").textContent = body.detail || "Couldn't start the fix."; $("fix").disabled = false; return; }
  $("fix-live").hidden = false;
  if (fixSource) fixSource.close();
  fixSource = new EventSource(`/api/scans/${body.id}/events`);
  fixSource.onmessage = (m) => fixHandle(JSON.parse(m.data));
};

function fixHandle(msg) {
  if (msg.type === "stage") {
    let pill = document.querySelector(`#fix-stages .stage[data-stage="${msg.stage}"]`);
    if (!pill) { pill = el("span", "stage", STAGE_NAMES_FIX[msg.stage] || msg.stage); pill.dataset.stage = msg.stage; $("fix-stages").append(pill); }
    pill.className = `stage ${msg.state}`;
    let line = $("fix-note");
    if (!line) { line = el("div", "stage-note"); line.id = "fix-note"; }
    $("fix-stages").append(line);
    if (msg.note) line.textContent = msg.note;
  } else if (msg.type === "patch") {
    for (const e of msg.edits) $("diffs").append(diffView(e));
  } else if (msg.type === "verdict") {
    proof(msg.report);
  } else if (msg.type === "cleanup") {
    $("cleanup").textContent = `Fix sandbox ${msg.status === "deleted" ? "deleted" : "cleanup: " + msg.status}`;
  } else if (msg.type === "error") {
    $("fix-error").textContent = msg.message;
  } else if (msg.type === "end") {
    fixSource.close();
  }
}

function diffView(edit) {
  const box = el("div", "diff");
  const head = el("div", "diff-head");
  head.append(el("span", "mono", edit.path), el("span", "dim", edit.why || ""));
  const pre = el("pre");
  for (const line of (edit.diff || "").split("\n")) {
    if (line.startsWith("+++") || line.startsWith("---")) continue;
    const cls = line.startsWith("+") ? "add" : line.startsWith("-") ? "del" : line.startsWith("@@") ? "hunk" : "";
    pre.append(el("span", cls, line + "\n"));
  }
  box.append(head, pre);
  return box;
}

const LABEL = { malicious: "Malicious", suspicious: "Suspicious", safe: "No concerns found", incomplete: "Incomplete" };
function proof(r) {
  const fix = r.fix || {};
  $("proof").hidden = false;
  if ($("fix-note")) $("fix-note").textContent = `Finished in ${Math.round(r.seconds || 0)} seconds.`;
  const b = $("proof-before"), a = $("proof-after");
  b.className = `badge mono ${fix.before || ""}`; b.textContent = LABEL[fix.before] || "–";
  a.className = `badge mono ${r.status}`; a.textContent = LABEL[r.status] || r.status;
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
}

// ---- Feature C: release watch
let cmpSource = null;
async function startCompare(e) {
  if (e) e.preventDefault();
  replaying = null;
  $("cmp-error").textContent = ""; $("cmp-go").disabled = true;
  const body = { target: $("cmp-target").value, old: $("cmp-old").value.trim(), new: $("cmp-new").value.trim() };
  try {
    const res = await fetch("/api/compare", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const out = await res.json();
    if (!res.ok) throw new Error(out.detail || "Couldn't start the comparison.");
    beginCompare(out.id, body);
  } catch (err) { $("cmp-error").textContent = err.message; } finally { $("cmp-go").disabled = false; }
}

function beginCompare(id, body, url) {
  $("intro").hidden = true; $("compare").hidden = false; $("cmp-result").hidden = true;
  $("replay-banner").hidden = !replaying;
  if (replaying) $("replay-banner").textContent = `Replay of a recorded run (${replaying.recorded}, ${replaying.runner === "live" ? "real Daytona sandboxes" : "local stand-in sandboxes"}). Nothing is running now.`;
  $("cmp-title").textContent = `What changed between ${body.old} and ${body.new}?`;
  for (const side of ["old", "new"]) {
    $(`cmp-${side}-h`).textContent = `${body.target.replace("demo:", "")} ${body[side]}`;
    $(`cmp-${side}-stages`).replaceChildren(); $(`cmp-${side}-count`).textContent = "Waiting…";
  }
  const counts = {}; const sideOf = (v) => (v === body.old ? "old" : "new");
  if (cmpSource) cmpSource.close();
  cmpSource = new EventSource(url || `/api/scans/${id}/events`);
  cmpSource.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    const side = msg.version ? sideOf(msg.version) : null;
    if (msg.type === "stage" && side) {
      const host = $(`cmp-${side}-stages`);
      let pill = host.querySelector(`[data-stage="${msg.stage}"]`);
      if (!pill) { pill = el("span", "stage", STAGES[msg.stage] || msg.stage); pill.dataset.stage = msg.stage; host.append(pill); }
      pill.className = `stage ${msg.state}`;
    } else if (msg.type === "event" && side) {
      counts[side] = (counts[side] || 0) + 1;
      $(`cmp-${side}-count`).textContent = `${counts[side]} things seen · latest: ${msg.event.says}`;
    } else if (msg.type === "compare") {
      showDiff(msg.diff);
    } else if (msg.type === "error") {
      $("cmp-title").textContent = msg.message;
    } else if (msg.type === "end") { cmpSource.close(); }
  };
}

function showDiff(d) {
  $("cmp-result").hidden = false;
  $("cmp-result").className = `verdict ${d.verdict === "riskier" ? "malicious" : d.verdict === "safer" ? "safe" : ""}`;
  $("cmp-old-l").textContent = d.old; $("cmp-new-l").textContent = d.new;
  for (const [id, st] of [["cmp-old-b", d.old_status], ["cmp-new-b", d.new_status]]) {
    $(id).className = `badge mono ${st}`; $(id).textContent = LABEL[st] || st;
  }
  $("cmp-headline").textContent = d.verdict === "riskier" ? `Don't update: ${d.new} does risky things ${d.old} didn't`
    : d.verdict === "safer" ? `${d.new} dropped risky behaviour` : "No new risky behaviour in the update";
  const add = $("cmp-added"); add.replaceChildren();
  for (const x of d.added) { const li = el("li", x.level === "info" ? "" : "bad"); li.append(el("span", `lvl ${x.level}`, x.level === "info" ? "new" : x.level), el("span", null, `New in ${d.new}: ${x.text}`)); add.append(li); }
  const rem = $("cmp-removed"); rem.replaceChildren();
  for (const x of d.removed) rem.append(el("li", "ok", `Gone in ${d.new}: ${x.text}`));
  $("cmp-same").textContent = `${d.same} behaviour(s) the same in both. Each version ran in its own fresh sandbox with the same fake secrets and the same clicks.`;
  $("compare").scrollIntoView({ behavior: "smooth" });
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
    const what = r.mode === "compare" ? `${r.target} ${r.versions.join(" → ")}` : r.target;
    const b = el("button", null, `▶ ${what} · ${r.mode === "compare" ? "release watch" : "test drive"} · ${r.runner === "live" ? "Daytona" : "local"} · ${r.recorded}`);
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
    begin(null, url);
  }
}
