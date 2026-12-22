// SafeRun test-drive page. Everything shown from a scan is untrusted text, so it is
// only ever set with textContent, never innerHTML.
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };

const STAGES = { sandbox: "Sandbox", prepare: "Prepare", fetch: "Download", promise: "Read claims",
  lockdown: "Lock down", install: "Install", run: "Run", verdict: "Verdict" };
const DEMO_HINTS = { "sunny-weather": "weather app", "tidy-todo": "to-do app", "quick-stats": "CSV tool" };
let current = null, source = null, count = 0;

async function loadConfig() {
  const cfg = await fetch("/api/config").then((r) => r.json()).catch(() => null);
  if (!cfg) return;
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
  }
}

async function start(e) {
  if (e) e.preventDefault();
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
}

function begin(id) {
  current = id;
  reset();
  $("intro").hidden = true; $("stages").hidden = false; $("work").hidden = false;
  source = new EventSource(`/api/scans/${id}/events`);
  source.onmessage = (m) => handle(JSON.parse(m.data));
  source.onerror = () => { /* EventSource reconnects and resumes from the last id */ };
}

function handle(msg) {
  if (msg.type === "stage") return stage(msg);
  if (msg.type === "event") return addEvent(msg.event);
  if (msg.type === "preview") return preview(msg);
  if (msg.type === "promise") return;
  if (msg.type === "verdict") return verdict(msg.report);
  if (msg.type === "cleanup") { $("cleanup").textContent = `Sandbox ${msg.status === "deleted" ? "deleted" : "cleanup: " + msg.status}`; return; }
  if (msg.type === "error") { stage({ stage: "verdict", state: "failed", note: msg.message }); return; }
  if (msg.type === "end") { source.close(); $("finish").hidden = true; }
}

function stage({ stage: name, state, note }) {
  let pill = document.querySelector(`.stage[data-stage="${name}"]`);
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
  const frame = $("frame");
  frame.src = url; frame.hidden = false; $("frame-empty").hidden = true;
  $("preview-label").textContent = "live in the sandbox";
  $("finish").hidden = false;
}

function verdict(r) {
  $("finish").hidden = true;
  const note = $("stage-note"); if (note) note.textContent = `Finished in ${Math.round(r.seconds || 0)} seconds.`;
  $("frame").hidden = true; $("frame").removeAttribute("src"); $("frame-empty").hidden = false;
  $("frame-empty").textContent = "The sandbox is being deleted. The app is gone.";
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
$("again").onclick = () => { reset(); $("intro").hidden = false; $("stages").hidden = true; $("work").hidden = true; window.scrollTo(0, 0); };
loadConfig();
