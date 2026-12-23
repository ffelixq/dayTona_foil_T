// The check page. Everything from the scan is untrusted text, so it is set with textContent only.
// Whatever goes wrong here ends in fail(), which says what happened and what to do, and never looks like a pass.
import { checkable, currentServer } from "./rules.js";

const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
const url = params.get("url") || "";
const STAGES = { sandbox: "Starting the sandbox", prepare: "Planting fake secrets", fetch: "Downloading it inside the sandbox",
  promise: "Reading what it claims to do", lockdown: "Cutting off the internet", install: "Installing it",
  run: "Running it and clicking through", verdict: "Deciding" };
const LABEL = { malicious: "Malicious", suspicious: "Suspicious", safe: "No concerns found", incomplete: "Not fully checked" };

// Tests shorten these with ?pace=0.05.
const pace = Math.min(1, Math.max(0.01, Number(params.get("pace")) || 1));
const WAKE_MS = 60000 * pace;       // a sleeping or restarting SafeRun gets this long to answer
const RETRY_MS = 3000 * pace;
const BUSY_MS = 5 * 60000 * pace;   // how long to queue for a free sandbox
const LIMIT_MS = 12 * 60000 * pace; // longest a whole check may take
const ANSWER_MS = 20000 * pace;     // longest a single request may take

const wait = (ms) => new Promise((r) => setTimeout(r, ms));
let server = "", events = 0, done = false, finished = false, lastError = "";

class Stop extends Error { constructor(why, next, stranger = false) { super(why); this.next = next; this.stranger = stranger; } }
const RELOAD = "Press Try again.";

function setStage(text, detail) { $("stage").textContent = text; if (detail != null) $("detail").textContent = detail; }

function showEvent(ev) {
  const bad = (ev.leaks && ev.leaks.length) || ev.bait;
  if (!bad && events > 40) return;
  events += 1;
  const li = document.createElement("li");
  li.className = ev.leaks && ev.leaks.length ? "leak" : ev.bait ? "bait" : "";
  li.textContent = ev.says || `${ev.kind} ${ev.target}`;
  $("feed").prepend(li);
}

function buttons({ label, risky }) {
  $("download").disabled = false;
  $("download").textContent = label;
  $("download").className = risky ? "ghost danger" : "primary";
  $("cancel").className = risky ? "primary" : "ghost";
}

function showVerdict(r) {
  const known = Object.hasOwn(LABEL, r.status);
  const status = known ? r.status : "incomplete";
  done = true;
  $("spinner").hidden = true;
  $("error").textContent = "";
  setStage(status === "incomplete" ? "SafeRun couldn't finish this check" : "Check finished",
    `${Math.round(r.seconds || 0)} seconds in a throwaway sandbox.`);
  const box = $("verdict"); box.hidden = false; box.className = `verdict ${status}`;
  $("badge").textContent = LABEL[status];
  const x = r.explanation || {};
  $("headline").textContent = x.headline || "";
  $("summary").textContent = x.summary || "";
  const list = $("findings"); list.replaceChildren();
  const lines = (r.findings || []).filter((f) => f.severity !== "info").slice(0, 6).map((f) => f.title);
  if (status === "incomplete") {
    $("summary").textContent = "This is not an all-clear: something stopped the check, so harmful behaviour could have been missed. "
      + "Cancel unless you trust where it came from.";
    lines.push(...(r.notes || []).slice(0, 3));
  }
  for (const text of lines) { const li = document.createElement("li"); li.textContent = text; list.append(li); }
  $("again").hidden = status !== "incomplete";
  if (status === "safe") {
    $("summary").textContent += " No concerns found means nothing bad showed up in this run, not that it is guaranteed safe.";
    buttons({ label: "Download", risky: false });
  } else {
    buttons({ label: status === "incomplete" ? "Download without a full check" : "Download anyway (not recommended)", risky: true });
  }
}

function fail(why, next = RELOAD) {
  if (done) return;
  done = true;
  $("spinner").hidden = true;
  setStage("Not checked", "Nothing was downloaded, and SafeRun has no verdict on this file.");
  $("error").textContent = `${why.replace(/[.\s]*$/, "")}. ${next}`;
  $("again").hidden = false;
  buttons({ label: "Download without a check", risky: true });
}

const offline = () => navigator.onLine === false;
const local = () => /^http:/.test(server);
function silent() {
  if (offline()) return new Stop("You're offline, so SafeRun couldn't be reached", "Check your internet connection, then press Try again.");
  return new Stop(`SafeRun isn't answering at ${server}`, local()
    ? "Start SafeRun on this computer, or change the address in the extension's settings, then press Try again."
    : "It may be restarting. Wait a minute, then press Try again.");
}

// One request. Returns {status, body, wait}; status 0 means no usable answer (offline, asleep, restarting).
async function ask(path, options = {}) {
  let res;
  try { res = await fetch(server + path, { ...options, signal: AbortSignal.timeout(ANSWER_MS) }); } catch { return { status: 0 }; }
  let body = null;
  try { body = await res.json(); } catch { /* not SafeRun's own answer */ }
  if (!body || typeof body !== "object") {
    if (res.status >= 500) return { status: 0 };   // the host's own page while SafeRun starts
    throw new Stop(`Something answered at ${server}, but it isn't SafeRun`, "Check the address in the extension's settings, then press Try again.", true);
  }
  return { status: res.status, body, wait: Number(res.headers.get("Retry-After")) || 0 };
}

async function wake() {
  const end = Date.now() + WAKE_MS;
  for (;;) {
    const answer = await ask("/api/config");
    if (answer.status === 200 && "live" in answer.body) return;
    if (answer.status) throw new Stop(`Something answered at ${server}, but it isn't SafeRun`, "Check the address in the extension's settings, then press Try again.");
    if (offline() || local() || Date.now() > end) throw silent();
    setStage("Waking SafeRun up", "It sleeps when nobody is using it. This can take up to a minute.");
    await wait(RETRY_MS);
  }
}

async function start() {
  const end = Date.now() + BUSY_MS;
  for (;;) {
    const answer = await ask("/api/scans", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target: url, interactive: false }) });
    if (answer.status === 201 && /^[0-9a-f]{12}$/.test(answer.body.id)) return answer.body.id;
    if (!answer.status) throw silent();
    const detail = typeof answer.body.detail === "string" ? answer.body.detail : "";
    const busy = answer.status === 429 && answer.wait > 0 && answer.wait <= 60;
    if (!busy) {
      if (answer.status === 429) throw new Stop(detail || "SafeRun's limit for checks is used up", "Try again after that, or cancel this download.");
      if (answer.status === 400) throw new Stop(detail || "SafeRun can't check this link", "Cancel unless you trust where it came from.");
      throw new Stop(detail || `SafeRun couldn't start the check (error ${answer.status})`);
    }
    if (Date.now() > end) throw new Stop("Every sandbox stayed busy with other checks", "Wait a few minutes, then press Try again.");
    setStage("Waiting for a free sandbox", "Other checks are running. Yours starts by itself, so keep this tab open.");
    await wait(Math.min(answer.wait * 1000 * pace, 10000));
  }
}

// Follows the live feed. The feed can drop at any time, so what counts is GET /api/scans/{id}.
async function follow(id) {
  let source = null, seenUpTo = -1, silentSince = 0;
  const end = Date.now() + LIMIT_MS;
  const listen = () => {
    source = new EventSource(`${server}/api/scans/${id}/events`);
    source.onmessage = (m) => {
      let msg;
      try { msg = JSON.parse(m.data); } catch { return; }
      if (typeof msg.seq === "number") { if (msg.seq <= seenUpTo) return; seenUpTo = msg.seq; }   // replayed after a reconnect
      if (msg.type === "stage" && msg.state === "running" && !done) setStage(STAGES[msg.stage] || msg.stage, "");
      else if (msg.type === "stage" && msg.state === "failed" && msg.note) lastError = msg.note;
      else if (msg.type === "event") showEvent(msg.event);
      else if (msg.type === "visits" && !done) setStage("Clicked through the app", msg.visits.map((v) => v.path).join(", "));
      else if (msg.type === "verdict") showVerdict(msg.report);
      else if (msg.type === "cleanup") $("cleanup").textContent = msg.status === "deleted" ? "The sandbox has been deleted." : `Sandbox cleanup: ${msg.status}`;
      else if (msg.type === "error") lastError = msg.message;
      else if (msg.type === "end") { finished = true; source.close(); }
    };
    source.onerror = () => source.close();   // reopened below, once SafeRun answers again
  };
  listen();
  while (!finished) {
    await wait(RETRY_MS);
    if (finished) break;
    if (Date.now() > end) {
      source.close();
      throw new Stop("The check took too long and was given up", "Press Try again, or open the full report to see how far it got.");
    }
    if (source.readyState !== EventSource.CLOSED && !silentSince) continue;
    const answer = await ask(`/api/scans/${id}`).catch((stop) => { if (stop.stranger) return { status: 0 }; throw stop; });
    if (answer.status === 404) return false;   // lost in a restart
    if (answer.status === 200) {
      silentSince = 0;
      if (!done) $("error").textContent = "";
      if (answer.body.done) {
        lastError = answer.body.error || lastError;
        if (!done && answer.body.report && answer.body.report.status) showVerdict(answer.body.report);
        break;
      }
      if (source.readyState === EventSource.CLOSED) listen();
      continue;
    }
    if (done) break;   // the verdict is already on screen
    silentSince = silentSince || Date.now();
    if (Date.now() - silentSince > WAKE_MS) { source.close(); throw silent(); }
    $("error").textContent = offline() ? "You're offline. The check is still running; this page catches up when you're back online."
      : "Lost the connection to SafeRun. Reconnecting…";
  }
  source.close();
  if (!done) fail(lastError || "The check ended without a verdict");
  return true;
}

async function main() {
  $("source").textContent = url;
  $("file").textContent = params.get("name") ? `Checking ${params.get("name").split(/[\\/]/).pop()}` : "Checking your download";
  try {
    server = await currentServer();
    if (!checkable(url, server)) {
      throw new Stop("SafeRun doesn't know how to check this kind of download", "It can check GitHub ZIPs and npm or PyPI files. Cancel unless you trust where it came from.");
    }
    await wake();
    for (let attempt = 0; ; attempt += 1) {
      const id = await start();
      $("report").href = `${server}/?scan=${id}`; $("report").hidden = false;
      if (await follow(id)) return;
      if (done) return;
      $("report").hidden = true;
      if (attempt) throw new Stop("The check was lost twice because SafeRun restarted", "Wait a minute, then press Try again.");
      $("feed").replaceChildren(); events = 0;
      setStage("Starting the check again", "SafeRun restarted and lost the first try.");
      await wake();
    }
  } catch (problem) {
    if (problem instanceof Stop) fail(problem.message, problem.next);
    else fail(`Something went wrong in the extension (${problem && problem.name})`);
  }
}

const REASONS = [[/^NETWORK/, "the connection dropped"], [/^SERVER/, "the site refused or no longer has the file"],
  [/^FILE_NO_SPACE/, "your disk is full"], [/^FILE/, "Chrome couldn't save the file"], [/^USER/, "it was cancelled"]];

$("download").onclick = async () => {
  $("download").disabled = true;
  const answer = await chrome.runtime.sendMessage({ type: "download", url }).catch(() => null);
  const failed = (why) => {
    setStage("The download didn't finish", `Chrome says: ${why}. Press the button to try the download again.`);
    $("download").disabled = false;
  };
  if (!answer || !answer.ok) return failed((answer && answer.why) || "it couldn't start");
  setStage("Downloading now", "Keep this tab open until it finishes.");
  const report = (item) => {
    if (item.state === "complete") setStage("Downloaded", "It's in your Downloads folder. You can close this tab.");
    else if (item.state === "interrupted") failed((REASONS.find(([r]) => r.test(item.error || "")) || [0, "it was interrupted"])[1]);
  };
  chrome.downloads.onChanged.addListener((change) => {
    if (change.id === answer.id && change.state) report({ state: change.state.current, error: change.error && change.error.current });
  });
  const [now] = await chrome.downloads.search({ id: answer.id });
  if (now) report(now);
};
$("cancel").onclick = () => window.close();
$("again").onclick = () => location.reload();
main();
