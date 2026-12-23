// The check page. Everything from the scan is untrusted text, so it is set with textContent only.
import { DEFAULT_SERVER, checkable } from "./rules.js";

const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
const url = params.get("url") || "";
const STAGES = { sandbox: "Starting the sandbox", prepare: "Planting fake secrets", fetch: "Downloading it inside the sandbox",
  promise: "Reading what it claims to do", lockdown: "Cutting off the internet", install: "Installing it",
  run: "Running it and clicking through", verdict: "Deciding" };
const LABEL = { malicious: "Malicious", suspicious: "Suspicious", safe: "No concerns found", incomplete: "Couldn't finish" };
let events = 0, done = false;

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

function showVerdict(r) {
  done = true;
  $("spinner").hidden = true;
  setStage("Check finished", `${Math.round(r.seconds || 0)} seconds in a throwaway sandbox.`);
  const box = $("verdict"); box.hidden = false; box.className = `verdict ${r.status}`;
  $("badge").textContent = LABEL[r.status] || r.status;
  const x = r.explanation || {};
  $("headline").textContent = x.headline || "";
  $("summary").textContent = x.summary || "";
  const list = $("findings"); list.replaceChildren();
  for (const f of (r.findings || []).filter((f) => f.severity !== "info").slice(0, 6)) {
    const li = document.createElement("li"); li.textContent = f.title; list.append(li);
  }
  if (r.status === "incomplete") {
    // Say why there is no verdict, and that it is not an all-clear.
    for (const n of (r.notes || []).slice(0, 3)) { const li = document.createElement("li"); li.textContent = n; list.append(li); }
    $("summary").textContent = "SafeRun couldn't finish checking this, so it is not an all-clear. " + ($("summary").textContent || "");
  }
  const risky = ["malicious", "suspicious"].includes(r.status);
  $("download").disabled = false;
  $("download").textContent = risky ? "Download anyway (not recommended)" : r.status === "safe" ? "Download" : "Download anyway";
  $("download").className = risky ? "ghost danger" : "primary";
  $("cancel").className = risky ? "primary" : "ghost";
  if (r.status === "safe") $("summary").textContent += " No concerns found means nothing bad showed up in this run, not that it is guaranteed safe.";
}

function fail(message) {
  done = true;
  $("spinner").hidden = true;
  setStage("SafeRun couldn't check this download", "Nothing was downloaded. You can still choose to download it without a check.");
  $("error").textContent = message;
  $("download").disabled = false; $("download").textContent = "Download without a check"; $("download").className = "ghost danger";
}

async function main() {
  $("source").textContent = url;
  $("file").textContent = params.get("name") ? `Checking ${params.get("name").split(/[\\/]/).pop()}` : "Checking your download";
  if (!checkable(url)) return fail("This isn't a download SafeRun knows how to check.");
  const { server = DEFAULT_SERVER } = await chrome.storage.sync.get("server");
  let res, body = {};
  try {
    res = await fetch(`${server}/api/scans`, { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target: url, interactive: false }) });
  } catch {
    return fail(navigator.onLine === false
      ? "You seem to be offline, so SafeRun couldn't check this download. Check your internet connection, then reload this tab."
      : `Couldn't reach SafeRun at ${server}. Check your internet connection and reload this tab. You can change the address in the extension's settings.`);
  }
  try { body = await res.json(); } catch { /* the host's own error page */ }
  if (!res.ok) {
    if (typeof body.detail === "string") return fail(body.detail);
    if ([502, 503, 504].includes(res.status)) return fail("SafeRun is waking up or restarting. Wait about 30 seconds, then reload this tab.");
    return fail(`SafeRun couldn't start the check (error ${res.status}). Reload this tab to try again.`);
  }
  $("report").href = `${server}/?scan=${body.id}`; $("report").hidden = false;
  const source = new EventSource(`${server}/api/scans/${body.id}/events`);
  source.onopen = () => { if (!done) $("error").textContent = ""; };
  source.onerror = async () => {
    // EventSource retries by itself; a check the server no longer knows was lost in a restart.
    const status = await fetch(`${server}/api/scans/${body.id}`).then((r) => r.status).catch(() => 0);
    if (status === 404 && !done) {
      source.close();
      fail("The check was lost because SafeRun restarted, so there is no verdict. Reload this tab to check it again.");
    } else if (!done) {
      $("error").textContent = navigator.onLine === false
        ? "You're offline. The check keeps running; this tab catches up when your internet is back."
        : "Lost the connection to SafeRun. Reconnecting…";
    }
  };
  source.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (msg.type === "stage" && msg.state === "running") setStage(STAGES[msg.stage] || msg.stage);
    else if (msg.type === "event") showEvent(msg.event);
    else if (msg.type === "visits") setStage("Clicked through the app", msg.visits.map((v) => v.path).join(", "));
    else if (msg.type === "verdict") showVerdict(msg.report);
    else if (msg.type === "cleanup") $("cleanup").textContent = msg.status === "deleted" ? "The sandbox has been deleted." : `Sandbox cleanup: ${msg.status}`;
    else if (msg.type === "error") $("error").textContent = msg.message;
    else if (msg.type === "end") {
      source.close();
      if (!done) fail(`${$("error").textContent || "The check ended without a verdict."} Reload this tab to check it again.`);
    }
  };
}

$("download").onclick = async () => {
  $("download").disabled = true;
  const answer = await chrome.runtime.sendMessage({ type: "download", url });
  setStage(answer && answer.ok ? "Downloading now" : "Chrome refused the download", "You can close this tab.");
};
$("cancel").onclick = () => window.close();
main();
