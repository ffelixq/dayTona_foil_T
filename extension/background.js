// Holds checkable downloads, opens the check page, and starts the download only after the
// person has seen the verdict and pressed the download button.
import { checkable, currentServer, DEFAULT_SERVER } from "./rules.js";

const approved = new Set();   // URLs the person chose to download after the check
const seen = new Set();       // download ids already dealt with
let server = DEFAULT_SERVER;
const ready = currentServer().then((s) => { server = s; }).catch(() => {});
chrome.storage.onChanged.addListener((change) => { if (change.server) server = change.server.newValue || DEFAULT_SERVER; });

function badge(text, title, color = "#8a8a8a") {
  chrome.action.setBadgeBackgroundColor({ color });
  chrome.action.setBadgeText({ text });
  chrome.action.setTitle({ title });
}

function isApproved(item) {
  for (const url of [item.url, item.finalUrl]) {
    if (url && approved.has(url)) { approved.delete(url); return true; }
  }
  return false;
}

function hold(item, url) {
  // Stop it before the file reaches the Downloads folder. If a tiny file already finished,
  // delete it from disk too.
  chrome.downloads.cancel(item.id, () => {
    void chrome.runtime.lastError;   // already finished: handled below
    chrome.downloads.search({ id: item.id }, ([now]) => {
      const erase = () => {
        const kept = chrome.runtime.lastError;
        if (kept) {
          badge("!", "SafeRun couldn't remove a download it was holding, so an unchecked file may be in your Downloads "
            + "folder. Don't open it until its check has finished.", "#c8102e");
        } else chrome.downloads.erase({ id: item.id });
      };
      if (now && now.state === "complete" && now.exists !== false) chrome.downloads.removeFile(item.id, erase); else erase();
    });
  });
  badge("", "SafeRun");
  const name = (item.filename || url).split(/[\\/]/).pop();
  chrome.tabs.create({ url: chrome.runtime.getURL(`check.html?url=${encodeURIComponent(url)}&name=${encodeURIComponent(name)}`) });
}

function decide(item) {
  if (seen.has(item.id)) return;
  seen.add(item.id);
  if (isApproved(item)) return;
  const url = [item.url, item.finalUrl].find((u) => checkable(u, server));
  if (url) return hold(item, url);
  badge("?", "Your last download was NOT checked. SafeRun can only check GitHub ZIPs and npm or PyPI files so far. "
    + "Open it only if you trust where it came from.");
}

// onCreated fires first; onDeterminingFilename keeps the file out of the Downloads folder
// until we've decided. Both go through decide(), which acts once per download.
chrome.downloads.onCreated.addListener((item) => { ready.then(() => decide(item)); });
chrome.downloads.onDeterminingFilename.addListener((item, suggest) => {
  ready.then(() => { decide(item); suggest(); });
  return true;   // Chrome waits for suggest()
});

chrome.runtime.onMessage.addListener((msg, _sender, reply) => {
  if (msg && msg.type === "download" && typeof msg.url === "string") {
    ready.then(() => {
      if (!checkable(msg.url, server)) return reply({ ok: false, why: "SafeRun's address changed since this check started" });
      approved.add(msg.url);
      chrome.downloads.download({ url: msg.url }, (id) => {
        const why = chrome.runtime.lastError && chrome.runtime.lastError.message;
        if (id === undefined) approved.delete(msg.url);   // never leave a pass behind for a later click
        reply({ ok: id !== undefined, id, why });
      });
    });
    return true;
  }
  return false;
});
