// Holds checkable downloads, opens the check page, and starts the download only after the
// person has seen the verdict and pressed "Download anyway".
import { checkable } from "./rules.js";

const approved = new Set();   // URLs the person chose to download after the check
const seen = new Set();       // download ids already dealt with

function isApproved(item) {
  for (const url of [item.url, item.finalUrl]) {
    if (url && approved.has(url)) { approved.delete(url); return true; }
  }
  return false;
}

function hold(item) {
  // Stop it before the file reaches the Downloads folder. If a tiny file already finished,
  // delete it from disk too.
  chrome.downloads.cancel(item.id, () => {
    chrome.downloads.search({ id: item.id }, ([now]) => {
      const erase = () => chrome.downloads.erase({ id: item.id });
      if (now && now.state === "complete") chrome.downloads.removeFile(item.id, erase); else erase();
    });
  });
  chrome.action.setBadgeText({ text: "" });
  const name = (item.filename || item.url).split(/[\\/]/).pop();
  const page = chrome.runtime.getURL(`check.html?url=${encodeURIComponent(item.url)}&name=${encodeURIComponent(name)}`);
  chrome.tabs.create({ url: page });
}

function decide(item) {
  if (seen.has(item.id)) return;
  seen.add(item.id);
  if (isApproved(item)) return;
  if (checkable(item.url) || checkable(item.finalUrl)) return hold(item);
  chrome.action.setBadgeBackgroundColor({ color: "#8a8a8a" });
  chrome.action.setBadgeText({ text: "skip" });
  chrome.action.setTitle({ title: "SafeRun can't check that kind of file yet, so the last download was not checked." });
}

// onCreated fires first; onDeterminingFilename keeps the file out of the Downloads folder
// until we've decided. Both go through decide(), which acts once per download.
chrome.downloads.onCreated.addListener(decide);
chrome.downloads.onDeterminingFilename.addListener((item, suggest) => { decide(item); suggest(); });

chrome.runtime.onMessage.addListener((msg, _sender, reply) => {
  if (msg && msg.type === "download" && typeof msg.url === "string" && checkable(msg.url)) {
    approved.add(msg.url);
    chrome.downloads.download({ url: msg.url }, (id) => reply({ ok: id !== undefined }));
    return true;
  }
  return false;
});
