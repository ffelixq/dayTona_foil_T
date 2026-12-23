import { DEFAULT_SERVER } from "./rules.js";

const input = document.getElementById("server");
chrome.storage.sync.get("server").then(({ server }) => { input.value = server || DEFAULT_SERVER; });
document.getElementById("save").onclick = async () => {
  let value = input.value.trim().replace(/\/+$/, "") || DEFAULT_SERVER;
  const note = document.getElementById("saved");
  try { new URL(value); } catch { note.textContent = "That isn't a web address."; return; }
  if (value.startsWith("https://")) {
    // A hosted SafeRun needs permission to talk to that site; Chrome asks the person.
    const ok = await chrome.permissions.request({ origins: [`${new URL(value).origin}/*`] });
    if (!ok) { note.textContent = "Chrome didn't allow it, so nothing changed."; return; }
  }
  await chrome.storage.sync.set({ server: value });
  chrome.action.setBadgeText({ text: "" });
  note.textContent = "Saved.";
};
