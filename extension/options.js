import { currentServer, readAddress } from "./rules.js";

const input = document.getElementById("server");
const note = document.getElementById("saved");
currentServer().then((server) => { input.value = server; });
document.getElementById("save").onclick = async () => {
  const { server, problem } = readAddress(input.value);
  if (problem) { note.textContent = `Not saved. ${problem}`; return; }
  try {
    if (server.startsWith("https://")) {
      // A hosted SafeRun needs permission to talk to that site; Chrome asks the person.
      const ok = await chrome.permissions.request({ origins: [`${new URL(server).origin}/*`] });
      if (!ok) { note.textContent = "Not saved. Chrome needs your permission to contact that address. Press Save and choose Allow."; return; }
    }
    await chrome.storage.sync.set({ server });
  } catch (error) {
    note.textContent = `Not saved. Chrome said: ${error.message}. Try again.`;
    return;
  }
  input.value = server;
  chrome.action.setBadgeText({ text: "" });
  note.textContent = "Saved.";
};
