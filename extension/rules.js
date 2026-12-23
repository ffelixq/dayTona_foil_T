// Which downloads SafeRun can check. Anything else is let through and marked "not checked".
export const CHECKABLE = [
  /^https:\/\/(www\.)?github\.com\/[^/]+\/[^/]+\/(archive\/.+\.(zip|tar\.gz)|zipball\/.+|tarball\/.+)$/,
  /^https:\/\/codeload\.github\.com\/[^/]+\/[^/]+\/(zip|tar\.gz|legacy\.zip|legacy\.tar\.gz)\/.+$/,
  /^https:\/\/registry\.npmjs\.org\/.+\/-\/[^/]+\.tgz$/,
  /^https:\/\/files\.pythonhosted\.org\/packages\/.+\.(whl|tar\.gz|zip)$/,
];
const DEMO = /^\/downloads\/demo\/[a-z0-9-]+\.zip$/;
export const DEFAULT_SERVER = "https://daytonafoilt-production.up.railway.app";   // the public SafeRun; set http://localhost:8000 in settings for your own

// SafeRun's own sample downloads count only when they come from the SafeRun in use. The same path
// on another site could hold anything.
export function checkable(url, server = DEFAULT_SERVER) {
  if (CHECKABLE.some((rule) => rule.test(url || ""))) return true;
  try {
    const link = new URL(url);
    return link.origin === new URL(server).origin && DEMO.test(link.pathname) && !link.search;
  } catch { return false; }
}

// Returns {server} or {problem}, so a typing mistake never sends anything to the wrong place.
export function readAddress(text) {
  const typed = (text || "").trim().replace(/\/+$/, "");
  if (!typed) return { server: DEFAULT_SERVER };
  let link;
  try { link = new URL(typed); } catch { link = null; }
  if (!link || !["http:", "https:"].includes(link.protocol) || !link.hostname) {
    return { problem: "That isn't a web address. Start it with https://, or http:// for your own computer." };
  }
  const own = ["localhost", "127.0.0.1"].includes(link.hostname);
  if (link.protocol === "http:" && !(own && link.port === "8000")) {
    return { problem: own ? "SafeRun on your own computer needs to use port 8000: http://localhost:8000."
      : "Addresses other than your own computer need to start with https://." };
  }
  return { server: link.origin };
}

export async function currentServer() {
  const { server } = await chrome.storage.sync.get("server");
  return server || DEFAULT_SERVER;
}
