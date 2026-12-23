// Forces every failure on the Chrome extension, in a real Chromium, against a fake SafeRun.
// No sandbox and no AI are used. Run: node tests/extension_failures.cjs [folder for screenshots]
// Needs Playwright with Chromium, and port 8000 free (the extension may only call that local port).
const http = require("http"), fs = require("fs"), os = require("os"), path = require("path");
const { chromium } = require("playwright");
const EXT = path.resolve(process.env.EXT || path.join(__dirname, "../extension")), HOME = "http://localhost:8000", shots = process.argv[2];

// ------------------------------------------------------------------ the fake SafeRun
// Each demo file name picks a behaviour, so several tabs can fail in different ways at once.
const scans = {}, posts = {}, state = { mode: "up" };
const report = (status, extra = {}) => ({ status, seconds: 12, findings: [], notes: [], explanation: { headline: "Headline", summary: "Summary." }, ...extra });
const RESULTS = {
  clean: { report: report("safe") }, evil: { report: report("malicious", { findings: [{ severity: "malicious", title: "Tried to send your SSH key" }] }) },
  incomplete: { report: report("incomplete", { notes: ["It never opened its page. Check it by hand."] }) },
  strange: { report: report("toString") },
  private: { report: null, error: "Couldn't download it. Check the link is public." },
  ghost: { report: null },
};
const server = http.createServer((req, res) => {
  const json = (code, body, headers = {}) => { res.writeHead(code, { "content-type": "application/json", "access-control-allow-origin": "*", ...headers }); res.end(JSON.stringify(body)); };
  const html = (code) => { res.writeHead(code, { "content-type": "text/html" }); res.end("<html>Application failed to respond</html>"); };
  if (req.url.startsWith("/downloads/demo/")) {
    if (req.url.includes("vanished")) { res.writeHead(404); return res.end(); }
    res.writeHead(200, { "content-type": "application/zip", "content-disposition": "attachment" }); return res.end("zip");
  }
  if (req.url === "/page") { res.writeHead(200, { "content-type": "text/html" }); return res.end(["clean", "evil", "other"].map((n) => `<a id=${n} href=/downloads/demo/${n}.zip>x</a>`).join("") + "<a id=dmg href=/files/tool.dmg>x</a>"); }
  if (req.url === "/files/tool.dmg") { res.writeHead(200, { "content-type": "application/octet-stream", "content-disposition": "attachment" }); return res.end("dmg"); }
  if (state.mode === "asleep") return html(502);
  if (state.mode === "stranger") return html(200);
  if (state.mode === "hang") return;
  if (req.url === "/api/config") return json(200, { live: true });
  if (req.method === "POST") {
    let raw = ""; req.on("data", (d) => { raw += d; });
    return req.on("end", () => {
      const name = JSON.parse(raw).target.match(/demo\/([a-z0-9-]+)\.zip/)[1];
      posts[name] = (posts[name] || 0) + 1;
      if (name === "hourly") return json(429, { detail: "You've used your 4 checks for this hour. You can run another in about 20 minutes." });
      if (name === "daily") return json(429, { detail: "SafeRun has used all 25 of today's free checks." });
      if (name === "badlink") return json(400, { detail: "That GitHub link doesn't look like a repository." });
      if (name === "paused") return json(503, { detail: "SafeRun is paused right now. Please try again later." });
      if (name === "broken") return json(500, {});
      if (name === "queue" && posts[name] < 3) return json(429, { detail: "All 2 sandboxes are busy." }, { "Retry-After": "20" });
      if (name === "full") return json(429, { detail: "All 2 sandboxes are busy." }, { "Retry-After": "20" });
      const id = Object.keys(scans).length.toString(16).padStart(12, "0");
      scans[id] = { name, polls: 0, streams: 0 };
      json(201, { id });
    });
  }
  const [, id, events] = req.url.match(/^\/api\/scans\/([0-9a-f]{12})(\/events)?/) || [];
  const scan = scans[id];
  if (!scan) return json(404, { detail: "No such check." });
  const { name } = scan;
  if (name === "lost" || (name === "lostonce" && posts[name] === 1)) return json(404, { detail: "Lost in a restart." });
  const result = RESULTS[name] || RESULTS.clean;
  if (!events) {
    scan.polls += 1;
    if (name === "vanish") return html(502);
    if (name === "slow") return json(200, { done: false });
    if (name === "drop" && scan.polls < 3) return html(502);
    return json(200, { done: true, ...result });
  }
  scan.streams += 1;
  res.writeHead(200, { "content-type": "text/event-stream" });
  const say = (m) => res.write(`data: ${JSON.stringify(m)}\n\n`);
  say({ seq: 0, type: "stage", stage: "install", state: "running" });
  if (name === "slow") return;
  if (["vanish", "drop", "silentend"].includes(name)) return res.destroy();
  if (result.error) say({ seq: 1, type: "error", message: result.error });
  if (result.report) say({ seq: 1, type: "verdict", report: result.report });
  say({ seq: 2, type: "end" });
  res.end();
});

// ------------------------------------------------------------------ the checks
let failed = 0;
function check(name, ok, seen) { if (!ok) failed += 1; console.log(`${ok ? "ok  " : "FAIL"} ${name}${ok ? "" : `\n       saw: ${seen}`}`); }

(async () => {
  await new Promise((r) => server.listen(8000, r));
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "saferun-ext-"));
  const ctx = await chromium.launchPersistentContext(profile, { channel: "chromium", headless: true, viewport: { width: 900, height: 700 }, acceptDownloads: true,
    args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`] });
  const worker = ctx.serviceWorkers()[0] || await ctx.waitForEvent("serviceworker");
  const root = `chrome-extension://${new URL(worker.url()).host}`;
  await worker.evaluate((s) => chrome.storage.sync.set({ server: s }), HOME);

  const open = async (name, { url = `${HOME}/downloads/demo/${name}.zip`, pace = 0.02 } = {}) => {
    const page = await ctx.newPage();
    await page.goto(`${root}/check.html?pace=${pace}&name=${name}.zip&url=${encodeURIComponent(url)}`);
    return page;
  };
  const settled = (page) => page.waitForFunction(() => !document.getElementById("download").disabled, null, { timeout: 15000 });
  const text = (page) => page.evaluate(() => document.querySelector("main").innerText.replace(/\s+/g, " "));

  // A failure must say it isn't checked, why, and what to do, and must steer towards cancelling.
  const failure = async (name, why, options = {}) => {
    const page = await open(name, options);
    await settled(page).catch(() => {});
    const seen = await text(page);
    const calm = await page.evaluate(() => document.getElementById("download").className === "ghost danger"
      && document.getElementById("cancel").className === "primary" && document.getElementById("spinner").hidden && document.getElementById("again")?.hidden === false);
    const label = await page.locator("#download").innerText();
    check(options.title || name, calm && /without a/.test(label) && !/No concerns/.test(seen) && why.every((w) => seen.includes(w)), `${seen} [${label}] calm=${calm}`);
    if (shots) await page.screenshot({ path: path.join(shots, `${name}.png`) });
    await page.close();
  };

  await Promise.all([
    failure("hourly", ["Not checked", "4 checks for this hour", "about 20 minutes"], { title: "hourly limit" }),
    failure("daily", ["today's free checks"], { title: "daily limit" }),
    failure("badlink", ["look like a repository"], { title: "bad link" }),
    failure("paused", ["paused right now"], { title: "SafeRun switched off" }),
    failure("broken", ["error 500"], { title: "server error" }),
    failure("private", ["Check the link is public"], { title: "private or missing repo keeps its reason" }),
  ]);
  await Promise.all([
    failure("full", ["Every sandbox stayed busy"], { title: "sandboxes never free up", pace: 0.01 }),
    failure("lost", ["lost twice"], { title: "lost in a restart twice" }),
    failure("ghost", ["ended without a verdict"], { title: "ended with no reason" }),
    failure("incomplete", ["not an all-clear", "never opened its page"], { title: "unfinished check" }),
    failure("strange", ["not an all-clear"], { title: "unknown verdict word" }),
  ]);
  await Promise.all([
    failure("slow", ["took too long"], { title: "check that never ends", pace: 0.01 }),
    failure("vanish", ["isn't answering"], { title: "SafeRun gone mid-check" }),
    failure("exe", ["doesn't know how to check"], { title: "unsupported file type", url: "https://x.example/a.exe" }),
    failure("faraway", ["doesn't know how to check"], { title: "demo path on another site", url: "https://evil.example/downloads/demo/clean.zip" }),
  ]);

  // Things that should recover by themselves.
  const recovers = async (name, title, extra = () => true) => {
    const page = await open(name);
    await settled(page).catch(() => {});
    const seen = await text(page);
    check(title, /No concerns found/.test(seen) && extra(), seen);
    await page.close();
  };
  await Promise.all([
    recovers("queue", "waits for a free sandbox", () => posts.queue === 3),
    recovers("lostonce", "runs a lost check again", () => posts.lostonce === 2),
    recovers("drop", "reconnects after the feed drops", () => posts.drop === 1),
    recovers("silentend", "finds the verdict when the feed dies early"),
  ]);

  // The whole server.
  state.mode = "asleep";
  await failure("asleep", ["isn't answering"], { title: "SafeRun asleep and never wakes" });
  state.mode = "hang";
  await failure("hang", ["isn't answering"], { title: "SafeRun accepts but never replies" });
  state.mode = "stranger";
  await failure("stranger", ["it isn't SafeRun"], { title: "wrong address" });
  state.mode = "up";
  await ctx.setOffline(true);
  await failure("offline", ["You're offline"], { title: "no internet" });
  await ctx.setOffline(false);

  // Real clicks: the file must not arrive before the person says so.
  const files = () => worker.evaluate(() => chrome.downloads.search({}).then((all) => all.map((d) => `${d.state} ${d.url.split("/").pop()}`)));
  const site = await ctx.newPage();
  await site.goto(`${HOME}/page`);
  const tabs = [];
  const collect = (p) => tabs.push(p);
  ctx.on("page", collect);
  await site.evaluate(() => { for (const id of ["clean", "evil", "other"]) document.getElementById(id).click(); });
  for (let i = 0; i < 40 && tabs.length < 1; i += 1) await site.waitForTimeout(100);
  // Chrome may ask before several downloads from one click, so click the rest one at a time.
  for (const id of ["clean", "evil", "other"]) {
    if (!tabs.some((t) => t.url().includes(`${id}.zip`))) { await site.click(`#${id}`); await site.waitForTimeout(700); }
  }
  const tab = (id) => tabs.find((t) => t.url().includes(`${id}.zip`));
  check("several downloads at once each get their own check", ["clean", "evil", "other"].every(tab), tabs.map((t) => t.url()).join(" "));
  check("nothing arrives before a decision", !(await files()).some((f) => f.startsWith("complete")), (await files()).join(", "));
  await settled(tab("evil"));
  check("malicious steers to cancel", /not recommended/.test(await tab("evil").locator("#download").innerText()), await text(tab("evil")));
  await tab("evil").click("#cancel").catch(() => {});
  await site.waitForTimeout(400);
  check("cancelling closes the tab and downloads nothing", tab("evil").isClosed() && !(await files()).some((f) => /complete evil/.test(f)), (await files()).join(", "));
  await settled(tab("clean"));
  await tab("clean").click("#download");
  await tab("clean").waitForFunction(() => /Downloaded/.test(document.getElementById("stage").innerText), null, { timeout: 8000 }).catch(() => {});
  check("approved download arrives", (await files()).some((f) => /complete clean/.test(f)), (await files()).join(", "));
  const before = tabs.length;
  await site.click("#clean"); await site.waitForTimeout(900);
  check("an approval works once only", tabs.length === before + 1, `${tabs.length} tabs`);

  // A file that is gone by the time it is approved.
  const gone = await open("vanished");
  await settled(gone);
  await gone.click("#download");
  await gone.waitForFunction(() => /didn't finish/.test(document.getElementById("stage").innerText), null, { timeout: 8000 }).catch(() => {});
  check("a download that fails says why", /didn't finish.*Chrome says/.test(await text(gone)), await text(gone));

  await site.click("#dmg"); await site.waitForTimeout(700);
  const badge = await worker.evaluate(async () => [await chrome.action.getBadgeText({}), await chrome.action.getTitle({})]);
  check("unsupported download is marked not checked", badge[0] === "?" && /NOT checked/.test(badge[1]), badge.join(" | "));

  // Settings.
  const options = await ctx.newPage();
  await options.goto(`${root}/options.html`);
  for (const [typed, want] of [["localhost:8000", "isn't a web address"], ["hello", "isn't a web address"], ["http://192.168.1.5:8000", "https://"], ["http://localhost:9000", "port 8000"], ["http://localhost:8000/", "Saved."]]) {
    await options.fill("#server", typed); await options.click("#save"); await options.waitForTimeout(150);
    const note = await options.locator("#saved").innerText();
    check(`settings: ${typed}`, note.includes(want), note);
  }
  await ctx.close(); server.close(); server.closeAllConnections();
  fs.rmSync(profile, { recursive: true, force: true });
  console.log(failed ? `${failed} failed` : "all passed");
  process.exit(failed ? 1 : 0);
})().catch((error) => { console.error(error); process.exit(1); });
