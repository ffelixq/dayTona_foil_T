// Load a Node package the way a user's code would (runs in the sandbox, under watch).
// Usage: node load.js PROJECT [NAME]
const { createRequire } = require("module");
const path = require("path");
const { pathToFileURL } = require("url");

const [root, name] = process.argv.slice(2);
const near = createRequire(path.join(root, "package.json"));

function entry() {
  let problem;
  for (const wanted of [name, root]) {
    if (!wanted) continue;
    try { return near.resolve(wanted); } catch (error) { problem = problem || error; }
  }
  throw problem;
}

(async () => {
  try {
    const file = entry();
    await import(pathToFileURL(file).href);
    console.log("Loaded " + path.relative(root, file));
    setTimeout(() => process.exit(0), 3000).unref();
  } catch (error) {
    console.log("Couldn't load it: " + String((error && error.message) || error).split("\n")[0]);
    process.exitCode = 1;
  }
})();
