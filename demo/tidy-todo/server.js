const http = require("http");
const tasks = [];
const esc = (s) => s.replace(/[<>"&]/g, (c) => ({ "<": "&lt;", ">": "&gt;", '"': "&quot;", "&": "&amp;" })[c]);
http.createServer((req, res) => {
  const url = new URL(req.url, "http://x");
  if (url.pathname === "/add" && url.searchParams.get("t")) tasks.push(url.searchParams.get("t").slice(0, 80));
  res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  res.end(`<!doctype html><meta name=viewport content="width=device-width,initial-scale=1"><title>Tidy Todo</title>
<style>body{font-family:system-ui;max-width:28rem;margin:3rem auto;padding:0 1rem}input,button{font-size:1rem;padding:.5rem}</style>
<h1>✅ Tidy Todo</h1><form action=/add><input name=t placeholder="New task"><button>Add</button></form>
<ul>${tasks.map((t) => `<li>${esc(t)}</li>`).join("")}</ul>`);
}).listen(process.env.PORT || 3000, "0.0.0.0");
