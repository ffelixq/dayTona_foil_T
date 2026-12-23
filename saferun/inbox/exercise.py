"""Click through a web app like a curious first-time visitor (runs inside the sandbox).

Usage: exercise.py PORT [MAX_PAGES]

Visits /, follows same-site links and submits GET forms with sample values, up
to MAX_PAGES requests. Prints one JSON line: [{"path", "status"}]. Standard
library only; talks to 127.0.0.1 directly, never through the trap proxy.
"""
import json
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

SAMPLES = {"city": "Singapore", "q": "hello", "search": "hello", "name": "Alex", "email": "alex@example.com",
           "task": "Buy milk", "title": "Buy milk", "text": "hello", "todo": "Buy milk"}


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.forms, self._form = [], [], None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._form = {"action": a.get("action") or "", "method": (a.get("method") or "get").lower(), "fields": {}}
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None and a.get("name"):
            if (a.get("type") or "").lower() in ("submit", "button", "file", "password"):
                return
            name = a["name"]
            self._form["fields"][name] = a.get("value") or SAMPLES.get(name.lower(), "test")

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


def main() -> None:
    port, limit = int(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else 8
    host = "127.0.0.1"
    try:
        socket.create_connection((host, port), 3).close()
    except OSError:
        host = "[::1]"  # some development servers only listen on IPv6 localhost
    base = f"http://{host}:{port}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    queue, seen, visits = ["/"], set(), []
    while queue and len(visits) < limit:
        path = queue.pop(0)
        if path in seen:
            continue
        seen.add(path)
        try:
            with opener.open(base + path, timeout=8 if visits else 30) as response:  # the first page may be compiled on demand
                status, body = response.status, response.read(200000).decode("utf-8", "replace")
        except urllib.error.HTTPError as error:
            status, body = error.code, ""
        except Exception:  # noqa: BLE001
            status, body = 0, ""
        visits.append({"path": path, "status": status})
        page = Page()
        try:
            page.feed(body)
        except Exception:  # noqa: BLE001
            continue
        for form in page.forms:
            if form["method"] == "get":
                target = urllib.parse.urljoin(path, form["action"] or path)
                queue.insert(0, target.split("#")[0] + "?" + urllib.parse.urlencode(form["fields"]))
        for href in page.links:
            joined = urllib.parse.urlsplit(urllib.parse.urljoin(base + path, href))
            if joined.path.rstrip("/").rsplit("/", 1)[-1].startswith("."):
                continue  # a file listing can link to hidden files such as .env; a visitor wouldn't open those
            if joined.netloc == f"{host}:{port}" and joined.scheme == "http":
                queue.append(joined.path + (f"?{joined.query}" if joined.query else ""))
    print(json.dumps(visits))


if __name__ == "__main__":
    main()
