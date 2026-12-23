"""Work out how to start a project from its files alone, without the AI.

``inbox/look.py`` reads the project in the sandbox (nothing runs) and ``plan`` turns what it found
into a start command. The AI is only asked when this finds nothing, so a used-up AI allowance no
longer means that a project is never started.
"""
from __future__ import annotations

import re
import shlex

PORT = 3000
UNSAFE_IN_EXAMPLE = re.compile(r"[<>|;&$`{}\[\]\\]|\.\.\.|…")
CLI_LIBRARIES = ("commander", "yargs", "meow", "oclif", "inquirer")


def plan(facts: dict, *, kind: str, work: str, project: str, name: str = "", readme: str = "") -> dict:
    """{"kind": "web"|"cli", "start", "port", "try", ...}, or {} if there is nothing we know how to start."""
    if kind not in ("pip", "npm") and _collection(facts):
        return {}
    node, python, wheel = facts.get("node"), facts.get("python") or {}, facts.get("wheel") or {}
    if kind == "pip":
        load = f"python3 {work}/load.py {shlex.quote(project)} {shlex.quote(name)}"
        scripts = wheel.get("scripts") or []
        return _cli(load, _example(scripts, readme, lambda s: s, []))
    if kind == "npm" and node:
        return _node_package(node, work, project, readme, facts.get("files") or [])
    if node:
        found = _node_app(node) or _node_package(node, work, project, readme, facts.get("files") or [])
        if found:
            return found
    found = _python(facts, python, work, project, readme)
    if found:
        return found
    files = facts.get("files") or []
    if "index.html" in files and not node:
        return {"kind": "web", "install": [], "start": f"python3 -m http.server {PORT} --bind 0.0.0.0", "port": PORT,
                "try": "", "static": True}
    script = next((f for f in ("index.js", "main.js", "app.js", "server.js") if f in files), None)
    if script:
        return _cli(f"node {script}", files=[script])
    return {}


def _collection(facts: dict) -> bool:
    """Several projects side by side, with nothing at the top that ties them together."""
    python = facts.get("python") or {}
    return (len(facts.get("projects") or []) > 1 and not facts.get("node") and not python.get("package")
            and not python.get("requirements") and not python.get("top") and "index.html" not in (facts.get("files") or []))


def _web(start: str, files: list[str] | None = None) -> dict:
    return {"kind": "web", "install": [], "start": start, "port": PORT, "try": "", "files": files or []}


def _cli(*commands: str | None, files: list[str] | None = None) -> dict:
    return {"kind": "cli", "install": [], "start": "", "port": None, "try": "; ".join(c for c in commands if c),
            "files": files or []}


def _node_app(node: dict) -> dict:
    scripts, deps = node["scripts"], set(node["deps"])
    script = next((s for s in ("start", "dev", "serve") if scripts.get(s)), None)
    if not script:
        return {}
    if script != "start" and node["library"] and not node["private"]:
        return {}  # a published library's "dev" is usually its build watcher
    command = scripts[script]
    if re.search(r"(^|[\s&;])vite(\s|$)(?!build)", command):
        # Vite refuses hosts it doesn't know, which would block the live preview.
        return _web(f"__VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS=.daytonaproxy01.net npm run {script} -- "
                    f"--host 0.0.0.0 --port {PORT}")
    if "react-scripts" in deps and "react-scripts" in command:
        return _web(f"HOST=0.0.0.0 BROWSER=none DANGEROUSLY_DISABLE_HOST_CHECK=true npm run {script}")
    if re.search(r"(^|\s)next\s+(dev|start)", command):
        # "next start" needs a build first, "next dev" doesn't.
        return _web(f"NEXT_TELEMETRY_DISABLED=1 npx --no-install next dev -H 0.0.0.0 -p {PORT}")
    return _web(f"npm run {script}" if script != "start" else "npm start", _scripts_in(command))


def _scripts_in(command: str) -> list[str]:
    return [m for m in re.findall(r"(?:^|\s)([\w./-]+\.(?:js|cjs|mjs|ts))(?=\s|$)", command) if ".." not in m][:3]


def _node_package(node: dict, work: str, project: str, readme: str, files: list[str]) -> dict:
    load = f"node {work}/load.js {shlex.quote(project)} {shlex.quote(node['name'])}" if node["library"] else None
    bins = {n: p for n, p in node["bin"].items() if ".." not in p}
    example = _example(list(bins), readme, lambda n: f"node {shlex.quote(bins[n])}", files)
    if not load and not example:
        return {}
    return _cli(load, example, files=[p.removeprefix("./") for p in list(bins.values())[:1]])


def _python(facts: dict, python: dict, work: str, project: str, readme: str) -> dict:
    files, top = facts.get("files") or [], python.get("top") or []
    if "manage.py" in files:
        # First-run chores a developer would do; the app still starts if one of them fails.
        return _web("python manage.py migrate --noinput; python manage.py collectstatic --noinput; "
                    f"python manage.py runserver 0.0.0.0:{PORT} --noreload", ["manage.py"])
    apps = python.get("apps") or []
    if apps and not (python.get("package") and python.get("scripts")):
        app = apps[0]
        path = app["file"]
        module = re.sub(r"(/__init__)?\.py$", "", path).replace("/", ".")
        quoted = shlex.quote(path)
        # A library that only mentions a framework deep inside isn't an app.
        if app["depth"] == 0 or not python.get("package"):
            return _web({
                "flask": f"python -m flask --app {shlex.quote(module + ':' + app['object'])} run --host 0.0.0.0 --port {PORT}",
                "fastapi": f"python -m uvicorn {shlex.quote(module + ':' + app['object'])} --host 0.0.0.0 --port {PORT}",
                "streamlit": f"python -m streamlit run {quoted} --server.port {PORT} --server.address 0.0.0.0 "
                             "--server.headless true --browser.gatherUsageStats false",
                "gradio": f"GRADIO_SERVER_NAME=0.0.0.0 GRADIO_SERVER_PORT={PORT} GRADIO_ANALYTICS_ENABLED=False python {quoted}",
            }[app["kind"]], [path])
    if python.get("package"):
        example = _example(python.get("scripts") or [], readme, lambda s: s, files)
        return _cli(f"python3 {work}/load.py {shlex.quote(project)}", example,
                    files=[f for f in top if f != "setup.py"][:3])
    script = next((f for f in ("main.py", "app.py", "run.py", "cli.py", "server.py") if f in top), None) or (
        top[0] if len(top) == 1 else None)
    return _cli(f"python {shlex.quote(script)}", files=[script]) if script else {}


def _example(scripts: list[str], readme: str, run, files: list[str]) -> str | None:
    """The first command in the README that uses one of the project's own programs, else --help."""
    if not scripts:
        return None
    fenced = False
    for line in (readme or "").splitlines():
        if line.lstrip().startswith(("```", "~~~")):
            fenced = not fenced
            continue
        if not fenced and not re.match(r"^(\s{3,}|\t|\s*[$>%]\s)", line):
            continue  # prose, not an example
        line = re.sub(r"^\s*(?:[$>%]\s+)?(?:npx\s+(?:--yes\s+|-y\s+)?)?", "", line).split(" #", 1)[0].strip()
        first, _, rest = line.partition(" ")
        if first in scripts and rest.strip() and len(line) <= 200 and not UNSAFE_IN_EXAMPLE.search(line):
            try:
                words = shlex.split(rest)
            except ValueError:
                continue
            # Prose such as "black is a formatter" isn't a command.
            if words and words[0].lower() not in ("is", "are", "was", "can", "will", "has", "and", "or", "uses", "does", "supports"):
                return f"{run(first)} {shlex.join(_real_file(w, files) for w in words)}"
    return f"{run(scripts[0])} --help"


def _real_file(word: str, files: list[str]) -> str:
    """READMEs say "data.csv" and ship "sample.csv": use the file that is really there."""
    match = re.fullmatch(r"[\w-]+(\.[a-z]{2,5})", word)
    if not match or word in files:
        return word
    return next((f for f in files if f.endswith(match.group(1))), word)


def why_nothing(facts: dict, url: str, branch: str) -> str:
    """Why SafeRun has nothing to start here, and what to paste instead."""
    inner = facts.get("projects") or []
    if inner:
        base = url.split("/tree/")[0]
        shown = ", ".join(inner[:5]) + (f" and {len(inner) - 5} more" if len(inner) > 5 else "")
        where = f"{base}/tree/{branch}/{inner[0]}" if branch and base.startswith("https://github.com/") else "that folder's link"
        return (f"This is a collection of separate projects ({shown}), with nothing to start at the top level. "
                f"Check one of them instead, for example: {where}")
    languages = facts.get("languages") or []
    if languages:
        return (f"This looks like a {' and '.join(languages)} project. SafeRun can only run Node.js and Python projects "
                "and plain web pages for now, so nothing was run.")
    return ("There's nothing here SafeRun can run: no Node.js or Python project, no web page and no script at the "
            "top level. Nothing was decided about it.")
