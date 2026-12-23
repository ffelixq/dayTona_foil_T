"""Work out what a shell command is about to bring onto this computer.

``find(command, cwd)`` returns a list of items:

- ``Item("check", "https://github.com/a/b")``  something SafeRun can test
- ``Item("project", "/path/to/folder")``       installs whatever that folder's manifest lists
- ``Item("unknown", "...", why="...")``        an install SafeRun can't test, so a person must decide

The command is only read, never run. This is a guard against accidents and careless installs by an
AI assistant, not a shell emulator: a command that hides what it does on purpose (for example an
install inside a script file it wrote earlier) isn't seen. README.md lists what is and isn't covered.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Item:
    kind: str      # check | project | unknown
    value: str
    why: str = ""
    next: str = ""  # what the person can do about it


LOOK = "Read it yourself first, or use a public GitHub, npm or PyPI source instead."
SPELL_OUT = "Ask Claude to write the full name in the command, then try again."
EXACT = "Name one exact version, such as {}, then try again."
# Files people open or run. Ordinary data (JSON, images, web pages) isn't worth a question.
RUNNABLE = re.compile(r"\.(zip|tar|tgz|tar\.(gz|xz|bz2)|7z|rar|whl|jar|exe|msi|dmg|pkg|deb|rpm|apk|appimage|sh|bash|ps1|bat|"
                      r"py|js|mjs|bin|run|crx|xpi|vsix)$", re.I)


@dataclass
class Word:
    text: str
    dynamic: bool = False   # contains $VAR, $(...) or backticks, so the real value isn't known


@dataclass
class Segment:
    words: list
    piped: bool = False          # its input comes from the previous command
    nested: list = None          # scripts inside $(...), `...` and <(...)
    heredoc: str = ""
    writes: list = None          # files its output is redirected to


class CannotRead(ValueError):
    """Unbalanced quotes or brackets."""


INSTALL_HINT = re.compile(r"\b(clone|install|npx|bunx|uvx|pipx|dlx|npm|pnpm|yarn|pip3?)\b")


# ---------------------------------------------------------------------- reading the shell syntax

def _closing(text: str, i: int) -> int:
    """Index of the ')' matching a '(' just before i, ignoring quoted ones."""
    depth, quote = 1, ""
    while i < len(text):
        c = text[i]
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            if c == quote:
                quote = ""
        elif c in "'\"":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if not depth:
                return i
        i += 1
    raise CannotRead("unbalanced brackets")


def split(text: str) -> list[Segment]:
    segments: list[Segment] = []
    current = Segment([], nested=[], writes=[])
    word: Word | None = None
    skip_next = False            # the next word is a redirection target
    heredocs: list[tuple] = []   # (segment, delimiter, strip tabs)
    piped = False
    i, n = 0, len(text)

    def end_word() -> None:
        nonlocal word, skip_next
        if word is not None:
            if skip_next:
                skip_next = False
                current.writes.append(word.text)
            else:
                current.words.append(word)
        word = None

    def end_segment(next_piped: bool = False) -> None:
        nonlocal current, piped
        end_word()
        if current.words or current.nested:
            current.piped = piped
            segments.append(current)
        piped = next_piped
        current = Segment([], nested=[], writes=[])

    def add(chars: str, dynamic: bool = False) -> None:
        nonlocal word
        word = word or Word("")
        word.text += chars
        word.dynamic = word.dynamic or dynamic

    def expansion(i: int) -> int:
        """Handle $..., `...` at i. Returns the index after it."""
        if text[i] == "`":
            end = text.find("`", i + 1)
            if end < 0:
                raise CannotRead("unbalanced backtick")
            current.nested.append(text[i + 1:end])
            add("", True)
            return end + 1
        if text.startswith("$(", i):
            end = _closing(text, i + 2)
            current.nested.append(text[i + 2:end])
            add("", True)
            return end + 1
        if i + 1 < n and (text[i + 1].isalnum() or text[i + 1] in "_{@*?!#"):
            add("$", True)
        else:
            add("$")
        return i + 1

    while i < n:
        c = text[i]
        if c == "\\":
            if i + 1 < n and text[i + 1] != "\n":
                add(text[i + 1])
            i += 2
        elif c == "'":
            end = text.find("'", i + 1)
            if end < 0:
                raise CannotRead("unbalanced quote")
            add(text[i + 1:end])
            i = end + 1
        elif c == '"':
            add("")
            i += 1
            while True:
                if i >= n:
                    raise CannotRead("unbalanced quote")
                if text[i] == '"':
                    i += 1
                    break
                if text[i] == "\\" and i + 1 < n:
                    if text[i + 1] != "\n":
                        add(text[i + 1] if text[i + 1] in '"\\$`' else text[i:i + 2])
                    i += 2
                elif text[i] in "$`":
                    i = expansion(i)
                else:
                    add(text[i])
                    i += 1
        elif c in "$`":
            i = expansion(i)
        elif c == "#" and word is None:
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("<<", i) and not text.startswith("<<<", i):
            end_word()
            match = re.match(r"<<(-?)\s*(['\"]?)([^\s'\";|&<>()]+)\2", text[i:])
            if not match:
                raise CannotRead("odd heredoc")
            heredocs.append((current, match[3].replace("\\", ""), bool(match[1])))
            i += match.end()
        elif c in "<>" and text[i + 1:i + 2] == "(":
            end = _closing(text, i + 2)
            current.nested.append(text[i + 2:end])
            add("", True)
            i = end + 1
        elif c in "<>":
            if word is not None and word.text.isdigit():
                word = None      # the 2 in 2>
            end_word()
            while i < n and text[i] in "<>&|":
                i += 1
            skip_next = True
        elif c == "&" and text[i + 1:i + 2] == ">":
            end_word()
            i += 2 + (text[i + 2:i + 3] == ">")
            skip_next = True
        elif c == "\n":
            waiting = heredocs
            heredocs = []
            end_segment()
            i += 1
            for owner, delimiter, tabs in waiting:
                body = []
                while i < n:
                    end = text.find("\n", i)
                    end = n if end < 0 else end
                    line = text[i:end]
                    i = end + 1
                    if (line.lstrip("\t") if tabs else line) == delimiter:
                        break
                    body.append(line)
                owner.heredoc = "\n".join(body)
        elif c == "|" and text[i + 1:i + 2] != "|":
            end_segment(next_piped=True)
            i += 1 + (text[i + 1:i + 2] == "&")
        elif c in ";&|()":
            end_segment()
            i += 2 if text[i:i + 2] in ("&&", "||", ";;") else 1
        elif c.isspace():
            end_word()
            i += 1
        else:
            add(c)
            i += 1
    end_segment()
    return segments


# ---------------------------------------------------------------------- telling installs apart

ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "time"}
WRAPPERS = {"sudo", "doas", "env", "nohup", "nice", "command", "exec", "builtin", "timeout", "xargs", "stdbuf",
            "caffeinate", "ionice", "setsid"}
WRAPPER_VALUES = {"-u", "-g", "-n", "-I", "-L", "-P", "-s", "-k", "-C", "--user", "--signal"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish"}
INTERPRETERS = SHELLS | {"python", "python3", "node", "perl", "ruby", "php", "deno", "bun", "source", "."}
OTHER_INSTALLERS = {"gem": {"install"}, "cargo": {"install", "add"}, "go": {"install", "get"},
                    "composer": {"require", "install", "global", "create-project"},
                    "conda": {"install", "create"}, "mamba": {"install", "create"}}


def _strip(words: list) -> list:
    """Drop leading keywords, VAR=value and wrappers such as sudo."""
    words = list(words)
    while words:
        text = words[0].text
        name = text.rsplit("/", 1)[-1]
        if text in KEYWORDS or ASSIGNMENT.match(text):
            words.pop(0)
        elif name in WRAPPERS:
            words.pop(0)
            while words and (words[0].text.startswith("-") or ASSIGNMENT.match(words[0].text)
                             or (name == "timeout" and re.match(r"^[\d.]+[smhd]?$", words[0].text))):
                option = words.pop(0).text
                if option in WRAPPER_VALUES and words:
                    words.pop(0)
        else:
            break
    return words


def _args(words: list, with_value: set) -> tuple[list, dict]:
    """Split arguments into plain ones and options. An option listed in with_value takes the next word."""
    plain, options, i = [], {}, 0
    while i < len(words):
        text = words[i].text
        if text == "--":
            plain += words[i + 1:]
            break
        if text.startswith("-") and text != "-":
            name, eq, value = text.partition("=")
            if eq:
                options.setdefault(name, []).append(Word(value, words[i].dynamic))
            elif name in with_value and i + 1 < len(words):
                i += 1
                options.setdefault(name, []).append(words[i])
            else:
                options.setdefault(name, [])
        else:
            plain.append(words[i])
        i += 1
    return plain, options


GITHUB_NAME = r"(?P<owner>[A-Za-z0-9][A-Za-z0-9-]{0,38})/(?P<repo>[A-Za-z0-9._-]{1,100}?)"
GITHUB_URL = re.compile(r"^(?:git\+)?(?:(?:https?|ssh|git)://(?:[^@/\s]+@)?(?:www\.)?github\.com(?::\d+)?/|"
                        r"(?:[^@/\s]+@)?github\.com:|github\.com/|github:)" + GITHUB_NAME +
                        r"(?:\.git)?/?(?:/tree/(?P<tree>[^#?\s]+))?(?:[#@](?P<ref>[^\s&]+))?$")
SHORTHAND = re.compile("^" + GITHUB_NAME + r"(?:#(?P<ref>[^\s]+))?$")
DOWNLOAD_HOSTS = {"codeload.github.com", "registry.npmjs.org", "files.pythonhosted.org"}
GITHUB_ARCHIVE = re.compile(r"^/[^/]+/[^/]+/(?:archive|zipball|tarball)/")


def github(text: str, shorthand: bool = False) -> str | None:
    match = GITHUB_URL.match(text) or (SHORTHAND.match(text) if shorthand else None)
    if not match:
        return None
    parts = match.groupdict()
    ref = parts.get("ref") or parts.get("tree")
    return f"https://github.com/{parts['owner']}/{parts['repo']}" + (f"/tree/{ref}" if ref else "")


def _host(text: str) -> str:
    """A name for a link that never includes a password or token."""
    try:
        return urlsplit(text).hostname or "another site"
    except ValueError:
        return "another site"


def download(text: str, server: str) -> str | None:
    """A download link SafeRun can trace back to a repo or package."""
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").lower()
    except ValueError:
        return None
    clean = f"{parts.scheme}://{host}{parts.path}"
    if host in DOWNLOAD_HOSTS and parts.scheme == "https":
        return clean
    if host in ("github.com", "www.github.com") and GITHUB_ARCHIVE.match(parts.path):
        return clean
    if server and text.startswith(server.rstrip("/") + "/downloads/demo/"):
        return text   # SafeRun's own harmful-looking sample
    return None


class Finder:
    def __init__(self, cwd: str, server: str = "") -> None:
        self.cwd, self.server = cwd, server
        self.items: list[Item] = []
        self.fetched: set[str] = set()   # names of files this command downloaded so far
        self.cloned = False

    def add(self, kind: str, value: str, why: str = "", next: str = "") -> None:
        item = Item(kind, value, why, next)
        if item not in self.items:
            self.items.append(item)

    def unknown(self, value: str, why: str, next: str = "") -> None:
        if not next:
            next = SPELL_OUT if "when the command runs" in why else LOOK
        self.add("unknown", value, why, next)

    def project(self, folder: str) -> None:
        path = os.path.normpath(os.path.join(self.cwd, os.path.expanduser(folder)))
        if not os.path.isdir(path) and self.cloned:
            return   # the folder comes from a clone in this same command, which is checked as a whole
        self.add("project", path)

    def script(self, text: str, depth: int = 0) -> None:
        if depth > 5:
            self.unknown("a deeply nested command", "SafeRun couldn't work out what this command runs")
            return
        try:
            segments = split(text)
        except CannotRead:
            if INSTALL_HINT.search(text):
                self.unknown("this command", "SafeRun couldn't read this command, and it mentions an install")
            return
        previous = ""
        for segment in segments:
            for inner in segment.nested:
                self.script(inner, depth + 1)
            words = _strip(segment.words)
            if not words:
                previous = ""
                continue
            program = words[0].text.rsplit("/", 1)[-1].lower()
            program = re.sub(r"\.(exe|cmd)$", "", program)
            self.command(program, words[1:], segment, previous, depth)
            previous = program

    # ------------------------------------------------------------------ one command

    def command(self, program: str, args: list, segment: Segment, previous: str, depth: int) -> None:
        texts = [a.text for a in args]
        if program in self.fetched:
            self.unknown("a script downloaded from the internet",
                         "it runs a downloaded script straight away, which SafeRun can't test yet")
        if program == "cd" and args:
            if not args[0].dynamic:
                self.cwd = os.path.normpath(os.path.join(self.cwd, os.path.expanduser(texts[0])))
            return
        if program in ("curl", "wget"):
            self.fetch(args, segment)
            return
        if program in INTERPRETERS or program.startswith("python3."):
            from_web = (segment.piped and previous in ("curl", "wget")) or any(
                re.search(r"\b(curl|wget)\b", inner) for inner in segment.nested)
            files = [t for t in texts if not t.startswith("-")]
            if from_web or any(os.path.basename(f) in self.fetched for f in files):
                self.unknown("a script downloaded from the internet",
                             "it runs a downloaded script straight away, which SafeRun can't test yet")
            if program in SHELLS:
                for i, text in enumerate(texts):
                    if re.fullmatch(r"-[a-z]*c", text) and i + 1 < len(texts):
                        self.script(texts[i + 1], depth + 1)
                        break
                if segment.heredoc:
                    self.script(segment.heredoc, depth + 1)
            if program.startswith("python") and "-m" in texts:
                rest = args[texts.index("-m") + 1:]
                if rest and rest[0].text in ("pip", "pipx", "uv"):
                    self.command(rest[0].text, rest[1:], segment, previous, depth)
                return
            if program != "bun":
                return
        if program == "eval":
            self.script(" ".join(texts), depth + 1)
        elif program == "git":
            self.git(args)
        elif program == "gh":
            if texts[:2] == ["repo", "clone"]:
                self.clone(args[2:])
        elif program in ("npm", "pnpm", "yarn", "bun"):
            self.node(program, args, depth)
        elif program in ("npx", "bunx", "pnpx"):
            self.run_package(args, depth)
        elif re.fullmatch(r"pip[\d.]*", program):
            self.pip(args)
        elif program in ("uv", "uvx", "pipx", "poetry", "pipenv", "pdm"):
            self.python_tool(program, args)
        elif program == "claude":
            self.claude(args, depth)
        elif program in OTHER_INSTALLERS and texts and texts[0] in OTHER_INSTALLERS[program]:
            self.unknown(f"{program} {texts[0]}", f"SafeRun can't test {program} packages yet")

    def fetch(self, args: list, segment: Segment) -> None:
        _, options = _args(args, {"-o", "--output", "-O", "--output-document"})
        named = [w.text for o in ("-o", "--output", "-O", "--output-document") for w in options.get(o, [])]
        texts = [a.text for a in args]
        self.fetched |= {os.path.basename(n) for n in named + segment.writes if n}
        for arg in args:
            if "://" in arg.text:
                self.fetched.add(os.path.basename(arg.text.split("?")[0].rstrip("/")))
            if "://" in arg.text and not arg.dynamic:
                target = download(arg.text, self.server)
                if target:
                    self.add("check", target)
                elif RUNNABLE.search(arg.text.split("?")[0].split("#")[0]) and "-I" not in texts and "--head" not in texts:
                    self.unknown(f"a file from {_host(arg.text)}", "SafeRun can only test downloads that come from GitHub "
                                 "archives, npm or PyPI")

    # ------------------------------------------------------------------ git

    GIT_VALUES = {"-b", "--branch", "--depth", "-o", "--origin", "-u", "--upload-pack", "--reference", "-c",
                  "--config", "-j", "--jobs", "--template", "--separate-git-dir", "--shallow-since",
                  "--shallow-exclude", "--filter", "--reference-if-able", "--server-option", "--name"}

    def git(self, args: list) -> None:
        i = 0
        while i < len(args) and args[i].text.startswith("-"):
            i += 2 if args[i].text in ("-C", "-c", "--git-dir", "--work-tree", "--namespace") else 1
        rest = args[i:]
        if rest and rest[0].text == "clone":
            self.clone(rest[1:])
        elif len(rest) > 1 and rest[0].text == "submodule" and rest[1].text == "add":
            self.clone(rest[2:])

    def clone(self, args: list) -> None:
        plain, options = _args(args, self.GIT_VALUES)
        if not plain:
            return
        source = plain[0]
        self.cloned = True
        if source.dynamic:
            self.unknown("a repository", "the address is filled in when the command runs, so SafeRun can't see it")
            return
        target = github(source.text, shorthand="://" not in source.text and not source.text.startswith((".", "/", "~")))
        if target:
            branch = (options.get("-b") or options.get("--branch") or [None])[0]
            if branch is not None:
                if branch.dynamic:
                    self.unknown("a branch", "the branch name is filled in when the command runs")
                    return
                target = target.split("/tree/")[0] + f"/tree/{branch.text}"
            self.add("check", target)
        elif "://" in source.text or re.match(r"^[^/\s]+@[^/\s]+:", source.text):
            self.unknown(f"a repository on {_host(source.text)}", "SafeRun only tests public GitHub repositories for now")
        # anything else is a folder already on this computer

    # ------------------------------------------------------------------ npm and friends

    NODE_VALUES = {"--prefix", "-C", "--dir", "--cwd", "--registry", "-w", "--workspace", "--filter", "-F", "--tag",
                   "--omit", "--include", "--loglevel", "--cache", "--userconfig", "-p", "--package", "-c", "--call",
                   "--store-dir", "--network-concurrency", "--reporter"}
    NODE_INSTALL = {"install", "i", "in", "ins", "inst", "isntall", "add", "ci", "clean-install", "install-clean",
                    "it", "install-test", "cit", "update", "up", "upgrade", "global"}

    def node(self, program: str, args: list, depth: int) -> None:
        values = self.NODE_VALUES - ({"-p", "-C"} if program == "bun" else set())
        plain, options = _args(args, values)
        folder = next((options[o][0].text for o in ("--prefix", "-C", "--dir", "--cwd") if options.get(o)), ".")
        verb = plain[0].text if plain else ""
        if "--version" in options or "-v" in options or "--help" in options or "-h" in options:
            return
        if not verb:
            if program == "yarn":
                self.project(folder)
            return
        if verb in ("exec", "x", "dlx"):
            index = next(i for i, a in enumerate(args) if a.text == verb)
            self.run_package(args[index + 1:], depth)
            return
        if verb in ("create", "init") and len(plain) > 1:
            self.npm_package(Word(_creator(plain[1].text), plain[1].dynamic))
            return
        if verb not in self.NODE_INSTALL:
            return
        packages = plain[1:]
        if verb == "global":
            if not packages or packages[0].text not in ("add", "install"):
                return
            packages = packages[1:]
        if options.get("--registry"):
            self.unknown("npm packages", "it uses a different package registry from the one SafeRun tests")
            return
        if not packages or verb in ("ci", "clean-install", "install-clean", "cit"):
            self.project(folder)
        for package in packages:
            self.npm_package(package)

    def npm_package(self, word: Word) -> None:
        text = word.text
        if word.dynamic:
            self.unknown("an npm package", "its name is filled in when the command runs, so SafeRun can't see it")
            return
        if text in (".", "./"):
            self.project(".")
            return
        if text.startswith((".", "/", "~", "file:", "link:")):
            self.unknown("a local package", "SafeRun can't test a package from a folder or file on this computer yet")
            return
        target = github(text, shorthand=not text.startswith("@"))
        if target:
            self.add("check", target)
            return
        if "://" in text or text.startswith(("git@", "gitlab:", "bitbucket:", "gist:")):
            found = download(text, self.server)
            if found:
                self.add("check", found)
            else:
                self.unknown(f"a package from {_host(text)}", "SafeRun can't test packages from that address")
            return
        alias = re.match(r"^(?:@[^/]+/)?[^@/]+@npm:(.+)$", text)
        if alias:
            text = alias[1]
        name, version = text, ""
        if text.rfind("@") > 0:
            name, version = text[:text.rfind("@")], text[text.rfind("@") + 1:]
        if version and not re.fullmatch(r"[0-9A-Za-z.+_-]{1,64}", version):
            self.unknown(f"npm package {name}", "it asks for a version range, so SafeRun might test different code "
                                                "from what gets installed", EXACT.format(f"{name}@1.2.3"))
            return
        self.add("check", f"npm:{text}")

    def run_package(self, args: list, depth: int) -> None:
        """npx, bunx, npm exec, pnpm dlx: download a package and run it at once."""
        packages, rest, i = [], [], 0
        while i < len(args):
            text = args[i].text
            if text in ("-p", "--package") and i + 1 < len(args):
                packages.append(args[i + 1])
                i += 2
            elif text.startswith("--package="):
                packages.append(Word(text.split("=", 1)[1], args[i].dynamic))
                i += 1
            elif text in ("-c", "--call") and i + 1 < len(args):
                self.script(args[i + 1].text, depth + 1)
                i += 2
            elif text.startswith("-") and text != "--":
                i += 1
            else:
                rest = [a for a in args[i:]]
                break
        if rest and rest[0].text == "--":
            rest = rest[1:]
        if not packages and rest:
            local = os.path.join(self.cwd, "node_modules", ".bin", os.path.basename(rest[0].text))
            if not rest[0].dynamic and os.path.exists(local):
                return   # already installed in this project
            packages = [rest[0]]
        for package in packages:
            self.npm_package(package)
        texts = [a.text for a in rest]
        if texts and re.match(r"^(skills|add-skill)(@|$)", texts[0]):
            self.skill_source(rest[1:])

    def skill_source(self, args: list) -> None:
        plain, _ = _args(args, {"-s", "--skill", "-a", "--agent"})
        if plain and plain[0].text in ("add", "install", "i", "a"):
            plain = plain[1:]
        elif plain and plain[0].text in ("list", "ls", "find", "remove", "rm", "check", "init"):
            return
        for source in plain[:1]:
            text = source.text
            deep = re.match(r"^([\w-]+/[\w.-]+)[/@].+$", text) if "://" not in text else None
            target = None if source.dynamic else github(deep[1] if deep else text, shorthand=True)
            if target is None:
                match = re.match(r"^https://github\.com/([^/]+/[^/]+)/", text)
                target = github(match[1], shorthand=True) if match and not source.dynamic else None
            if target:
                self.add("check", target)
            else:
                self.unknown("a skill", "SafeRun can only test skills from public GitHub repositories")

    # ------------------------------------------------------------------ Python

    PIP_VALUES = {"-r", "--requirement", "-e", "--editable", "-i", "--index-url", "--extra-index-url", "-f",
                  "--find-links", "-c", "--constraint", "-t", "--target", "--prefix", "--root", "--python",
                  "--platform", "--python-version", "--implementation", "--abi", "--upgrade-strategy", "--src",
                  "--cache-dir", "--log", "--timeout", "--retries", "--progress-bar", "-d", "--dest", "--proxy",
                  "--trusted-host", "--no-binary", "--only-binary", "-p", "--group", "--extra", "--with", "--from",
                  "--index", "--default-index", "--directory", "--project", "--package", "-G", "--spec",
                  "--config-settings", "--global-option"}

    def pip(self, args: list) -> None:
        plain, options = _args(args, self.PIP_VALUES)
        if plain and plain[0].text in ("install", "download", "wheel"):
            self.pip_install(plain[1:], options)

    def pip_install(self, packages: list, options: dict) -> None:
        if any(o in options for o in ("-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--index",
                                      "--default-index")):
            self.unknown("Python packages", "it uses a different package index from the one SafeRun tests")
            return
        for name in ("-r", "--requirement"):
            for file in options.get(name, []):
                if file.dynamic or "://" in file.text:
                    self.unknown("a requirements file", "SafeRun can't see that requirements file")
                elif os.path.basename(file.text) != "requirements.txt":
                    self.unknown(f"what {os.path.basename(file.text)} lists",
                                 "SafeRun only tests a project's main requirements.txt")
                else:
                    self.project(os.path.dirname(file.text) or ".")
        for name in ("-e", "--editable"):
            packages = packages + options.get(name, [])
        for package in packages:
            self.pip_package(package)

    def pip_package(self, word: Word) -> None:
        text = word.text.strip()
        if word.dynamic:
            self.unknown("a Python package", "its name is filled in when the command runs, so SafeRun can't see it")
            return
        direct = re.match(r"^[A-Za-z0-9._-]+(?:\[[^\]]*\])?\s*@\s*(\S+)$", text)
        if direct:
            text = direct[1]
        folder = re.sub(r"\[[^\]]*\]$", "", text)
        if folder in (".", "./", "..") or (folder.startswith((".", "/", "~")) and not folder.endswith(
                (".whl", ".zip", ".gz"))):
            self.project(folder)
            return
        target = github(text)
        found = download(text, self.server) if "://" in text else None
        if target or found:
            self.add("check", target or found)
        elif "://" in text:
            self.unknown(f"a Python package from {_host(text)}", "SafeRun can't test packages from that address")
        elif re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?(?:==[0-9A-Za-z.+!_-]+)?", text):
            self.add("check", f"pip:{text}")
        else:
            name = re.match(r"^[A-Za-z0-9._-]*", text)[0] or "a Python package"
            self.unknown(f"Python package {name}", "it asks for extras or a version range, so SafeRun might test "
                         "different code from what gets installed", EXACT.format(f"{name}==1.2.3"))

    def python_tool(self, program: str, args: list) -> None:
        plain, options = _args(args, self.PIP_VALUES)
        verbs = [p.text for p in plain[:2]]
        source = (options.get("--from") or options.get("--spec") or [None])[0]
        if program == "uv" and verbs[:1] == ["pip"]:
            if verbs[1:] == ["install"]:
                self.pip_install(plain[2:], options)
            elif verbs[1:] == ["sync"]:
                self.project(".")
        elif program == "uvx" or verbs == ["tool", "run"] or (program == "pipx" and verbs[:1] == ["run"]):
            rest = plain if program == "uvx" else plain[2:] if program == "uv" else plain[1:]
            for package in ([source] if source else rest[:1]) + options.get("--with", []):
                self.pip_package(Word(package.text.replace("@", "==", 1) if re.fullmatch(
                    r"[\w.-]+@[\w.]+", package.text) and not package.text.endswith("@latest")
                    else package.text.removesuffix("@latest"), package.dynamic))
        elif verbs == ["tool", "install"]:
            self.pip_install(plain[2:], options)
        elif verbs[:1] == ["add"] or (program in ("pipx", "pipenv") and verbs[:1] == ["install"] and len(plain) > 1):
            self.pip_install(plain[1:], options)
        elif verbs[:1] and verbs[0] in ("sync", "install", "run") and program != "pipx":
            if verbs[0] != "run":
                self.project(".")

    # ------------------------------------------------------------------ Claude Code's own add-ons

    def claude(self, args: list, depth: int) -> None:
        texts = [a.text for a in args]
        if texts[:1] in (["plugin"], ["plugins"]):
            if texts[1:3] == ["marketplace", "add"] and len(args) > 3:
                plain, _ = _args(args[3:], {"--scope", "-s", "--sparse"})
                target = github(plain[0].text, shorthand=True) if plain and not plain[0].dynamic else None
                if target:
                    self.add("check", target)
                elif plain and not plain[0].text.startswith((".", "/", "~")):
                    self.unknown("a plugin marketplace", "SafeRun can only test marketplaces on public GitHub")
            elif texts[1:2] in (["install"], ["i"], ["update"]):
                self.unknown("a Claude Code plugin", "SafeRun can't see which files a plugin install brings in")
        elif texts[:2] == ["mcp", "add"] and "--" in texts:
            index = texts.index("--") + 1
            words = _strip(args[index:])
            if words:
                self.command(words[0].text.rsplit("/", 1)[-1], words[1:], Segment([], nested=[], writes=[]), "", depth)


def _creator(name: str) -> str:
    """npm create foo runs create-foo; npm create @a/foo runs @a/create-foo."""
    if name.startswith("@"):
        scope, _, rest = name.partition("/")
        return f"{scope}/create-{rest}" if rest else f"{scope}/create"
    return f"create-{name}"


def find(command: str, cwd: str, server: str = "") -> list[Item]:
    finder = Finder(cwd or ".", server)
    finder.script(command)
    return finder.items
