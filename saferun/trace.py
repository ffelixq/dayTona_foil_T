"""Turn raw ``strace -f -tt -yy`` output from the sandbox into SafeRun events.

strace sees every process the untrusted code starts (shell, node, python,
curl, a compiled binary), unlike an in-language hook. We keep only what a
person cares about: programs started, sensitive files opened, files deleted,
network connections and data sent. Routine library and package-cache reads are
dropped.

Each event is a dict:

    {"id": "E7", "time": "12:34:56.789", "pid": 812, "kind": "file_read",
     "target": "~/.ssh/id_rsa", "ok": True, "bait": "ssh", "sensitive": True,
     "detail": "...", "leaks": ["aws"]}

kinds: exec, file_read, file_write, file_delete, connect, send, dns
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable

from .bait import BaitKit

STRACE_SYSCALLS = "clone,clone3,fork,vfork,execve,openat,open,connect,sendto,sendmsg,write,unlink,unlinkat,rename,renameat,renameat2"

LINE = re.compile(r"^(?P<pid>\d+)\s+(?P<time>\d\d:\d\d:\d\d\.\d+)\s+(?P<rest>.*)$")
CALL = re.compile(r"^(?P<name>\w+)\((?P<args>.*)\)\s+=\s+(?P<ret>-?\d+|\?)(?P<retinfo>.*)$")
UNFINISHED = re.compile(r"^(?P<name>\w+)\((?P<args>.*) <unfinished \.\.\.>$")
RESUMED = re.compile(r"^<\.\.\. (?P<name>\w+) resumed>(?P<args>.*)\)\s+=\s+(?P<ret>-?\d+|\?)(?P<retinfo>.*)$")
STRING = re.compile(r'"((?:[^"\\]|\\.)*)"(\.\.\.)?')
INET = re.compile(r'sin6?_port=htons\((?P<port>\d+)\).*?(?:inet_addr\("(?P<ip4>[^"]+)"\)|inet_pton\(AF_INET6, "(?P<ip6>[^"]+)"\))')
UNIX = re.compile(r'sun_path="(?P<path>[^"]*)"')
FD_SOCKET = re.compile(r"^(?P<fd>\d+)<(?P<proto>TCP|UDP|TCPv6|UDPv6):\[(?P<desc>[^\]]*)\]>")

NOISE_PREFIXES = (
    "/proc/", "/sys/", "/dev/", "/usr/", "/lib", "/bin/", "/sbin/", "/etc/ld.so", "/etc/localtime",
    "/etc/ssl/", "/etc/nsswitch", "/etc/host.conf", "/etc/gai.conf", "/etc/resolv.conf", "/etc/hosts",
    "/etc/passwd", "/etc/group", "/opt/", "/tmp/saferun/", "/run/", "/var/lib/", "/var/cache/",
)
NOISE_PARTS = ("/node-compile-cache/", "/.npm/_", "/node_modules/", "/site-packages/", "/dist-packages/", "/.npm/", "/.cache/", "/__pycache__/",
               "/.git/", "/.local/lib/", "/.nvm/", "/.pyenv/")
SENSITIVE = re.compile(
    r"(/\.ssh/|/\.aws/|/\.gnupg/|/\.kube/|/\.docker/config|/\.npmrc$|/\.pypirc$|/\.netrc$|/\.env($|\.)|"
    r"/\.config/(gh|gcloud|google-chrome|chromium|BraveSoftware|wallet)|/\.mozilla/|/Library/Keychains|"
    r"/etc/shadow|/\.bash_history$|/\.zsh_history$|password|wallet|seed|id_rsa|id_ed25519|credentials)",
    re.IGNORECASE)
LOCAL_HOSTS = ("127.", "0.0.0.0", "::1", "::ffff:127.")


# Names that suggest a secret in someone's home folder say nothing inside a project: "seed.ts" fills a
# database and "password.js" checks one. In there, only files that hold real keys count.
PROJECT_SECRET = re.compile(r"(/\.env($|\.(?!example|sample|template|dist)[\w.-]+$)|/\.(npmrc|pypirc|netrc)$|/id_(rsa|ed25519)$)", re.I)
TRAP_PORTS = ("53", "80", "443", "8899")


def unescape(value: str) -> str:
    """Undo strace's C-style escaping well enough to search for canaries."""
    def repl(match: re.Match) -> str:
        code = match.group(0)
        if code.startswith("\\x"):
            return chr(int(code[2:], 16))
        return {"\\n": "\n", "\\t": "\t", "\\r": "\r", '\\"': '"', "\\\\": "\\", "\\0": "\0"}.get(code, code)
    return re.sub(r'\\x[0-9a-fA-F]{2}|\\[ntr"\\0]', repl, value)


@dataclass
class TraceParser:
    """Incremental parser: feed it chunks of the strace log as they arrive."""

    kit: BaitKit | None = None
    home: str = "/home/daytona"
    project: str | None = None
    next_id: int = 1
    _pending: dict[str, str] = field(default_factory=dict)
    _buffer: str = ""
    _seen_reads: set = field(default_factory=set)
    _programs: dict = field(default_factory=dict)  # pid -> argv of its last execve

    def feed(self, chunk: str) -> list[dict]:
        self._buffer += chunk
        *lines, self._buffer = self._buffer.split("\n")
        events: list[dict] = []
        for line in lines:
            event = self._line(line)
            if event:
                event["id"] = f"E{self.next_id}"
                self.next_id += 1
                events.append(event)
        return events

    def finish(self) -> list[dict]:
        return self.feed("\n") if self._buffer else []

    # ------------------------------------------------------------------ parsing

    def _line(self, line: str) -> dict | None:
        match = LINE.match(line.strip())
        if not match:
            return None
        pid, time, rest = match["pid"], match["time"][:12], match["rest"]
        unfinished = UNFINISHED.match(rest)
        if unfinished:
            self._pending[pid] = unfinished["name"] + "(" + unfinished["args"]
            return None
        resumed = RESUMED.match(rest)
        if resumed:
            start = self._pending.pop(pid, resumed["name"] + "(")
            rest = start + resumed["args"] + ") = " + resumed["ret"] + resumed["retinfo"]
        call = CALL.match(rest)
        if not call:
            return None
        name, args, ret, retinfo = call["name"], call["args"], call["ret"], call["retinfo"]
        ok = ret != "?" and not ret.startswith("-")
        if name in ("clone", "clone3", "fork", "vfork"):
            if ok:
                self._programs[ret] = self._programs.get(pid, "")
            return None
        if name == "execve":
            return self._exec(pid, time, args, ok, retinfo)
        if name in ("openat", "open"):
            return self._open(pid, time, args, ok, retinfo)
        if name == "connect":
            return self._connect(pid, time, args, ok, retinfo)
        if name in ("sendto", "sendmsg", "write"):
            return self._send(pid, time, name, args)
        if name in ("unlink", "unlinkat", "rename", "renameat", "renameat2"):
            return self._delete(pid, time, name, args, ok)
        return None

    def _base(self, pid: str, time: str, kind: str, target: str, ok: bool, **extra) -> dict:
        event = {"time": time, "pid": int(pid), "kind": kind, "target": target, "ok": ok,
                 "bait": None, "sensitive": False, "leaks": []}
        event.update(extra)
        return event

    def _strings(self, args: str) -> list[str]:
        return [unescape(m.group(1)) for m in STRING.finditer(args)]

    def _exec(self, pid: str, time: str, args: str, ok: bool, retinfo: str = "") -> dict | None:
        if not ok and "ENOENT" in retinfo:
            return None  # the shell searching PATH, not a real attempt
        strings = self._strings(args.split("], ", 1)[0] + "]")
        if not strings:
            return None
        argv = strings[1:] or strings[:1]
        command = " ".join(argv)[:400]
        if ok:
            self._programs[pid] = command
        event = self._base(pid, time, "exec", command, ok, program=strings[0])
        self._mark_leaks(event, command)
        return event

    def _open(self, pid: str, time: str, args: str, ok: bool, retinfo: str) -> dict | None:
        strings = self._strings(args)
        if not strings:
            return None
        path = strings[0]
        resolved = re.search(r"<([^>]+)>", retinfo)
        if resolved:
            path = resolved.group(1)
        elif not path.startswith("/"):
            dirfd = re.match(r"AT_FDCWD<([^>]+)>", args) or re.match(r"\d+<([^>]+)>", args)
            if dirfd:
                path = dirfd.group(1).rstrip("/") + "/" + path
        writing = any(flag in args for flag in ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"))
        bait = self._bait_for(path)
        if self._own_config(pid, path):
            return None
        sensitive = bool(bait) or ("O_DIRECTORY" not in args and self._is_sensitive(path))
        if not sensitive and self._is_noise(path):
            return None
        if not sensitive and not writing:
            return None  # ordinary reads of the project's own files are not interesting
        kind = "file_write" if writing else "file_read"
        key = (kind, path, ok)
        if key in self._seen_reads:
            return None
        self._seen_reads.add(key)
        return self._base(pid, time, kind, self.display_path(path), ok, bait=bait, sensitive=sensitive,
                          path=path)

    def _connect(self, pid: str, time: str, args: str, ok: bool, retinfo: str) -> dict | None:
        inet = INET.search(args)
        if inet:
            if re.match(r"\d+<UDP", args) and inet["port"] != "53":
                return None  # connecting a UDP socket sends nothing (Flask does it to learn its own address)
            host = inet["ip4"] or inet["ip6"]
            port = int(inet["port"])
            in_progress = "EINPROGRESS" in retinfo
            outcome = ok or in_progress
            kind = "dns" if port == 53 else "connect"
            local = host.startswith(LOCAL_HOSTS)
            error = re.search(r"\b(E[A-Z]+)\b", retinfo)
            return self._base(pid, time, kind, f"{host}:{port}", outcome, host=host, port=port, local=local,
                              error=None if outcome else (error.group(1) if error else "failed"))
        return None  # unix sockets (nscd, dbus) are noise

    def _send(self, pid: str, time: str, name: str, args: str) -> dict | None:
        fd = FD_SOCKET.match(args)
        if not fd:
            return None
        payload = "".join(self._strings(args))
        if not payload:
            return None
        desc = fd["desc"]
        remote = desc.split("->", 1)[1] if "->" in desc else desc
        if remote.endswith(":53") and fd["proto"].startswith("UDP"):
            name = dns_name(payload)
            if name:
                event = self._base(pid, time, "dns", name, True, server=remote)
                self._mark_leaks(event, name)
                return event
        event = self._base(pid, time, "send", remote, True, bytes=len(payload), preview=_printable(payload)[:160])
        if remote.startswith(LOCAL_HOSTS) and remote.rsplit(":", 1)[-1] not in TRAP_PORTS:
            return None  # an app answering its own visitor; nothing leaves the machine
        self._mark_leaks(event, payload)
        if not event["leaks"] and remote.startswith(LOCAL_HOSTS) and "127.0.0.1:53" not in remote:
            return None  # chatter with our own local proxy is reported by the proxy log instead
        return event

    def _delete(self, pid: str, time: str, name: str, args: str, ok: bool) -> dict | None:
        strings = self._strings(args)
        if not strings:
            return None
        path = strings[0]
        if self._is_noise(path):
            return None
        bait = self._bait_for(path)
        return self._base(pid, time, "file_delete", self.display_path(path), ok, bait=bait,
                          sensitive=bool(bait) or self._is_sensitive(path), path=path)

    # ------------------------------------------------------------------ helpers

    def _bait_for(self, path: str) -> str | None:
        if not self.kit:
            return None
        bait = self.kit.by_path().get(path)
        return bait.key if bait else None

    def _is_sensitive(self, path: str) -> bool:
        inside = self.project and path.startswith(self.project.rstrip("/") + "/")
        if inside or any(part in path for part in ("/node_modules/", "/site-packages/", "/.venv-saferun/")):
            return bool(PROJECT_SECRET.search(path))
        return bool(SENSITIVE.search(path))

    def _own_config(self, pid: str, path: str) -> bool:
        """npm reading ~/.npmrc or pip reading pip.conf is the package manager doing its job."""
        program = self._programs.get(pid, "")
        name = path.rsplit("/", 1)[-1]
        if name == ".npmrc" and re.search(r"(^|/|\s)(npm|npx|pnpm|yarn|corepack)(-cli\.js|\.c?js)?(\s|$)", program):
            return True
        if name in (".pypirc", "pip.conf") and re.search(r"(^|/|\s)pip3?(\s|$)|-m pip", program):
            return True
        return False

    def _mark_leaks(self, event: dict, text: str) -> None:
        if self.kit:
            event["leaks"] = [item.key for item in self.kit.find_in(text)]

    def _is_noise(self, path: str) -> bool:
        return path.startswith(NOISE_PREFIXES) or any(part in path for part in NOISE_PARTS)

    def display_path(self, path: str) -> str:
        if self.project and path.startswith(self.project.rstrip("/") + "/"):
            return "<project>/" + path[len(self.project.rstrip("/")) + 1:]
        if path.startswith(self.home.rstrip("/") + "/"):
            return "~/" + path[len(self.home.rstrip("/")) + 1:]
        return path


def dns_name(payload: str) -> str | None:
    """Query name from a raw DNS packet (12-byte header, then length-prefixed labels)."""
    data = payload.encode("latin-1", "replace")
    if len(data) < 17:
        return None
    labels, index = [], 12
    while index < len(data):
        length = data[index]
        if length == 0 or length > 63:
            break
        labels.append(data[index + 1:index + 1 + length].decode("ascii", "replace"))
        index += 1 + length
    return ".".join(labels) or None


def proxy_events(lines: Iterable[str], *, kit: BaitKit | None = None, start_id: int = 1) -> list[dict]:
    """Events from the egress trap's JSON log (saferun/inbox/egress.py)."""
    import json

    events = []
    for line in lines:
        try:
            record = json.loads(line)
        except ValueError:
            continue
        kind = record.get("kind")
        if kind == "connect":
            event = {"kind": "connect", "target": record.get("host", ""), "ok": False, "via": "proxy",
                     "host": record.get("host", "").rsplit(":", 1)[0], "local": False, "error": "blocked"}
        elif kind == "dns":
            name = record.get("host", "")
            event = {"kind": "dns", "target": name, "ok": False, "via": "dns trap", "host": name, "local": False,
                     "error": "answered with a fake address"}
            event["leaks"] = [item.key for item in kit.find_in(name)] if kit else []
        elif kind == "request":
            text = " ".join(str(record.get(k, "")) for k in ("path", "body")) + " " + json.dumps(record.get("headers", {}))
            host = (record.get("host") or "").split(":", 1)[0]
            event = {"kind": "send", "target": f"{record.get('scheme')}://{host}{_short_path(record.get('path', ''))}",
                     "ok": False, "via": "proxy", "host": host, "method": record.get("method"),
                     "bytes": record.get("body_bytes", 0), "preview": _printable(record.get("body", ""))[:160],
                     "error": "blocked (fake reply sent)"}
            event["leaks"] = [item.key for item in kit.find_in(text)] if kit else []
        else:
            continue
        event.setdefault("leaks", [])
        event.update({"time": record.get("time", ""), "pid": None, "bait": None, "sensitive": False})
        event["id"] = f"P{start_id + len(events)}"
        events.append(event)
    return events


def _short_path(path: str) -> str:
    if path.startswith("http://") or path.startswith("https://"):
        path = "/" + path.split("/", 3)[-1] if path.count("/") >= 3 else "/"
    return path[:120]


def _printable(text: str) -> str:
    return "".join(ch if 32 <= ord(ch) < 127 else "." for ch in text)


def parse(text: str, **kwargs) -> list[dict]:
    parser = TraceParser(**kwargs)
    return parser.feed(text) + parser.finish()


def strace_command(command: str, log: str, *, cwd: str) -> str:
    """Shell command that runs ``command`` under strace, following every child process."""
    import shlex

    return (f"cd {shlex.quote(cwd)} && strace -f -tt -yy -s 2048 -e trace={STRACE_SYSCALLS} "
            f"-e signal=none -o {shlex.quote(log)} -- bash -c {shlex.quote(command)}")


def merge(events: Iterable[dict]) -> list[dict]:
    return list(events)
