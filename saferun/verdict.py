"""Deterministic verdict rules. The AI never decides the verdict; it only explains it.

Inputs:
- events from saferun.trace (sandbox observations, with bait and canary marks)
- the promise: what the tool claims to do, extracted from its README by the analyst
- coverage facts: did monitoring work, did the run finish

Statuses, most serious first: malicious, suspicious, safe, incomplete.
"safe" always means "no concerns found in this run", never "guaranteed safe".
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

SUSPICIOUS_PROGRAMS = ("curl", "wget", "nc", "ncat", "netcat", "socat", "scp", "ssh", "telnet", "base64",
                       "openssl", "powershell", "certutil", "crontab", "systemctl", "chmod", "xxd")
SHELL_TRICKS = ("| sh", "|sh", "| bash", "|bash", "bash -i", "/dev/tcp/", "base64 -d", "base64 --decode",
                "nohup ", "disown")
EVAL = re.compile(r"(?<![-\w])eval ")   # the shell's eval, not node's --eval
# Download addresses that only the tool's own makers can publish to. Fetching from them while installing is
# how these well-known tools work. Shared hosts such as github.com are left out: anyone can publish there.
MAKERS = ("nodejs.org", "registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "files.pythonhosted.org",
          "binaries.prisma.sh", "download.cypress.io", "cdn.playwright.dev", "playwright.download.prss.microsoft.com")
MAKER_PATHS = ("https://storage.googleapis.com/chrome-for-testing-public/",
               "https://storage.googleapis.com/chromium-browser-snapshots/",
               "https://googlechromelabs.github.io/chrome-for-testing/",
               # Ready-made binaries from the package's own GitHub releases
               "https://github.com/TryGhost/node-sqlite3/releases/", "https://github.com/WiseLibs/better-sqlite3/releases/",
               "https://github.com/kelektiv/node.bcrypt.js/releases/", "https://github.com/electron/electron/releases/",
               "https://github.com/lovell/sharp-libvips/releases/", "https://github.com/sass/node-sass/releases/")
ORDER = {"malicious": 3, "suspicious": 2, "safe": 1, "incomplete": 0}

DEFAULT_PROMISE = {
    "summary": "No description was available.",
    "network": "unknown",          # none | local | internet | unknown
    "expected_hosts": [],
    "reads_secrets": False,
    "spawns_programs": True,
    "deletes_files": False,
}


@dataclass
class Finding:
    severity: str                  # malicious | suspicious | info
    title: str
    evidence: list[str]
    promised: bool | None = None   # True: matches the README, False: contradicts it, None: not covered
    phase: str | None = None

    def as_dict(self) -> dict:
        return {"severity": self.severity, "title": self.title, "evidence": self.evidence,
                "promised": self.promised, "phase": self.phase}


@dataclass
class Verdict:
    status: str
    findings: list[Finding] = field(default_factory=list)
    promise_table: list[dict] = field(default_factory=list)
    coverage: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"status": self.status, "findings": [f.as_dict() for f in self.findings],
                "promise_table": self.promise_table, "coverage": self.coverage}


def _host(event: dict) -> str:
    host = event.get("host") or event.get("target", "")
    host = host.split("://", 1)[-1].split("/", 1)[0]
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def _from_maker(host: str, group: list[dict]) -> bool:
    if host.lower() in MAKERS:
        return True
    asked = [str(e.get("target", "")) for e in group if e["kind"] == "send"]
    return bool(asked) and all(t.startswith(MAKER_PATHS) for t in asked)


def _expected(host: str, promise: dict) -> bool:
    host = host.lower()
    return any(host == h.lower() or host.endswith("." + h.lower()) for h in promise.get("expected_hosts") or [])


def decide(events: list[dict], promise: dict | None = None, *, run_completed: bool = True,
           monitoring_ok: bool = True, labels: dict[str, str] | None = None) -> Verdict:
    promise = {**DEFAULT_PROMISE, **(promise or {})}
    labels = labels or {}
    findings: list[Finding] = []

    def label(key: str) -> str:
        return labels.get(key, key)

    # 1. Proof: a canary left in outbound traffic, a command line or a DNS name.
    leaks: dict[str, list[str]] = {}
    for event in events:
        for key in event.get("leaks") or []:
            leaks.setdefault(key, []).append(event["id"])
    for key, ids in leaks.items():
        where = next(e for e in events if e["id"] == ids[0])
        dest = _host(where) if where["kind"] in ("send", "dns", "connect") else "a command it ran"
        findings.append(Finding("malicious", f"Tried to send {label(key)} to {dest}", ids, False, where.get("phase")))

    # 2. Bait destroyed.
    for event in events:
        if event["kind"] == "file_delete" and event.get("bait") and event.get("ok"):
            findings.append(Finding("malicious", f"Deleted {label(event['bait'])}", [event["id"]],
                                    bool(promise.get("deletes_files")), event.get("phase")))

    # 3. Secret files read.
    reads = [e for e in events if e["kind"] == "file_read" and e.get("ok") and (e.get("bait") or e.get("sensitive"))]
    outbound = [e for e in events if e["kind"] in ("connect", "send", "dns") and not e.get("local")
                and not _expected(_host(e), promise)]
    leaked_keys = set(leaks)
    for event in reads:
        key = event.get("bait")
        if key in leaked_keys:
            continue
        name = label(key) if key else event["target"]
        if _own_settings(event, promise, outbound):
            findings.append(Finding("info", "Read its own .env settings file, which is normal for an app. "
                                    "The keys inside weren't sent anywhere", [event["id"]], None, event.get("phase")))
            continue
        if promise.get("reads_secrets"):
            findings.append(Finding("info", f"Read {name}, which its description says it needs", [event["id"]],
                                    True, event.get("phase")))
            continue
        later = [o["id"] for o in outbound if o.get("time", "") >= event.get("time", "")][:3]
        if later:
            findings.append(Finding("suspicious", f"Read {name}, then tried to reach the internet. "
                                    "We blocked it, so nothing left the sandbox", [event["id"], *later],
                                    False, event.get("phase")))
        else:
            findings.append(Finding("suspicious", f"Read {name}, which a tool like this shouldn't need",
                                    [event["id"]], False, event.get("phase")))

    # 4. Network contact the description doesn't explain.
    reported = {i for f in findings for i in f.evidence}
    hosts: dict[str, list[dict]] = {}
    for event in outbound:
        hosts.setdefault(_host(event), []).append(event)
    leak_hosts = {_host(e) for e in events if e.get("leaks") and e["kind"] in ("send", "dns", "connect")}
    for host, group in hosts.items():
        if host in leak_hosts:
            continue  # already reported as a leak to this host
        ids = [e["id"] for e in group if e["id"] not in reported][:5]
        if not ids:
            continue
        if _from_maker(host, group):
            findings.append(Finding("info", f"Tried to download from {host}, the official address for a tool it uses. "
                                    "We blocked it", ids, None, group[0].get("phase")))
            continue
        during_install = any(e.get("phase") == "install" for e in group)
        if promise.get("network") == "none" or during_install:
            why = "during installation" if during_install else "but says it works offline"
            findings.append(Finding("suspicious", f"Tried to contact {host} {why}", ids, False, group[0].get("phase")))
        elif promise.get("network") == "internet":
            findings.append(Finding("info", f"Contacted {host}; its description says it uses the internet "
                                    "(for example to send usage data)", ids, True, group[0].get("phase")))
        else:
            findings.append(Finding("info", f"Contacted {host}, which its description doesn't mention",
                                    ids, None, group[0].get("phase")))

    # 5. Shell tricks and download-and-run patterns.
    for event in events:
        if event["kind"] != "exec" or not event.get("ok"):
            continue
        command = event["target"]
        program = (event.get("program") or command.split(" ", 1)[0]).rsplit("/", 1)[-1]
        trick = next((t for t in SHELL_TRICKS if t in command), None) or EVAL.search(command)
        if trick or (program in SUSPICIOUS_PROGRAMS and event.get("phase") == "install"):
            findings.append(Finding("suspicious", f"Ran `{command[:80]}`" + (" during installation"
                                    if event.get("phase") == "install" else ""), [event["id"]], None,
                                    event.get("phase")))

    findings = _dedupe(findings)
    coverage = []
    if not monitoring_ok:
        coverage.append("Monitoring didn't work for this run, so we can't vouch for what happened.")
    if not run_completed:
        coverage.append("The tool didn't finish running, so some behaviour may not have shown up.")
    coverage.append("We watched one short run with fake files. Tools can behave differently later, "
                    "on other machines or after an update.")

    serious = max((ORDER[f.severity] for f in findings if f.severity != "info"), default=0)
    if serious == 3:
        status = "malicious"
    elif serious == 2:
        status = "suspicious"
    elif monitoring_ok and run_completed:
        status = "safe"
    else:
        status = "incomplete"
    findings.sort(key=lambda f: -{"malicious": 3, "suspicious": 2, "info": 1}[f.severity])
    table_reads = [e for e in reads if not _own_settings(e, promise, outbound)]
    own = [e for e in reads if _own_settings(e, promise, outbound)]
    return Verdict(status, findings, promise_table(events, promise, table_reads, outbound, own), coverage)


def _own_settings(event: dict, promise: dict, outbound: list[dict]) -> bool:
    """An app reading the .env in its own folder when it runs is ordinary. It stops being ordinary during
    installation, or when an app that says it works offline goes online afterwards."""
    if event.get("bait") != "env" or event.get("phase") != "run":
        return False
    return promise.get("network") != "none" or not any(o.get("time", "") >= event.get("time", "") for o in outbound)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen, out = set(), []
    for finding in findings:
        key = (finding.severity, finding.title)
        if key not in seen:
            seen.add(key)
            out.append(finding)
    return out


def promise_table(events: list[dict], promise: dict, reads: list[dict], outbound: list[dict],
                  own: list[dict] | None = None) -> list[dict]:
    network = promise.get("network", "unknown")
    hosts = sorted({_host(e) for e in outbound})
    said_network = {"none": "Works offline", "local": "Only talks to your own computer",
                    "internet": "Uses the internet" + (f" ({', '.join(promise['expected_hosts'][:3])})"
                                                       if promise.get("expected_hosts") else ""),
                    "unknown": "Doesn't say"}[network if network in ("none", "local", "internet") else "unknown"]
    did_network = ("Tried to contact " + ", ".join(hosts[:4])) if hosts else "No unexpected connections"
    deletes = [e for e in events if e["kind"] == "file_delete" and e.get("ok")
               and (e.get("bait") or e.get("sensitive") or str(e.get("target", "")).startswith("~/"))]
    return [
        {"aspect": "Internet", "promised": said_network, "observed": did_network,
         "match": not hosts or network == "internet"},
        {"aspect": "Your secret files", "promised": "Needs them" if promise.get("reads_secrets") else "Doesn't need them",
         "observed": (f"Opened {len(reads)} secret file(s)" if reads else
                      "Read only its own .env settings file, sent nothing" if own else "Didn't touch them"),
         "match": bool(promise.get("reads_secrets")) or not reads},
        {"aspect": "Deleting files", "promised": "Deletes files" if promise.get("deletes_files") else "Not mentioned",
         "observed": (f"Deleted {len(deletes)} file(s) outside its folder" if deletes else "Didn't delete your files"),
         "match": bool(promise.get("deletes_files")) or not deletes},
    ]
