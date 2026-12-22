"""Check what your Daytona account can do for SafeRun. Spends a few cents of credits.

Usage:  DAYTONA_API_KEY=... python scripts/daytona_probe.py

Creates one sandbox with outbound traffic blocked, runs read-only checks in it,
tries to switch it to registries-only, opens a preview link, then deletes it and
confirms the deletion. Prints one JSON report. No untrusted code runs.
"""
from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from saferun.sandbox.daytona import Daytona, NetworkPolicyUnavailable, SandboxError  # noqa: E402
from saferun.scan import EGRESS_CHECK, FIREWALL  # noqa: E402

CHECKS = {
    "user": "id -u && id -un",
    "os": "cat /etc/os-release | head -2",
    "tools": "for t in python3 node npm git strace inotifywait curl iptables ip6tables nft; do printf '%s=' $t; command -v $t || echo missing; done",
    "strace_works": "strace -f -e trace=openat -o /tmp/st.txt true && echo ok && head -c 200 /tmp/st.txt",
    "sudo": "sudo -n true && echo yes || echo no",
    "egress_example": "curl -sS -m 6 -o /dev/null -w '%{http_code}' https://example.com || echo BLOCKED",
    "egress_npm": "curl -sS -m 6 -o /dev/null -w '%{http_code}' https://registry.npmjs.org/ || echo BLOCKED",
    "egress_github": "curl -sS -m 6 -o /dev/null -w '%{http_code}' https://github.com/ || echo BLOCKED",
}


async def main() -> int:
    report: dict = {"started": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    daytona = Daytona()
    try:
        async with daytona.sandbox(label="probe", network="blocked", allow_provider_default=True) as (box, cleanup):
            report["create_network"] = box.network  # "blocked" = policy honoured, "provider" = Tier 1/2 default
            for name, command in CHECKS.items():
                result = await box.exec(command, timeout=30)
                report[name] = {"exit": result.exit_code, "out": result.output.strip()[-600:]}
            try:
                await box.set_network("registries")
                report["live_network_update"] = "ok"
                npm = await box.exec("curl -sS -m 8 -o /dev/null -w '%{http_code}' https://registry.npmjs.org/", timeout=20)
                other = await box.exec("curl -sS -m 6 -o /dev/null -w '%{http_code}' https://example.com || echo BLOCKED", timeout=20)
                report["registries_mode"] = {"npm": npm.output.strip(), "example.com": other.output.strip()}
                await box.set_network("blocked")
            except NetworkPolicyUnavailable as error:
                report["live_network_update"] = f"refused ({error.detail})"
            # The in-sandbox lock-down SafeRun uses on Tier 1 and 2.
            await box.upload({"/tmp/fw.sh": FIREWALL.encode(), "/tmp/check.py": EGRESS_CHECK.encode()})
            sudo = "" if report["user"]["out"].startswith("0") else "sudo -n "
            fw = await box.exec(f"{sudo}sh /tmp/fw.sh; echo exit=$?", timeout=30)
            alive = await box.exec("echo alive", timeout=20)
            check = await box.exec("python3 /tmp/check.py", timeout=40)
            report["firewall"] = {"out": fw.output.strip()[-300:], "control_kept": alive.output.strip() == "alive",
                                  "egress_after": check.output.strip()}
            await box.exec("nohup python3 -m http.server 8080 >/tmp/http.log 2>&1 &", timeout=10)
            await asyncio.sleep(2)
            try:
                url = await box.preview_url(8080, seconds=120)
                report["preview_url"] = url.split("//", 1)[-1].split(".", 1)[-1]  # domain only
            except Exception as error:  # noqa: BLE001
                report["preview_url"] = f"failed ({type(error).__name__})"
    except NetworkPolicyUnavailable as error:
        report["create_blocked_network"] = f"REFUSED at {error.stage} ({error.detail}): account cannot block egress"
    except SandboxError as error:
        report["error"] = str(error)
    finally:
        await daytona.close()
    if "cleanup" in locals():
        report["cleanup"] = {"status": cleanup.status, "sandbox_id": cleanup.sandbox_id, "ms": cleanup.timings_ms}
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
