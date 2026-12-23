import asyncio

from saferun import scan
from saferun.sandbox.daytona import NetworkPolicyUnavailable


class Out:
    def __init__(self, output, code=0):
        self.output, self.exit_code = output, code


class FakeBox:
    """Records commands; answers the egress check from a script of outcomes."""

    def __init__(self, policy_ok, checks, root="0", alive=True):
        self.policy_ok, self.checks, self.root, self.alive = policy_ok, list(checks), root, alive
        self.commands, self.uploads = [], {}

    async def set_network(self, mode):
        if not self.policy_ok:
            raise NetworkPolicyUnavailable("network")

    async def upload(self, files):
        self.uploads.update(files)

    async def exec(self, command, cwd=None, env=None, timeout=120):
        self.commands.append(command)
        if command.startswith("id -u"):
            return Out(self.root)
        if "echo alive" in command:
            return Out("alive" if self.alive else "")
        if "egress_check.py" in command:
            return Out(self.checks.pop(0))
        return Out("")


def lock(box):
    s = scan.Session(box=box, target=None, emit=None, analyst=None)
    return asyncio.run(scan.lock_network(s))


def test_provider_policy_used_when_it_really_blocks():
    assert lock(FakeBox(True, ["BLOCKED"])) == "provider"


def test_tier_one_falls_back_to_verified_firewall():
    box = FakeBox(False, ["BLOCKED"])
    assert lock(box) == "firewall"
    assert any("firewall.sh" in c and not c.startswith("sudo") for c in box.commands)
    assert b"REJECT" in box.uploads[f"{scan.WORK}/firewall.sh"]


def test_non_root_uses_sudo():
    box = FakeBox(False, ["BLOCKED"], root="1000")
    lock(box)
    assert any(c.startswith("sudo -n sh") for c in box.commands)


def test_policy_that_does_not_block_falls_through_to_firewall():
    assert lock(FakeBox(True, ["OPEN 1.1.1.1", "BLOCKED"])) == "firewall"


def test_firewall_that_leaves_egress_open_reports_open():
    assert lock(FakeBox(False, ["OPEN github.com"])) == "open"


def test_lost_control_reports_open():
    assert lock(FakeBox(False, ["BLOCKED"], alive=False)) == "open"
