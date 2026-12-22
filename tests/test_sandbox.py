import asyncio
from types import SimpleNamespace

import pytest

from saferun.sandbox.daytona import Daytona, NetworkPolicyUnavailable, SandboxError, network_params


class ApiError(Exception):
    def __init__(self, status, text="error"):
        super().__init__(text)
        self.status_code = status


class FakeV0:
    class CreateSandboxFromSnapshotParams(SimpleNamespace):
        pass

    FileUpload = SimpleNamespace
    SessionExecuteRequest = SimpleNamespace


class FakeClient:
    def __init__(self, *, create_error=None, delete_error=None, after_delete="gone", policy_only=False):
        self.policy_only = policy_only
        self.create_error, self.delete_error, self.after_delete = create_error, delete_error, after_delete
        self.created, self.deleted = [], []

    async def create(self, params, timeout):
        self.created.append(params)
        if self.create_error and (not self.policy_only or hasattr(params, "network_block_all")
                                  or hasattr(params, "domain_allow_list")):
            raise self.create_error
        return SimpleNamespace(id="sb-1", state="started")

    async def delete(self, raw, timeout, wait):
        self.deleted.append(raw.id)
        if self.delete_error:
            raise self.delete_error

    async def get(self, ident):
        if self.after_delete == "gone":
            raise ApiError(404)
        return SimpleNamespace(id="sb-1", state=self.after_delete)


def run(coro):
    return asyncio.run(coro)


async def use(client, **kwargs):
    daytona = Daytona(client, FakeV0)
    holder = {}
    async with daytona.sandbox(label="t", **kwargs) as (box, cleanup):
        holder["cleanup"] = cleanup
        holder["id"] = box.id
        holder["network"] = box.network
    return holder


def test_tier_without_policies_falls_back_to_provider_network_when_allowed():
    client = FakeClient(create_error=ApiError(403, "network settings not allowed for this tier"), policy_only=True)
    result = run(use(client, allow_provider_default=True))
    assert result["network"] == "provider"
    assert len(client.created) == 2 and not hasattr(client.created[1], "network_block_all")
    assert result["cleanup"].status == "deleted"


def test_blocked_network_is_requested_and_deletion_verified():
    client = FakeClient()
    result = run(use(client))
    assert client.created[0].network_block_all is True
    assert client.created[0].ephemeral is True and client.created[0].ttl_minutes > 0
    assert result["cleanup"].status == "deleted"
    assert client.deleted == ["sb-1"]


def test_registries_mode_uses_domain_allow_list():
    params = network_params("registries")
    assert "registry.npmjs.org" in params["domain_allow_list"]
    assert "network_block_all" not in params


def test_policy_refusal_fails_closed():
    client = FakeClient(create_error=ApiError(403, "network settings not allowed for this tier"))
    with pytest.raises(NetworkPolicyUnavailable):
        run(use(client))


def test_unconfirmed_deletion_is_pending():
    client = FakeClient(after_delete="started")
    result = run(use(client))
    assert result["cleanup"].status == "pending"


def test_failed_delete_request_reports_failed():
    client = FakeClient(delete_error=ApiError(500), after_delete="started")
    assert run(use(client))["cleanup"].status == "failed"


def test_cleanup_runs_when_body_raises():
    client = FakeClient()
    daytona = Daytona(client, FakeV0)
    seen = {}

    async def body():
        async with daytona.sandbox(label="t") as (box, cleanup):
            seen["cleanup"] = cleanup
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        run(body())
    assert seen["cleanup"].status == "deleted"


def test_unknown_create_outcome_looks_up_by_name():
    client = FakeClient(create_error=ApiError(503))
    with pytest.raises(SandboxError):
        run(use(client))
