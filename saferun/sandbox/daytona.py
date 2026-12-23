"""Disposable Daytona sandboxes for SafeRun.

Every scan gets a fresh sandbox that is deleted on every exit path, and the
deletion is confirmed with Daytona before SafeRun reports it. A lifetime limit
(``ttl_minutes``) deletes it anyway if this process dies.

Network modes, applied at creation and changeable on a running sandbox where
the Daytona tier allows it:

- ``blocked``: all outbound traffic dropped. Used while untrusted code runs.
- ``registries``: only package registries reachable. Used to fetch
  dependencies with install scripts switched off.
- ``open``: no restriction. Only the probe script uses it.

SafeRun fails closed: if Daytona refuses a requested policy, no untrusted code
runs. The caller gets :class:`NetworkPolicyUnavailable`.

Uses the classic Daytona API (``daytona.v0``, https://app.daytona.io/api),
which needs ``daytona[v0-sdk]``.
"""
from __future__ import annotations

import asyncio
import contextlib
import shlex
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, AsyncIterator

REGISTRY_DOMAINS = (
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "pypi.org",
    "files.pythonhosted.org",
    "github.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
)
TTL_MINUTES = 30
CREATE_TIMEOUT_S = 90
DELETE_TIMEOUT_S = 45
NETWORK_MODES = ("blocked", "registries", "open")


class SandboxError(Exception):
    """A Daytona step failed. ``stage`` says which one."""

    def __init__(self, stage: str, detail: str = "") -> None:
        super().__init__(f"{stage}: {detail}" if detail else stage)
        self.stage = stage
        self.detail = detail


def explain(error: BaseException | None) -> str:
    """Say in plain words why Daytona failed and what to do. Never echoes the raw error."""
    text = f"{type(error).__name__} {error}".lower() if error else ""
    if any(w in text for w in ("401", "403", "unauthorized", "forbidden", "api key", "apikey", "authentication")):
        return ("The sandbox service rejected SafeRun's key, so nothing was run. "
                "The site owner needs to replace the Daytona key.")
    if any(w in text for w in ("quota", "limit", "exceed", "insufficient", "429", "too many", "capacity",
                               "no available", "resources")):
        return ("The sandbox service is full right now (SafeRun's sandbox allowance is used up), so nothing "
                "was run. Try again in a few minutes.")
    if any(w in text for w in ("timeout", "timed out")):
        return ("The sandbox service took too long to start a sandbox, so nothing was run. "
                "Try again in a minute.")
    return "The sandbox service didn't respond properly, so nothing was run. Try again in a minute."


class NetworkPolicyUnavailable(SandboxError):
    """Daytona refused the requested outbound policy (often Tier 1 or 2 accounts)."""


@dataclass
class ExecResult:
    exit_code: int | None
    output: str
    seconds: float


@dataclass
class Cleanup:
    status: str = "not_applicable"  # deleted | pending | failed | not_applicable
    sandbox_id: str | None = None
    timings_ms: dict[str, int] = field(default_factory=dict)


def _status_code(error: BaseException) -> int | None:
    code = getattr(error, "status_code", None)
    return code if isinstance(code, int) and not isinstance(code, bool) else None


def _policy_refused(error: BaseException) -> bool:
    text = str(error).lower()
    return (_status_code(error) in (400, 403) and "network" in text) or "network" in text and (
        "tier" in text or "not allowed" in text or "forbidden" in text)


def network_params(mode: str) -> dict[str, Any]:
    if mode == "blocked":
        return {"network_block_all": True}
    if mode == "registries":
        return {"domain_allow_list": ",".join(REGISTRY_DOMAINS)}
    if mode == "open":
        return {}
    raise ValueError(f"unknown network mode {mode!r}")


class Sandbox:
    """Thin async wrapper over a ``daytona.v0`` AsyncSandbox."""

    def __init__(self, raw: Any, v0: Any) -> None:
        self._raw = raw
        self._v0 = v0
        self.network = "unknown"

    @property
    def id(self) -> str:
        return self._raw.id

    async def exec(self, command: str, *, cwd: str | None = None, env: dict[str, str] | None = None,
                   timeout: int = 120) -> ExecResult:
        started = time.monotonic()
        # Daytona images log in with zsh; SafeRun's commands are written for bash.
        for attempt in range(2):
            try:
                response = await self._raw.process.exec(f"bash -c {shlex.quote(command)}", cwd=cwd, env=env,
                                                        timeout=timeout)
                break
            except Exception as error:  # noqa: BLE001
                # One retry for a dropped connection to the sandbox, never for a command's own failure.
                if attempt or "ConnectionTimeout" not in type(error).__name__:
                    raise
        return ExecResult(getattr(response, "exit_code", None), getattr(response, "result", "") or "",
                          time.monotonic() - started)

    async def upload(self, files: dict[str, bytes]) -> None:
        await self._raw.fs.upload_files(
            [self._v0.FileUpload(source=data, destination=path) for path, data in files.items()])

    async def download(self, path: str) -> bytes:
        return await self._raw.fs.download_file(path)

    async def start_background(self, command: str, *, session: str | None = None) -> tuple[str, str]:
        """Start a long-running command (an app server, a tracer). Returns (session_id, command_id)."""
        session = session or "saferun-" + uuid.uuid4().hex[:8]
        await self._raw.process.create_session(session)
        request = self._v0.SessionExecuteRequest(command=f"bash -c {shlex.quote(command)}", run_async=True)
        response = await self._raw.process.execute_session_command(session, request)
        return session, getattr(response, "cmd_id", None) or getattr(response, "command_id", "")

    async def set_network(self, mode: str) -> None:
        """Change the outbound policy of the running sandbox. Raises NetworkPolicyUnavailable."""
        params = network_params(mode)
        if mode == "open":
            params = {"network_block_all": False}
        try:
            await self._raw.update_network_settings(**params)
        except Exception as error:  # noqa: BLE001
            raise NetworkPolicyUnavailable("network", type(error).__name__) from error
        self.network = mode

    async def preview_url(self, port: int, seconds: int = 3600) -> str:
        signed = await self._raw.create_signed_preview_url(port, expires_in_seconds=seconds)
        return signed.url


class Daytona:
    """Creates sandboxes and guarantees verified deletion."""

    def __init__(self, client: Any = None, v0: Any = None) -> None:
        self._root = None
        if client is None:
            import daytona.v0 as v0_module
            from daytona import AsyncDaytona

            # SDK 2.x builds the v0 client through the root client.
            self._root = AsyncDaytona()
            client, v0 = self._root.v0, v0_module
        self._client, self._v0 = client, v0

    async def close(self) -> None:
        close = getattr(self._root or self._client, "close", None)
        if close:
            await close()

    @contextlib.asynccontextmanager
    async def sandbox(self, *, label: str, network: str = "blocked", env: dict[str, str] | None = None,
                      allow_provider_default: bool = False) -> AsyncIterator[tuple[Sandbox, Cleanup]]:
        """Create a sandbox, yield it, then delete it and verify the deletion.

        The cleanup record is filled in after the ``async with`` block exits. With
        ``allow_provider_default`` a refused network policy falls back to the provider's
        default network (``box.network == "provider"``) instead of raising.
        """
        cleanup = Cleanup()
        name = f"saferun-{label}-{uuid.uuid4().hex[:10]}"
        raw = None
        clock = time.monotonic()
        try:
            params = self._v0.CreateSandboxFromSnapshotParams(
                name=name, labels={"app": "saferun", "kind": label}, ephemeral=True,
                ttl_minutes=TTL_MINUTES, env_vars=dict(env or {}), **network_params(network))
            provider_network = network
            try:
                raw = await self._client.create(params, timeout=CREATE_TIMEOUT_S)
            except Exception as error:  # noqa: BLE001
                if not _policy_refused(error):
                    cleanup.status = "pending"  # outcome unknown, look it up by name below
                    raise SandboxError("create", explain(error)) from error
                if not allow_provider_default:
                    raise NetworkPolicyUnavailable("create", type(error).__name__) from error
                # Daytona Tier 1 and 2 can't set a per-sandbox policy. Their sandboxes start
                # with the provider's restricted network; the caller must lock it down inside.
                params = self._v0.CreateSandboxFromSnapshotParams(
                    name=name, labels={"app": "saferun", "kind": label}, ephemeral=True,
                    ttl_minutes=TTL_MINUTES, env_vars=dict(env or {}))
                provider_network = "provider"
                try:
                    raw = await self._client.create(params, timeout=CREATE_TIMEOUT_S)
                except Exception as retry_error:  # noqa: BLE001
                    cleanup.status = "pending"
                    raise SandboxError("create", explain(retry_error)) from retry_error
            cleanup.sandbox_id = raw.id
            cleanup.timings_ms["create"] = int((time.monotonic() - clock) * 1000)
            box = Sandbox(raw, self._v0)
            box.network = provider_network
            yield box, cleanup
        finally:
            clock = time.monotonic()
            cleanup.status = await asyncio.shield(self._delete_verified(raw, name, cleanup))
            cleanup.timings_ms["delete"] = int((time.monotonic() - clock) * 1000)

    async def _delete_verified(self, raw: Any, name: str, cleanup: Cleanup) -> str:
        try:
            async with asyncio.timeout(DELETE_TIMEOUT_S + 15):
                if raw is None:
                    if cleanup.status != "pending":
                        return "not_applicable"
                    try:
                        raw = await self._client.get(name)
                    except Exception as error:  # noqa: BLE001
                        return "not_applicable" if _status_code(error) == 404 else "pending"
                    cleanup.sandbox_id = raw.id
                requested = True
                try:
                    await self._client.delete(raw, timeout=DELETE_TIMEOUT_S, wait=True)
                except Exception as error:  # noqa: BLE001
                    requested = _status_code(error) == 404
                try:
                    current = await self._client.get(raw.id)
                except Exception as error:  # noqa: BLE001
                    if _status_code(error) == 404:
                        return "deleted"
                    return "pending" if requested else "failed"
                state = getattr(current, "state", None)
                if str(getattr(state, "value", state)).lower() in ("destroyed", "destroying"):
                    return "deleted"
                return "pending" if requested else "failed"
        except Exception:  # noqa: BLE001 - including the deadline
            return "pending"
