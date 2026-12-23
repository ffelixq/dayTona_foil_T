"""A stand-in for a Daytona sandbox that runs in a local temp folder.

Only for tests and offline development with SafeRun's own demo projects. It
gives no isolation, so never point it at untrusted code.
"""
from __future__ import annotations

import asyncio
import os
import uuid
from types import SimpleNamespace


class LocalBox:
    def __init__(self, root: str) -> None:
        self.root = root
        self.home = os.path.join(root, "home")
        os.makedirs(self.home, exist_ok=True)
        self.id = "local-" + uuid.uuid4().hex[:8]
        self.network = "local"
        self._procs: list[asyncio.subprocess.Process] = []

    def _env(self, env: dict | None) -> dict:
        merged = dict(os.environ, HOME=self.home)
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy"):
            merged.pop(key, None)
        merged.update(env or {})
        return merged

    async def exec(self, command: str, *, cwd: str | None = None, env: dict | None = None, timeout: int = 120):
        proc = await asyncio.create_subprocess_exec("bash", "-c", command, cwd=cwd or self.home, env=self._env(env),
                                                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout)
        except asyncio.TimeoutError:
            proc.kill()
            return SimpleNamespace(exit_code=None, output="timeout", seconds=timeout)
        return SimpleNamespace(exit_code=proc.returncode, output=out.decode("utf-8", "replace"), seconds=0)

    async def upload(self, files: dict[str, bytes]) -> None:
        for path, data in files.items():
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as handle:
                handle.write(data)

    async def download(self, path: str) -> bytes:
        with open(path, "rb") as handle:
            return handle.read()

    async def start_background(self, command: str, *, session: str | None = None):
        proc = await asyncio.create_subprocess_exec("bash", "-c", command, cwd=self.home, env=self._env(None),
                                                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
                                                    start_new_session=True)
        self._procs.append(proc)
        return session or "local", str(proc.pid)

    async def set_network(self, mode: str) -> None:
        self.network = mode

    async def preview_url(self, port: int, seconds: int = 3600) -> str:
        return f"http://127.0.0.1:{port}/"

    async def close(self) -> None:
        import signal

        for proc in self._procs:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
