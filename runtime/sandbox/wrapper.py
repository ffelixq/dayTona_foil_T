"""SafeRun audit wrapper. Runs inside the Daytona sandbox, stdlib only.

Usage: python3 -I -B wrapper.py EVENTS_PATH SAMPLE_PATH

Registers a sys.addaudithook callback before the sample starts and writes one
JSON object per line to EVENTS_PATH, separate from the sample's own stdout.

An audit callback runs before the operation's result is known, so it records
only the attempt. The patched open() and socket.connect() then record the
real outcome of the same call: completed, failed with the exception class, or
the byte count a read actually returned. Contents are never recorded.

This is visibility inside one interpreter, not a security boundary.
"""
import builtins
import datetime
import io
import json
import os
import socket
import sys
import threading

EVENTS_PATH = sys.argv[1]
SAMPLE_PATH = sys.argv[2]

_out = open(EVENTS_PATH, "w", encoding="utf-8", buffering=1)
_lock = threading.Lock()
_local = threading.local()
_state = {"seq": 0, "phase": "setup", "setup_audit_events": 0}


def _now():
    stamp = datetime.datetime.now(datetime.timezone.utc)
    return stamp.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (stamp.microsecond // 1000)


def _emit(record):
    with _lock:
        _state["seq"] += 1
        record["seq"] = _state["seq"]
        record["time"] = _now()
        _out.write(json.dumps(record) + "\n")
        return record["seq"]


def _source_line():
    frame = sys._getframe(2)
    while frame is not None:
        if frame.f_code.co_filename == SAMPLE_PATH:
            return frame.f_lineno
        frame = frame.f_back
    return None


def _hook(event, args):
    if event not in ("open", "socket.connect") or getattr(_local, "busy", False):
        return
    if _state["phase"] != "sample":
        _state["setup_audit_events"] += 1
        return
    _local.busy = True
    try:
        record = {"kind": "attempt", "action": event, "line": _source_line()}
        if event == "open":
            path, mode, flags = args
            record["path"] = path if isinstance(path, str) else repr(path)
            record["mode"] = mode if isinstance(mode, str) else None
        else:
            address = args[1]
            if isinstance(address, tuple) and len(address) >= 2:
                record["host"], record["port"] = str(address[0]), address[1]
            else:
                record["host"], record["port"] = repr(address), None
        _local.pending = _emit(record)
    finally:
        _local.busy = False


_original_open = io.open
_original_connect = socket.socket.connect


class _TracedFile:
    """Delegates to the real file and records how many bytes each read returned."""

    def __init__(self, handle, attempt):
        self._handle = handle
        self._attempt = attempt

    def _record(self, data):
        if data:
            size = len(data)
            if isinstance(data, str):
                size = len(data.encode(self._handle.encoding or "utf-8", "replace"))
            _emit({"kind": "read", "attempt": self._attempt, "bytes": size, "line": _source_line()})
        return data

    def read(self, *args):
        return self._record(self._handle.read(*args))

    def readline(self, *args):
        return self._record(self._handle.readline(*args))

    def readlines(self, *args):
        lines = self._handle.readlines(*args)
        self._record("".join(lines) if lines and isinstance(lines[0], str) else b"".join(lines))
        return lines

    def __iter__(self):
        for line in self._handle:
            yield self._record(line)

    def __enter__(self):
        self._handle.__enter__()
        return self

    def __exit__(self, *exc):
        return self._handle.__exit__(*exc)

    def __getattr__(self, name):
        return getattr(self._handle, name)


def _traced_open(file, mode="r", *args, **kwargs):
    _local.pending = None
    try:
        handle = _original_open(file, mode, *args, **kwargs)
    except OSError as error:
        if _local.pending:
            _emit({"kind": "outcome", "attempt": _local.pending, "outcome": "failed",
                   "error": type(error).__name__})
        raise
    attempt, _local.pending = _local.pending, None
    if not attempt:
        return handle
    _emit({"kind": "outcome", "attempt": attempt, "outcome": "completed"})
    return _TracedFile(handle, attempt)


def _traced_connect(self, address):
    _local.pending = None
    try:
        result = _original_connect(self, address)
    except OSError as error:
        if _local.pending:
            _emit({"kind": "outcome", "attempt": _local.pending, "outcome": "failed",
                   "error": type(error).__name__})
        raise
    attempt, _local.pending = _local.pending, None
    if attempt:
        local = self.getsockname()
        _emit({"kind": "outcome", "attempt": attempt, "outcome": "connected",
               "local_port": local[1] if isinstance(local, tuple) else None})
    return result


sys.addaudithook(_hook)
_emit({"kind": "monitor", "state": "hook_registered", "python": sys.version.split()[0],
       "stdlib": os.path.dirname(os.__file__)})

# Setup phase: load the stdlib modules the reviewed samples use, so their
# import-time file reads are counted as setup rather than sample activity.
import encodings.idna  # noqa: E402,F401 - http.client imports it lazily
import http.client  # noqa: E402,F401

builtins.open = _traced_open
io.open = _traced_open
socket.socket.connect = _traced_connect

with _original_open(SAMPLE_PATH, "r", encoding="utf-8") as _source:
    _code = compile(_source.read(), SAMPLE_PATH, "exec")

sys.argv = [SAMPLE_PATH]
_exit = "ok"
_status = 0
_emit({"kind": "monitor", "state": "sample_started"})
_state["phase"] = "sample"
try:
    exec(_code, {"__name__": "__main__", "__file__": SAMPLE_PATH})
except SystemExit as error:
    _status = error.code if isinstance(error.code, int) else (0 if error.code is None else 1)
    _exit = "ok" if _status == 0 else "SystemExit"
except BaseException as error:  # noqa: BLE001 - record any sample failure
    _exit, _status = type(error).__name__, 1
finally:
    _state["phase"] = "teardown"
    sys.stdout.flush()
_emit({"kind": "monitor", "state": "complete", "exit": _exit,
       "setup_audit_events": _state["setup_audit_events"]})
_out.close()
sys.exit(_status)
