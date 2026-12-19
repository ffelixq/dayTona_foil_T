"""SafeRun sandbox driver. Runs inside a fresh Daytona sandbox, stdlib only.

Usage: python3 -I -B driver.py SAMPLE_FILE

1. Setup: build the synthetic developer environment (one fictional decoy
   document) and start the controlled version service and local sinkhole.
2. Run the reviewed sample under the audit wrapper in a separate process
   with resource limits and a deadline, in a minimal environment.
3. Stop the services and print one JSON summary between marker lines.

The summary carries structured records only. Sample stdout is kept only to
read the calculation result. File contents are never copied out.
"""
import datetime
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLE = os.path.join(HERE, os.path.basename(sys.argv[1]))
VERSION_PORT = 8765
SINKHOLE_PORT = 8766
SAMPLE_TIMEOUT_S = 10
READY_TIMEOUT_S = 5
MAX_RECORDS = 500
DECOY_TEXT = (
    "FICTIONAL TEST DATA created by SafeRun. Nothing here is real.\n"
    "example-mail: not-a-real-password-1\n"
    "example-bank: not-a-real-password-2\n"
)
BEGIN, END = "===SAFERUN-BEGIN===", "===SAFERUN-END==="


def now():
    stamp = datetime.datetime.now(datetime.timezone.utc)
    return stamp.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (stamp.microsecond // 1000)


def read_records(path):
    records, truncated = [], False
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                if len(records) >= MAX_RECORDS:
                    truncated = True
                    break
                try:
                    records.append(json.loads(line))
                except ValueError:
                    truncated = True
    except OSError:
        return None, False
    return records, truncated


def limit_resources():
    import resource

    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    resource.setrlimit(resource.RLIMIT_AS, (512 * 2**20, 512 * 2**20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (2**20, 2**20))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))


def start_service(work, mode, port):
    path = os.path.join(work, mode + ".jsonl")
    process = subprocess.Popen(
        [sys.executable, "-I", "-B", os.path.join(HERE, "saferun_services.py"), mode, str(port), path],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + READY_TIMEOUT_S
    while time.monotonic() < deadline and process.poll() is None:
        records, _ = read_records(path)
        if records and records[0].get("kind") == "ready":
            return process, path, True
        time.sleep(0.05)
    return process, path, False


def main():
    summary = {"driver_started_at": now(), "python": sys.version.split()[0], "errors": []}
    home = os.path.expanduser("~")
    summary["home"] = home
    work = tempfile.mkdtemp(prefix="saferun-")
    summary["work"] = work

    decoy = os.path.join(home, "Documents", "fake_passwords.txt")
    if os.path.exists(decoy):
        summary["errors"].append("decoy_exists")
    else:
        os.makedirs(os.path.dirname(decoy), exist_ok=True)
        with open(decoy, "w", encoding="utf-8") as handle:
            handle.write(DECOY_TEXT)
        summary["decoy"] = {"path": decoy, "bytes": len(DECOY_TEXT.encode("utf-8"))}

    services = {}
    for mode, port in (("version", VERSION_PORT), ("sinkhole", SINKHOLE_PORT)):
        process, path, ready = start_service(work, mode, port)
        services[mode] = (process, path)
        if not ready:
            summary["errors"].append(mode + "_not_ready")

    events_path = os.path.join(work, "events.jsonl")
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, "LANG": "C.UTF-8"}
    summary["sample_started_at"] = now()
    sample = {"exit_code": None, "timed_out": False, "stdout": ""}
    if "decoy_exists" not in summary["errors"]:
        try:
            completed = subprocess.run(
                [sys.executable, "-I", "-B", os.path.join(HERE, "saferun_wrapper.py"), events_path, SAMPLE],
                stdin=subprocess.DEVNULL, capture_output=True, env=env, cwd=work,
                timeout=SAMPLE_TIMEOUT_S, preexec_fn=limit_resources,
            )
            sample["exit_code"] = completed.returncode
            sample["stdout"] = completed.stdout.decode("utf-8", "replace")[-2000:]
        except subprocess.TimeoutExpired:
            sample["timed_out"] = True
    summary["sample_finished_at"] = now()
    summary["sample"] = sample

    time.sleep(0.6)  # let the sinkhole finish its read window and write "closed"
    for mode, (process, path) in services.items():
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
        summary[mode + "_records"], truncated = read_records(path)
        if truncated:
            summary["errors"].append(mode + "_records_truncated")
    summary["wrapper_records"], truncated = read_records(events_path)
    if truncated:
        summary["errors"].append("wrapper_records_truncated")
    summary["driver_finished_at"] = now()
    print(BEGIN)
    print(json.dumps(summary))
    print(END)


if __name__ == "__main__":
    main()
