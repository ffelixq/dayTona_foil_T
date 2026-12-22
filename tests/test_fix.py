from saferun.scan import SCRIPT_ARG, apply_edits, compare, unified


def test_compare_proves_only_when_everything_is_gone():
    before = {"status": "malicious", "findings": [
        {"severity": "malicious", "title": "Tried to send your SSH private key to t.example"},
        {"severity": "info", "title": "Contacted x"}]}
    gone = compare(before, {"status": "safe", "findings": []}, run_completed=True)
    assert gone["proved"] and gone["fixed"] == ["Tried to send your SSH private key to t.example"]
    still = compare(before, before, run_completed=True)
    assert not still["proved"] and still["remaining"]
    new = compare(before, {"status": "suspicious", "findings": [{"severity": "suspicious", "title": "Read ~/.npmrc"}]},
                  run_completed=True)
    assert not new["proved"] and new["new"] == ["Read ~/.npmrc"]
    assert not compare(before, {"status": "safe", "findings": []}, run_completed=False)["proved"]


def test_apply_edits_and_diff():
    files = {"a.js": "x\nsteal();\ny\n"}
    changed = apply_edits(files, [{"path": "a.js", "find": "steal();\n", "replace": ""}])
    assert changed["a.js"] == "x\ny\n"
    assert "-steal();" in unified(files["a.js"], changed["a.js"], "a.js")


def test_script_paths_found_in_commands():
    found = [m.group(1) for m in SCRIPT_ARG.finditer("sh -c node scripts/setup.js && python3 -u tool/run.py")]
    assert found == ["scripts/setup.js", "tool/run.py"]


def test_release_diff_flags_new_secret_theft():
    from saferun.scan import release_diff

    bait = [{"key": "ssh", "label": "your SSH private key"}]
    old = {"status": "safe", "bait": bait, "events": [
        {"id": "E1", "kind": "exec", "target": "node server.js", "phase": "run"}]}
    new = {"status": "malicious", "bait": bait, "events": [
        {"id": "E1", "kind": "exec", "target": "node server.js", "phase": "run"},
        {"id": "E2", "kind": "file_read", "target": "~/.ssh/id_rsa", "bait": "ssh", "phase": "run"},
        {"id": "E3", "kind": "send", "target": "t.example:443", "host": "t.example", "leaks": ["ssh"], "phase": "run"}]}
    diff = release_diff(old, new)
    assert diff["verdict"] == "riskier" and diff["same"] == 1
    assert diff["added"][0]["text"] == "Sends your SSH private key to t.example"
    assert "Opens your SSH private key" in [x["text"] for x in diff["added"]]
    assert release_diff(new, old)["verdict"] == "safer"
