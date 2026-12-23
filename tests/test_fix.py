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


# --- Feature D: download links map back to the project they come from ---------------------

import pytest as _pytest
from saferun.intake import IntakeError as _IntakeError, parse as _parse


@_pytest.mark.parametrize("url,kind,name,version", [
    ("https://github.com/psf/requests/archive/refs/heads/main.zip", "github", "psf/requests", "main"),
    ("https://github.com/psf/requests/archive/refs/tags/v2.32.3.tar.gz", "github", "psf/requests", "v2.32.3"),
    ("https://codeload.github.com/psf/requests/zip/refs/heads/main", "github", "psf/requests", "main"),
    ("https://github.com/psf/requests/zipball/dev", "github", "psf/requests", "dev"),
    ("https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz", "npm", "left-pad", "1.3.0"),
    ("https://registry.npmjs.org/@babel/core/-/core-7.26.0.tgz", "npm", "@babel/core", "7.26.0"),
    ("https://files.pythonhosted.org/packages/f9/9b/ab/requests-2.32.3-py3-none-any.whl", "pip", "requests", "2.32.3"),
    ("https://files.pythonhosted.org/packages/a/b/c/typing_extensions-4.12.2.tar.gz", "pip", "typing-extensions", "4.12.2"),
])
def test_download_links(url, kind, name, version):
    target = _parse(url)
    assert (target.kind, target.name, target.version) == (kind, name, version)


@_pytest.mark.parametrize("url", [
    "https://github.com/a/b/archive/refs/heads/../../x.zip",
    "https://registry.npmjs.org/left-pad/-/right-pad-1.0.0.tgz",
    "https://files.pythonhosted.org/packages/a/b/notawheel.whl",
])
def test_bad_download_links_refused(url):
    with _pytest.raises(_IntakeError):
        _parse(url)
