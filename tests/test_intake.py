import pytest

from saferun.intake import IntakeError, parse


@pytest.mark.parametrize("raw,kind,name,version", [
    ("https://github.com/psf/requests", "github", "psf/requests", None),
    ("github.com/psf/requests.git", "github", "psf/requests", None),
    ("https://github.com/a/b/tree/v1.2", "github", "a/b", "v1.2"),
    ("npm:left-pad", "npm", "left-pad", None),
    ("npm:@scope/pkg@1.0.0", "npm", "@scope/pkg", "1.0.0"),
    ("https://www.npmjs.com/package/@scope/pkg/v/2.0.0", "npm", "@scope/pkg", "2.0.0"),
    ("pip:requests==2.32.0", "pip", "requests", "2.32.0"),
    ("https://pypi.org/project/rich/", "pip", "rich", None),
])
def test_accepts(raw, kind, name, version):
    target = parse(raw)
    assert (target.kind, target.name, target.version) == (kind, name, version)


@pytest.mark.parametrize("raw", [
    "", "rm -rf /", "http://github.com/a/b", "https://user:pw@github.com/a/b", "https://evil.com/a/b",
    "npm:$(whoami)", "pip:req;ls", "https://github.com/a/b/tree/../../x", "https://github.com:8443/a/b",
    "npm:a b",
])
def test_rejects(raw):
    with pytest.raises(IntakeError):
        parse(raw)
