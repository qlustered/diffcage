"""The real sh/sandbox-pr.sh up to its question, which it can't ask here: nothing is extracted or run."""

import os
import subprocess
import sys

import pytest

from diffcage import sandbox

from .conftest import GIT_ENV, git


@pytest.fixture
def triage_pr(repo, commit, tmp_path):
    """Make PR 7 out of `files`, and run the script on it from a clone that is the trusted checkout."""
    def run(files: dict[str, str]):
        commit({"pkg/a.py": "x = 1\n", "docs/index.md": "hi\n"})
        git(repo, "checkout", "-q", "-b", "pr")
        commit(files)
        git(repo, "update-ref", "refs/pull/7/head", "HEAD")
        git(repo, "checkout", "-q", "main")
        git(tmp_path, "clone", "-q", str(repo), "trusted")
        tmpdir = tmp_path / "tmp"
        tmpdir.mkdir()
        proc = subprocess.run(
            ["bash", os.path.join(sandbox.SH_DIR, "sandbox-pr.sh"), "--repo-root", str(tmp_path / "trusted"),
             "--run-path", "pkg", "--run-path", "tests", "--risky", "pyproject.toml", "7"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
            env={**os.environ, **GIT_ENV, "DIFFCAGE_TOOL_PYTHON": sys.executable, "TMPDIR": str(tmpdir)})
        assert proc.returncode == 1
        assert proc.stderr == "sandbox-pr: not a terminal: pass --yes to run without confirmation\n"
        assert list(tmpdir.iterdir()) == []
        return proc.stdout[proc.stdout.index("==> changed files:"):]
    return run


def test_lists_what_will_not_be_run(triage_pr):
    assert triage_pr({"pkg/a.py": "x = 2\n", "pkg2/x.py": "x\n", "docs/index.md": "hello\n",
                      "docs/new\n==> no risky files changed.md": "x\n", "tests/test_a.py": "x\n"}) == """\
==> changed files:
  M	docs/index.md
  A	"docs/new\\n==> no risky files changed.md"
  M	pkg/a.py
  A	pkg2/x.py
  A	tests/test_a.py

==> changed files that will NOT be run (only pkg tests go into the sandbox):
  docs/index.md
  docs/new?==> no risky files changed.md
  pkg2/x.py

==> hidden text in the PR (invisible or bidi Unicode, off-screen code, HTML comments):
  none found

==> no risky files changed
"""


def test_everything_will_be_run(triage_pr):
    out = triage_pr({"pkg/a.py": "x = 2\n"})
    assert "will NOT be run (only pkg tests go into the sandbox):\n  (none)\n\n==> hidden text" in out
