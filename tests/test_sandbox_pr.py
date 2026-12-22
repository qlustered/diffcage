"""The real sh/sandbox-pr.sh up to its question, which it can't ask here: nothing is extracted or run."""

import os
import subprocess
import sys

import pytest

from diffcage import sandbox

from .conftest import GIT_ENV, git

NOT_A_TERMINAL = "not a terminal: pass --yes to run without confirmation"


@pytest.fixture
def triage_pr(repo, commit, tmp_path):
    """Run the script on PR 7 from a clone of main, which is the trusted checkout. The tests make the PR
    on the branch they start on, one commit after main."""
    commit({"pkg/a.py": "x = 1\n", "pkg/b.py": "y = 1\n", "docs/index.md": "hi\n"})
    git(repo, "checkout", "-q", "-b", "pr")

    def run(*options, error=NOT_A_TERMINAL):
        git(repo, "update-ref", "refs/pull/7/head", "pr")
        git(tmp_path, "clone", "-q", "-b", "main", str(repo), "trusted")
        tmpdir = tmp_path / "tmp"
        tmpdir.mkdir()
        proc = subprocess.run(
            ["bash", os.path.join(sandbox.SH_DIR, "sandbox-pr.sh"), "--repo-root", str(tmp_path / "trusted"),
             "--run-path", "pkg", "--run-path", "tests", "--risky", "pyproject.toml", *options, "7"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
            env={**os.environ, **GIT_ENV, "DIFFCAGE_TOOL_PYTHON": sys.executable, "TMPDIR": str(tmpdir)})
        assert proc.stderr.endswith(f"sandbox-pr: {error}\n")
        assert proc.returncode == 1
        assert list(tmpdir.iterdir()) == []
        return proc.stdout[proc.stdout.index("==> changed files:"):]
    return run


def not_run(out):
    assert out.endswith("\n==> no risky files changed\n")  # it got to the end of the triage
    heading = "\n==> changed files that will NOT be run (only pkg tests go into the sandbox):\n"
    listed, _, _ = out.partition(heading)[2].partition("\n\n")
    return [line.removeprefix("  ") for line in listed.split("\n")]


def submodule(repo, path, sha):
    git(repo, "update-index", "--add", "--cacheinfo", f"160000,{sha},{path}")


def test_lists_what_will_not_be_run(triage_pr, commit):
    commit({"pkg/a.py": "x = 2\n", "pkg2/x.py": "x\n", "docs/index.md": "hello\n",
            "docs/new\n==> no risky files changed.md": "x\n", "tests/test_a.py": "x\n"})
    assert triage_pr() == """\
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


def test_everything_will_be_run(triage_pr, commit):
    commit({"pkg/a.py": "x = 2\n"})
    assert not_run(triage_pr()) == ["(none)"]


def test_a_file_the_pr_keeps_out_of_the_archive(triage_pr, commit):
    commit({"pkg/.gitattributes": "_evil.py export-ignore\n", "pkg/_evil.py": "x\n"})
    assert not_run(triage_pr()) == ["pkg/_evil.py"]


def test_a_submodule_in_a_run_path(triage_pr, repo, commit):
    commit({"pkg/a.py": "x = 2\n"})
    submodule(repo, "pkg/sub", "1" * 40)
    git(repo, "commit", "-q", "-m", "submodule")
    assert not_run(triage_pr()) == ["pkg/sub"]


# A commit that isn't in the repo, as for a real submodule, and one that is.
@pytest.mark.parametrize("sha", ["1" * 40, None])
def test_a_run_path_that_becomes_a_submodule(triage_pr, repo, commit, sha):
    commit({"tests/test_a.py": "x\n"})
    git(repo, "rm", "-r", "-q", "pkg")
    submodule(repo, "pkg", sha or git(repo, "rev-parse", "main"))
    git(repo, "commit", "-q", "-m", "submodule")
    assert not_run(triage_pr()) == ["pkg"]  # and not the files it had, which the sandbox doesn't have either


def test_deleted_files(triage_pr, repo, commit):
    git(repo, "rm", "-q", "pkg/b.py", "docs/index.md")
    commit({})
    assert not_run(triage_pr()) == ["docs/index.md"]


def test_a_file_that_the_merge_moves_out_of_the_run_paths(triage_pr, repo, commit):
    commit({"pkg/a.py": "x = 1\ny = 2\n", "pkg/b.py": "y = 2\n"})
    git(repo, "checkout", "-q", "main")
    (repo / "tools").mkdir()
    git(repo, "mv", "pkg/a.py", "tools/a.py")
    git(repo, "commit", "-q", "-m", "move")
    git(repo, "checkout", "-q", "-b", "merged", "pr")
    git(repo, "merge", "-q", "-m", "merge", "main")
    assert git(repo, "show", "merged:tools/a.py") == "x = 1\ny = 2"
    assert not_run(triage_pr("--ref", "origin/merged")) == ["pkg/a.py"]


def test_a_pr_without_any_run_path(triage_pr, repo, commit):
    git(repo, "rm", "-r", "-q", "pkg")
    commit({"docs/new.md": "x\n"})
    out = triage_pr("--yes", error="the PR has none of the run paths: pkg tests")
    assert not_run(out) == ["docs/new.md"]


def test_a_pr_without_changed_files(triage_pr, repo):
    git(repo, "commit", "-q", "--allow-empty", "-m", "empty")
    out = triage_pr()
    assert out.startswith("==> changed files:\n\n")
    assert not_run(out) == ["(none)"]


def test_unusual_names(triage_pr, repo, commit):
    names = [b"bad\xff.py", b"n" * 150 + b".py", b"n" * 150 + b"\xff.py"]
    for name in names:
        for directory in ("pkg", "docs"):
            with open(os.path.join(os.fsencode(repo / directory), name), "w") as f:
                f.write("x\n")
    commit({})
    assert not_run(triage_pr()) == [
        "docs/bad\\xff.py", f"docs/{'n' * 150}.py", f"docs/{'n' * 150}\\xff.py"]


@pytest.fixture
def user_programs(monkeypatch, tmp_path):
    """Call it to put filters and a gpg in the user's git config. They leave a mark when they run, which
    it returns."""
    mark, program = tmp_path / "ran", tmp_path / "program"
    program.write_text(f"#!/bin/sh\necho x >>'{mark}'\nexit 1\n")
    program.chmod(0o755)
    settings = {"filter.simple.smudge": program, "filter.long.process": program, "gpg.program": program,
                "filter.simple.required": "true", "filter.long.required": "true"}

    def install():
        monkeypatch.setenv("GIT_CONFIG_COUNT", str(len(settings)))
        for i, (key, value) in enumerate(settings.items()):
            monkeypatch.setenv(f"GIT_CONFIG_KEY_{i}", key)
            monkeypatch.setenv(f"GIT_CONFIG_VALUE_{i}", str(value))
        return mark
    return install


SIGNED = """tree {tree}
parent {parent}
author Test <test@example.com> 0 +0000
committer Test <test@example.com> 0 +0000
gpgsig -----BEGIN PGP SIGNATURE-----
 abc
 -----END PGP SIGNATURE-----

signed
"""


@pytest.mark.parametrize("attributes", ["a.py filter=long", "a.py export-subst", "a.py filter=simple"])
def test_no_program_from_the_git_config_runs_before_the_question(triage_pr, repo, commit, user_programs, attributes):
    # The PR's .gitattributes choose the program, and `git archive` starts it.
    commit({"pkg/.gitattributes": attributes + "\n", "pkg/a.py": "V = '$Format:%G?$'\n"})
    signed = repo.parent / "signed"
    signed.write_text(SIGNED.format(tree=git(repo, "rev-parse", "pr^{tree}"), parent=git(repo, "rev-parse", "main")))
    git(repo, "update-ref", "refs/heads/pr", git(repo, "hash-object", "-t", "commit", "-w", str(signed)))
    ran = user_programs()
    assert not_run(triage_pr()) == ["(none)"]
    assert not ran.exists()


def test_a_failing_filter_is_an_error_and_not_suspicious(triage_pr, commit, user_programs):
    commit({"pkg/.gitattributes": "a.py filter=long\n"})
    ran = user_programs()
    assert not_run(triage_pr("--yes", error="extracting the run paths failed")) == ["(none)"]
    assert ran.exists()  # after the question it does run, like in a checkout


def test_a_failing_extraction_is_an_error_and_not_suspicious(triage_pr, repo, commit):
    # Git can store a name that is too long for the file system. tar's own exit status would be 2.
    blob = git(repo, "rev-parse", "HEAD:pkg/a.py")
    git(repo, "update-index", "--add", "--cacheinfo", f"100644,{blob},pkg/{'n' * 300}.py")
    git(repo, "commit", "-q", "-m", "long name")
    assert not_run(triage_pr("--yes", error="extracting the run paths failed")) == ["(none)"]
