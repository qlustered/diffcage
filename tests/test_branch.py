import json
import os

import pytest

from diffcage import branch, cli, config, merge

from .conftest import git


@pytest.fixture
def project(repo, commit):
    (repo / "pyproject.toml").write_text('[tool.diffcage]\nrepo = "org/proj"\nbase = "dev"\n'
                                         'run_paths = ["pkg", "tests"]\n')
    commit({"pkg/__init__.py": ""})
    return repo


@pytest.fixture
def pr_head(project, commit):
    """A PR's head, fetched into refs/diffcage/12 the way `diffcage check` does."""
    base = git(project, "rev-parse", "HEAD")
    sha = commit({"pkg/fix.py": "x = 1\n"}, "the PR")
    git(project, "reset", "-q", "--hard", base)
    git(project, "update-ref", "refs/diffcage/12", sha)
    return sha


def make_report(tmp_path, name, source, findings=()):
    report = tmp_path / name / "report"
    report.mkdir(parents=True)
    (report / "source.txt").write_text(source + "\n")
    if findings is not None:
        (report / "findings.json").write_text(json.dumps([{"severity": s} for s in findings]))
    return report


@pytest.fixture
def gh(monkeypatch):
    """Fake `gh pr view` answers; set info["headRefOid"] etc. in a test, or info.clear() for a failure."""
    info = {"state": "OPEN", "headRefName": "fix/thing", "headRepository": {"name": "proj"},
            "headRepositoryOwner": {"login": "someone"}, "isCrossRepository": True,
            "maintainerCanModify": True}
    monkeypatch.setattr(merge, "gh_pr", lambda pr, fields: dict(info) if info else None)
    return info


def run(project, tmp_path, *args):
    return cli.main(["-C", str(project), "--tmp", str(tmp_path), "branch", "12", *args])


def test_makes_branch_at_checked_commit(project, pr_head, tmp_path, gh, capsys):
    gh["headRefOid"] = pr_head
    make_report(tmp_path, "diffcage-proj-pr-12-20260101-000000", f"pr 12 {pr_head}", ["LOW"])
    assert run(project, tmp_path) == 0
    assert git(project, "rev-parse", "refs/heads/pr-12") == pr_head
    assert git(project, "rev-parse", "--abbrev-ref", "HEAD") == "main"  # not switched to
    out = capsys.readouterr().out
    assert "git switch pr-12" in out
    assert "git push https://github.com/someone/proj.git pr-12:refs/heads/fix/thing" in out
    assert "!" not in out
    # Again: it's already there.
    assert run(project, tmp_path) == 0
    assert "already at" in capsys.readouterr().out


def test_needs_the_ref(project, tmp_path, gh, capsys):
    assert run(project, tmp_path) == 1
    assert "no refs/diffcage/12. Run: diffcage check 12" in capsys.readouterr().err


def test_needs_a_report_for_that_commit(project, pr_head, tmp_path, gh, capsys):
    # Reports for another commit, another PR, or another project don't count.
    make_report(tmp_path, "diffcage-proj-pr-12-20260101-000000", "pr 12 0123456789abcdef")
    make_report(tmp_path, "diffcage-proj-pr-123-20260101-000000", f"pr 123 {pr_head}")
    make_report(tmp_path, "diffcage-other-pr-12-20260101-000000", f"pr 12 {pr_head}")
    assert run(project, tmp_path) == 1
    assert "The branch needs one for exactly that commit. Run: diffcage check 12" in capsys.readouterr().err
    assert not git(project, "branch", "--list", "pr-12")


def test_unfinished_run(project, pr_head, tmp_path, gh, capsys):
    make_report(tmp_path, "diffcage-proj-pr-12-20260101-000000", f"pr 12 {pr_head}", findings=None)
    assert run(project, tmp_path) == 1
    assert "didn't finish" in capsys.readouterr().err


def test_serious_findings_need_yes(project, pr_head, tmp_path, gh, capsys):
    gh["headRefOid"] = pr_head
    make_report(tmp_path, "diffcage-proj-pr-12-20260101-000000", f"pr 12 {pr_head}", ["MEDIUM", "LOW"])
    assert run(project, tmp_path) == 2
    out = capsys.readouterr().out
    assert "1 finding(s) at MEDIUM or above" in out
    assert "No branch made. To make it anyway, read the report and the diff, then run again with --yes." in out
    assert not git(project, "branch", "--list", "pr-12")
    assert run(project, tmp_path, "--yes") == 0
    assert git(project, "rev-parse", "refs/heads/pr-12") == pr_head


@pytest.mark.parametrize("findings, options", [([], ()), (["LOW"], ()), (["CRITICAL", "LOW"], ("--yes",))])
def test_every_run_says_the_report_is_no_approval(project, pr_head, tmp_path, gh, capsys, findings, options):
    gh["headRefOid"] = pr_head
    make_report(tmp_path, "diffcage-proj-pr-12-20260101-000000", f"pr 12 {pr_head}", findings)
    for done in ("made branch pr-12 at", "branch pr-12 is already at"):
        assert run(project, tmp_path, *options) == 0
        out = " ".join(capsys.readouterr().out.split())
        assert done in out
        assert ("the report isn't an approval of the PR. It covers only what the test run executed, "
                "so read the diff before you build on it.") in out


def test_warns_when_pr_moved_or_unreadable(project, pr_head, tmp_path, gh, capsys):
    make_report(tmp_path, "diffcage-proj-pr-12-20260101-000000", f"pr 12 {pr_head}")
    gh["headRefOid"] = "f" * 40
    assert run(project, tmp_path) == 0
    out = capsys.readouterr().out
    assert "has changed since the check" in out and "diffcage check 12" in out
    gh.clear()
    assert run(project, tmp_path, "--name", "other") == 0
    out = capsys.readouterr().out
    assert "couldn't read the PR" in out and "git push" not in out
    assert git(project, "rev-parse", "refs/heads/other") == pr_head


def test_existing_branch_elsewhere(project, pr_head, tmp_path, gh, capsys):
    gh["headRefOid"] = pr_head
    make_report(tmp_path, "diffcage-proj-pr-12-20260101-000000", f"pr 12 {pr_head}")
    git(project, "branch", "pr-12")
    assert run(project, tmp_path) == 1
    assert "already exists" in capsys.readouterr().err
    assert run(project, tmp_path, "--name", "bad..name") == 1
    assert "not a valid branch name" in capsys.readouterr().err


def test_no_maintainer_edits(project, pr_head, tmp_path, gh, capsys):
    gh.update(headRefOid=pr_head, maintainerCanModify=False)
    make_report(tmp_path, "diffcage-proj-pr-12-20260101-000000", f"pr 12 {pr_head}")
    assert run(project, tmp_path) == 0
    out = capsys.readouterr().out
    assert "didn't allow edits by maintainers" in out
    assert "git push origin pr-12" in out and "github.com/someone" not in out


def test_from_the_merge(project, pr_head, tmp_path, gh, capsys):
    base = git(project, "rev-parse", "HEAD")
    tree = git(project, "rev-parse", f"{pr_head}^{{tree}}")
    merged = git(project, "commit-tree", tree, "-p", pr_head, "-p", base, "-m", "merge")
    git(project, "update-ref", "refs/diffcage/12-merge", merged)
    gh["headRefOid"] = pr_head  # the merge's first parent
    # A report on the PR's head alone isn't one on the merge.
    make_report(tmp_path, "diffcage-proj-pr-12-20260101-000000", f"pr 12 {pr_head}")
    assert run(project, tmp_path, "--merge") == 1
    assert "Run: diffcage merge 12" in capsys.readouterr().err
    make_report(tmp_path, "diffcage-proj-pr-12-20260102-000000",
                f"merge {merged} of pr 12 {pr_head} and dev {base}")
    assert run(project, tmp_path, "--merge") == 0
    assert git(project, "rev-parse", "refs/heads/pr-12-merged") == merged
    assert "has changed" not in capsys.readouterr().out


def test_find_report_picks_newest(project, tmp_path):
    cfg = config.load(str(project))
    old = make_report(tmp_path, "diffcage-proj-pr-12-20260101-000000", "pr 12 abc")
    new = make_report(tmp_path, "diffcage-proj-pr-12-20260102-000000", "pr 12 abc")
    os.utime(old, (1000, 1000))
    os.utime(new, (2000, 2000))
    assert branch.find_report(cfg, str(tmp_path), 12, "abc") == str(new)
    assert branch.find_report(cfg, str(tmp_path), 12, "abd") is None
