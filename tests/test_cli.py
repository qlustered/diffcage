import json
import os

import pytest

from diffcage import cli, config, review, sandbox

from .conftest import git


@pytest.fixture
def project(repo, commit):
    (repo / "pyproject.toml").write_text(
        '[tool.diffcage]\nrepo = "org/proj"\nbase = "dev"\nrun_paths = ["pkg", "tests"]\n'
        'pytest_args = ["-p", "no:x"]\nextras = ["test"]\n'
        '[[tool.diffcage.allow]]\nread = "/proc/meminfo"\nreason = "numpy"\n')
    commit({"pkg/__init__.py": ""})
    return repo


def test_split_pytest_args():
    assert cli.split_pytest_args(["check", "1", "--", "-x", "--", "y"]) == (["check", "1"], ["-x", "--", "y"])
    assert cli.split_pytest_args(["check", "1"]) == (["check", "1"], [])


@pytest.mark.parametrize("argv", [["check", "x"], ["check", "0"], ["nope"], [], ["check", "1", "--bogus"]])
def test_usage_errors_exit_1_not_2(argv, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(argv)
    assert e.value.code == 1


def test_pytest_args_only_where_they_make_sense(project, capsys):
    assert cli.main(["-C", str(project), "config", "--", "-x"]) == 1


def test_config_and_options_after_command(project, capsys):
    assert cli.main(["config", "-C", str(project)]) == 0
    out = capsys.readouterr().out
    assert "repo:        org/proj" in out and "base:        dev" in out


def test_config_error(repo, capsys):
    (repo / "pyproject.toml").write_text("[tool.diffcage]\nnope = 1\n")
    assert cli.main(["-C", str(repo), "config"]) == 1
    assert "unknown key" in capsys.readouterr().err


def test_check_command_line(project, monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(sandbox, "_call", lambda cmd, env: calls.append((cmd, env)) or 0)
    assert cli.main(["-C", str(project), "--tmp", str(tmp_path), "check", "12", "--python", "3.13",
                     "--yes", "--", "tests/test_a.py", "-x"]) == 0
    cmd, env = calls[0]
    assert cmd[:2] == ["bash", os.path.join(sandbox.SH_DIR, "sandbox-pr.sh")]

    def values(opt):
        return [cmd[i + 1] for i, a in enumerate(cmd) if a == opt]
    assert values("--repo-root") == [str(project)]
    assert values("--github") == ["org/proj"] and values("--base") == ["dev"]
    assert values("--run-path") == ["pkg", "tests"]
    assert values("--uv-export-arg") == ["--extra=test"]
    assert values("--pytest-opt") == ["-p", "no:x"]
    assert values("--python") == ["3.13"]
    assert "--yes" in cmd and ":(glob)" not in " ".join(values("--risky"))
    assert "**/conftest.py" in values("--risky")
    assert sandbox.work_dir_re(config.load(str(project))).fullmatch(os.path.basename(values("--out")[0]))
    assert cmd[cmd.index("12") + 1:] == ["--", "tests/test_a.py", "-x"]
    assert json.loads(env["DIFFCAGE_ALLOW"]) == [{"read": "/proc/meminfo", "reason": "numpy"}]
    assert os.path.exists(env["DIFFCAGE_TOOL_PYTHON"])


def test_run_command_line(project, monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(sandbox, "_call", lambda cmd, env: calls.append(cmd) or 2)
    assert cli.main(["-C", str(project), "run", "rel/src", "--monitor-only", "--no-strace"]) == 2
    cmd = calls[0]
    assert cmd[1].endswith("run-sandboxed.sh")
    assert cmd[cmd.index("--trusted-root") + 1] == str(project)
    assert "--monitor-only" in cmd and "--no-strace" in cmd
    assert cmd[-1] == os.path.abspath("rel/src")


def test_work_dir_names(project, tmp_path):
    cfg = config.load(str(project))
    plain = os.path.basename(sandbox.work_dir(str(tmp_path), cfg, 12))
    merged = os.path.basename(sandbox.work_dir(str(tmp_path), cfg, 12, "merge"))
    assert sandbox.work_dir_re(cfg).fullmatch(plain).group(1) == "12"
    assert not sandbox.work_dir_re(cfg).fullmatch(merged)
    assert sandbox.work_dir_re(cfg, "merge").fullmatch(merged).group(1) == "12"


def make_report(tmp_path, name, source=None, mtime=None):
    report = tmp_path / name / "report"
    report.mkdir(parents=True)
    if source:
        (report / "source.txt").write_text(source + "\n")
    if mtime:
        os.utime(report, (mtime, mtime))
    return report


def test_review_finds_newest_report_and_merge(project, tmp_path, monkeypatch):
    monkeypatch.setenv("SHELL", "/bin/sh")
    cfg = config.load(str(project))
    make_report(tmp_path, "diffcage-proj-pr-12-20260101-000000", "pr 12 abc", mtime=1000)
    newest = make_report(tmp_path, "diffcage-proj-pr-12-20260102-000000",
                         "merge m of pr 12 abc and release-1 def", mtime=2000)
    make_report(tmp_path, "diffcage-proj-pr-123-20260103-000000", "pr 123 x", mtime=3000)
    merge_dir = tmp_path / "diffcage-proj-pr-12-merge-20260102-000000"
    merge_dir.mkdir()
    argv, messages = review.command(cfg, 12, str(tmp_path), "claude")
    assert argv[0] == "claude"
    settings = json.loads(argv[argv.index("--settings") + 1])
    assert settings["permissions"]["defaultMode"] == "dontAsk"
    assert "python3 -I -c" in settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    dirs = [argv[i + 1] for i, a in enumerate(argv) if a == "--add-dir"]
    assert dirs == [str(newest.parent), str(merge_dir)]
    prompt = argv[-1]
    assert argv[-2] == "--"
    assert "Review PR #12 of org/proj." in prompt and "outside pkg, tests" in prompt
    assert "merged `release-1` into PR #12" in prompt
    assert "{" not in prompt.replace("{}", "")


def test_review_without_report(project, tmp_path):
    with pytest.raises(config.ConfigError, match="diffcage check 12"):
        review.command(config.load(str(project)), 12, str(tmp_path), "claude")


def test_clean(project, tmp_path, monkeypatch, capsys):
    cfg = config.load(str(project))
    for ref in ("12", "12-base", "12-merge", "13"):
        git(project, "update-ref", f"refs/diffcage/{ref}", "HEAD")
    keep = ["diffcage-proj-pr-12-worktree", "diffcage-other-pr-12-20260101-000000", "unrelated"]
    gone = ["diffcage-proj-pr-12-20260101-000000", "diffcage-proj-pr-12-merge-20260101-000000",
            "diffcage-proj-pr-12-src.AbC123"]
    for name in keep + gone + ["diffcage-proj-pr-13-20260101-000000"]:
        (tmp_path / name).mkdir()
    # Read-only dirs left behind by the sandboxed code.
    ro = tmp_path / gone[0] / "src" / "ro"
    ro.mkdir(parents=True)
    (ro / "f").write_text("x")
    ro.chmod(0o500)
    (tmp_path / "diffcage-proj-pr-12-triage.XyZ").write_text("{}")

    assert cli.clean(cfg, str(tmp_path), [12], cache=False, yes=True) == 0
    out = capsys.readouterr().out
    assert "git update-ref refs/diffcage/12-merge" in out
    refs = git(project, "for-each-ref", "--format=%(refname)", "refs/diffcage/").split()
    assert refs == ["refs/diffcage/13"]
    left = sorted(os.listdir(tmp_path))
    assert all(name in left for name in keep)
    assert not any(name in left for name in gone + ["diffcage-proj-pr-12-triage.XyZ"])
    assert "diffcage-proj-pr-13-20260101-000000" in left

    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert cli.clean(cfg, str(tmp_path), [], cache=False, yes=False) == 1  # won't delete unasked
    assert git(project, "for-each-ref", "--format=%(refname)", "refs/diffcage/") == "refs/diffcage/13"
