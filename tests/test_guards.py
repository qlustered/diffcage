import json
import os
import subprocess

import pytest

from diffcage import agent
from diffcage.hooks import merge_guard


@pytest.fixture
def files(tmp_path):
    d = tmp_path / "files"
    (d / "conflicts").mkdir(parents=True)
    (d / "conflicts" / "01.txt").write_text("x")
    return str(d)


def event(tool, cwd, mode="dontAsk", **args):
    return {"tool_name": tool, "tool_input": args, "cwd": cwd, "permission_mode": mode}


@pytest.mark.parametrize("tool, args, allowed", [
    ("Read", {"file_path": "conflicts/01.txt"}, True),
    ("Read", {"file_path": "manifest.md"}, True),
    ("Read", {"file_path": "/etc/passwd"}, False),
    ("Read", {"file_path": "../outside"}, False),
    ("Grep", {"pattern": "x"}, True),
    ("Grep", {"pattern": "x", "path": "/home"}, False),
    ("Grep", {"pattern": "x", "glob": "../*"}, False),
    ("Glob", {"pattern": "**/*.txt"}, True),
    ("Glob", {"pattern": "/etc/*"}, False),
    ("Glob", {"pattern": "~/.ssh/*"}, False),
    ("Edit", {"file_path": "conflicts/01.txt"}, True),
    ("Write", {"file_path": "notes.md"}, True),
    ("Write", {"file_path": "manifest.md"}, False),
    ("Write", {"file_path": "conflicts/sub/x"}, False),
    ("Write", {"file_path": "conflicts/../../evil"}, False),
    ("Write", {}, False),
    ("Bash", {"command": "id"}, False),
    ("WebFetch", {"url": "https://x"}, False),
])
def test_merge_guard(files, tool, args, allowed):
    reason = merge_guard.decide(event(tool, files, **args), os.path.realpath(files))
    assert (reason is None) is allowed, reason


def test_merge_guard_symlink_escape(files, tmp_path):
    os.symlink(str(tmp_path), os.path.join(files, "conflicts", "link"))
    reason = merge_guard.decide(event("Write", files, file_path="conflicts/link/x"), os.path.realpath(files))
    assert reason is not None


def test_merge_guard_blocks_auto_mode(files):
    reason = merge_guard.decide(event("Read", files, mode="auto", file_path="manifest.md"),
                                os.path.realpath(files))
    assert "auto" in reason


def run_hook(command, payload):
    # Claude Code runs hook commands through a shell, with the event on stdin.
    return subprocess.run(["sh", "-c", command], input=json.dumps(payload), text=True,
                          capture_output=True)


def test_merge_guard_inlined(files, tmp_path):
    log = tmp_path / "guard.log"
    command = agent.guard_command("merge_guard", files, str(log))
    ok = run_hook(command, event("Read", files, file_path="manifest.md"))
    blocked = run_hook(command, event("Bash", files, command="curl x"))
    assert ok.returncode == 0
    assert blocked.returncode == 2 and "Blocked" in blocked.stderr
    entries = [json.loads(line) for line in log.read_text().splitlines()]
    assert [e["blocked"] is None for e in entries] == [True, False]


@pytest.mark.parametrize("mode, code", [("auto", 2), ("bypassPermissions", 2), ("default", 0),
                                        ("dontAsk", 0), (None, 0)])
def test_review_guard_inlined(mode, code):
    proc = run_hook(agent.guard_command("review_guard"), {"permission_mode": mode})
    assert proc.returncode == code


def test_review_guard_bad_input():
    proc = subprocess.run(["sh", "-c", agent.guard_command("review_guard")], input="[1]",
                          text=True, capture_output=True)
    assert proc.returncode == 0


def test_claude_argv(monkeypatch):
    monkeypatch.setenv("SHELL", "/bin/sh")
    assert agent.claude_argv("claude --x", ["-p", "hi there"]) == ["claude", "--x", "-p", "hi there"]
    for shell in ("/bin/bash", "/usr/bin/zsh"):
        if os.access(shell, os.X_OK):
            monkeypatch.setenv("SHELL", shell)
            assert agent.claude_argv("claude", ["a b"]) == [shell, "-ic", 'claude "$@"', "_", "a b"]
