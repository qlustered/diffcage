"""Starting Claude Code for `diffcage merge` (conflict resolution) and `diffcage review`."""

from __future__ import annotations

import os
import shlex

PKG_DIR = os.path.dirname(os.path.abspath(__file__))


def default_claude_cmd() -> str:
    return os.environ.get("DIFFCAGE_CLAUDE_CMD") or "claude"


def claude_argv(claude_cmd: str, args: list[str]) -> list[str]:
    """The command line that runs `claude_cmd` with `args`.

    If your login shell is bash or zsh, the command runs from an interactive one, so a shell
    function or alias named `claude` (e.g. a wrapper that runs it as another user) is used.
    The wrapper must pass its arguments through and keep the current directory.
    """
    shell = os.environ.get("SHELL", "")
    if os.path.basename(shell) in ("bash", "zsh") and os.access(shell, os.X_OK):
        return [shell, "-ic", claude_cmd + ' "$@"', "_", *args]
    return shlex.split(claude_cmd) + args


def guard_command(name: str, *args: str) -> str:
    """A PreToolUse hook command that runs hooks/<name>.py.

    The guard's source goes into the command itself instead of a path: the agent may run as
    another user who can't read diffcage's install dir. The guards are stdlib-only and run
    with whatever `python3` the agent finds.
    """
    with open(os.path.join(PKG_DIR, "hooks", f"{name}.py"), encoding="utf-8") as f:
        source = f.read()
    return shlex.join(["python3", "-I", "-c", source, *args])
