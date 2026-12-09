"""`diffcage review`: start Claude on a PR and its latest sandbox report, read-only.

Claude starts in `dontAsk` mode with review-settings.json: reading and searching, read-only
commands and `gh pr view/diff/checks` run without prompts; anything else is refused instead
of prompting. Running code, network, edits and PR-changing `gh` commands are denied outright,
auto and bypass modes are disabled, and a guard hook blocks every tool call if the session is
in one of them anyway. Nothing is written to your Claude settings files.
"""

from __future__ import annotations

import json
import os
import re
from typing import NoReturn

from diffcage import agent, sandbox
from diffcage.config import Config, ConfigError

PKG_DIR = os.path.dirname(os.path.abspath(__file__))
# report/source.txt of a merge, as written by sandbox-pr.sh
MERGE_SOURCE_RE = re.compile(r"^merge (\S+) of pr (\d+) (\S+) and (\S+) (\S+)$")


def newest(tmp: str, pattern: re.Pattern, pr: int, sub: str = "") -> str | None:
    """The newest dir in `tmp` named like `pattern` for PR `pr` that has `sub` in it."""
    found = []
    try:
        names = os.listdir(tmp)
    except OSError:
        return None
    for name in names:
        m = pattern.fullmatch(name)
        path = os.path.join(tmp, name, sub) if sub else os.path.join(tmp, name)
        if m and int(m.group(1)) == pr and os.path.isdir(path):
            found.append(path)
    return max(found, key=os.path.getmtime, default=None)


def settings() -> str:
    with open(os.path.join(PKG_DIR, "review-settings.json"), encoding="utf-8") as f:
        data = json.load(f)
    data["hooks"] = {"PreToolUse": [{"matcher": "", "hooks": [
        {"type": "command", "command": agent.guard_command("review_guard")}]}]}
    return json.dumps(data)


def prompt_file(name: str, **values: str) -> str:
    with open(os.path.join(PKG_DIR, "prompts", name), encoding="utf-8") as f:
        text = f.read()
    for key, value in values.items():
        text = text.replace("{" + key + "}", value)
    return text


def command(cfg: Config, pr: int, tmp: str, claude_cmd: str) -> tuple[list[str], list[str]]:
    """(argv, messages to show first) for the review session."""
    repo = cfg.require_repo()
    report = newest(tmp, sandbox.work_dir_re(cfg), pr, "report")
    if not report:
        raise ConfigError(f"no sandbox report for PR {pr} in {tmp}. Run: diffcage check {pr}")
    work = os.path.dirname(report)
    messages = [f"reviewing PR {pr} with report {report}"]
    prompt = prompt_file("review.md", PR=str(pr), REPORT=report, REPO=repo,
                         RUN_PATHS=", ".join(cfg.run_paths))
    dirs = [work]
    try:
        with open(os.path.join(report, "source.txt"), encoding="utf-8") as f:
            source = f.read().strip()
    except OSError:
        source = ""
    if source.startswith("merge "):
        m = MERGE_SOURCE_RE.match(source)
        base = m.group(4) if m else cfg.base
        merge = newest(tmp, sandbox.work_dir_re(cfg, "merge"), pr)
        if not merge:
            raise ConfigError(f"the report is for a merge, but there's no merge work dir for PR {pr} "
                              f"in {tmp}. Run: diffcage merge {pr}")
        messages.append(f"the report is for a merge with {base}; including its conflict "
                        f"resolution from {merge}")
        prompt += "\n\n" + prompt_file("review-merge.md", PR=str(pr), BASE=base, MERGE=merge)
        dirs.append(merge)
    args = ["--permission-mode", "dontAsk", "--settings", settings()]
    for d in dirs:
        args += ["--add-dir", d]
    return agent.claude_argv(claude_cmd, args + ["--", prompt]), messages


def review(cfg: Config, pr: int, tmp: str, claude_cmd: str) -> NoReturn:
    argv, messages = command(cfg, pr, tmp, claude_cmd)
    for msg in messages:
        print(f"==> {msg}", flush=True)
    # Replace this process, so Ctrl-C and the terminal belong to Claude alone.
    os.chdir(cfg.root)
    try:
        os.execvp(argv[0], argv)
    except OSError as e:
        raise ConfigError(f"can't start {argv[0]}: {e}") from None
