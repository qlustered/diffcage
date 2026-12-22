"""`diffcage branch`: a local branch at the commit diffcage checked, for working on a PR.

The branch starts at refs/diffcage/<N> (or <N>-merge with --merge), and only if a finished
sandbox report exists for exactly that commit. That is a precondition, not an approval of the
PR: the report covers only what the test run executed. The branch is not taken from whatever the
fork holds now, which may have changed since the check. diffcage creates the branch but doesn't
switch to it: a checkout puts the PR's files in your working tree, where your tools (direnv, your
IDE, pre-commit) may act on them, so that step is yours.

Exit status: 0 made (or already there), 2 the report has findings at MEDIUM or above and you
didn't pass --yes, 1 anything else.
"""

from __future__ import annotations

import json
import os
import re
import subprocess

from diffcage import merge, sandbox
from diffcage.config import Config, ConfigError
from diffcage.triage import make_visible

SERIOUS = ("CRITICAL", "HIGH", "MEDIUM")
# Printed whatever the findings: refusing to work without a report makes having one look like a pass.
NOT_AN_APPROVAL = """\
    The branch needs this report, but the report isn't an approval of the PR. It covers only what
    the test run executed, so read the diff before you build on it."""


def find_report(cfg: Config, tmp: str, pr: int, sha: str) -> str | None:
    """The newest report dir in `tmp` from a sandbox run of commit `sha` for PR `pr`."""
    pattern = sandbox.work_dir_re(cfg)
    found = []
    try:
        names = os.listdir(tmp)
    except OSError:
        return None
    for name in names:
        m = pattern.fullmatch(name)
        report = os.path.join(tmp, name, "report")
        if not m or int(m.group(1)) != pr or not os.path.isdir(report):
            continue
        try:
            with open(os.path.join(report, "source.txt"), encoding="utf-8") as f:
                words = f.read().split()
        except OSError:
            continue
        # "pr <N> <sha>" or "merge <sha> of pr <N> <head> and <base> <base sha>" (sandbox-pr.sh)
        if words[:3] == ["pr", str(pr), sha] or (words[:2] == ["merge", sha] and words[2:5] == ["of", "pr", str(pr)]):
            found.append(report)
    return max(found, key=os.path.getmtime, default=None)


def serious_findings(report: str) -> int | None:
    """How many findings at MEDIUM or above the report has, or None if it has no findings.json."""
    try:
        with open(os.path.join(report, "findings.json"), encoding="utf-8") as f:
            findings = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(findings, list):
        return None
    return sum(1 for f in findings if isinstance(f, dict) and f.get("severity") in SERIOUS)


def _git(cfg: Config, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", cfg.root, *args], capture_output=True, text=True,
                          stdin=subprocess.DEVNULL)


def make_branch(cfg: Config, tmp: str, pr: int, name: str | None, use_merge: bool, yes: bool,
                remote: str = "origin") -> int:
    merge.configure(cfg)
    repo = cfg.require_repo()
    ref = f"refs/diffcage/{pr}-merge" if use_merge else f"refs/diffcage/{pr}"
    redo = f"diffcage merge {pr}" if use_merge else f"diffcage check {pr}"
    sha = merge.rev(ref)
    if not sha:
        raise ConfigError(f"no {ref}. Run: {redo}")
    name = name or (f"pr-{pr}-merged" if use_merge else f"pr-{pr}")
    if _git(cfg, "check-ref-format", "--branch", name).returncode != 0:
        raise ConfigError(f"not a valid branch name: {make_visible(name)}")

    report = find_report(cfg, tmp, pr, sha)
    if not report:
        raise ConfigError(f"no sandbox report for {merge.short(sha)} ({ref}) in {tmp}. The branch "
                          f"needs one for exactly that commit. Run: {redo}")
    serious = serious_findings(report)
    if serious is None:
        raise ConfigError(f"the sandbox run of {merge.short(sha)} didn't finish (no findings.json in "
                          f"{report}). Run: {redo}")
    print(f"==> {ref} = {merge.short(sha)}, sandbox report: {report}")
    print(NOT_AN_APPROVAL)
    if serious:
        print(f"    ! the report has {serious} finding(s) at MEDIUM or above: {report}/report.md")
        if not yes:
            print("    No branch made. To make it anyway, read the report and the diff, then run again with --yes.")
            return 2

    # Has the PR moved on since the check? The branch is the checked commit either way, but a
    # push of your work on top of it would then be rejected.
    info = merge.gh_pr(pr, ["state", "headRefOid", "headRefName", "headRepository",
                            "headRepositoryOwner", "isCrossRepository", "maintainerCanModify"])
    checked_head = merge.parents(sha)[0] if use_merge else sha
    if not info:
        print("    ! couldn't read the PR with `gh pr view`: check that it hasn't changed before you push")
    else:
        if info.get("state") != "OPEN":
            print(f"    ! PR #{pr} is {make_visible(str(info.get('state')))}")
        head = info.get("headRefOid", "")
        if head != checked_head:
            print(f"    ! PR #{pr} has changed since the check: its head is now {make_visible(head[:10])}, "
                  f"checked {merge.short(checked_head)}.")
            print(f"      The branch is still the checked commit. To build on the new commits: {redo}")

    existing = merge.rev(f"refs/heads/{name}")
    if existing and existing != sha:
        raise ConfigError(f"branch {make_visible(name)} already exists at {merge.short(existing)}. "
                          "Pick another name with --name")
    if not existing:
        out = _git(cfg, "branch", "--no-track", name, sha)
        if out.returncode != 0:
            raise ConfigError(f"git branch failed: {make_visible(out.stderr.strip())}")
        print(f"    made branch {make_visible(name)} at {merge.short(sha)}")
    else:
        print(f"    branch {make_visible(name)} is already at {merge.short(sha)}")

    print(f"    To work on it:     git switch {make_visible(name)}")
    if info:
        owner = (info.get("headRepositoryOwner") or {}).get("login", "")
        fork = (info.get("headRepository") or {}).get("name", "")
        branch = info.get("headRefName", "")
        names_ok = all(re.fullmatch(r"[A-Za-z0-9_.-]+", x or "") for x in (owner, fork))
        if not names_ok or _git(cfg, "check-ref-format", f"refs/heads/{branch}").returncode != 0:
            print("    ! the PR's head repository or branch name looks invalid; push by hand")
        elif info.get("maintainerCanModify") or not info.get("isCrossRepository"):
            print(f"    To update the PR:  git push https://github.com/{owner}/{fork}.git "
                  f"{make_visible(name)}:refs/heads/{branch}")
        else:
            print("    The contributor didn't allow edits by maintainers, so their branch can't be updated.")
            print(f"    Instead: git push {make_visible(remote)} {make_visible(name)}, then open a PR from it "
                  f"(gh pr create --repo {repo} --head {make_visible(name)}). Their commits keep their credit.")
    return 0
