"""diffcage: vet and run untrusted pull requests in a monitored sandbox.

Run it from your own trusted checkout of the project, never from inside a PR checkout:

  diffcage check 612              triage the PR's risky files, then run its tests in the sandbox
  diffcage merge 618              for a stale PR: merge the base branch into it first, then check
  diffcage review 612             start Claude on the PR and its sandbox report, read-only
  diffcage push 618               after merge: push the merge to the PR's branch (asks first)
  diffcage branch 689             make a local branch at the checked commit, to fix it up yourself
  diffcage clean                  delete fetched PR refs and work dirs (asks first)
  diffcage run DIR                run DIR's code in the sandbox (CI, or a directory you have)
  diffcage config                 show the settings in use
  diffcage labeler                print a labeler.yml for the CI risk labels

Settings come from [tool.diffcage] in your checkout's pyproject.toml, or --config FILE.

Exit status: 2 means suspicious behaviour was found. 1 means the tests failed or something
went wrong. 0 means the tests passed and nothing at or above --fail-on (default: high) was
found. Only the code that ran was watched, so 0 doesn't mean the PR is safe.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import stat
import subprocess
import sys

from diffcage import __version__, config, sandbox, triage
from diffcage.config import Config, ConfigError
from diffcage.triage import make_visible

EXAMPLES = """\
pytest arguments go after --, e.g.:  diffcage check 612 -- tests/test_x.py -x
"""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse exits with 2 on usage errors, which diffcage uses for "suspicious".
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def _common(p: argparse.ArgumentParser, suppress: bool) -> None:
    """Options accepted before or after the command name."""
    d = argparse.SUPPRESS if suppress else None
    p.add_argument("-C", dest="root", metavar="DIR", default=d,
                   help="your trusted checkout (default: the current directory's)")
    p.add_argument("--config", metavar="FILE", default=d,
                   help="read the settings from FILE instead of [tool.diffcage] in pyproject.toml")
    p.add_argument("--remote", metavar="NAME", default=argparse.SUPPRESS if suppress else "origin",
                   help="git remote of the upstream repo (default: origin)")
    p.add_argument("--tmp", metavar="DIR", default=d,
                   help="where work dirs go (default: $TMPDIR or /tmp)")


def _run_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--python", metavar="VER", help="Python version for the sandbox venv")
    p.add_argument("--fail-on", choices=sandbox.FAIL_ON,
                   help="findings at or above this level fail the run (default: high)")
    p.add_argument("--no-strace", action="store_true",
                   help="skip syscall tracing (faster; detection then relies on the audit hook)")
    p.add_argument("--out", metavar="DIR", help="work dir for this run (must not exist or be empty)")


def _pr(value: str) -> int:
    if not re.fullmatch(r"[1-9][0-9]*", value):
        raise argparse.ArgumentTypeError(f"not a PR number: {value!r}")
    return int(value)


def build_parser() -> Parser:
    p = Parser(prog="diffcage", description=__doc__, epilog=EXAMPLES,
               formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"diffcage {__version__}")
    _common(p, suppress=False)
    sub = p.add_subparsers(dest="cmd", metavar="COMMAND", required=True)

    def command(name, help_text):
        c = sub.add_parser(name, help=help_text, description=help_text)
        _common(c, suppress=True)
        return c

    c = command("check", "triage a PR, then run its tests in the sandbox")
    c.add_argument("pr", type=_pr, metavar="PR", help="the PR number")
    c.add_argument("--base", metavar="BRANCH", help="branch the PR targets (default: from settings)")
    c.add_argument("--deps-from", choices=sandbox.DEPS_FROM, default="checkout",
                   help="where uv.lock and the pytest config come from: your checkout (default), "
                        "or the PR's merge-base with BASE, for stale PRs that still need "
                        "dependencies your branch has dropped")
    _run_options(c)
    c.add_argument("--monitor-only", action="store_true",
                   help="exit status reflects only the findings, not test failures")
    c.add_argument("--yes", action="store_true",
                   help="don't stop for confirmation after showing the risky files")

    c = command("run", "run a directory's code in the sandbox (e.g. a PR checked out in CI)")
    c.add_argument("src", metavar="DIR",
                   help="the untrusted sources; only the run paths are taken from it. Dependencies "
                        "and pytest config come from your checkout (-C)")
    _run_options(c)
    c.add_argument("--monitor-only", action="store_true",
                   help="exit status reflects only the findings, not test failures (for CI)")

    c = command("merge", "merge the base branch into a stale PR, resolve conflicts, then check it")
    c.add_argument("pr", type=_pr, metavar="PR", help="the PR number")
    c.add_argument("--base", metavar="BRANCH", help="branch the PR targets (default: from settings)")
    c.add_argument("--claude-cmd", metavar="CMD",
                   help="command that starts Claude Code (default: $DIFFCAGE_CLAUDE_CMD or claude)")
    c.add_argument("--no-agent", action="store_true",
                   help="resolve the conflicts in your editor instead of with Claude")
    c.add_argument("--redo", action="store_true", help="redo a merge you already accepted")
    c.add_argument("--use-commit", metavar="SHA",
                   help="test and keep a merge commit you made by hand")
    c.add_argument("--no-fetch", action="store_true", help="use the refs from an earlier fetch")
    c.add_argument("--no-test", action="store_true", help="stop after committing the merge")
    _run_options(c)

    c = command("push", "push the merge you accepted to the PR's branch (asks first)")
    c.add_argument("pr", type=_pr, metavar="PR", help="the PR number")

    c = command("branch", "make a local branch at the commit diffcage checked, to work on the PR yourself")
    c.add_argument("pr", type=_pr, metavar="PR", help="the PR number")
    c.add_argument("--name", metavar="BRANCH", help="branch name (default: pr-N, or pr-N-merged with --merge)")
    c.add_argument("--merge", action="store_true",
                   help="start from the merge you accepted with `diffcage merge` instead of the PR's head")
    c.add_argument("--yes", action="store_true",
                   help="make the branch even if the report has findings at MEDIUM or above")

    c = command("review", "start Claude on a PR and its latest sandbox report, read-only")
    c.add_argument("pr", type=_pr, metavar="PR", help="the PR number")
    c.add_argument("--claude-cmd", metavar="CMD",
                   help="command that starts Claude Code (default: $DIFFCAGE_CLAUDE_CMD or claude)")

    c = command("clean", "delete fetched PR refs and work dirs (asks first)")
    c.add_argument("prs", type=_pr, nargs="*", metavar="PR", help="only these PRs (default: all)")
    c.add_argument("--cache", action="store_true",
                   help="also delete this project's cached sandbox venvs")
    c.add_argument("--yes", action="store_true", help="don't ask")

    command("config", "show the settings in use, and where they come from")
    command("labeler", "print a .github/labeler.yml for the risk-label workflow (ci/), "
                       "including your extra_risky globs")
    return p


def split_pytest_args(argv: list[str]) -> tuple[list[str], list[str]]:
    """Everything after the first -- is for pytest."""
    if "--" in argv:
        i = argv.index("--")
        return argv[:i], argv[i + 1:]
    return argv, []


# ---------------------------------------------------------------------------------------------
# clean
# ---------------------------------------------------------------------------------------------
def _rmtree(path: str) -> None:
    def retry(func, p, *_):
        # The sandboxed code may have left read-only dirs behind.
        os.chmod(os.path.dirname(p), stat.S_IRWXU)
        if os.path.isdir(p) and not os.path.islink(p):
            os.chmod(p, stat.S_IRWXU)
        func(p)

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=retry)
    else:
        shutil.rmtree(path, onerror=retry)


def clean(cfg: Config, tmp: str, prs: list[int], cache: bool, yes: bool) -> int:
    refs = []
    out = subprocess.run(["git", "-C", cfg.root, "for-each-ref", "--format=%(objectname) %(refname)",
                          "refs/diffcage/"], capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        sha, ref = line.split(" ", 1)
        m = re.fullmatch(r"refs/diffcage/(\d+)(-base|-merge)?", ref)
        if not prs or (m and int(m.group(1)) in prs):
            refs.append((sha, ref))

    # Work dirs and the temp files sandbox-pr.sh leaves behind if it's killed. Not a worktree
    # you made for a merge by hand (`git worktree remove` that yourself).
    name_re = re.compile(rf"diffcage-{re.escape(cfg.name)}-(?:pr-(\d+)-(?!worktree$).+|run\..+)")
    dirs = []
    try:
        names = sorted(os.listdir(tmp))
    except OSError:
        names = []
    for name in names:
        m = name_re.fullmatch(name)
        path = os.path.join(tmp, name)
        if not m or os.path.islink(path) or os.lstat(path).st_uid != os.getuid():
            continue
        if not prs or (m.group(1) and int(m.group(1)) in prs):
            dirs.append(path)

    venvs = []
    if cache:
        cache_dir = os.path.join(os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"),
                                 "diffcage")
        if os.path.isdir(cache_dir):
            venvs = [os.path.join(cache_dir, n) for n in sorted(os.listdir(cache_dir))
                     if n.startswith(f"venv-{cfg.name}-")]

    if not (refs or dirs or venvs):
        print("Nothing to clean.")
        return 0
    if refs:
        print(f"git refs in {cfg.root}:")
        for sha, ref in refs:
            print(f"  {ref}  ({sha[:10]})")
    if dirs:
        print(f"work dirs in {tmp}:")
        for d in dirs:
            print(f"  {make_visible(os.path.basename(d))}")
    if venvs:
        print("cached sandbox venvs:")
        for v in venvs:
            print(f"  {v}")
    merges = [(sha, ref) for sha, ref in refs if ref.endswith("-merge")]
    if merges:
        print()
        print("! The -merge refs hold merges you accepted with `diffcage merge`. If you haven't pushed")
        print("  one yet, it's lost from view once deleted. To get it back before git gc runs:")
        for sha, ref in merges:
            print(f"    git update-ref {ref} {sha}")
    if not yes:
        if not sys.stdin.isatty():
            print("diffcage clean: not a terminal: pass --yes to delete without asking", file=sys.stderr)
            return 1
        answer = input("Delete all of the above? [y/N] ").strip().lower()
        if not answer.startswith("y"):
            print("Nothing deleted.")
            return 1
    for _, ref in refs:
        subprocess.run(["git", "-C", cfg.root, "update-ref", "-d", ref], check=True)
    for path in dirs + venvs:
        if os.path.isdir(path) and not os.path.islink(path):
            _rmtree(path)
        else:
            os.unlink(path)
    print(f"Deleted {len(refs)} ref(s), {len(dirs)} work dir(s)"
          + (f" and {len(venvs)} venv(s)." if cache else "."))
    return 0


# ---------------------------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    argv, pytest_args = split_pytest_args(argv)
    a = build_parser().parse_args(argv)
    if pytest_args and a.cmd not in ("check", "run", "merge"):
        print(f"diffcage {a.cmd}: doesn't take pytest arguments (after --)", file=sys.stderr)
        return 1
    tmp = os.path.abspath(a.tmp or sandbox.default_tmp())
    try:
        cfg = config.load(a.root, a.config, a.remote)
        if a.cmd == "config":
            print(cfg.summary())
            return 0
        if a.cmd == "labeler":
            sys.stdout.write(triage.labeler_yaml(cfg.extra_risky))
            return 0
        if a.cmd in ("check", "run"):
            opts = sandbox.RunOptions(python=a.python, out=a.out, fail_on=a.fail_on,
                                      no_strace=a.no_strace, monitor_only=a.monitor_only,
                                      pytest_args=pytest_args)
            if a.cmd == "run":
                return sandbox.run(cfg, a.src, opts)
            if not opts.out:
                opts.out = sandbox.work_dir(tmp, cfg, a.pr)
            return sandbox.check(cfg, a.pr, opts, remote=a.remote, base=a.base,
                                 deps_from=a.deps_from, yes=a.yes)
        if a.cmd in ("merge", "push"):
            from diffcage import merge

            cfg.require_repo()
            merge.configure(cfg)
            a.tmp, a.pytest_args, a.work_dir = tmp, pytest_args, None
            if a.cmd == "push":
                merge.cmd_push(a)
                return 0
            from diffcage import agent

            a.base = a.base or cfg.base
            a.claude_cmd = a.claude_cmd or agent.default_claude_cmd()
            merge.cmd_merge(a)
            return 0
        if a.cmd == "branch":
            from diffcage import branch

            return branch.make_branch(cfg, tmp, a.pr, a.name, a.merge, a.yes, remote=a.remote)
        if a.cmd == "review":
            from diffcage import agent, review

            review.review(cfg, a.pr, tmp, a.claude_cmd or agent.default_claude_cmd())
        if a.cmd == "clean":
            return clean(cfg, tmp, a.prs, a.cache, a.yes)
    except ConfigError as e:
        print(f"diffcage: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130
    raise AssertionError(a.cmd)


if __name__ == "__main__":
    sys.exit(main())
