# diffcage

Run an untrusted pull request's tests on your own machine, without giving its code your
credentials or a way out. **Trust the diff, not the author.**

> Status: alpha. Linux only. Python projects that use uv and pytest.

Review bots read a PR's diff on their servers and CI runs its tests on a throwaway runner, but
neither is there when the PR's code has to run on your own machine, next to your real
credentials: that is the gap diffcage fills.

**You don't need it if you never run PR code locally.** CI on the fork's pull request plus a
careful read of the diff covers you. And it doesn't replace that read: the sandbox contains the
code, but
[a clean report](https://github.com/qlustered/diffcage#what-a-clean-report-means) doesn't mean
the PR is safe.

## Where it fits

Running a PR's tests runs the PR's code: its `conftest.py`, every module the tests import, and
whatever those do at import time. On your machine that code runs as you, next to your SSH keys,
PyPI token, cloud credentials and shell config. It doesn't matter whether the author is a
first-time contributor, a long-time one whose account was taken over, or a colleague whose
laptop or coding agent was compromised. diffcage looks at what the PR changes and what its code
does, not at who sent it.

### The gap

The cloud tools for untrusted PRs never touch your machine, so they answer other questions:

| The question | What answers it | Where it runs |
|---|---|---|
| Is this diff wrong or malicious? | You reading it, and AI review bots such as CodeRabbit or Copilot code review | Their servers |
| Is my own AI app's code open to prompt injection? | GitHub's AI applications scanning (in preview; skips PRs from forks) | GitHub |
| Do the PR's tests pass? | CI on pull requests from forks, such as GitHub Actions | A throwaway runner without your secrets |
| Can I run this PR here without it taking or leaving anything? | **diffcage** | Your machine |

You reach the last row whenever CI isn't enough: a failure that CI only reports and you have to
debug, a PR you want to finish yourself, a Python version or platform your CI doesn't have, or a
local coding agent you want to point at the PR.

A container or a VM also keeps a PR's code away from your files. diffcage adds the decisions
that are easy to get wrong when you set that up by hand:

- **No checkout.** The PR's files never land in a working tree, so direnv, your editor, git
  hooks and your coding agent never load its `.envrc`, `.vscode/`, `.claude/` or `CLAUDE.md`.
- **Only the code under test comes from the PR.** The lockfile, the dependencies and the pytest
  config come from your branch, and the PR's build backend never runs.
- **Nothing real is inside.** No network, a throwaway `$HOME` holding fake credentials, and
  none of your environment: there is nothing to steal and nowhere to send it.
- **You continue from the commit that was checked.** `diffcage branch` starts your work at
  exactly that commit, not at whatever the fork holds by then.
- **A reviewer that can only read.** `diffcage review` starts a coding agent that can't run,
  write or fetch anything. Text in a PR can mislead what it says, but can't make it act.

### Who it's for

- Maintainers of Python packages who take PRs from people they don't know, and who sometimes
  need to run that code themselves.
- Anyone whose machine holds the right to publish: a PyPI token, an SSH key with push access,
  cloud credentials. For a widely installed package, those are worth more to an attacker than
  the machine is.
- People who review PRs with a local coding agent, where the PR's config files and hidden text
  are part of the attack.

### What a clean report means

The sandbox is what protects you. The monitoring (strace, fake credentials, an audit hook) is a
tripwire: it catches code that wasn't written to hide from it, such as a credential stealer
that reads `~/.ssh` and opens a socket. Code that works out where it is running and stays quiet
gets a clean report. So a clean report means nothing was seen, not that the PR is safe. Reading
the diff is still your job, and the triage step puts the risky parts of it in front of you
first.

## What it does

```
diffcage check 612
```

1. **Fetches the PR without checking it out.** The commits go into `refs/diffcage/612`, so none
   of the PR's files (`.envrc`, `.claude/settings.json`, git hooks, `CLAUDE.md`) are ever loaded
   by your tools.
2. **Triage.** Shows what changed, what will *not* be run, and the full diff of risky files:
   build config, `conftest.py`, `.pth`/`.start` files, pickles, CI, agent and linter config.
   Invisible and bidirectional Unicode, text pushed off-screen, and HTML comments in the PR
   description are flagged, not just stripped.
3. **Runs only what it should.** Just the paths you name (say `src/` and `tests/`) come from the
   PR. Dependencies come from *your* `uv.lock` (hash-checked), and the pytest config from *your*
   `pyproject.toml`. The PR's build backend and dependency changes never run.
4. **Sandbox.** bubblewrap with no network at all, its own PID/IPC/UTS namespaces, no
   controlling terminal, read-only `/usr` and venv, and a throwaway `$HOME`.
5. **Monitoring.** strace from outside the sandbox; fake credentials in realistic formats in
   `$HOME` and the environment, recognised by value wherever they turn up; a Python audit hook
   that names the PR file and line behind each event; and a before/after hash of `$HOME`.
6. **Report.** `report.md` says what was watched and what wasn't, ranks the findings CRITICAL to
   LOW (also in `findings.json`), and lists the changed files that were not run, for you to read.
   Exit status 2 means suspicious behaviour.

Then, if you want a second opinion, `diffcage review 612` starts Claude Code on the PR and the
report in a session that can read but not run, write or fetch anything.

For a PR that has gone stale, `diffcage merge 618` merges your branch into it in memory, has a
locked-down Claude agent propose conflict resolutions (file tools only, confined to copies of
the conflicted files), shows you each one to accept, and then checks the merge the same way.
`diffcage push 618` pushes the result to the contributor's branch after asking.

To fix up a PR yourself, `diffcage branch 612` makes a local branch at exactly the commit that
was checked (not whatever the fork holds now), and prints how to push your work to the PR.

## Quick start

Requirements: Linux, `git`, [`gh`](https://cli.github.com/) (logged in), [`uv`](https://docs.astral.sh/uv/),
`bwrap` and `strace` (`sudo apt install bubblewrap strace`). On Ubuntu 24.04 and later,
unprivileged user namespaces may need allowing for bwrap:
`sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0`.

```bash
uv tool install diffcage     # or git+https://github.com/qlustered/diffcage@<commit>

cd ~/src/yourproject          # your own trusted checkout, never a PR checkout
diffcage config               # check the settings it inferred
diffcage check 612            # triage, confirm, then run the PR's tests in the sandbox
diffcage check 612 -- tests/test_x.py -x      # pytest arguments go after --
diffcage review 612           # optional: read-only Claude review of the PR and the report
diffcage branch 612           # to fix it up yourself: a local branch at the checked commit
diffcage clean                # delete fetched refs and work dirs (asks first)
```

Stale PRs:

```bash
diffcage merge 618            # merge your base branch into the PR, resolve, review, check
diffcage review 618           # the review then covers the conflict resolution too
diffcage push 618             # push the merge to the PR's branch (asks first)
```

Run `diffcage <command> --help` for the options.

### Exit status

| | |
|---|---|
| 0 | the tests passed and nothing at or above `--fail-on` (default: high) was found. Only the code that ran was watched, so this doesn't mean the PR is safe |
| 1 | the tests failed, or something went wrong |
| 2 | **suspicious behaviour**: read `report.md` before you do anything else with this PR |

`--monitor-only` makes the exit status reflect only the findings, for CI.

## Configuration

diffcage infers what it can (the GitHub repo from your remote, the base branch from the
remote's HEAD, the run paths from `src/` or your package dir plus `tests/`). Set the rest in
your `pyproject.toml`:

```toml
[tool.diffcage]
repo = "owner/project"               # default: from the origin remote
base = "dev"                         # the branch PRs target
run_paths = ["mypkg", "tests", "conftest.py"]   # taken from the PR and run
pytest_args = ["--benchmark-disable"]           # always passed to pytest
extras = ["test"]                    # extras to install from uv.lock (default: all)
groups = ["dev"]                     # dependency groups (default: uv's default groups)
python = "3.14"                      # sandbox Python (default: uv's choice)
extra_risky = ["scripts/**"]         # more paths whose diff you want to read yourself

[[tool.diffcage.allow]]              # known-benign behaviour of your own test suite
exec = ["git", "rev-parse", "--git-dir"]
reason = "pytest-benchmark records the commit it ran on"

[[tool.diffcage.allow]]
read = "/proc/meminfo"
reason = "numpy sizes its allocator"
```

The settings are read only from your checkout (or a file you pass with `--config`), never
from the PR. Each `allow` entry needs a reason, and it can only quieten unexpected programs,
reads and writes: credential access, persistence and network findings can't be allowed away.

Start by running your own test suite through the sandbox, so you know your baseline:

```bash
diffcage run .                # your checkout's own code: expect no MEDIUM or higher findings
```

## CI

[`src/diffcage/ci/`](https://github.com/qlustered/diffcage/tree/master/src/diffcage/ci) has two workflow templates for your project:

- `pr-sandbox-monitor.yml` runs the PR's code in the same sandbox on every PR, with diffcage
  installed from a pinned commit and the settings and lockfile taken from the base commit.
- `pr-risk-label.yml` labels PRs that touch risky paths, from a `labeler.yml` you generate with
  `diffcage labeler`. It runs on `pull_request_target`, so a PR can't change its own labels.

Both are explained in [docs/how-it-works.md](https://github.com/qlustered/diffcage/blob/master/docs/how-it-works.md#ci), including their caveats.

## What diffcage is not

- **A sandbox is not a verdict.** Only code that runs is observed. A payload that waits for a
  date, checks for CI or a sandbox, or sits on a branch the tests don't reach stays quiet.
  diffcage flags some of those checks, such as reading `/proc/self/status`, but code has
  [many other ways](https://github.com/qlustered/diffcage/blob/master/docs/how-it-works.md#limits)
  to tell it is in the sandbox, so reading the diff still matters, which is why triage comes
  first.
- **bwrap shares the host kernel.** It stops credential theft, exfiltration and persistence. It
  does not stop a kernel exploit. For that, run diffcage inside a throwaway VM.
- **Tests that need the network fail.** There is no network at all inside the sandbox.
- **Only Linux.** On macOS, run it in a Linux VM (Lima, OrbStack) or rely on the CI monitor.
- **An AI review is not a gate.** `diffcage review` keeps the agent away from running code,
  the network and edits, but text in a PR can still try to mislead it. The gate is you, reading
  the diff. The triage and the sandbox report show you where to look first.

## Use it alongside

- **GitHub settings:** require approval to run workflows for *all* outside contributors
  (Settings → Actions → General). The "first-time contributors" option exempts anyone with a
  past merged PR, so a hijacked past contributor skips it.
- **CI egress monitoring:** [StepSecurity Harden-Runner](https://github.com/step-security/harden-runner).
- **Workflow linting:** [zizmor](https://github.com/zizmorcore/zizmor) or CodeQL's `actions`
  queries, for any PR that touches `.github/`.
- **Dependency changes:** a supply-chain scanner such as Socket.

## More

- [How it works](https://github.com/qlustered/diffcage/blob/master/docs/how-it-works.md): each step in detail, the severity policy, the merge
  flow, CI, prompt injection and limits.
- [Security policy](https://github.com/qlustered/diffcage/blob/master/SECURITY.md): how to report a sandbox escape or a detection bypass.
- [Changelog](https://github.com/qlustered/diffcage/blob/master/CHANGELOG.md).

MIT licensed.
