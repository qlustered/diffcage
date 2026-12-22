# How diffcage works

Running a PR's tests means running the PR's code. diffcage lets you do that without handing it
your SSH keys, PyPI token or shell config: the code runs in a sandbox that has none of them and
no network. That containment is what protects you.

diffcage also watches the code and reports what it saw. Treat that part as a tripwire: it
catches code that wasn't written to hide from it. A clean report means nothing was seen, not
that the PR is safe (see [Limits](#limits)).

Everything starts from **your own trusted checkout** of the project. diffcage never checks out
a PR, and it reads its settings, lockfile and pytest config only from your checkout (or a file
you name with `--config`).

## `diffcage check <N>`

1. **Fetch without checkout.** The PR's commits go into `refs/diffcage/<N>` and the base branch
   into `refs/diffcage/<N>-base`. Nothing is checked out, so no `.envrc`, `.claude/settings.json`,
   git hook or other config from the PR is loaded. `diffcage clean` deletes these refs.
2. **Triage.** You see the PR's commits, the changed files, which of them will *not* be run,
   hidden text, and the full diff of **risky** files, in a pager:
   - build config (`pyproject.toml`, `uv.lock`, `setup.py`, `noxfile.py`, `Makefile`...)
   - the test harness (`conftest.py`, `pytest.ini`, `pytest.toml`...)
   - Python startup files (`.pth`, PEP 829 `.start`, `sitecustomize.py`)
   - serialized fixtures (pickles, `.npy`, `.pt`...)
   - CI and git config (`.github/`, `.gitattributes`, `.gitmodules`, `.devcontainer/`,
     `.husky/`)
   - agent config (`.claude/`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursor/`, `.mcp.json`,
     `*.instructions.md`, `.coderabbit.yaml`, `.pr_agent.toml`, `.envrc`...)
   - linter config that can load code (`.pylintrc`, `.rubocop.yml`, `.eslintrc*`...)
   - anything in your `extra_risky` setting

   The full list is `RISKY` in `src/diffcage/triage.py` (`python -m diffcage.triage globs`).
   Control characters are replaced before anything reaches your terminal, so a diff can't hide
   lines with `\r` or ANSI escapes. **Hidden text** is reported with its location:
   bidirectional controls (Trojan Source), Unicode tag characters and variation selectors
   (hidden ASCII aimed at LLMs, GlassWorm-style payloads), zero-width characters, code pushed
   off-screen by a long run of whitespace, and HTML comments in the PR description, which don't
   show when rendered. These findings also go into the report.

   Then it asks before running anything (`--yes` skips the question).
3. **Run only what's needed.** Only your `run_paths` (say `src/`, `tests/` and `conftest.py`)
   are extracted from the PR, with `git archive`. A submodule is empty in such an archive, and a
   file that the PR's own `.gitattributes` marks `export-ignore` isn't in it. So the triage takes
   its list of what will *not* be run from the archive and not from the run paths alone.
   Dependencies are installed from *your* `uv.lock`, hash-checked,
   into a venv cached under `~/.cache/diffcage`. That is exactly what your own `uv sync`
   installs, so building an sdist there is no new risk. The pytest config (`pyproject.toml`,
   `pytest.ini`, `tox.ini`...) also comes from your checkout and is copied in last, so a
   same-named file from the PR can't replace it. The PR's build backend, `noxfile.py` and
   dependency changes never run.

   An old PR's code may still import a dependency your branch has since dropped, so its tests
   fail at import. Either test it as written with `--deps-from merge-base` (the lockfile and
   pytest config then come from the commit of *your* branch the PR was built on, which is still
   your history, not the PR's), or bring it up to date with `diffcage merge`.
4. **Sandbox** (bubblewrap). This is the part that holds whether or not the code hides what it
   does:
   - no network: an empty network namespace, not even DNS
   - its own PID, IPC and UTS namespaces, and no controlling terminal (`--new-session` blocks
     `TIOCSTI` keystroke injection)
   - read-only `/usr`, interpreter and venv
   - a throwaway `$HOME`, mounted at your real home path
   - none of your files are writable: writes go to the copied sources, the throwaway `$HOME`,
     the audit log, or in-memory filesystems such as `/tmp`
   - `env -i` comes first, so neither strace, bwrap nor the sandbox ever sees your real
     environment
5. **Monitoring.** The tripwire. It adds no protection of its own, and code that notices the
   sandbox and stays quiet doesn't set it off. Three independent signals:
   - **strace**, from outside the sandbox. It logs the file, network, process and privileged
     syscalls of the processes in the sandbox, including attempts that fail. It is harder to
     evade than the audit hook, but don't count on it seeing everything. `--no-strace` leaves
     only the other two signals.
   - **Fake credentials.** The fake `$HOME` holds realistic credentials: an SSH key,
     `~/.aws/credentials`, `~/.pypirc`, `~/.netrc`, `~/.git-credentials`, the GitHub CLI's
     `hosts.yml`, `~/.claude.json`, Docker auth, shell history. The environment holds
     `GITHUB_TOKEN`, `AWS_*`, PyPI, Anthropic and OpenAI keys, and GitHub Actions OIDC
     variables. They are random values in the real formats (`ghp_` tokens with a valid
     checksum, `AKIA...` keys, a real but unused SSH key), and nothing in them says "fake", so
     code can't tell them from real ones by looking. diffcage keeps the list outside the
     sandbox and recognises the values, raw or hex-, URL- or base64-encoded, wherever they turn
     up: a command line, an address, a log message.
   - **A Python audit hook** (`audit/sitecustomize.py`, PEP 578). Records `open`, sockets and
     DNS, `subprocess`/`os.system`, `ctypes`, dangerous `pickle` globals and `exec`/`compile`,
     and adds the PR file and line behind each event (`tests/conftest.py:11`), which strace
     can't. It runs in the same process as the code, so treat it as best-effort. The analyzer
     notices when Python is started in a way that skips it (`-I`, `-E`, `-S`).

   A before/after hash of `$HOME` catches persistence (`~/.bashrc`, `.pth` files,
   `~/.local/bin`, `authorized_keys`).
6. **Analysis.** The analyzer applies a fixed policy and ranks the findings:
   - **CRITICAL:** touching credentials, a fake credential's value showing up in a command
     line, a traced call or an audit event, writing persistence files (shell rc files,
     `.pth`/`.start` files outside the sources)
   - **HIGH:** network attempts (including DNS), unexpected programs, writes outside the
     sandbox dirs, reads of other users' files, `/proc/*/environ`, `ptrace`/`mount`/`bpf`,
     dangerous pickles, hidden bidi or tag characters in the diff
   - **MEDIUM:** other `$HOME` access, `ctypes`/`exec` from PR code, reading
     `/proc/self/status` (where code looks for a tracer or a seccomp filter), Python started
     without the audit hook, other hidden text
   - **LOW:** informational, e.g. the standard library's own `file`/`uname` calls

   `report.md` has these parts:
   - **What was watched**, and what wasn't: whether strace and the audit hook were on, and how
     many of the PR's changed files were not run because their changes didn't get into the
     sandbox. It's there whatever the findings are, and the terminal summary ends with the same
     lines.
   - **Findings**, ranked as above. Only these can make the exit status 2, here or in
     `diffcage branch`.
   - **For you to read:** pointers, not findings. They have no severity and no effect on the exit
     status or on `diffcage branch`. For now that is the list of changed files that were not run,
     and the section is left out if there are none.

   Reports go to `report/` in the work dir that the output names
   (`$TMPDIR/diffcage-<project>-pr-<N>-<timestamp>/`): `report.md`, `findings.json`,
   `strace.log`, the raw pytest output, and `triage.json`, which holds the hidden-text findings
   and the changed files (for each: its status, whether the sandbox got the change, whether it is
   binary, and the line numbers it adds). The audit log is next to it, in `audit/`.

A clean run of your own test suite should have no MEDIUM or higher findings: check with
`diffcage run .`. If your suite legitimately does something that trips a rule (numpy reading
`/proc/meminfo`, pytest-benchmark calling `git`), add an `[[tool.diffcage.allow]]` entry with a
reason. Allow entries can only quieten unexpected programs, reads and writes: credential,
persistence and network rules are checked first and can't be allowed away. Don't loosen the
rules to make a PR pass.

## `diffcage run <dir>`

The sandbox part on its own: runs the `run_paths` of any directory, with dependencies and
pytest config from your checkout (`-C`). The CI monitor uses it on a PR checked out next to the
base commit, and it's how you get your own suite's baseline. There is no diff here, so the
report says only that the run paths were copied, not which changed files that left out.

## Stale PRs: `diffcage merge <N>`

When a PR has gone stale (it conflicts with your base branch, or its code still needs a
dependency you've dropped) and the contributor won't rebase, bring it up to date yourself. It
goes through six numbered steps and says at each one what it's doing and what it needs from
you:

1. **Fetch** the PR and the base branch into `refs/diffcage/` (no checkout).
2. **Merge the base branch into the PR in memory** with `git merge-tree`. Nothing is checked
   out, so none of the PR's files land in a working tree. A merge (rather than a rebase) keeps
   the contributor's commits as they are, so it can be pushed to their branch as a
   fast-forward.
3. **Resolve conflicts with a locked-down Claude agent.** Only copies of the conflicted files go
   into a scratch dir, renamed to `conflicts/NN.txt` (so a conflicted `CLAUDE.md` or
   `.claude/settings.json` is never loaded as config), along with each side's diff and commit
   subjects. The agent runs with `claude -p --restricted --tools Read,Edit,Write,Glob,Grep
   --strict-mcp-config`: no shell, no web, no MCP servers, no slash commands. A guard hook
   (`hooks/merge_guard.py`) confines its reads to the scratch dir and its writes to
   `conflicts/*` and `notes.md`, and logs every call. Before using the result, diffcage checks
   the session's reported tools, MCP servers and permission mode, and that the guard saw every
   tool call. If anything doesn't match, it stops. The prompt is `prompts/merge.md`.
   `--no-agent` opens your editor instead.
4. **Review.** For each conflict you see the PR's side, the base branch's side and the
   resolution, plus the agent's notes. Lines the agent starts with `UNCERTAIN:` or
   `SUSPICIOUS:`, leftover markers and edits outside the conflict blocks are flagged.
   `[a]ccept`, `[e]dit` (your `$EDITOR`, with vim modelines off), `[d]iff` against the base
   branch, or `[q]uit`. Nothing is committed before you accept.
5. **Commit** the merge straight to git objects (first parent: the PR head; second: the base
   branch) as `refs/diffcage/<N>-merge`. It's reused on the next run as long as neither side has
   moved (`--redo` to redo it).
6. **Check** the merge like `diffcage check`: the usual triage and confirmation, then the tests
   with your *current* `uv.lock`.

Then `diffcage review <N>` also reads the merge's conflict resolution (`resolution.diff`, i.e.
`git show --cc`) and the agent's notes. `diffcage push <N>` pushes the merge commit to the
contributor's branch after asking, so the PR becomes mergeable on GitHub. If they didn't allow
edits by maintainers, it offers to push the merge as `pr-<N>-merged` and open a new PR from it.
The contributor's commits stay in the history either way.

A conflict the agent can't handle (rename/delete, binary, symlink...) stops with instructions to
merge by hand in a throwaway worktree, then continue with `--use-commit <sha>`. A `uv.lock`
conflict is resolved by taking the base branch's lockfile: run `uv lock` afterwards if the PR
changed dependencies.

Pushing a merge you made onto a contributor's branch may run CI on it without the usual
approval gate for outside contributors, since you're the one pushing. Treat `push` like
approving the workflow run.

## Fixing up a PR yourself: `diffcage branch <N>`

Once you've decided to take a PR and finish it yourself, `diffcage branch <N>` makes a local
branch `pr-<N>` (`--name` to choose) at `refs/diffcage/<N>`, the commit the sandbox ran. With
`--merge` it starts from `refs/diffcage/<N>-merge` instead (`pr-<N>-merged`).

- It refuses unless a sandbox report exists for exactly that commit, and the run finished. If
  the report has findings at MEDIUM or above, it stops with exit status 2 until you pass
  `--yes`. Having a report is a precondition, not an approval of the PR: it covers only what the
  test run executed, so read the diff before you build on the branch.
- It asks GitHub for the PR's current head and warns if the PR has changed since the check. The
  branch is still the checked commit, but a push on top of it would be rejected.
- It doesn't switch to the branch. A checkout puts the PR's files in your working tree, where
  direnv, your editor or pre-commit may act on them, so `git switch` is yours to run.
- It prints the push command for the contributor's branch (a fast-forward, if they allowed edits
  by maintainers), or else how to push it to your repo and open a new PR.

## `diffcage review <N>`

Starts your `claude` command on the PR and its newest sandbox report. If your login shell is
bash or zsh, it runs from an interactive one, so a shell function or alias wrapper named
`claude` is used (it must pass its arguments through and keep the current directory). Set
another command with `--claude-cmd` or `DIFFCAGE_CLAUDE_CMD`.

Claude starts in `dontAsk` mode with `review-settings.json` passed inline, and the work dir
added with `--add-dir`:

- reading and searching the repo and the report, read-only commands, and
  `gh pr view/diff/checks` run **without prompts**
- anything else is **refused automatically** instead of asking you, and running code
  (`python`, `pytest`, `uv`, `make`...), network (`curl`, `gh api`, web fetches), edits and
  PR-changing `gh` commands are denied outright
- auto and bypass modes are disabled for the session
- a hook (`hooks/review_guard.py`) blocks every tool call if the session is ever in auto or
  bypass mode anyway

Nothing is written to your Claude settings files, so your other sessions keep their mode. The
prompt is `prompts/review.md` (plus `prompts/review-merge.md` after `diffcage merge`).

If the agent runs as another user (for example through a wrapper that switches to a dedicated
account), set `DIFFCAGE_SHARE_GROUP` to a group you share with it, and diffcage makes the
reports and the merge scratch dir readable by that group. The guard hooks don't need access to
diffcage's install dir: their source is part of the hook command.

## CI

Two templates in `src/diffcage/ci/`, to copy into your project's `.github/`:

- **`pr-sandbox-monitor.yml`** runs the same sandbox on every PR with `--monitor-only`: it fails
  on findings, not on test failures. diffcage is installed from a commit you pin
  (`DIFFCAGE_REF`), and the settings, lockfile and pytest config come from the base commit.
  The report goes into the job summary and the logs are uploaded as an artifact. On
  `pull_request`, though, GitHub runs the PR's own copy of this workflow file, so a PR *can*
  edit it to switch the check off. That's why:
- **`pr-risk-label.yml`** runs on `pull_request_target`, which uses the base branch's workflow
  and `labeler.yml`, so a PR can't change it. Generate the labeler config with
  `diffcage labeler > .github/labeler.yml`. PRs that touch risky paths get labels such as
  `risk: ci`, `risk: agent-config` or `risk: project` (your `extra_risky`). A PR that edits
  `.github/` always carries a label. **Never add a checkout or build of the PR to that
  workflow:** `pull_request_target` has a write token. Public repos block
  `pull_request_target` by default since December 2026: allow it for this workflow file only
  under Settings → Actions → General → Policies.
- Recommended repo setting: require approval before workflows run for **all** outside
  contributors (Settings → Actions → General). "First-time contributors" exempts anyone with a
  past merged PR, so a hijacked past contributor isn't stopped. Before approving, look at the
  risk labels.

## Prompt injection (when an AI agent reviews the PR)

A sandbox protects the machine from the code. It does nothing about *text* in the PR (the
description, code comments, test strings, commit messages or a modified `CLAUDE.md`) that tries
to steer an agent. Keep the agent that reads untrusted text away from the combination of "can
run commands", "can reach the network" and "has your credentials":

- **Never start an agent inside a PR checkout.** The PR's `.claude/settings.json` can define
  hooks that run shell commands, and its `CLAUDE.md`/`AGENTS.md` become instructions. Review
  from your own checkout with `gh pr diff <N>`, so the PR's files are only ever read as data.
- **Don't use auto or bypass modes on outside PRs.** `diffcage review` turns them off.
- **An agent saying "this PR is safe" is not a gate**, and neither is a clean sandbox report. The
  gate is you, reading the diff. The risk labels, the risky-file diff and the report's findings
  show you where to look first.

## Limits

- Only code that runs is observed. A payload behind a date check or a rare branch can stay
  quiet, and no dynamic analysis proves the absence of malice. Reading the diff still matters.
- **Code can tell it is in the sandbox**, and then behave. The user name, the hostname, the
  `$HOME` path and the formats of the fake credentials match a real machine, but little else
  does:
  - **Names:** the `DIFFCAGE_*` environment variables, `/opt/diffcage` on `sys.path`, the sources
    in `/work`, and a venv under `~/.cache/diffcage`.
  - **Processes:** pid 1 is `bwrap`, with the sandbox's options on its command line. The test
    run is pid 2, and none of your other processes are there.
  - **Mounts:** `/proc/self/mountinfo` shows the host path of every bind mount, including the
    work dir (`diffcage-<project>-pr-<N>-...`).
  - **User namespace:** `/proc/self/uid_map` maps one user ID instead of the full range.
  - **Network:** `lo` is the only interface, and no name resolves, not even `localhost`.
  - **Files:** `/etc` holds about four files, and `$HOME` holds credentials for many services
    but no projects.
  - **Environment:** GitHub Actions OIDC variables are set, but `CI` and `GITHUB_ACTIONS` aren't.
  - **Tracing:** `TracerPid` in `/proc/self/status` reads 0, because strace runs outside the PID
    namespace. But the same file shows strace's seccomp filter (`Seccomp: 2`), and traced system
    calls are measurably slower.

  Looking up a name or listing the network interfaces is reported as HIGH, and reading
  `/proc/self/status` as MEDIUM. Most of the other checks, such as reading the environment,
  `/proc/1/cmdline` or `/proc/self/mountinfo`, aren't reported. The list isn't complete either,
  so assume that code written to look for a sandbox will find this one.
- bwrap shares the host kernel. It stops the realistic attacks (credential theft,
  exfiltration, persistence) but not a kernel exploit. For that level, run diffcage inside a
  throwaway VM.
- Code in the PR that the tests don't execute is not monitored. Changed files that don't get into
  the sandbox (those outside the run paths, such as docs, benchmarks and `noxfile.py`, and
  submodules and `export-ignore` files inside them) are listed under "will NOT be run" before the
  run, and under "For you to read" in the report, so you can read them. Changed code that does get
  into the sandbox but that the tests don't reach isn't listed.
- The monitoring can be evaded. The audit hook runs inside the sandboxed process, so code can
  start Python without it or change its log. diffcage reports the usual ways of skipping the
  hook and a log that is missing or damaged, but not every edit to it. strace doesn't depend on
  the hook, but it isn't guaranteed to see everything either. The sandbox doesn't rely on either
  of them.
- Linux only. On macOS, run it in a Linux VM (e.g. Lima or OrbStack) or rely on the CI monitor.
