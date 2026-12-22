# Changelog

## Unreleased

- Every report now says what was watched and what wasn't, in `report.md` and at the end of the
  terminal summary: which signals were on, and how many of the PR's changed files were not run.
  That count comes from what is extracted for the sandbox, not from the path alone, so it includes
  submodules and files that the PR marks `export-ignore` in the run paths, and files that a merge
  moves out of them. `diffcage run` has no diff, so there it says only that the run paths were
  copied. The sentence "No suspicious behaviour was observed." is gone: it read as a verdict.
- `report.md` has a new section, "For you to read": pointers with no severity and no effect on the
  exit status or on `diffcage branch`. The first is the list of changed files that were not run.
- `triage.json` in the report dir is now an object instead of a list. `findings` holds what the
  list held, and `files` has one entry per changed file: `path`, `status` (`A`, `M`, `D` or `T`),
  `in_sandbox` (whether the sandbox got the change), `binary`, and `added`, the `[first, last]`
  line numbers of each run of added lines.
- `diffcage branch` says each time that the report it needs is not an approval of the PR, and that
  you should read the diff before building on it.
- Exit statuses haven't changed.

## 0.1.0 (2026-12-09)

First release as a standalone tool. The code started as DeepDiff's `scripts/pr_sandbox/`
(history imported, so `git log --follow` and blame go back to it).

- `diffcage` CLI: `check`, `run`, `merge`, `push`, `review`, `clean`, `config`, `labeler`.
  Replaces DeepDiff's `make pr-*` targets.
- `diffcage branch`: a local branch at the commit that was checked, for fixing up a PR yourself.
  Refuses without a finished sandbox report for that commit, and warns if the PR has moved.
- Per-project settings in `[tool.diffcage]`, read only from your checkout or `--config`:
  repo, base, run paths, pytest args, extras and groups, Python, extra risky globs, and
  `allow` entries (each with a reason) for known-benign behaviour of your test suite.
- Fake credentials now look real: random values in the real formats (`ghp_` tokens with a valid
  checksum, `AKIA...`, `sk-ant-...`, `pypi-...`, a real SSH key, GitHub Actions OIDC variables),
  recognised by value, raw or encoded, instead of a `CANARY` marker that code could check for.
- Triage flags hidden text: bidirectional controls, tag characters, variation selectors,
  zero-width characters, code pushed off-screen, and HTML comments in the PR description.
- More risky paths: `pytest.toml`, PEP 829 `.start` files, agent and reviewer config
  (`GEMINI.md`, `REVIEW.md`, `*.instructions.md`, `.mcp.json`, `.coderabbit.yaml`,
  `.pr_agent.toml`...), linters that load code, `.devcontainer/`, `.husky/`, `.gitmodules`.
- New findings: reading `/proc/self/status` (sandbox detection), writing `.start` files, and a
  fake credential's value appearing in a command line or network call.
- Exit status: 2 only ever means "suspicious". Test failures and errors are 1.
- CI templates install diffcage from a pinned commit; `diffcage labeler` generates the
  risk-label config.
