# Changelog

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
