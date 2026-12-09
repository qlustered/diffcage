"""Starting the sandbox scripts in sh/ with the project's settings.

sandbox-pr.sh fetches and triages a PR, then hands its run paths to run-sandboxed.sh, which
runs them in bubblewrap. Both take everything they need as options; this module turns a
Config (always from the trusted checkout) into those options.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field

from diffcage import triage
from diffcage.config import Config

PKG_DIR = os.path.dirname(os.path.abspath(__file__))
SH_DIR = os.path.join(PKG_DIR, "sh")
FAIL_ON = ("critical", "high", "medium", "low")
DEPS_FROM = ("checkout", "merge-base")


@dataclass
class RunOptions:
    python: str | None = None  # overrides [tool.diffcage] python
    out: str | None = None
    fail_on: str | None = None
    no_strace: bool = False
    monitor_only: bool = False
    pytest_args: list[str] = field(default_factory=list)  # the user's, after --


def default_tmp() -> str:
    return os.environ.get("TMPDIR") or "/tmp"


def work_dir(tmp: str, cfg: Config, pr: int, kind: str = "") -> str:
    """{tmp}/diffcage-{project}-pr-{N}-[{kind}-]{timestamp}: where a run's reports go."""
    stamp = time.strftime("%Y%m%d-%H%M%S")
    return os.path.join(tmp, f"diffcage-{cfg.name}-pr-{pr}-{kind + '-' if kind else ''}{stamp}")


def work_dir_re(cfg: Config, kind: str = "") -> re.Pattern:
    """Matches the names work_dir() makes. Group 1 is the PR number."""
    return re.compile(rf"diffcage-{re.escape(cfg.name)}-pr-(\d+)-{re.escape(kind + '-') if kind else ''}"
                      r"\d{8}-\d{6}")


def env(cfg: Config) -> dict[str, str]:
    """The scripts' environment: the user's, plus where diffcage lives and the allow entries."""
    return dict(os.environ, DIFFCAGE_TOOL_PYTHON=sys.executable,
                DIFFCAGE_ALLOW=json.dumps(cfg.allow))


def _run_args(cfg: Config, o: RunOptions) -> list[str]:
    args = ["--name", cfg.name]
    for p in cfg.run_paths:
        args += ["--run-path", p]
    for a in cfg.uv_export_args():
        args += ["--uv-export-arg", a]
    for a in cfg.pytest_args:
        args += ["--pytest-opt", a]
    python = o.python or cfg.python
    if python:
        args += ["--python", python]
    if o.out:
        args += ["--out", o.out]
    if o.fail_on:
        args += ["--fail-on", o.fail_on]
    if o.no_strace:
        args.append("--no-strace")
    if o.monitor_only:
        args.append("--monitor-only")
    return args


def _call(cmd: list[str], environ: dict[str, str]) -> int:
    proc = subprocess.Popen(cmd, env=environ)
    while True:
        try:
            rc = proc.wait()
            break
        except KeyboardInterrupt:
            # The script got the Ctrl-C too. Let it clean up its temp dirs and exit.
            continue
    return rc if rc >= 0 else 128 - rc


def check(cfg: Config, pr: int, o: RunOptions, *, remote: str = "origin", base: str | None = None,
          deps_from: str = "checkout", ref: str | None = None, yes: bool = False) -> int:
    """Fetch, triage and sandbox PR `pr` (or the merge commit `ref` on top of it).

    Exit status: 2 if the findings reached --fail-on, 1 if the tests failed or something went
    wrong, 0 otherwise.
    """
    cmd = ["bash", os.path.join(SH_DIR, "sandbox-pr.sh"), "--repo-root", cfg.root,
           "--github", cfg.require_repo(), "--remote", remote, "--base", base or cfg.base,
           "--deps-from", deps_from]
    for glob in triage.risky_globs(cfg.extra_risky):
        cmd += ["--risky", glob]
    if ref:
        cmd += ["--ref", ref]
    if yes:
        cmd.append("--yes")
    cmd += _run_args(cfg, o) + [str(pr)]
    if o.pytest_args:
        cmd += ["--", *o.pytest_args]
    return _call(cmd, env(cfg))


def run(cfg: Config, src: str, o: RunOptions) -> int:
    """Sandbox the run paths of a directory (e.g. a PR checked out in CI), with dependencies
    and pytest config from the trusted checkout `cfg.root`."""
    cmd = ["bash", os.path.join(SH_DIR, "run-sandboxed.sh"), "--trusted-root", cfg.root]
    cmd += _run_args(cfg, o) + [os.path.abspath(src)]
    if o.pytest_args:
        cmd += ["--", *o.pytest_args]
    return _call(cmd, env(cfg))
