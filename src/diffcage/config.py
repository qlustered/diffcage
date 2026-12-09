"""Per-project settings: the `[tool.diffcage]` table of the trusted checkout's pyproject.toml.

The settings decide what runs and what counts as suspicious, so they are only ever read from
the maintainer's own checkout (the working tree diffcage is started in), or from a file the
maintainer names with --config. Never from the PR, and never from the merge-base in
`--deps-from merge-base` mode.

Example:

    [tool.diffcage]
    repo = "qlustered/deepdiff"          # GitHub owner/name (default: from the remote's URL)
    base = "dev"                         # branch PRs target (default: the remote's HEAD)
    run_paths = ["deepdiff", "tests", "conftest.py"]   # what is taken from the PR and run
    pytest_args = ["--benchmark-disable"]               # always passed to pytest
    extras = ["cli", "test"]             # extras to install from uv.lock (default: all)
    groups = ["dev"]                     # dependency groups (default: uv's default groups)
    python = "3.14"                      # sandbox Python (default: uv's choice)
    extra_risky = ["scripts/**"]         # more paths whose diff you want to read yourself

    [[tool.diffcage.allow]]              # known-benign behaviour of your test suite
    exec = ["git", "rev-parse", "--git-dir"]
    reason = "pytest-benchmark records the commit it ran on"
"""

from __future__ import annotations

import os
import re
import subprocess
import tomllib
from dataclasses import dataclass, field

KNOWN_KEYS = {
    "repo", "base", "run_paths", "pytest_args", "extra_risky", "allow", "extras", "groups",
    "python",
}
ALLOW_KINDS = ("exec", "read", "write")
# Files the trusted checkout provides. A PR's copy must never be used, so they can't be run paths.
TRUSTED_ONLY = {
    "pyproject.toml", "uv.lock", "uv.toml", "pytest.ini", ".pytest.ini", "pytest.toml",
    ".pytest.toml", "tox.ini", "setup.cfg", "setup.py", ".python-version",
}
GITHUB_URL_RE = re.compile(
    r"(?:github\.com[:/])(?P<owner>[A-Za-z0-9_.-]+)/(?P<name>[A-Za-z0-9_.-]+?)(?:\.git)?/?$")
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
PYTHON_RE = re.compile(r"^[A-Za-z0-9_.+@-]+$")


class ConfigError(Exception):
    pass


@dataclass
class Config:
    root: str  # the trusted checkout
    repo: str  # GitHub owner/name
    base: str
    run_paths: list[str]
    pytest_args: list[str] = field(default_factory=list)
    extra_risky: list[str] = field(default_factory=list)
    allow: list[dict] = field(default_factory=list)
    extras: list[str] | None = None  # None: all extras
    groups: list[str] | None = None  # None: uv's default groups
    python: str | None = None
    source: str = ""  # where the settings came from
    notes: list[str] = field(default_factory=list)  # defaults that were inferred

    @property
    def name(self) -> str:
        """Short project name, for work dir and cache names."""
        name = self.repo.rsplit("/", 1)[-1] if self.repo else os.path.basename(self.root)
        return re.sub(r"[^A-Za-z0-9_.-]", "_", name) or "project"

    def require_repo(self) -> str:
        """The GitHub repo, for commands that work on a PR."""
        if not self.repo:
            raise ConfigError("can't tell the GitHub repo from the remote: set "
                              "repo = \"owner/name\" in [tool.diffcage], or pass --remote")
        return self.repo

    def uv_export_args(self) -> list[str]:
        args = ["--all-extras"] if self.extras is None else [f"--extra={e}" for e in self.extras]
        if self.groups is not None:
            args += ["--no-default-groups"] + [f"--group={g}" for g in self.groups]
        return args

    def summary(self) -> str:
        lines = [
            f"settings:    {self.source}",
            f"checkout:    {self.root}",
            f"repo:        {self.repo or '(unknown)'}",
            f"base:        {self.base}",
            f"run_paths:   {', '.join(self.run_paths)}",
            f"pytest_args: {' '.join(self.pytest_args) or '(none)'}",
            f"extras:      {'all' if self.extras is None else ', '.join(self.extras) or '(none)'}",
            f"groups:      {'uv default' if self.groups is None else ', '.join(self.groups) or '(none)'}",
            f"python:      {self.python or 'uv default'}",
            f"extra_risky: {', '.join(self.extra_risky) or '(none)'}",
            f"allow:       {len(self.allow)} entr{'y' if len(self.allow) == 1 else 'ies'}",
        ]
        for entry in self.allow:
            kind = next(k for k in ALLOW_KINDS if k in entry)
            value = " ".join(entry[kind]) if kind == "exec" else entry[kind]
            lines.append(f"  {kind:5} {value}  ({entry['reason']})")
        lines += [f"note: {n}" for n in self.notes]
        return "\n".join(lines)


def git(root: str, *args: str) -> str | None:
    proc = subprocess.run(["git", "-C", root, *args], capture_output=True, text=True,
                          stdin=subprocess.DEVNULL)
    return proc.stdout.strip() if proc.returncode == 0 else None


def find_root(start: str = ".") -> str:
    root = git(start, "rev-parse", "--show-toplevel")
    if not root:
        raise ConfigError(f"{os.path.abspath(start)} is not inside a git checkout. Run diffcage "
                          "from your own checkout of the project.")
    return root


def _str_list(value, key: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ConfigError(f"[tool.diffcage] {key} must be a list of non-empty strings")
    return list(value)


def _run_path(p: str) -> str:
    norm = os.path.normpath(p)
    if (os.path.isabs(p) or norm.startswith("..") or norm == "." or "\\" in p
            or p.startswith("-") or any(c in p for c in "*?[")):
        raise ConfigError(f"[tool.diffcage] run_paths: {p!r} must be a plain path inside the repo")
    if norm in TRUSTED_ONLY:
        raise ConfigError(f"[tool.diffcage] run_paths: {p!r} always comes from your checkout, "
                          "never from the PR, so it can't be a run path")
    return norm


def _allow_entry(entry, i: int) -> dict:
    where = f"[tool.diffcage] allow[{i}]"
    if not isinstance(entry, dict):
        raise ConfigError(f"{where} must be a table")
    kinds = [k for k in ALLOW_KINDS if k in entry]
    unknown = set(entry) - set(ALLOW_KINDS) - {"reason"}
    if len(kinds) != 1 or unknown:
        raise ConfigError(f"{where} needs exactly one of exec, read or write, and a reason")
    reason = entry.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        raise ConfigError(f"{where} needs a reason: say why your test suite does this")
    kind = kinds[0]
    value = entry[kind]
    if kind == "exec":
        value = _str_list(value, f"allow[{i}].exec")
    else:
        if not isinstance(value, str) or not (value.startswith("/") or value.startswith("~/")):
            raise ConfigError(f"{where}.{kind} must be an absolute path or start with ~/")
        value = value.rstrip("/") or "/"
        if value in ("/", "~"):
            raise ConfigError(f"{where}.{kind} is too broad")
    return {kind: value, "reason": reason.strip()}


def _default_repo(root: str, remote: str) -> str | None:
    url = git(root, "remote", "get-url", remote)
    m = GITHUB_URL_RE.search(url or "")
    return f"{m['owner']}/{m['name']}" if m else None


def _default_base(root: str, remote: str) -> str:
    head = git(root, "symbolic-ref", "--short", f"refs/remotes/{remote}/HEAD")
    if head and head.startswith(remote + "/"):
        return head[len(remote) + 1:]
    return "main"


def _default_run_paths(root: str, pyproject: dict) -> list[str]:
    paths = []
    if os.path.isdir(os.path.join(root, "src")):
        paths.append("src")
    else:
        name = str(pyproject.get("project", {}).get("name", ""))
        pkg = re.sub(r"[-.]+", "_", name).lower()
        if pkg and os.path.isdir(os.path.join(root, pkg)):
            paths.append(pkg)
    for d in ("tests", "test"):
        if os.path.isdir(os.path.join(root, d)):
            paths.append(d)
    if os.path.isfile(os.path.join(root, "conftest.py")):
        paths.append("conftest.py")
    return paths


def load(root: str | None = None, config_file: str | None = None, remote: str = "origin") -> Config:
    root = find_root(root or ".")
    pyproject_path = os.path.join(root, "pyproject.toml")
    pyproject: dict = {}
    if os.path.isfile(pyproject_path):
        try:
            with open(pyproject_path, "rb") as f:
                pyproject = tomllib.load(f)
        except tomllib.TOMLDecodeError as e:
            raise ConfigError(f"{pyproject_path}: {e}") from None
    if config_file:
        try:
            with open(config_file, "rb") as f:
                data = tomllib.load(f)
        except (OSError, tomllib.TOMLDecodeError) as e:
            raise ConfigError(f"{config_file}: {e}") from None
        table = data.get("tool", {}).get("diffcage", data)
        source = os.path.abspath(config_file)
    else:
        table = pyproject.get("tool", {}).get("diffcage")
        source = f"{pyproject_path} [tool.diffcage]" if table is not None else "defaults"
        table = table or {}
    if not isinstance(table, dict):
        raise ConfigError("[tool.diffcage] must be a table")
    unknown = set(table) - KNOWN_KEYS
    if unknown:
        raise ConfigError(f"[tool.diffcage] has unknown key(s): {', '.join(sorted(unknown))}")

    notes = []
    repo = table.get("repo") or _default_repo(root, remote) or ""
    if repo and (not isinstance(repo, str) or not NAME_RE.match(repo)):
        raise ConfigError(f"[tool.diffcage] repo must look like owner/name, not {repo!r}")
    if "repo" not in table:
        notes.append(f"repo not set; using {repo} from remote {remote}" if repo else
                     f"repo not set, and remote {remote!r} isn't on GitHub")
    base = table.get("base")
    if base is None:
        base = _default_base(root, remote)
        notes.append(f"base not set; using {base}")
    if not isinstance(base, str) or not base or base.startswith("-"):
        raise ConfigError("[tool.diffcage] base must be a branch name")

    if "run_paths" in table:
        run_paths = [_run_path(p) for p in _str_list(table["run_paths"], "run_paths")]
    else:
        run_paths = _default_run_paths(root, pyproject)
        notes.append(f"run_paths not set; using {', '.join(run_paths) or 'nothing'}")
    if not run_paths:
        raise ConfigError("no run_paths: set run_paths in [tool.diffcage] to the package and test "
                          "dirs to take from the PR, e.g. [\"mypkg\", \"tests\"]")

    def optional_list(key):
        return None if key not in table else _str_list(table[key], key) if table[key] else []

    python = table.get("python")
    if python is not None and (not isinstance(python, str) or not PYTHON_RE.match(python)):
        raise ConfigError("[tool.diffcage] python must be a version like \"3.14\"")
    allow = table.get("allow", [])
    if not isinstance(allow, list):
        raise ConfigError("[tool.diffcage] allow must be an array of tables ([[tool.diffcage.allow]])")
    return Config(
        root=root,
        repo=repo,
        base=base,
        run_paths=run_paths,
        pytest_args=_str_list(table.get("pytest_args", []), "pytest_args") if table.get("pytest_args") else [],
        extra_risky=_str_list(table.get("extra_risky", []), "extra_risky") if table.get("extra_risky") else [],
        allow=[_allow_entry(e, i) for i, e in enumerate(allow)],
        extras=optional_list("extras"),
        groups=optional_list("groups"),
        python=python,
        source=source,
        notes=notes,
    )
