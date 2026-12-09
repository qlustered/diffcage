import pytest

from diffcage import config
from diffcage.config import ConfigError

from .conftest import git


def write(repo, text):
    (repo / "pyproject.toml").write_text(text)


def test_defaults_are_inferred(repo):
    (repo / "src" / "proj").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "conftest.py").write_text("")
    cfg = config.load(str(repo))
    assert cfg.repo == "someone/proj"
    assert cfg.base == "main"
    assert cfg.run_paths == ["src", "tests", "conftest.py"]
    assert cfg.extras is None and cfg.groups is None and cfg.python is None
    assert cfg.uv_export_args() == ["--all-extras"]
    assert cfg.source == "defaults"
    assert len(cfg.notes) == 3


def test_package_dir_from_project_name(repo):
    write(repo, '[project]\nname = "My-Pkg"\n')
    (repo / "my_pkg").mkdir()
    (repo / "test").mkdir()
    assert config.load(str(repo)).run_paths == ["my_pkg", "test"]


def test_base_from_remote_head(repo, commit):
    commit({"a": "1"})
    git(repo, "update-ref", "refs/remotes/origin/dev", "HEAD")
    git(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/dev")
    (repo / "tests").mkdir()
    assert config.load(str(repo)).base == "dev"


@pytest.mark.parametrize("url", [
    "https://github.com/someone/proj.git", "https://github.com/someone/proj",
    "git@github.com:someone/proj.git", "ssh://git@github.com/someone/proj.git",
])
def test_repo_from_remote_url(repo, url):
    git(repo, "remote", "set-url", "origin", url)
    (repo / "tests").mkdir()
    assert config.load(str(repo)).repo == "someone/proj"


def test_no_github_remote(repo):
    git(repo, "remote", "set-url", "origin", "https://example.com/x.git")
    (repo / "tests").mkdir()
    cfg = config.load(str(repo))
    assert cfg.repo == ""
    assert cfg.name == "proj"
    with pytest.raises(ConfigError, match="repo"):
        cfg.require_repo()


def test_table(repo):
    write(repo, '''
[tool.diffcage]
repo = "org/name"
base = "dev"
run_paths = ["pkg", "tests/"]
pytest_args = ["--benchmark-disable"]
extras = ["cli"]
groups = []
python = "3.14"
extra_risky = ["scripts/**"]

[[tool.diffcage.allow]]
exec = ["git", "rev-parse", "--git-dir"]
reason = "pytest-benchmark"

[[tool.diffcage.allow]]
read = "~/.cache/thing/"
reason = "  a cache  "
''')
    cfg = config.load(str(repo))
    assert (cfg.repo, cfg.base, cfg.python) == ("org/name", "dev", "3.14")
    assert cfg.run_paths == ["pkg", "tests"]
    assert cfg.uv_export_args() == ["--extra=cli", "--no-default-groups"]
    assert cfg.allow == [{"exec": ["git", "rev-parse", "--git-dir"], "reason": "pytest-benchmark"},
                         {"read": "~/.cache/thing", "reason": "a cache"}]
    assert cfg.notes == []
    assert cfg.name == "name"
    assert "allow:       2 entries" in cfg.summary()


def test_config_file_top_level_or_table(repo, tmp_path):
    (repo / "tests").mkdir()
    flat = tmp_path / "flat.toml"
    flat.write_text('base = "dev"\nrun_paths = ["x"]\n')
    nested = tmp_path / "nested.toml"
    nested.write_text('[tool.diffcage]\nbase = "rel"\nrun_paths = ["y"]\n')
    # The checkout's own table is ignored when a file is given.
    write(repo, '[tool.diffcage]\nbase = "ignored"\n')
    assert config.load(str(repo), str(flat)).base == "dev"
    assert config.load(str(repo), str(nested)).run_paths == ["y"]


@pytest.mark.parametrize("table, error", [
    ('surprise = 1', "unknown key"),
    ('run_paths = ["/abs"]', "plain path"),
    ('run_paths = ["../up"]', "plain path"),
    ('run_paths = ["."]', "plain path"),
    ('run_paths = ["src/*"]', "plain path"),
    ('run_paths = ["-x"]', "plain path"),
    ('run_paths = ["pyproject.toml"]', "from your checkout"),
    ('run_paths = ["uv.lock"]', "from your checkout"),
    ('run_paths = []', "no run_paths"),
    ('run_paths = [1]', "list of non-empty strings"),
    ('repo = "nope"', "owner/name"),
    ('base = "-x"', "branch name"),
    ('python = "3.14; rm"', "version"),
    ('allow = 1', "array of tables"),
    ('[[tool.diffcage.allow]]\nexec = ["x"]', "reason"),
    ('[[tool.diffcage.allow]]\nexec = ["x"]\nread = "/x"\nreason = "r"', "exactly one"),
    ('[[tool.diffcage.allow]]\nread = "rel/path"\nreason = "r"', "absolute"),
    ('[[tool.diffcage.allow]]\nwrite = "/"\nreason = "r"', "too broad"),
    ('[[tool.diffcage.allow]]\nread = "~/"\nreason = "r"', "too broad"),
    ('[[tool.diffcage.allow]]\nconnect = "x"\nreason = "r"', "exactly one"),
])
def test_rejected(repo, table, error):
    (repo / "tests").mkdir()
    write(repo, "[tool.diffcage]\n" + table + "\n")
    with pytest.raises(ConfigError, match=error):
        config.load(str(repo))


def test_not_a_checkout(tmp_path):
    with pytest.raises(ConfigError, match="not inside a git checkout"):
        config.load(str(tmp_path))
