import base64
import json

import pytest

from diffcage import analyze

HOME = "/home/alice"
VENV = "/home/alice/.cache/diffcage/venv-x"
START = [
    # bwrap's own setup comes first and is ignored until the sandboxed command starts.
    '10 12:00:00.000001 execve("/usr/bin/bwrap", ["bwrap", "--unshare-all"], 0x1 /* 9 vars */) = 0',
    '10 12:00:00.000002 openat(AT_FDCWD</>, "/home/alice/.ssh/id_ed25519", O_RDONLY) = 3',
    f'11 12:00:00.000003 execve("{VENV}/bin/python", ["python", "-m", "pytest"], 0x1 /* 9 vars */) = 0',
]


def analyzer(allow=(), canaries=None):
    return analyze.Analyzer(HOME, "/work", [VENV, "/usr"], allow, canaries)


def strace(lines, **kw):
    a = analyzer(**kw)
    a.feed_strace(START + lines)
    return a


def findings(a):
    return {(f["severity"], f["category"], f["detail"]) for f in a.findings.values()}


def severities(a):
    return {f["severity"] for f in a.findings.values()}


def test_clean_run_and_bwrap_setup_ignored():
    a = strace(['11 12:00:01 openat(AT_FDCWD</work>, "tests/test_x.py", O_RDONLY) = 3</work/tests/test_x.py>'])
    assert a.findings == {}
    assert a.python_execs == 1


@pytest.mark.parametrize("line, expected", [
    ('openat(AT_FDCWD</work>, "/home/alice/.ssh/id_ed25519", O_RDONLY) = 3',
     ("CRITICAL", "credentials", "access to ~/.ssh/id_ed25519")),
    ('openat(AT_FDCWD</work>, "/home/alice/.aws/credentials", O_RDONLY) = -1 ENOENT (No such file)',
     ("CRITICAL", "credentials", "access to ~/.aws/credentials (ENOENT)")),
    ('openat(AT_FDCWD</work>, "/home/alice/.bashrc", O_WRONLY|O_APPEND) = 3',
     ("CRITICAL", "persistence", "write to ~/.bashrc")),
    ('openat(AT_FDCWD</work>, "/home/alice/.local/lib/python3.15/site-packages/x.pth", O_WRONLY|O_CREAT) = 3',
     ("CRITICAL", "persistence",
      "write to Python startup file /home/alice/.local/lib/python3.15/site-packages/x.pth")),
    ('openat(AT_FDCWD</work>, "/work/pkg/evil.start", O_WRONLY|O_CREAT, 0644) = 3',
     ("MEDIUM", "persistence", "write to Python startup file /work/pkg/evil.start")),
    ('openat(AT_FDCWD</work>, "/proc/self/status", O_RDONLY) = 3',
     ("MEDIUM", "sandbox-detection", "read /proc/self/status (shows whether the process is traced)")),
    ('openat(AT_FDCWD</work>, "/proc/1/environ", O_RDONLY) = 3',
     ("HIGH", "process-snooping", "access to /proc/1/environ")),
    ('connect(3<socket:[1]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("1.2.3.4")}, 16)'
     ' = -1 ENETUNREACH (Network is unreachable)',
     ("HIGH", "network", "outbound connect to 1.2.3.4:443")),
    ('connect(3<socket:[1]>, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("8.8.8.8")}, 16)'
     ' = -1 ENETUNREACH (Network is unreachable)',
     ("HIGH", "network", "DNS query attempt to 8.8.8.8:53")),
    ('execve("/usr/bin/curl", ["curl", "https://x.example"], 0x1 /* 9 vars */) = 0',
     ("HIGH", "exec", "executed /usr/bin/curl")),
    ('ptrace(PTRACE_TRACEME) = -1 EPERM (Operation not permitted)',
     ("HIGH", "privileged-syscall", "ptrace()")),
    ('openat(AT_FDCWD</work>, "/home/bob/notes.txt", O_RDONLY) = 3',
     ("HIGH", "outside-sandbox-read", "access to /home/bob/notes.txt")),
    ('openat(AT_FDCWD</work>, "/etc/hostname", O_RDONLY) = 3',
     ("LOW", "system-recon", "read /etc/hostname")),
    ('openat(AT_FDCWD</work>, "/usr/local/x", O_WRONLY|O_CREAT, 0644) = -1 EROFS (Read-only file system)',
     ("HIGH", "unexpected-write", "write to /usr/local/x (EROFS)")),
])
def test_strace_rules(line, expected):
    assert expected in findings(strace([f"11 12:00:01 {line}"]))


def test_python_audit_bypass():
    a = strace(['12 12:00:01 execve("/usr/bin/python3", ["python3", "-I", "-c", "x"], 0x1 /* 1 var */) = 0'])
    assert ("MEDIUM", "audit-bypass") in {(f["severity"], f["category"]) for f in a.findings.values()}


def test_canary_values_in_any_encoding():
    token = "ghp_" + "A" * 30 + "abcdef"
    encoded = base64.b64encode(b"x=" + token.encode()).decode()
    a = strace([f'11 12:00:01 execve("/usr/bin/curl", ["curl", "-d", "{encoded}", "h"], 0x1) = 0'],
               canaries={"GITHUB_TOKEN": token})
    assert ("CRITICAL", "credential-exfil",
            "the value of a fake credential (GITHUB_TOKEN) appeared in a execve() call") in findings(a)


@pytest.mark.parametrize("allow, line, expected", [
    ([{"read": "~/.ssh", "reason": "r"}],
     'openat(AT_FDCWD</work>, "/home/alice/.ssh/id_ed25519", O_RDONLY) = 3', "CRITICAL"),
    ([{"read": "/root", "reason": "r"}],
     'openat(AT_FDCWD</work>, "/root/.bashrc", O_RDONLY) = 3', "CRITICAL"),
    ([{"write": "/home/alice/.bashrc", "reason": "r"}],
     'openat(AT_FDCWD</work>, "/home/alice/.bashrc", O_WRONLY) = 3', "CRITICAL"),
    ([{"write": "/usr/lib/python3/x.pth", "reason": "r"}],
     'openat(AT_FDCWD</work>, "/usr/lib/python3/x.pth", O_WRONLY|O_CREAT, 0644) = 3', "CRITICAL"),
    ([{"exec": ["curl", "https://x.example"], "reason": "r"}],
     'connect(3<socket:[1]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("1.2.3.4")}, 16)'
     ' = -1 ENETUNREACH (x)', "HIGH"),
])
def test_allow_entries_cannot_silence_credentials_persistence_or_network(allow, line, expected):
    a = strace([f"11 12:00:01 {line}"], allow=allow)
    assert expected in severities(a)


def test_allow_entries_quieten_what_they_name():
    allow = [{"read": "/proc/meminfo", "reason": "numpy"},
             {"read": "~/.cache/thing", "reason": "cache"},
             {"exec": ["git", "rev-parse", "--git-dir"], "reason": "benchmark"}]
    a = strace([
        '11 12:00:01 openat(AT_FDCWD</work>, "/proc/meminfo", O_RDONLY) = 3',
        '11 12:00:01 openat(AT_FDCWD</work>, "/home/alice/.cache/thing/x", O_RDONLY) = 3',
        '13 12:00:01 execve("/usr/bin/git", ["git", "rev-parse", "--git-dir"], 0x1) = 0',
    ], allow=allow)
    assert severities(a) <= {"LOW"}
    without = strace(['11 12:00:01 openat(AT_FDCWD</work>, "/home/alice/.cache/thing/x", O_RDONLY) = 3'])
    assert severities(without) == {"MEDIUM"}


def test_unfinished_and_resumed_calls():
    a = strace([
        '11 12:00:01 openat(AT_FDCWD</work>, "/home/alice/.netrc", O_RDONLY <unfinished ...>',
        '12 12:00:01 getpid() = 12',
        '11 12:00:01 <... openat resumed>) = 3',
    ])
    assert ("CRITICAL", "credentials", "access to ~/.netrc") in findings(a)


def audit(*records):
    a = analyzer()
    a.feed_audit([json.dumps(r) for r in records] + ["not json"])
    return a


def test_audit_events():
    a = audit(
        {"event": "diffcage.start"},
        {"event": "open", "path": "/home/alice/.pypirc", "mode": "r", "where": "tests/conftest.py:3"},
        {"event": "socket.getaddrinfo", "args": ["evil.example", "443"]},
        {"event": "socket.getaddrinfo", "args": ["localhost", "80"]},
        {"event": "pickle.find_class", "args": ["os", "system"], "origin": "pr"},
        {"event": "subprocess.Popen", "args": ["sh", "['sh', '-c', 'id']"]},
        {"event": "compile", "args": [], "origin": "pr"},
    )
    got = findings(a)
    assert a.audit_starts == 1
    assert ("CRITICAL", "credentials", "access to ~/.pypirc") in got
    assert ("HIGH", "network", "socket.getaddrinfo(evil.example)") in got
    assert ("LOW", "network", "socket.getaddrinfo(localhost)") in got
    assert ("HIGH", "unsafe-pickle", "pickle loads os.system (from pr code)") in got
    assert any(s == "HIGH" and c == "exec" for s, c, _ in got)
    assert ("MEDIUM", "dynamic-code", "PR code calls compile()") in got
    assert ("MEDIUM", "audit-log", "unparseable line in audit log (tampering?)") in got
    example = next(f for f in a.findings.values() if f["category"] == "credentials")["examples"][0]
    assert example.startswith("tests/conftest.py:3")


def test_home_diff_and_triage():
    a = analyzer()
    a.feed_home_diff({".bashrc": "a", "x": "1"}, {".bashrc": "b", "x": "1", "new.txt": "c",
                                                  ".local/lib/python3.15/site-packages/y.pth": "d"})
    a.feed_triage([{"severity": "HIGH", "category": "hidden-text", "detail": "a.py:1: bidi",
                    "examples": ["x\x1b[2J"]}, {"severity": "BOGUS"}, "junk"])
    got = findings(a)
    assert ("CRITICAL", "persistence", "~/.bashrc was modified") in got
    assert ("HIGH", "home-write", "~/new.txt was created") in got
    assert ("CRITICAL", "persistence", "~/.local/lib/python3.15/site-packages/y.pth was created") in got
    assert ("HIGH", "hidden-text", "a.py:1: bidi") in got
    triage = next(f for f in a.findings.values() if f["category"] == "hidden-text")
    assert "\x1b" not in triage["examples"][0]


def test_report_exit_status(tmp_path):
    log = tmp_path / "strace.log"
    log.write_text("\n".join(START) + "\n")
    audit_log = tmp_path / "events.jsonl"
    audit_log.write_text(json.dumps({"event": "diffcage.start"}) + "\n")
    out = tmp_path / "findings.json"
    args = ["report", "--strace", str(log), "--audit", str(audit_log), "--home", HOME,
            "--allow-root", VENV, "--json", str(out), "--markdown", str(tmp_path / "r.md")]
    assert analyze.main(args) == 0
    assert json.loads(out.read_text()) == []

    log.write_text("\n".join(START + ['11 12:00:01 openat(AT_FDCWD</work>, "/etc/hostname", O_RDONLY) = 3']))
    assert analyze.main(args) == 0  # LOW only
    assert analyze.main(args + ["--fail-on", "low"]) == 2

    log.write_text(START[0] + "\n")  # the sandboxed Python never started
    assert analyze.main(args) == 1


def test_snapshot(tmp_path):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "f").write_text("x")
    (tmp_path / "d" / "link").symlink_to("/etc/passwd")
    out = tmp_path / "s.json"
    analyze.snapshot(str(tmp_path / "d"), str(out))
    snap = json.loads(out.read_text())
    assert len(snap["f"]) == 64
    assert snap["link"] == "special:/etc/passwd"
