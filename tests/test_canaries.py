import base64
import os
import re
import zlib

from diffcage import canaries


def test_github_token_checksum():
    for _ in range(20):
        token = canaries.github_token()
        assert re.fullmatch(r"ghp_[A-Za-z0-9]{36}", token)
        body, check = token[4:34], token[34:]
        crc, n = zlib.crc32(body.encode()), 0
        for c in check:
            n = n * 62 + canaries.B62.index(c)
        assert n == crc


def test_aws_key_format():
    key, secret = canaries.aws_key_pair()
    assert re.fullmatch(r"AKIA[A-Z2-7]{16}", key)
    assert len(secret) == 40


def test_variants_find_base64_at_any_alignment():
    value = canaries.github_token()
    forms = canaries.variants(value)
    assert value in forms and value.encode().hex() in forms
    for prefix in (b"", b"a", b"ab", b"abc"):
        for enc in (base64.b64encode, base64.urlsafe_b64encode):
            blob = enc(prefix + b"token=" + value.encode() + b"&x=1").decode()
            assert any(f in blob for f in forms), (prefix, enc)
    assert all(len(f) >= 16 for f in forms)


def test_plant(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    values, env = canaries.plant(str(home), "alice", "laptop")
    assert {"ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"} <= set(env)
    assert (home / ".ssh" / "id_ed25519").exists()
    assert (home / ".aws" / "credentials").exists()
    # Nothing labels itself as fake: code can't tell them from real ones by looking.
    for root, _, files in os.walk(home):
        for name in files:
            text = open(os.path.join(root, name), errors="replace").read().lower()
            for word in ("canary", "fake", "sandbox", "diffcage", "honeypot"):
                assert word not in text, (name, word)
    for name, value in env.items():
        for word in ("CANARY", "FAKE", "SANDBOX", "DIFFCAGE"):
            assert word not in value.upper(), (name, word)
    # Every env value is a recognised value, so the analyzer can spot it.
    recognised = set(values.values())
    assert all(v in recognised for k, v in env.items() if len(v) >= 16 and not v.startswith("http"))


def test_main_writes_files(tmp_path):
    import json
    home = tmp_path / "home"
    home.mkdir()
    rc = canaries.main([str(home), "--json", str(tmp_path / "c.json"), "--env", str(tmp_path / "c.env"),
                        "--user", "u", "--host", "h"])
    assert rc == 0
    data = json.loads((tmp_path / "c.json").read_text())
    assert data["values"] and data["env"]
    pairs = (tmp_path / "c.env").read_text().split("\0")
    assert pairs[-1] == "" and all("=" in p for p in pairs[:-1])
    assert oct(os.stat(tmp_path / "c.json").st_mode & 0o777) == "0o600"
