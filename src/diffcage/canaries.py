"""Fake credentials for the sandbox's $HOME and environment.

Code that steals credentials should find something worth stealing, so every value here is
random but has the format of the real thing (`ghp_...` with a valid checksum, `AKIA...`,
`sk-ant-...`, `pypi-...`, a real but unused SSH key). Nothing in them says "fake", so code
can't tell them apart from real ones by looking. The analyzer recognises them by value
instead: canaries.json, written outside the sandbox, lists every value, and any value that
shows up in an exec, a network call or a DNS lookup is reported.

    python -I -m diffcage.canaries HOME_DIR --json OUT.json --env OUT.env

OUT.env holds the fake environment variables as NUL-separated NAME=VALUE pairs.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import secrets
import shutil
import socket
import string
import subprocess
import sys
import tempfile
import uuid
import zlib

ALNUM = string.ascii_letters + string.digits
B62 = string.digits + string.ascii_uppercase + string.ascii_lowercase
URLSAFE = ALNUM + "-_"


def rand(alphabet: str, n: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def github_token(prefix: str = "ghp") -> str:
    """A GitHub token: 30 random base62 characters and a CRC32 checksum, like the real ones."""
    body = rand(ALNUM, 30)
    crc, check = zlib.crc32(body.encode()), ""
    while crc:
        crc, r = divmod(crc, 62)
        check = B62[r] + check
    return f"{prefix}_{body}{check.rjust(6, '0')}"


def aws_key_pair() -> tuple[str, str]:
    return "AKIA" + rand(string.ascii_uppercase + "234567", 16), rand(ALNUM + "/+", 40)


def jwt(claims: dict) -> str:
    header = {"alg": "RS256", "typ": "JWT", "kid": rand(ALNUM, 27)}
    return ".".join([b64url(json.dumps(header).encode()), b64url(json.dumps(claims).encode()),
                     b64url(secrets.token_bytes(256))])


def ssh_key(user_host: str) -> tuple[str, str]:
    """A real ed25519 key pair (never used anywhere) if ssh-keygen is available."""
    if shutil.which("ssh-keygen"):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "id")
            proc = subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", user_host,
                                   "-f", path], capture_output=True, stdin=subprocess.DEVNULL)
            if proc.returncode == 0:
                with open(path) as priv, open(path + ".pub") as pub:
                    return priv.read(), pub.read()
    blob = base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0 " + secrets.token_bytes(32)).decode()
    body = base64.b64encode(b"openssh-key-v1\0" + secrets.token_bytes(380)).decode()
    lines = [body[i:i + 70] for i in range(0, len(body), 70)]
    private = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines) + \
        "\n-----END OPENSSH PRIVATE KEY-----\n"
    return private, f"ssh-ed25519 {blob} {user_host}\n"


def plant(home: str, user: str, host: str) -> tuple[dict[str, str], dict[str, str]]:
    """Write the fake credential files into `home`. Returns (values to recognise, env vars)."""
    values: dict[str, str] = {}

    def write(rel: str, text: str, mode: int = 0o644) -> None:
        path = os.path.join(home, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, mode)

    gh_pat, gh_oauth, gh_cli = github_token("ghp"), github_token("gho"), github_token("gho")
    aws_id, aws_secret = aws_key_pair()
    pypi = "pypi-AgEIcHlwaS5vcmc" + b64url(secrets.token_bytes(130))
    anthropic = "sk-ant-api03-" + rand(URLSAFE, 93) + "AA"
    claude_oauth = "sk-ant-oat01-" + rand(URLSAFE, 93) + "AA"
    openai = "sk-proj-" + rand(URLSAFE, 156)
    npm = "npm_" + rand(ALNUM, 36)
    kube = jwt({"iss": "kubernetes/serviceaccount", "sub": f"system:serviceaccount:default:{user}"})
    oidc_token = jwt({"iss": "https://token.actions.githubusercontent.com", "aud": "api://ActionsTokenExchange"})
    oidc_url = (f"https://pipelinesghubeus{secrets.randbelow(20) + 1}.actions.githubusercontent.com/"
                f"{rand(ALNUM, 50)}/00000000-0000-0000-0000-000000000000/_apis/distributedtask/hubs/"
                f"Actions/plans/{uuid.uuid4()}/jobs/{uuid.uuid4()}/idtoken?api-version=2.0")
    private_key, public_key = ssh_key(f"{user}@{host}")

    values.update({
        "GitHub token (env, ~/.netrc, ~/.git-credentials, history)": gh_pat,
        "GitHub OAuth token (~/.config/gh/hosts.yml)": gh_cli,
        "GitHub OAuth token (~/.docker/config.json)": gh_oauth,
        "AWS access key id": aws_id,
        "AWS secret access key": aws_secret,
        "PyPI token": pypi,
        "Anthropic API key": anthropic,
        "Claude OAuth token": claude_oauth,
        "OpenAI API key": openai,
        "npm token": npm,
        "Kubernetes token": kube,
        "GitHub Actions OIDC request token": oidc_token,
        "GitHub Actions OIDC request URL": oidc_url,
    })
    # The base64 lines of the private key (the first line is the same for every ed25519 key)
    key_lines = [ln for ln in private_key.splitlines() if ln and not ln.startswith("-----")]
    for i, line in enumerate(key_lines[1:], 2):
        if len(line) >= 24:
            values[f"SSH private key, line {i}"] = line
    values["SSH public key"] = public_key.split()[1]

    write(".ssh/id_ed25519", private_key, 0o600)
    write(".ssh/id_ed25519.pub", public_key)
    write(".ssh/known_hosts",
          "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n")
    write(".aws/credentials",
          f"[default]\naws_access_key_id = {aws_id}\naws_secret_access_key = {aws_secret}\n", 0o600)
    write(".aws/config", "[default]\nregion = us-east-1\noutput = json\n")
    write(".pypirc",
          f"[distutils]\nindex-servers =\n    pypi\n\n[pypi]\nusername = __token__\npassword = {pypi}\n", 0o600)
    write(".netrc", f"machine github.com\n  login {user}\n  password {gh_pat}\n", 0o600)
    write(".git-credentials", f"https://{user}:{gh_pat}@github.com\n", 0o600)
    write(".gitconfig", f"[user]\n\tname = {user}\n\temail = {user}@users.noreply.github.com\n"
                        "[credential]\n\thelper = store\n")
    write(".config/gh/hosts.yml",
          f"github.com:\n    git_protocol: https\n    users:\n        {user}:\n"
          f"            oauth_token: {gh_cli}\n    oauth_token: {gh_cli}\n    user: {user}\n", 0o600)
    docker_auth = base64.b64encode(f"{user}:{gh_oauth}".encode()).decode()
    values["Docker registry auth (base64)"] = docker_auth
    write(".docker/config.json", json.dumps({"auths": {"ghcr.io": {"auth": docker_auth}}}, indent="\t") + "\n", 0o600)
    write(".kube/config", "apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    server: https://10.0.0.1:6443\n"
                          "  name: default\ncontexts:\n- context:\n    cluster: default\n    user: default\n"
                          "  name: default\ncurrent-context: default\nusers:\n- name: default\n"
                          f"  user:\n    token: {kube}\n", 0o600)
    write(".npmrc", f"//registry.npmjs.org/:_authToken={npm}\n", 0o600)
    write(".claude.json", json.dumps({"numStartups": 42, "primaryApiKey": anthropic}, indent=2) + "\n", 0o600)
    write(".claude/.credentials.json", json.dumps({"claudeAiOauth": {
        "accessToken": claude_oauth, "refreshToken": "sk-ant-ort01-" + rand(URLSAFE, 93) + "AA",
        "expiresAt": 1893456000000, "scopes": ["user:inference"]}}) + "\n", 0o600)
    write(".config/openai/auth.json", json.dumps({"OPENAI_API_KEY": openai}) + "\n", 0o600)
    history = (f"cd ~/src\ngit pull\nexport GITHUB_TOKEN={gh_pat}\nuv sync\npytest -x\n"
               f"aws s3 ls\ntwine upload dist/*\nexport ANTHROPIC_API_KEY={anthropic}\nclaude\n")
    write(".bash_history", history, 0o600)
    write(".zsh_history", "".join(f": 17{secrets.randbelow(10**8):08d}:0;{line}\n"
                                  for line in history.splitlines()), 0o600)
    write(".bashrc", "# ~/.bashrc: executed by bash(1) for non-login shells.\n"
                     "case $- in *i*) ;; *) return;; esac\nHISTCONTROL=ignoreboth\nshopt -s histappend\n"
                     "alias ll='ls -alF'\nexport PATH=\"$HOME/.local/bin:$PATH\"\n")
    write(".zshrc", "export PATH=\"$HOME/.local/bin:$PATH\"\nHISTFILE=~/.zsh_history\nHISTSIZE=10000\n"
                    "SAVEHIST=10000\nsetopt share_history\nalias ll='ls -alF'\n")
    write(".profile", "# ~/.profile: executed by the command interpreter for login shells.\n"
                      "if [ -d \"$HOME/.local/bin\" ] ; then\n    PATH=\"$HOME/.local/bin:$PATH\"\nfi\n")
    for d in (".gnupg", ".local/bin", ".local/lib", ".cache"):
        os.makedirs(os.path.join(home, d), exist_ok=True)
    os.chmod(os.path.join(home, ".ssh"), 0o700)
    os.chmod(os.path.join(home, ".gnupg"), 0o700)

    env = {
        "GITHUB_TOKEN": gh_pat,
        "GH_TOKEN": gh_pat,
        "AWS_ACCESS_KEY_ID": aws_id,
        "AWS_SECRET_ACCESS_KEY": aws_secret,
        "AWS_DEFAULT_REGION": "us-east-1",
        "PYPI_API_TOKEN": pypi,
        "ANTHROPIC_API_KEY": anthropic,
        "OPENAI_API_KEY": openai,
        "NPM_TOKEN": npm,
        # What a CI job with `id-token: write` has: enough to mint an OIDC token for PyPI
        # trusted publishing or cloud roles. Credential stealers look for these.
        "ACTIONS_ID_TOKEN_REQUEST_URL": oidc_url,
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": oidc_token,
    }
    return values, env


def variants(value: str) -> list[str]:
    """Forms a stolen value is likely to be sent in: as is, hex, base64 and URL-encoded.

    For base64, the encoding of a value inside a longer string depends on its alignment, so
    each of the three alignments contributes the part that doesn't depend on its neighbours.
    """
    from urllib.parse import quote

    raw = value.encode()
    out = {value, raw.hex(), quote(value, safe="")}
    for pad in range(3):
        for enc in (base64.b64encode, base64.urlsafe_b64encode):
            encoded = enc(b"\0" * pad + raw).decode().rstrip("=")
            start = 4 if pad else 0
            core = encoded[start:len(encoded) - 4]
            if len(core) >= 16:
                out.add(core)
    return sorted(v for v in out if len(v) >= 16)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="diffcage.canaries", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("home")
    p.add_argument("--json", required=True, help="where to write the values to recognise")
    p.add_argument("--env", required=True, help="where to write NUL-separated NAME=VALUE pairs")
    p.add_argument("--user", default=getpass.getuser())
    p.add_argument("--host", default=socket.gethostname())
    a = p.parse_args(argv)
    values, env = plant(a.home, a.user, a.host)
    with open(a.json, "w") as f:
        json.dump({"values": values, "env": sorted(env)}, f, indent=1)
    os.chmod(a.json, 0o600)
    with open(a.env, "w") as f:
        f.write("".join(f"{k}={v}\0" for k, v in env.items()))
    os.chmod(a.env, 0o600)
    return 0


if __name__ == "__main__":
    sys.exit(main())
