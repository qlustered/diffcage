#!/usr/bin/env bash
# Run untrusted Python code (a PR's sources and tests) inside a bubblewrap sandbox, under
# strace, with fake credentials planted in a fake $HOME, then report anything suspicious
# the code did or tried to do, and what was and wasn't watched.
#
# Internal: `diffcage check` and `diffcage run` start this with the settings from
# [tool.diffcage]. Run those instead.
#
# Usage: run-sandboxed.sh --trusted-root DIR --run-path PATH... [options] SRC_DIR [-- PYTEST_ARGS...]
#
#   SRC_DIR              directory holding the untrusted sources. Only the --run-path entries
#                        are taken from it.
#   --trusted-root DIR   where uv.lock, pyproject.toml and the pytest config come from: your
#                        checkout, or files extracted from your own branch's history
#                        (diffcage check --deps-from merge-base). Never anything from the PR.
#   --run-path PATH      file or dir (relative to SRC_DIR) to copy into the sandbox. Repeatable.
#   --uv-export-arg ARG  passed to `uv export`, e.g. --all-extras or --extra=cli. Repeatable.
#   --pytest-opt ARG     always passed to pytest, e.g. --benchmark-disable. Repeatable.
#   --name NAME          project name, for the cache and temp dir names
#   --python VER         Python version for the sandbox venv (default: uv's choice)
#   --out DIR            where to put the work dir and reports (default: a new temp dir)
#   --fail-on LEVEL      critical|high|medium|low: findings at or above this fail the run (default: high)
#   --monitor-only       exit status reflects only the findings, not test failures (for CI)
#   --no-strace          skip syscall tracing (faster; detection then relies on the in-process audit hook)
#   --triage FILE        the diff triage (JSON from diffcage.triage scan): its hidden-text findings and
#                        the changed files go into the report. Without it the report says there is
#                        no diff, so a FILE that is missing or incomplete is an error (exit 1).
#
# Environment:
#   DIFFCAGE_TOOL_PYTHON   the Python that diffcage is installed in (default: python3)
#   DIFFCAGE_ALLOW         JSON list of the [tool.diffcage] allow entries
#   DIFFCAGE_SHARE_GROUP   group to make the reports readable by, e.g. so an agent running as
#                          another user can read them (default: none)
#   DIFFCAGE_SOURCE        what SRC_DIR was taken from, recorded in report/source.txt
#                          (diffcage check sets it, e.g. "pr 618 <sha>" or "merge <sha> ...")
#
# Exit status: 2 if findings reached --fail-on; otherwise 1 if pytest failed (any non-zero
# status: pytest's own 2, for collection errors, would read as "suspicious") or 0 if it passed.
# With --monitor-only, 0 unless there are findings.
#
# The sandbox: no network (own empty network namespace), own PID/IPC/UTS namespaces, read-only
# /usr and venv, a throwaway $HOME full of fake credentials, and only the copied sources writable.
# See docs/how-it-works.md for the threat model and limits.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PKG_DIR=$(dirname "$SCRIPT_DIR")
PY=${DIFFCAGE_TOOL_PYTHON:-python3}
DEPS_ROOT=""
RUN_PATHS=()
UV_EXPORT_ARGS=()
PYTEST_OPTS=()
NAME=project
PYVER=""
OUT=""
FAIL_ON=high
MONITOR_ONLY=0
USE_STRACE=1
TRIAGE=""

die() { echo "run-sandboxed: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --trusted-root) DEPS_ROOT=$(cd "$2" && pwd); shift 2 ;;
        --run-path) RUN_PATHS+=("$2"); shift 2 ;;
        --uv-export-arg) UV_EXPORT_ARGS+=("$2"); shift 2 ;;
        --pytest-opt) PYTEST_OPTS+=("$2"); shift 2 ;;
        --name) NAME=$2; shift 2 ;;
        --python) PYVER=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        --fail-on) FAIL_ON=$2; shift 2 ;;
        --monitor-only) MONITOR_ONLY=1; shift ;;
        --no-strace) USE_STRACE=0; shift ;;
        --triage) TRIAGE=$2; shift 2 ;;
        -h|--help) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit 0 ;;
        --) die "SRC_DIR must come before --" ;;
        -*) die "unknown option $1" ;;
        *) break ;;
    esac
done
[[ $# -ge 1 ]] || die "missing SRC_DIR (see --help)"
SRC=$(cd "$1" && pwd); shift
if [[ $# -gt 0 ]]; then
    [[ $1 == "--" ]] || die "expected -- before pytest arguments"
    shift
fi
PYTEST_ARGS=("$@")

[[ -n $DEPS_ROOT ]] || die "--trusted-root is required"
[[ ${#RUN_PATHS[@]} -gt 0 ]] || die "at least one --run-path is required"
[[ $NAME =~ ^[A-Za-z0-9_.-]+$ ]] || die "--name must be a plain name"
[[ -f $DEPS_ROOT/uv.lock && -f $DEPS_ROOT/pyproject.toml ]] || die "$DEPS_ROOT must contain uv.lock and pyproject.toml"
for tool in bwrap uv "$PY"; do command -v "$tool" >/dev/null || die "$tool is required"; done
if [[ $USE_STRACE == 1 ]]; then command -v strace >/dev/null || die "strace is required (or pass --no-strace)"; fi

# Which run paths the sources have. A run path must not reach outside SRC through a symlinked
# parent directory (the path itself may be a symlink: it's copied as a link, not followed).
PRESENT=()
for p in "${RUN_PATHS[@]}"; do
    [[ $p != /* && $p != ..* && $p != *"/../"* ]] || die "run path $p must be inside the sources"
    parent=$(realpath -m "$SRC/$(dirname "$p")")
    [[ $parent == "$SRC" || $parent == "$SRC"/* ]] || die "run path $p reaches outside the sources through a symlink"
    if [[ -e $SRC/$p || -L $SRC/$p ]]; then PRESENT+=("$p"); fi
done
[[ ${#PRESENT[@]} -gt 0 ]] || die "$SRC has none of the run paths: ${RUN_PATHS[*]}"

if [[ -z $OUT ]]; then OUT=$(mktemp -d "${TMPDIR:-/tmp}/diffcage-$NAME-run.XXXXXX"); fi
mkdir -p "$OUT"
WORK=$(cd "$OUT" && pwd)
[[ -z $(ls -A "$WORK") ]] || die "--out directory $WORK must be empty"
mkdir -p "$WORK"/{src,home,audit,etc,report}
chmod 700 "$WORK/home"
REPORT=$WORK/report
echo "==> work dir: $WORK"
[[ -z ${DIFFCAGE_SOURCE:-} ]] || printf '%s\n' "$DIFFCAGE_SOURCE" >"$REPORT/source.txt"

# Make the reports readable by a shared group, e.g. so an agent running as another user can
# read them. Off unless DIFFCAGE_SHARE_GROUP names a group you're in.
SHARE_GROUP=${DIFFCAGE_SHARE_GROUP:-}
share_reports() {
    [[ -n $SHARE_GROUP ]] || return 0
    getent group "$SHARE_GROUP" >/dev/null || return 0
    id -nG | tr ' ' '\n' | grep -qx -- "$SHARE_GROUP" || return 0
    # The work dir itself only needs traverse+list; src/ and home/ stay private.
    chgrp "$SHARE_GROUP" "$WORK" && chmod g+rx "$WORK" || return 0
    local d
    for d in "$REPORT" "$WORK/audit"; do
        chgrp -R "$SHARE_GROUP" "$d" && chmod -R g+rX "$d" || true
    done
    echo "==> reports shared with group $SHARE_GROUP"
}
trap share_reports EXIT

# ---------------------------------------------------------------------------
# 1. Dependencies: from the TRUSTED lockfile only (the PR's pyproject.toml/uv.lock are never
#    read), hash-checked, cached per lockfile+Python version. This is exactly what your normal
#    `uv sync` installs, so building an sdist here is no new risk.
# ---------------------------------------------------------------------------
REQ=$WORK/requirements.txt
(cd "$DEPS_ROOT" && uv export --quiet --frozen --no-emit-project --no-header "${UV_EXPORT_ARGS[@]}" -o "$REQ")
KEY=$( (cat "$REQ"; echo "${PYVER:-default}") | sha256sum | cut -c1-16)
CACHE=${XDG_CACHE_HOME:-$HOME/.cache}/diffcage
VENV=$CACHE/venv-$NAME-${PYVER:-default}-$KEY
if [[ ! -f $VENV/.complete ]]; then
    echo "==> building sandbox venv (python ${PYVER:-uv default}) in $VENV"
    rm -rf "$VENV"
    mkdir -p "$CACHE"
    (cd "$DEPS_ROOT" && uv venv --quiet ${PYVER:+--python "$PYVER"} "$VENV")
    uv pip install --quiet --python "$VENV/bin/python" --require-hashes -r "$REQ" ||
        die "installing dependencies failed. An older lockfile may have no wheels for this python: try --python with an older version"
    "$VENV/bin/python" -I -c 'import pytest' 2>/dev/null ||
        die "pytest isn't in the locked dependencies installed (uv export ${UV_EXPORT_ARGS[*]}). Set extras/groups in [tool.diffcage]."
    # Pre-compile so nothing tries to write bytecode into the read-only venv mount.
    "$VENV/bin/python" -I -m compileall -q -j 0 "$VENV/lib" >/dev/null || true
    touch "$VENV/.complete"
fi
# Trusted interpreter, no untrusted code on its path: safe to ask it where it lives.
BASE_PREFIX=$("$VENV/bin/python" -I -c 'import sys; print(sys.base_prefix)')
BASE_PREFIX_REAL=$(realpath "$BASE_PREFIX")
# The venv's python symlink may point through a symlinked prefix (uv makes e.g.
# cpython-3.15-... -> cpython-3.15.2-...); that path has to exist inside the sandbox too.
PY_LINK_PREFIX=$(dirname "$(dirname "$(readlink "$VENV/bin/python")")")

# ---------------------------------------------------------------------------
# 2. Untrusted sources: only the run paths. The pytest config comes from the trusted root
#    and is copied last, so a same-named file from the PR can't replace it.
# ---------------------------------------------------------------------------
for p in "${PRESENT[@]}"; do
    mkdir -p "$WORK/src/$(dirname "$p")"
    cp -a "$SRC/$p" "$WORK/src/$p"
done
for f in pyproject.toml pytest.toml .pytest.toml pytest.ini .pytest.ini tox.ini setup.cfg; do
    if [[ -f $DEPS_ROOT/$f ]]; then cp "$DEPS_ROOT/$f" "$WORK/src/$f"; fi
done
PYPATH=/opt/diffcage:/work
[[ -d $WORK/src/src ]] && PYPATH+=:/work/src

# ---------------------------------------------------------------------------
# 3. Fake home with fake credentials in real formats. It's mounted at the real $HOME path so
#    the sandbox looks like a developer machine. Any access to these files is reported, and
#    the analyzer recognises their values (canaries.json, outside the sandbox) wherever they
#    turn up.
# ---------------------------------------------------------------------------
H=$WORK/home
"$PY" -I -m diffcage.canaries "$H" --json "$WORK/canaries.json" --env "$WORK/canary.env" \
    --user "$(id -un)" --host "$(hostname)"
mapfile -d '' CANARY_ENV <"$WORK/canary.env"

# Minimal /etc/passwd and /etc/group so the sandbox user has a name and the expected home.
printf '%s:x:%s:%s::%s:/bin/bash\n' "$(id -un)" "$(id -u)" "$(id -g)" "$HOME" > "$WORK/etc/passwd"
printf '%s:x:%s:\n' "$(id -gn)" "$(id -g)" > "$WORK/etc/group"

"$PY" -I -m diffcage.analyze snapshot "$H" "$REPORT/home-before.json"

# ---------------------------------------------------------------------------
# 4. The sandbox.
# ---------------------------------------------------------------------------
BWRAP=(bwrap
    --unshare-all              # user, pid, net, ipc, uts, cgroup namespaces: no network at all
    --die-with-parent
    --new-session              # no controlling terminal: blocks TIOCSTI keystroke injection
    --hostname "$(hostname)"
    --ro-bind /usr /usr
    --proc /proc
    --dev /dev
    --tmpfs /tmp
    --tmpfs /var/tmp
    --ro-bind-try /etc/ld.so.cache /etc/ld.so.cache
    --ro-bind-try /etc/localtime /etc/localtime
    --ro-bind-try /sys/devices/system/cpu /sys/devices/system/cpu
    --ro-bind "$WORK/etc/passwd" /etc/passwd
    --ro-bind "$WORK/etc/group" /etc/group
    --bind "$H" "$HOME"        # before the venv/interpreter binds, which may live under $HOME
    --ro-bind "$VENV" "$VENV"
    --ro-bind "$PKG_DIR/audit" /opt/diffcage
    --bind "$WORK/src" /work
    --bind "$WORK/audit" /audit
    --chdir /work
)
for d in /bin /sbin /lib /lib32 /lib64 /libx32; do
    if [[ -L $d ]]; then BWRAP+=(--symlink "$(readlink "$d")" "$d")
    elif [[ -d $d ]]; then BWRAP+=(--ro-bind "$d" "$d"); fi
done
for p in $(printf '%s\n' "$BASE_PREFIX" "$BASE_PREFIX_REAL" "$PY_LINK_PREFIX" | sort -u); do
    case "$p" in /usr|/usr/*|.) ;; *) BWRAP+=(--ro-bind "$(realpath "$p")" "$p") ;; esac
done

# env -i comes first, so neither strace, bwrap nor the sandbox ever sees your real environment.
# The fake credentials go into the environment too: code that harvests os.environ finds them,
# and its attempt to send them anywhere shows up as a network or exec finding.
ENV=(env -i
    PATH="$VENV/bin:/usr/bin:/bin"
    HOME="$HOME" USER="$(id -un)" LOGNAME="$(id -un)" LANG=C.UTF-8 TERM=dumb
    PYTHONPATH="$PYPATH"
    PYTHONDONTWRITEBYTECODE=1
    DIFFCAGE_AUDIT_LOG=/audit/events.jsonl
    DIFFCAGE_SRC_ROOT=/work
    "${CANARY_ENV[@]}"
)

TRACE=()
if [[ $USE_STRACE == 1 ]]; then
    TRACE=(strace -f -qq -tt -y -s 256 --seccomp-bpf -e signal=none
        -e trace=%file,%network,%process,ptrace,process_vm_readv,process_vm_writev,mount,umount2,pivot_root,chroot,unshare,setns,bpf,init_module,finit_module,kexec_load,perf_event_open,keyctl,add_key,request_key,open_by_handle_at,userfaultfd
        -o "$REPORT/strace.log")
fi

echo "==> running: pytest ${PYTEST_OPTS[*]} ${PYTEST_ARGS[*]}  (sandboxed${TRACE:+, traced})"
# The test output is attacker-controlled: strip control characters (ANSI escapes, \r)
# before it reaches the terminal. The raw output is kept in the report dir.
set +e
"${ENV[@]}" "${TRACE[@]}" "${BWRAP[@]}" \
    "$VENV/bin/python" -m pytest -p no:cacheprovider --color=no "${PYTEST_OPTS[@]}" "${PYTEST_ARGS[@]}" \
    </dev/null 2>&1 | tee "$REPORT/pytest-output.raw" | LC_ALL=C tr -d '\000-\010\013-\037\177'
PYTEST_RC=${PIPESTATUS[0]}
set -e

# ---------------------------------------------------------------------------
# 5. Analysis (trusted code reading untrusted logs).
# ---------------------------------------------------------------------------
"$PY" -I -m diffcage.analyze snapshot "$H" "$REPORT/home-after.json"
printf '%s\n' "${DIFFCAGE_ALLOW:-[]}" >"$REPORT/allow.json"
if [[ -n $TRIAGE ]]; then cp "$TRIAGE" "$REPORT/triage.json"; fi
echo
echo "==> pytest exit status: $PYTEST_RC"
set +e
"$PY" -I -m diffcage.analyze report \
    ${TRACE:+--strace "$REPORT/strace.log"} \
    --audit "$WORK/audit/events.jsonl" \
    --home "$HOME" --src-root /work "${PRESENT[@]/#/--run-path=}" \
    --allow-root "$VENV" --allow-root "$BASE_PREFIX" --allow-root "$BASE_PREFIX_REAL" --allow-root "$PY_LINK_PREFIX" \
    --allow-file "$REPORT/allow.json" --canaries "$WORK/canaries.json" \
    ${TRIAGE:+--triage "$REPORT/triage.json"} \
    --home-before "$REPORT/home-before.json" --home-after "$REPORT/home-after.json" \
    --markdown "$REPORT/report.md" --json "$REPORT/findings.json" --fail-on "$FAIL_ON"
ANALYZE_RC=$?
set -e
echo "==> reports: $REPORT"

if [[ $ANALYZE_RC == 2 ]]; then
    echo "==> SUSPICIOUS BEHAVIOUR DETECTED (findings at or above '$FAIL_ON'). Read the report before you do anything else with this PR." >&2
    exit 2
elif [[ $ANALYZE_RC != 0 ]]; then
    die "analyzer failed (exit $ANALYZE_RC)"
fi
[[ $MONITOR_ONLY == 1 ]] && exit 0
[[ $PYTEST_RC == 0 ]] || exit 1
