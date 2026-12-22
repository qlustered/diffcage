#!/usr/bin/env bash
# Review and test a GitHub PR without running its code on your machine.
#
# Internal: `diffcage check` starts this with the settings from [tool.diffcage]. Run that instead.
#
# Usage: sandbox-pr.sh --repo-root DIR --run-path PATH... --risky GLOB... [--github OWNER/NAME]
#                      [--remote NAME] [--base BRANCH] [--deps-from WHERE] [--ref REF] [--yes]
#                      [RUN_OPTIONS...] PR_NUMBER [-- PYTEST_ARGS...]
#
#   --repo-root DIR   your trusted checkout: where the PR is fetched into, and where the
#                     lockfile and pytest config come from
#   --run-path PATH   file or dir taken from the PR and run in the sandbox. Repeatable.
#   --risky GLOB      git pathspec glob of files whose diff you should read yourself. Repeatable.
#   --github O/N      the GitHub repo, for reading the PR's title and description with gh
#   --remote NAME     git remote of the upstream repo (default: origin)
#   --base BRANCH     branch the PR targets (default: main)
#   --deps-from WHERE
#                     checkout (default): dependencies (uv.lock) and pytest config (pyproject.toml)
#                     come from the checkout.
#                     merge-base: they come from the merge-base of the PR with BRANCH, i.e. the
#                     commit of your own branch the PR was built on. Use it for stale PRs whose
#                     code still needs dependencies the current branch has dropped. It's as
#                     trusted as the checkout: that commit is in BRANCH's history, not the PR's.
#   --ref REF         test this local merge commit instead of the PR head: the PR merged with
#                     BASE, as made by `diffcage merge`. Its first parent must be the PR's
#                     current head and its second parent a commit on BASE. The triage still
#                     shows the PR's own changes, plus the files changed on both sides.
#   --yes             don't stop for confirmation after showing the risky-file diff
#   RUN_OPTIONS       passed through to run-sandboxed.sh (--python, --out, --fail-on, --no-strace,
#                     --monitor-only, --name, --uv-export-arg, --pytest-opt)
#
# What it does:
#   1. Fetches the PR's commits into refs/diffcage/<N> (just objects: no checkout, no hooks).
#   2. Shows which files changed, which of them will NOT be run (git archive leaves them out, see
#      step 3), hidden text (invisible or bidi Unicode, off-screen code) in the PR, and the full
#      diff of "risky" files (build config, test harness, CI, agent config, pickles), with control
#      characters stripped and invisible characters shown, so the diff can't hide lines or inject
#      terminal escapes.
#   3. After you confirm, extracts only the PR's run paths (with git archive) and runs them with
#      run-sandboxed.sh (bubblewrap + strace + fake credentials + audit hook).
#
# Run this from your own trusted checkout, never from inside a PR checkout.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PY=${DIFFCAGE_TOOL_PYTHON:-python3}
REPO=""
GITHUB=""
REMOTE=origin
BASE=main
DEPS_FROM=checkout
TEST_REF=""
YES=0
NAME=project
RUN_PATHS=()
RISKY=()
RUN_OPTS=()

die() { echo "sandbox-pr: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --repo-root) REPO=$(cd "$2" && git rev-parse --show-toplevel); shift 2 ;;
        --github) GITHUB=$2; shift 2 ;;
        --remote) REMOTE=$2; shift 2 ;;
        --base) BASE=$2; shift 2 ;;
        --deps-from) DEPS_FROM=$2; shift 2 ;;
        --yes) YES=1; shift ;;
        --ref) TEST_REF=$2; shift 2 ;;
        --run-path) RUN_PATHS+=("$2"); RUN_OPTS+=("$1" "$2"); shift 2 ;;
        --risky) RISKY+=(":(glob)$2"); shift 2 ;;
        --name) NAME=$2; RUN_OPTS+=("$1" "$2"); shift 2 ;;
        --python|--out|--fail-on|--uv-export-arg|--pytest-opt) RUN_OPTS+=("$1" "$2"); shift 2 ;;
        --no-strace|--monitor-only) RUN_OPTS+=("$1"); shift ;;
        -h|--help) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit 0 ;;
        -*) die "unknown option $1" ;;
        *) break ;;
    esac
done
[[ -n $REPO ]] || die "--repo-root is required"
[[ ${#RUN_PATHS[@]} -gt 0 ]] || die "at least one --run-path is required"
[[ ${#RISKY[@]} -gt 0 ]] || die "at least one --risky glob is required"
[[ $DEPS_FROM == checkout || $DEPS_FROM == merge-base ]] || die "--deps-from must be checkout or merge-base"
[[ -z $TEST_REF || $DEPS_FROM == checkout ]] || die "--deps-from merge-base doesn't apply to a merge (--ref): it has the current dependencies"
[[ $# -ge 1 && $1 =~ ^[0-9]+$ ]] || die "usage: sandbox-pr.sh [options] PR_NUMBER [-- PYTEST_ARGS...]"
PR=$1; shift
PYTEST_PASSTHRU=("$@")   # empty, or "--" followed by pytest args

# Make attacker-controlled text safe to show: control characters (ANSI escapes, \r,
# backspaces...) are replaced, and invisible or bidi Unicode is shown as <U+XXXX>.
sanitize() { "$PY" -I -m diffcage.triage sanitize; }
G=(git -C "$REPO" -c core.quotePath=true)

PR_REF=refs/diffcage/$PR
BASE_REF=refs/diffcage/$PR-base
echo "==> fetching PR #$PR and $REMOTE/$BASE"
"${G[@]}" fetch --quiet --no-tags "$REMOTE" "+refs/pull/$PR/head:$PR_REF" "+refs/heads/$BASE:$BASE_REF"
MB=$("${G[@]}" merge-base "$BASE_REF" "$PR_REF")
HEAD_SHA=$("${G[@]}" rev-parse "$PR_REF")
TEST_SHA=$HEAD_SHA
if [[ -n $TEST_REF ]]; then
    TEST_SHA=$("${G[@]}" rev-parse --verify -q "$TEST_REF^{commit}") || die "--ref $TEST_REF is not a commit"
    read -r -a PARENTS <<<"$("${G[@]}" rev-list --parents -n1 "$TEST_SHA")"
    [[ ${#PARENTS[@]} == 3 && ${PARENTS[1]} == "$HEAD_SHA" ]] ||
        die "--ref $TEST_REF isn't a merge on top of PR #$PR's current head $HEAD_SHA (did the PR get new commits? run diffcage merge $PR again)"
    "${G[@]}" merge-base --is-ancestor "${PARENTS[2]}" "$BASE_REF" ||
        die "--ref $TEST_REF: its second parent ${PARENTS[2]} is not on $BASE"
fi

echo
echo "==> PR #$PR head $HEAD_SHA, compared against merge-base $MB with $BASE"
echo "==> commits:"
"${G[@]}" log --no-color --format='  %h %an: %s' "$MB..$PR_REF" | sanitize
if [[ $TEST_SHA != "$HEAD_SHA" ]]; then
    echo
    echo "==> testing merge commit $TEST_SHA: the PR merged with $BASE ${PARENTS[2]}"
    echo "==> files changed on both sides (merged automatically or by conflict resolution):"
    "${G[@]}" diff-tree --no-commit-id --cc --name-only "$TEST_SHA" | sanitize | sed 's/^/  /'
fi
echo
echo "==> changed files:"
"${G[@]}" diff --no-color --no-ext-diff --no-renames --name-status "$MB" "$PR_REF" | sanitize | sed 's/^/  /'

TMP_FILES=()
cleanup() { rm -rf "${TMP_FILES[@]}"; }
trap cleanup EXIT
TRIAGE=$(mktemp "${TMPDIR:-/tmp}/diffcage-$NAME-pr-$PR-triage.XXXXXX")
TMP_FILES+=("$TRIAGE")
NAMES_TAR=$(mktemp "${TMPDIR:-/tmp}/diffcage-$NAME-pr-$PR-tar.XXXXXX")
TMP_FILES+=("$NAMES_TAR")
PATHS=()
for p in "${RUN_PATHS[@]}"; do
    "${G[@]}" cat-file -e "$TEST_SHA:$p" 2>/dev/null && PATHS+=("$p")
done
# The PR's .gitattributes can have git archive start programs from your git config: a filter (e.g.
# git-lfs), or gpg for the signature placeholders of export-subst. The triage needs only the names,
# which don't depend on them, so switch them off: nothing like that runs before you confirm.
NO_PROGRAMS=(-c gpg.program=false -c gpg.openpgp.program=false -c gpg.x509.program=false -c gpg.ssh.program=false)
while IFS= read -r -d '' key; do
    case "$key" in
        *.smudge|*.process) NO_PROGRAMS+=(-c "$key=") ;;
        *.required) NO_PROGRAMS+=(-c "$key=false") ;;
    esac
done < <("${G[@]}" config --null --name-only --get-regexp '^filter\.')
if [[ ${#PATHS[@]} -gt 0 ]]; then
    "${G[@]}" "${NO_PROGRAMS[@]}" archive --format=tar "$TEST_SHA" -- "${PATHS[@]}" >"$NAMES_TAR" ||
        die "git archive of the run paths failed"
else
    tar -cf "$NAMES_TAR" -T /dev/null   # empty: without paths git archive would pack the whole repo
fi
echo
# Prints the changed files that will not be run and the hidden text, and saves both for the report.
"$PY" -I -m diffcage.triage scan --repo-root "$REPO" --from "$MB" --to "$PR_REF" \
    "${RUN_PATHS[@]/#/--run-path=}" --archive "$NAMES_TAR" ${GITHUB:+--github "$GITHUB" --pr "$PR"} --json "$TRIAGE"

RISKY_FILES=$("${G[@]}" diff --no-color --no-ext-diff --no-renames --name-only "$MB" "$PR_REF" -- "${RISKY[@]}" | sanitize)
echo
if [[ -n $RISKY_FILES ]]; then
    echo "==> RISKY files changed (review these yourself; the diff opens in a pager):"
    sed 's/^/  ! /' <<<"$RISKY_FILES"
    if [[ -t 1 ]]; then
        read -r -p "Press Enter to view the diff of the risky files..." _ </dev/tty
        "${G[@]}" diff --no-color --no-ext-diff --no-textconv --stat --patch "$MB" "$PR_REF" -- "${RISKY[@]}" \
            | sanitize | less
    else
        "${G[@]}" diff --no-color --no-ext-diff --no-textconv --stat --patch "$MB" "$PR_REF" -- "${RISKY[@]}" | sanitize
    fi
else
    echo "==> no risky files changed"
fi

if [[ $YES != 1 ]]; then
    [[ -t 0 ]] || die "not a terminal: pass --yes to run without confirmation"
    what="PR #$PR's"; [[ $TEST_SHA == "$HEAD_SHA" ]] || what="the merge's (PR #$PR + $BASE)"
    read -r -p "Run $what ${RUN_PATHS[*]} in the sandbox? [y/N] " answer
    [[ $answer == [yY]* ]] || { echo "aborted"; exit 1; }
fi

SRC=$(mktemp -d "${TMPDIR:-/tmp}/diffcage-$NAME-pr-$PR-src.XXXXXX")
TMP_FILES+=("$SRC")
[[ ${#PATHS[@]} -gt 0 ]] || die "the PR has none of the run paths: ${RUN_PATHS[*]}"
# Not tar's own exit status: it is 2, which means "suspicious" here.
"${G[@]}" archive --format=tar "$TEST_SHA" -- "${PATHS[@]}" | tar -x -C "$SRC" || die "extracting the run paths failed"

DEPS=$REPO
if [[ $DEPS_FROM == merge-base ]]; then
    # Only from the merge-base, which is in BASE's history. Never from the PR's commits.
    DEPS=$(mktemp -d "${TMPDIR:-/tmp}/diffcage-$NAME-pr-$PR-deps.XXXXXX")
    TMP_FILES+=("$DEPS")
    for f in uv.lock pyproject.toml; do
        "${G[@]}" show "$MB:$f" >"$DEPS/$f" 2>/dev/null || die "merge-base $MB has no $f"
    done
    for f in pytest.toml .pytest.toml pytest.ini .pytest.ini tox.ini setup.cfg .python-version; do
        "${G[@]}" cat-file -e "$MB:$f" 2>/dev/null && "${G[@]}" show "$MB:$f" >"$DEPS/$f"
    done
    echo
    echo "==> dependencies and pytest config from merge-base $("${G[@]}" log -1 --format='%h (%ad)' --date=short "$MB")"
fi

if [[ $TEST_SHA == "$HEAD_SHA" ]]; then
    export DIFFCAGE_SOURCE="pr $PR $HEAD_SHA"
else
    export DIFFCAGE_SOURCE="merge $TEST_SHA of pr $PR $HEAD_SHA and $BASE ${PARENTS[2]}"
fi
echo
bash "$SCRIPT_DIR/run-sandboxed.sh" --trusted-root "$DEPS" --triage "$TRIAGE" "${RUN_OPTS[@]}" "$SRC" "${PYTEST_PASSTHRU[@]}"
