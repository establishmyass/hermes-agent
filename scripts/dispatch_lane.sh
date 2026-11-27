#!/usr/bin/env bash
# Pipeline dispatcher for the Deification multi-agent workflow.
#
# Enforces hard isolation boundaries between outsourced clean-room lanes
# (Claude Code) and security-boundary / audit lanes (Codex).
#
# Subcommands:
#   scripts/dispatch_lane.sh clean-room [--prep-only] <wp-id> <clean-room-ticket> [base-ref]
#   scripts/dispatch_lane.sh import <wp-id> <branch-name> [base-ref]
#   scripts/dispatch_lane.sh codex-build [--prep-only] <wp-id> <branch-name> <ticket> [base-ref]
#   scripts/dispatch_lane.sh codex-audit <gate-id> <worktree-dir> <review-ticket>
#   scripts/dispatch_lane.sh status

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
LANES_ROOT="${DEIFY_LANES_ROOT:-/tmp/deify-lanes}"
LOG_DIR="$LANES_ROOT/logs"
GOCACHE_DIR="$LANES_ROOT/gocache"

mkdir -p "$LANES_ROOT" "$LOG_DIR" "$GOCACHE_DIR"

die() {
  echo "ERROR [dispatch_lane]: $*" >&2
  exit 1
}

info() {
  printf '==> [dispatch_lane] %s\n' "$*"
}

resolve_abs() {
  python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$1"
}

cmd_clean_room() {
  local prep_only=0
  if [ "${1:-}" = "--prep-only" ]; then
    prep_only=1
    shift
  fi
  [ "$#" -ge 2 ] || die "Usage: clean-room [--prep-only] <wp-id> <clean-room-ticket> [base-ref]"

  local wp_id="$1"
  local ticket_rel="$2"
  local base_ref="${3:-deify/main}"

  local ticket_abs
  ticket_abs="$(resolve_abs "$ticket_rel")"
  local allowed_dir
  allowed_dir="$(resolve_abs "$REPO_ROOT/docs/deification/tickets/clean-room")"

  case "$ticket_abs" in
    "$allowed_dir"/*.md) ;;
    *) die "Refusing clean-room dispatch: ticket MUST reside inside $allowed_dir (got $ticket_abs)" ;;
  esac
  [ -f "$ticket_abs" ] || die "Ticket file not found: $ticket_abs"

  # Hard pre-flight privacy check before exporting anything.
  info "Running clean-room privacy & leakage guard before dispatch ($wp_id)"
  "$REPO_ROOT/scripts/deify_check.sh" --hygiene --python >/dev/null

  local workdir="$LANES_ROOT/cleanroom-$wp_id"
  rm -rf "$workdir"
  mkdir -p "$workdir"

  info "Exporting stripped snapshot of $base_ref into $workdir (excluding pipeline docs & scripts)"
  git -C "$REPO_ROOT" archive "$base_ref" | tar -x -C "$workdir"
  rm -rf \
    "$workdir/docs/deification" \
    "$workdir/.ua" \
    "$workdir/scripts/dispatch_lane.sh" \
    "$workdir/tests/deification/test_pipeline_baseline.py"

  # Belt-and-suspenders hard assertions: zero architecture/security/pipeline artifacts on disk.
  for forbidden in \
    "$workdir/docs/deification" \
    "$workdir/.git" \
    "$workdir/scripts/dispatch_lane.sh" \
    "$workdir/tests/deification/test_pipeline_baseline.py"; do
    [ ! -e "$forbidden" ] || die "Isolation violation: forbidden path still present: $forbidden"
  done

  info "Initializing standalone isolated git repo inside $workdir (zero back-pointers to main repo)"
  (
    cd "$workdir"
    git init -q -b "work-$wp_id"
    git config user.name "Cleanroom Worker"
    git config user.email "worker@cleanroom.invalid"
    git add -A
    git commit -q -m "base snapshot"
  )

  # Confirm zero trace of private docs in the isolated repo's history.
  if git -C "$workdir" ls-files | grep -q '^docs/deification/'; then
    die "Privacy violation: docs/deification tracked in clean-room snapshot"
  fi

  info "Clean-room snapshot verified at $workdir"
  if [ "$prep_only" -eq 1 ]; then
    return 0
  fi

  command -v claude >/dev/null 2>&1 || die "claude binary not found on PATH"
  local logfile="$LOG_DIR/$wp_id-claude.log"
  info "Launching Claude Code (--safe-mode, stripped tools, zero session persistence) -> $logfile"

  local prompt_header
  prompt_header="You are working inside an isolated standalone git repository on branch work-${wp_id}.
Implement the specification provided below completely and cleanly, commit your changes locally in this repository with clear commit messages, and run scripts/deify_check.sh to verify all tests pass before finishing.
Do not attempt to access paths outside the current working directory.

--- SPECIFICATION ---
"

  (
    cd "$workdir"
    { printf '%s\n' "$prompt_header"; cat "$ticket_abs"; } | claude -p \
      --safe-mode \
      --no-session-persistence \
      --no-chrome \
      --tools "Bash,Edit,Write,Read,Glob,Grep" \
      --permission-mode acceptEdits \
      --allowedTools "Bash Edit Write Read Glob Grep" \
      --permission-prompts none \
      --effort high \
      > "$logfile" 2>&1
  )
  local rc=$?
  info "Claude Code ($wp_id) finished with exit code $rc. Log: $logfile"
  return "$rc"
}

cmd_import() {
  [ "$#" -ge 2 ] || die "Usage: import <wp-id> <branch-name> [base-ref]"
  local wp_id="$1"
  local branch="$2"
  local base_ref="${3:-deify/main}"
  local workdir="$LANES_ROOT/cleanroom-$wp_id"
  [ -d "$workdir/.git" ] || die "Clean-room repo not found: $workdir"

  # Stage any uncommitted worker edits inside the clean-room repo so diff is complete.
  if [ -n "$(git -C "$workdir" status --porcelain)" ]; then
    info "Capturing uncommitted changes inside $workdir"
    (
      cd "$workdir"
      git add -A
      git commit -q -m "wip($wp_id): capture clean-room working tree changes"
    )
  fi

  local base_commit
  base_commit="$(git -C "$workdir" rev-list --max-parents=0 HEAD | head -n 1)"
  local patch_file="$LOG_DIR/$wp_id.patch"
  git -C "$workdir" diff --binary "$base_commit" HEAD > "$patch_file"
  [ -s "$patch_file" ] || die "No changes produced in $workdir"

  # Reject any patch attempting to touch forbidden architecture/security directories.
  if grep -E '^\+\+\+ b/(docs/deification|broker|deploy)/' "$patch_file"; then
    die "Import blocked: clean-room patch touched forbidden path!"
  fi

  local import_wt="$LANES_ROOT/import-$wp_id"
  rm -rf "$import_wt"
  git -C "$REPO_ROOT" worktree prune
  if git -C "$REPO_ROOT" show-ref --verify --quiet "refs/heads/$branch"; then
    git -C "$REPO_ROOT" worktree add "$import_wt" "$branch"
  else
    git -C "$REPO_ROOT" worktree add "$import_wt" -b "$branch" "$base_ref"
  fi

  info "Applying clean-room patch ($patch_file) onto $branch at $import_wt"
  git -C "$import_wt" apply --index "$patch_file"
  git -C "$import_wt" commit -m "feat(deify): import clean-room implementation for $wp_id"
  info "Imported $wp_id onto branch $branch ($import_wt). Run scripts/deify_check.sh inside $import_wt to verify."
}

cmd_codex_build() {
  local prep_only=0
  if [ "${1:-}" = "--prep-only" ]; then
    prep_only=1
    shift
  fi
  [ "$#" -ge 3 ] || die "Usage: codex-build [--prep-only] <wp-id> <branch-name> <ticket> [base-ref]"

  local wp_id="$1"
  local branch="$2"
  local ticket_abs
  ticket_abs="$(resolve_abs "$3")"
  local base_ref="${4:-deify/main}"
  [ -f "$ticket_abs" ] || die "Ticket not found: $ticket_abs"

  local workdir="$LANES_ROOT/codex-$wp_id"
  git -C "$REPO_ROOT" worktree prune
  if [ ! -d "$workdir" ]; then
    if git -C "$REPO_ROOT" show-ref --verify --quiet "refs/heads/$branch"; then
      git -C "$REPO_ROOT" worktree add "$workdir" "$branch"
    else
      git -C "$REPO_ROOT" worktree add "$workdir" -b "$branch" "$base_ref"
    fi
  fi

  info "Codex build worktree ready at $workdir (branch $branch)"
  if [ "$prep_only" -eq 1 ]; then
    return 0
  fi

  command -v codex >/dev/null 2>&1 || die "codex binary not found on PATH"
  local report="$LOG_DIR/$wp_id-codex-report.md"
  local logfile="$LOG_DIR/$wp_id-codex.log"
  info "Launching Codex (workspace-write + approve-for-me) -> $logfile (report: $report)"

  GOCACHE="$GOCACHE_DIR" codex exec \
    -C "$workdir" \
    --sandbox workspace-write \
    --approve-for-me \
    --add-dir "$GOCACHE_DIR" \
    -o "$report" \
    - < "$ticket_abs" > "$logfile" 2>&1
  local rc=$?
  info "Codex ($wp_id) finished with exit code $rc. Report: $report"
  return "$rc"
}

cmd_codex_audit() {
  [ "$#" -ge 3 ] || die "Usage: codex-audit <gate-id> <worktree-dir> <review-ticket>"
  local gate_id="$1"
  local workdir
  workdir="$(resolve_abs "$2")"
  local ticket_abs
  ticket_abs="$(resolve_abs "$3")"
  [ -d "$workdir" ] || die "Worktree dir not found: $workdir"
  [ -f "$ticket_abs" ] || die "Review ticket not found: $ticket_abs"
  command -v codex >/dev/null 2>&1 || die "codex binary not found on PATH"

  local verdict="$LOG_DIR/$gate_id-verdict.md"
  local logfile="$LOG_DIR/$gate_id-audit.log"
  info "Launching fresh Codex read-only adversarial audit ($gate_id) -> $verdict"

  GOCACHE="$GOCACHE_DIR" codex exec \
    -C "$workdir" \
    --sandbox read-only \
    --add-dir "$GOCACHE_DIR" \
    -o "$verdict" \
    - < "$ticket_abs" > "$logfile" 2>&1
  local rc=$?
  info "Codex audit ($gate_id) finished with exit code $rc. Verdict: $verdict"
  return "$rc"
}

cmd_status() {
  info "Lanes root: $LANES_ROOT"
  ls -la "$LANES_ROOT" 2>/dev/null || true
  echo "--- Logs ---"
  ls -lh "$LOG_DIR" 2>/dev/null || true
  echo "--- Git worktrees ---"
  git -C "$REPO_ROOT" worktree list
}

subcmd="${1:-}"
shift || true
case "$subcmd" in
  clean-room) cmd_clean_room "$@" ;;
  import) cmd_import "$@" ;;
  codex-build) cmd_codex_build "$@" ;;
  codex-audit) cmd_codex_audit "$@" ;;
  status) cmd_status ;;
  *)
    sed -n '2,12p' "$0"
    exit 2
    ;;
esac
