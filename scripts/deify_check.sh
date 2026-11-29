#!/usr/bin/env bash
# Lean multi-stack verification harness for the Deification fork (WP-00).
# Runs independent verification lanes without upstream prompt_surface / docs_drift blockers.
#
# Usage:
#   scripts/deify_check.sh              # run all active stacks
#   scripts/deify_check.sh --python     # Python core / deification tests only
#   scripts/deify_check.sh --broker     # Go Host Broker tests only
#   scripts/deify_check.sh --frontend   # React PWA checks only
#   scripts/deify_check.sh --hygiene    # Privacy / clean-room hygiene checks only

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

RUN_PYTHON=0
RUN_BROKER=0
RUN_FRONTEND=0
RUN_HYGIENE=0

if [ "$#" -eq 0 ]; then
  RUN_PYTHON=1
  RUN_BROKER=1
  RUN_FRONTEND=1
  RUN_HYGIENE=1
else
  for arg in "$@"; do
    case "$arg" in
      --all) RUN_PYTHON=1; RUN_BROKER=1; RUN_FRONTEND=1; RUN_HYGIENE=1 ;;
      --python) RUN_PYTHON=1 ;;
      --broker) RUN_BROKER=1 ;;
      --frontend) RUN_FRONTEND=1 ;;
      --hygiene) RUN_HYGIENE=1 ;;
      -h|--help)
        sed -n '2,12p' "$0"
        exit 0
        ;;
      *)
        echo "Unknown flag: $arg" >&2
        exit 2
        ;;
    esac
  done
fi

step() {
  printf '\n==> [deify_check] %s\n' "$1"
}

run_hygiene() {
  step "Privacy & clean-room hygiene checks"
  local failed=0
  # Reject accidental private key blocks in tracked/new deification docs or clean-room dirs.
  local scan_paths=()
  for p in docs/deification broker frontend deploy; do
    [ -e "$p" ] && scan_paths+=("$p")
  done
  if [ "${#scan_paths[@]}" -gt 0 ]; then
    if grep -rnE --exclude-dir=node_modules --exclude-dir=.git \
      "BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY" "${scan_paths[@]}" 2>/dev/null; then
      echo "ERROR: Private key material detected in clean-room paths!" >&2
      failed=1
    fi
  fi
  if [ "$failed" -ne 0 ]; then
    exit 1
  fi
  echo "Hygiene OK."
}

run_python() {
  step "Python core & deification verification"
  if [ ! -d "tests/deification" ] || ! compgen -G "tests/deification/test_*.py" >/dev/null; then
    echo "No tests/deification/test_*.py files yet — skipping."
    return 0
  fi

  # Run from tests/deification to use isolated pytest.ini and avoid parent conftest.py
  if [ -n "${HERMES_PYTHON:-}" ] && [ -x "${HERMES_PYTHON}" ] && "${HERMES_PYTHON}" -c 'import pytest' 2>/dev/null; then
    PYTHONPATH="$REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}" TZ=UTC LANG=C.UTF-8 PYTHONHASHSEED=0 "${HERMES_PYTHON}" -m pytest -q --noconftest -o addopts="" tests/deification
  elif [ -x "$REPO_ROOT/.venv/bin/python" ] && "$REPO_ROOT/.venv/bin/python" -c 'import pytest' 2>/dev/null; then
    PYTHONPATH="$REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}" TZ=UTC LANG=C.UTF-8 PYTHONHASHSEED=0 "$REPO_ROOT/.venv/bin/python" -m pytest -q --noconftest -o addopts="" tests/deification
  elif python3 -c 'import pytest' 2>/dev/null; then
    PYTHONPATH="$REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}" TZ=UTC LANG=C.UTF-8 PYTHONHASHSEED=0 python3 -m pytest -q --noconftest -o addopts="" tests/deification
  else
    PYTHONPATH="$REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}" TZ=UTC LANG=C.UTF-8 PYTHONHASHSEED=0 python3 -m unittest discover -s tests/deification -p 'test_*.py' -v
  fi
}

run_broker() {
  step "Go Host Broker verification (broker/)"
  if [ ! -f "broker/go.mod" ]; then
    echo "broker/go.mod not yet scaffolded (WP-05) — skipping."
    return 0
  fi
  if ! command -v go >/dev/null 2>&1; then
    echo "ERROR: Go toolchain not found on PATH." >&2
    exit 1
  fi
  (cd broker && go vet ./... && go test -race -count=1 ./...)
}

run_frontend() {
  step "Clean-slate React PWA verification (frontend/)"
  if [ ! -f "frontend/package.json" ]; then
    echo "frontend/package.json not yet scaffolded (WP-13) — skipping."
    return 0
  fi
  if command -v pnpm >/dev/null 2>&1; then
    (cd frontend && pnpm run typecheck && pnpm run test)
  elif command -v npm >/dev/null 2>&1; then
    (cd frontend && npm run typecheck && npm run test)
  else
    echo "ERROR: Neither pnpm nor npm found on PATH." >&2
    exit 1
  fi
}

[ "$RUN_HYGIENE" -eq 1 ] && run_hygiene
[ "$RUN_PYTHON" -eq 1 ] && run_python
[ "$RUN_BROKER" -eq 1 ] && run_broker
[ "$RUN_FRONTEND" -eq 1 ] && run_frontend

printf '\n==> [deify_check] ALL ACTIVE CHECKS PASSED.\n'
