#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AUTO_UPDATE_INTERVAL="${RIGMESH_AUTO_UPDATE_INTERVAL:-300}"
NO_AUTO_UPDATE=0
SKIP_STARTUP_UPDATE=0
EXTRA_ARGS=()

for arg in "$@"; do
  case "$arg" in
    --no-auto-update) NO_AUTO_UPDATE=1 ;;
    --skip-startup-update) SKIP_STARTUP_UPDATE=1 ;;
    *) EXTRA_ARGS+=("$arg") ;;
  esac
done

update_repo() {
  if [[ -n "$(git -C "$REPO_ROOT" status --porcelain --untracked-files=no --ignore-submodules=all)" ]]; then
    echo "[rigmesh] Working tree has tracked changes; skipping git pull."
    return 0
  fi
  git -C "$REPO_ROOT" fetch origin master --tags --force || return 1
  local behind
  behind="$(git -C "$REPO_ROOT" rev-list --count HEAD..origin/master)"
  if [[ "$behind" -gt 0 ]]; then
    git -C "$REPO_ROOT" pull --ff-only origin master || return 1
    git -C "$REPO_ROOT" submodule update --init --recursive || return 1
    git -C "$REPO_ROOT" submodule foreach --recursive 'git fetch --tags --force' || true
    rm -f "$REPO_ROOT/composer.lock"
    rm -rf "$REPO_ROOT/vendor/valgorithms"
    composer --working-dir "$REPO_ROOT" install --no-interaction || return 1
  fi
  php "$REPO_ROOT/bin/rigmesh" update-binaries >/dev/null || true
}

repo_rev_key() {
  local head tag
  head="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || true)"
  tag="$(git -C "$REPO_ROOT" tag --points-at HEAD --list 'v[0-9]*' --sort=-v:refname 2>/dev/null | head -n1 || true)"
  echo "${head}|${tag}"
}

if [[ "$NO_AUTO_UPDATE" -eq 0 && "$SKIP_STARTUP_UPDATE" -eq 0 ]]; then
  update_repo || echo "[rigmesh] Startup update check skipped (offline or unavailable)."
fi

EFFECTIVE_INTERVAL="$AUTO_UPDATE_INTERVAL"
if [[ "$NO_AUTO_UPDATE" -eq 1 ]]; then
  EFFECTIVE_INTERVAL=0
fi

while true; do
  set +e
  php "$REPO_ROOT/bin/rigmesh" serve --auto-update-interval "$EFFECTIVE_INTERVAL" "${EXTRA_ARGS[@]}"
  CODE=$?
  set -e

  if [[ "$CODE" -eq 75 && "$NO_AUTO_UPDATE" -eq 0 ]]; then
    echo "[rigmesh] New release detected while idle; updating and restarting..."
    BEFORE="$(repo_rev_key)"
    update_repo || echo "[rigmesh] Auto-update failed; will retry later."
    AFTER="$(repo_rev_key)"
    if [[ "$BEFORE" == "$AFTER" ]]; then
      echo "[rigmesh] Revision unchanged; waiting 60s before restarting..."
      sleep 60
    else
      sleep 2
    fi
    continue
  fi

  exit "$CODE"
done
