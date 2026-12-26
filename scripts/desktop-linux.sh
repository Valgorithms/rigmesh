#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PHP_BIN="${RIGMESH_PHP_BIN:-php}"
STATE_DIR="${RIGMESH_STATE_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/rigmesh/state}"
SESSION_FILE="$STATE_DIR/desktop-session.json"
LOG_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/rigmesh"
LOG_FILE="$LOG_DIR/desktop.log"
mkdir -p "$LOG_DIR"

LISTEN="0.0.0.0:45120"
DISCOVERY_PORT="45121"
LABEL="$(hostname 2>/dev/null || echo linux-node)"
UPDATE_INTERVAL="300"
NO_OPEN="0"
NO_AUTO_UPDATE="0"
RESTART="0"
EXTRA_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --listen) LISTEN="$2"; shift 2 ;;
    --discovery-port) DISCOVERY_PORT="$2"; shift 2 ;;
    --label) LABEL="$2"; shift 2 ;;
    --auto-update-interval) UPDATE_INTERVAL="$2"; shift 2 ;;
    --no-open) NO_OPEN="1"; shift ;;
    --no-auto-update) NO_AUTO_UPDATE="1"; UPDATE_INTERVAL="0"; shift ;;
    --restart) RESTART="1"; shift ;;
    *) EXTRA_ARGS+=("$1"); shift ;;
  esac
done

open_app_window() {
  local url="$1"
  local profile_dir="$LOG_DIR/webview-profile"
  mkdir -p "$profile_dir"
  for browser in chromium chromium-browser google-chrome microsoft-edge; do
    if command -v "$browser" >/dev/null 2>&1; then
      nohup "$browser" "--app=$url" "--user-data-dir=$profile_dir" --window-size=1280,820 --no-first-run --no-default-browser-check >/dev/null 2>&1 &
      return 0
    fi
  done
  if command -v xdg-open >/dev/null 2>&1; then
    nohup xdg-open "$url" >/dev/null 2>&1 &
    return 0
  fi
  echo "Open Rigmesh Desktop in your browser: $url"
}

DISK_VERSION=""
if command -v git >/dev/null 2>&1 && [[ -d "$REPO_ROOT/.git" ]]; then
  DISK_VERSION="$(git -C "$REPO_ROOT" tag --points-at HEAD --list 'v[0-9]*' --sort=-v:refname 2>/dev/null | head -n 1 || true)"
  if [[ -z "$DISK_VERSION" ]]; then
    DISK_VERSION="$(git -C "$REPO_ROOT" describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null || true)"
  fi
  DISK_VERSION="${DISK_VERSION#v}"
  DISK_VERSION="${DISK_VERSION#V}"
fi

if [[ "$RESTART" == "0" && -f "$SESSION_FILE" ]]; then
  EXISTING_URL="$("$PHP_BIN" -r '
    $d = json_decode(@file_get_contents($argv[1]), true);
    $expected = (string)($argv[2] ?? "");
    if (!is_array($d) || empty($d["port"]) || empty($d["token"])) exit(1);
    $ctx = stream_context_create(["http" => ["timeout" => 2]]);
    $res = @file_get_contents("http://127.0.0.1:" . (int)$d["port"] . "/api/ping?token=" . rawurlencode((string)$d["token"]), false, $ctx);
    if ($res === false) exit(1);
    $j = json_decode($res, true);
    if (!is_array($j) || empty($j["ok"])) exit(1);
    $runningVer = (string)($j["version"] ?? "");
    if ($expected !== "" && $runningVer !== $expected) exit(2);
    echo (string)($d["url"] ?? "");
  ' "$SESSION_FILE" "$DISK_VERSION" 2>/dev/null || true)"
  if [[ -n "$EXISTING_URL" ]]; then
    if [[ "$NO_OPEN" == "0" ]]; then
      open_app_window "$EXISTING_URL"
    fi
    exit 0
  fi
fi

LAST_PORT="0"
LAST_TOKEN=""
OPENED="0"

while true; do
  CMD=("$PHP_BIN" "$REPO_ROOT/bin/rigmesh" desktop --listen "$LISTEN" --discovery-port "$DISCOVERY_PORT" --label "$LABEL" --auto-update-interval "$UPDATE_INTERVAL")
  if [[ "$LAST_PORT" != "0" && -n "$LAST_TOKEN" ]]; then
    CMD+=(--ui-port "$LAST_PORT" --ui-token "$LAST_TOKEN")
  fi
  if [[ ${#EXTRA_ARGS[@]} -gt 0 ]]; then
    CMD+=("${EXTRA_ARGS[@]}")
  fi

  set +e
  while IFS= read -r line; do
    echo "$line" >> "$LOG_FILE"
    if [[ "$line" == \{*rigmesh.desktop.ready.v1* ]]; then
      PARSED="$("$PHP_BIN" -r '
        $j = json_decode($argv[1], true);
        if (!is_array($j)) exit(1);
        echo (int)($j["port"] ?? 0) . "|" . (string)($j["token"] ?? "") . "|" . (string)($j["url"] ?? "");
      ' "$line" 2>/dev/null || true)"
      if [[ -n "$PARSED" ]]; then
        LAST_PORT="${PARSED%%|*}"
        REST="${PARSED#*|}"
        LAST_TOKEN="${REST%%|*}"
        UI_URL="${REST#*|}"
        if [[ "$OPENED" == "0" && "$NO_OPEN" == "0" && -n "$UI_URL" ]]; then
          OPENED="1"
          open_app_window "$UI_URL"
        fi
      fi
    fi
  done < <("${CMD[@]}" 2>>"$LOG_FILE")
  EXIT_CODE="${PIPESTATUS[0]:-$?}"
  set -e

  if [[ "$EXIT_CODE" == "75" && "$NO_AUTO_UPDATE" == "0" ]]; then
    BEFORE_HEAD="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || true)"
    git -C "$REPO_ROOT" pull --ff-only origin master >>"$LOG_FILE" 2>&1 || true
    git -C "$REPO_ROOT" submodule update --init --recursive >>"$LOG_FILE" 2>&1 || true
    AFTER_HEAD="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || true)"
    if [[ "$BEFORE_HEAD" != "$AFTER_HEAD" || ! -f "$REPO_ROOT/vendor/autoload.php" ]]; then
      if command -v composer >/dev/null 2>&1; then
        rm -f "$REPO_ROOT/composer.lock" && rm -rf "$REPO_ROOT/vendor/valgorithms" && composer --working-dir="$REPO_ROOT" install --no-interaction >>"$LOG_FILE" 2>&1 || true
      fi
    fi
    if [[ "$BEFORE_HEAD" == "$AFTER_HEAD" ]]; then
      sleep 60
    else
      sleep 2
    fi
    continue
  fi

  exit "$EXIT_CODE"
done
