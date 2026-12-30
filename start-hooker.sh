#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$APP_DIR"

# Load optional local overrides from .env if present
if [[ -f "$APP_DIR/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$APP_DIR/.env"
  set +a
fi

# One-time migration: if legacy .hookermcp-pin or .folderpass-pin exists and settings.json has no PIN yet,
# migrate it into the unified settings store so existing OAuth sessions survive seamlessly.
EFFECTIVE_PIN="${HOOKER_PIN:-${HOOKERMCP_PIN:-${FOLDERPASS_PIN:-}}}"
for LEGACY_PIN_FILE in "$APP_DIR/.hookermcp-pin" "$APP_DIR/.folderpass-pin"; do
  if [[ -f "$LEGACY_PIN_FILE" && -z "$EFFECTIVE_PIN" ]]; then
    LEGACY_PIN="$(tr -d '\r\n' < "$LEGACY_PIN_FILE" || true)"
    if [[ -n "$LEGACY_PIN" ]]; then
      python3 -c '
import sys
from hookermcp.config import SettingsStore, resolve_state_dir
store = SettingsStore(resolve_state_dir())
if not store.get("pin"):
    store.set("pin", sys.argv[1])
' "$LEGACY_PIN" 2>/dev/null || true
      break
    fi
  fi
done

SERVE_ARGS=(
  --config "$APP_DIR/workspaces.json"
)
EFFECTIVE_PORT="${HOOKER_PORT:-${HOOKERMCP_PORT:-${FOLDERPASS_PORT:-}}}"
if [[ -n "$EFFECTIVE_PORT" ]]; then
  SERVE_ARGS+=(--port "$EFFECTIVE_PORT")
fi
if [[ -n "$EFFECTIVE_PIN" ]]; then
  SERVE_ARGS+=(--pin "$EFFECTIVE_PIN")
fi
if [[ -n "${NGROK_DOMAIN:-}" ]]; then
  SERVE_ARGS+=(--ngrok-domain "${NGROK_DOMAIN}")
fi
EFFECTIVE_EXTRA_ARGS="${HOOKER_EXTRA_ARGS:-${HOOKERMCP_EXTRA_ARGS:-${FOLDERPASS_EXTRA_ARGS:-}}}"
if [[ -n "$EFFECTIVE_EXTRA_ARGS" ]]; then
  # shellcheck disable=SC2206
  EXTRA_ARR=(${EFFECTIVE_EXTRA_ARGS})
  SERVE_ARGS+=("${EXTRA_ARR[@]}")
fi

echo "=========================================="
echo "  HookerMCP — Unified Local LLM Hub"
echo "  Settings: ~/.local/state/hookermcp/settings.json"
echo "            (edit live in TUI [g] or via \`hooker config\`)"
echo "=========================================="
echo ""

if [[ -t 0 && -t 1 ]]; then
  python3 -c '
import os, signal, subprocess, sys
cmd = sys.argv[1:]
child = subprocess.Popen(cmd, preexec_fn=os.setpgrp)
signal.signal(signal.SIGINT, signal.SIG_IGN)
old_pgrp = None
fd = sys.stdin.fileno()
try:
    old_pgrp = os.tcgetpgrp(fd)
    signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    os.tcsetpgrp(fd, child.pid)
except OSError:
    pass

forwarded = [False]
def _forward(_signum, _frame):
    if not forwarded[0] and child.poll() is None:
        forwarded[0] = True
        try:
            os.kill(child.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass

for _name in ("SIGTERM", "SIGHUP"):
    _sig = getattr(signal, _name, None)
    if _sig is not None:
        signal.signal(_sig, _forward)

while child.poll() is None:
    try:
        child.wait()
    except InterruptedError:
        continue

try:
    if old_pgrp is not None:
        os.tcsetpgrp(fd, old_pgrp)
except OSError:
    pass
sys.exit(child.returncode if child.returncode is not None else 0)
' ./bin/hooker serve "${SERVE_ARGS[@]}"
else
  exec ./bin/hooker serve "${SERVE_ARGS[@]}"
fi
