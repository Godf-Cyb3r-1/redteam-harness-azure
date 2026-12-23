#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONSOLE="$ROOT/console"
PY="$ROOT/.venv/bin/python"
NODE="$(command -v node || true)"
LOG_DIR="$ROOT/data/logs"
PID_FILE="$LOG_DIR/redteam-stack.pids"
mkdir -p "$LOG_DIR"

if [ -f "$PID_FILE" ]; then
  old_pids=()
  while read -r _name old_pid; do
    if [ -n "${old_pid:-}" ] && kill -0 "$old_pid" 2>/dev/null; then
      old_pids+=("$old_pid")
      kill -- -"$old_pid" 2>/dev/null || kill "$old_pid" 2>/dev/null || true
    fi
  done < "$PID_FILE"
  rm -f "$PID_FILE"
  for _ in $(seq 1 20); do
    alive=0
    for old_pid in "${old_pids[@]}"; do
      if kill -0 "$old_pid" 2>/dev/null; then alive=1; fi
    done
    [ "$alive" -eq 0 ] && break
    sleep 0.25
  done
fi

test -x "$PY" || { echo "Missing Python environment: $PY (create it with: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt)" >&2; exit 1; }
test -n "$NODE" || { echo "Node.js is required" >&2; exit 1; }
test -f "$CONSOLE/node_modules/vite/bin/vite.js" || { echo "Install console dependencies first: cd console && npm install" >&2; exit 1; }

for port in 8013 4291; do
  if command -v ss >/dev/null 2>&1 && ss -ltn 2>/dev/null | grep -Eq ":$port([[:space:]]|$)"; then
    echo "Port $port is already in use; stop its process before starting standalone RedTeam Harness." >&2
    exit 1
  fi
done

cleanup() {
  for pid in "${CONSOLE_PID:-}" "${API_PID:-}"; do
    [ -n "$pid" ] && (kill -- -"$pid" 2>/dev/null || kill "$pid" 2>/dev/null) || true
  done
  rm -f "$PID_FILE"
}

# Detach both servers from the caller's terminal/session so they survive shell exit.
setsid nohup "$PY" "$ROOT/run.py" serve -c "$ROOT/config.yaml" --host 127.0.0.1 --port 8013 </dev/null >"$LOG_DIR/redteam-api.out.log" 2>"$LOG_DIR/redteam-api.err.log" &
API_PID=$!
(
  cd "$CONSOLE" || exit 1
  exec setsid nohup env VITE_REDTEAM_BASE=http://127.0.0.1:8013 "$NODE" node_modules/vite/bin/vite.js --host 127.0.0.1 --port 4291 --strictPort
) </dev/null >"$LOG_DIR/redteam-console.out.log" 2>"$LOG_DIR/redteam-console.err.log" &
CONSOLE_PID=$!
printf '%s\n' "redteam $API_PID" "console $CONSOLE_PID" > "$PID_FILE"

ready=""
for _ in $(seq 1 60); do
  if curl -fsS --max-time 2 http://127.0.0.1:8013/healthz >/dev/null 2>&1 && curl -fsS --max-time 2 http://127.0.0.1:4291/ >/dev/null 2>&1; then
    ready=1
    break
  fi
  if ! kill -0 "$API_PID" 2>/dev/null || ! kill -0 "$CONSOLE_PID" 2>/dev/null; then
    break
  fi
  sleep .5
done
if [ -z "$ready" ]; then
  echo "RedTeam Harness failed to become ready; see $LOG_DIR" >&2
  tail -n 20 "$LOG_DIR/redteam-api.err.log" "$LOG_DIR/redteam-console.err.log" >&2 2>/dev/null || true
  cleanup
  exit 1
fi

echo "RedTeam Harness standalone console: http://127.0.0.1:4291/"
echo "RedTeam Harness API: http://127.0.0.1:8013/"
