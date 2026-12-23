#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PID_FILE="$ROOT/data/logs/redteam-stack.pids"
if [ -f "$PID_FILE" ]; then
  pids=()
  while read -r _name pid; do
    [ -n "${pid:-}" ] || continue
    pids+=("$pid")
    kill -- -"$pid" 2>/dev/null || kill "$pid" 2>/dev/null || true
  done < "$PID_FILE"
  rm -f "$PID_FILE"
  # Wait for the servers to release their ports so an immediate ./start.sh succeeds.
  for _ in $(seq 1 40); do
    alive=0
    for pid in "${pids[@]}"; do
      if kill -0 "$pid" 2>/dev/null; then alive=1; fi
    done
    [ "$alive" -eq 0 ] && break
    sleep 0.25
  done
fi
echo "Standalone RedTeam Harness stopped."
