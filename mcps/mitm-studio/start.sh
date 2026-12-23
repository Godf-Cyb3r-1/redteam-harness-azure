#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="$HERE/venv/bin/python"
if [ ! -x "$PY" ]; then
  echo "MITM Studio virtualenv missing at $HERE/venv; run ./install.sh from the repository root first." >&2
  exit 1
fi
mkdir -p "$HERE"
exec env \
  MITM_STUDIO_HOME="$HERE" \
  MITM_DB="${MITM_DB:-$HERE/mitm_mcp_traffic.db}" \
  "$PY" "$HERE/server.py" \
  --port "${MITM_STUDIO_PORT:-8082}" \
  --listen "${MITM_PROXY_PORT:-8080}" \
  --start "$@"
