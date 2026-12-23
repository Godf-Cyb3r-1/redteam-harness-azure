#!/usr/bin/env bash
# One-command installer for the RedTeam Harness + bundled MCP servers.
#
# Usage (from the repository root):
#   ./install.sh
#
# Optional flags:
#   --skip-system        do not call apt/dnf/pacman for system packages
#   --skip-browser-mcps  do not install @playwright/mcp / chrome-devtools-mcp from npm
#   --skip-mitm          do not create the MITM Studio / mitmproxy-mcp virtualenv
#   --skip-console       do not run npm ci / npm run build for the console
#   --skip-docker-image  do not build the Docker agent sandbox image
#   --help               show this help
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKIP_SYSTEM=0
SKIP_BROWSER_MCPS=0
SKIP_MITM=0
SKIP_CONSOLE=0
SKIP_DOCKER_IMAGE=0

for arg in "$@"; do
  case "$arg" in
    --skip-system) SKIP_SYSTEM=1 ;;
    --skip-browser-mcps) SKIP_BROWSER_MCPS=1 ;;
    --skip-mitm) SKIP_MITM=1 ;;
    --skip-console) SKIP_CONSOLE=1 ;;
    --skip-docker-image) SKIP_DOCKER_IMAGE=1 ;;
    -h|--help)
      sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Unknown option: $arg (use --help)" >&2
      exit 2
      ;;
  esac
done

log() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m[warning] %s\033[0m\n' "$*" >&2; }
die() { printf '\033[1;31m[error] %s\033[0m\n' "$*" >&2; exit 1; }

if [ "$(id -u)" -eq 0 ]; then
  SUDO=""
elif command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
else
  SUDO=""
fi

can_root() { [ -n "$SUDO" ] || [ "$(id -u)" -eq 0 ]; }

install_system_deps() {
  if [ "$SKIP_SYSTEM" = 1 ]; then
    log "Skipping system package installation (--skip-system)"
    return 0
  fi
  local need_pkgs=()
  command -v git >/dev/null 2>&1 || need_pkgs+=(git)
  command -v curl >/dev/null 2>&1 || need_pkgs+=(curl)
  command -v tar >/dev/null 2>&1 || need_pkgs+=(tar)
  command -v python3 >/dev/null 2>&1 || need_pkgs+=(python3)
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import venv, ensurepip' >/dev/null 2>&1 || need_pkgs+=(python3-venv)
    python3 -m pip --version >/dev/null 2>&1 || need_pkgs+=(python3-pip)
  fi
  if [ "${#need_pkgs[@]}" -eq 0 ]; then
    log "Core system dependencies already present"
    return 0
  fi
  log "Installing system packages: ${need_pkgs[*]}"
  if command -v apt-get >/dev/null 2>&1 && can_root; then
    $SUDO apt-get update -y
    $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl git xz-utils tar python3 python3-venv python3-pip
  elif command -v dnf >/dev/null 2>&1 && can_root; then
    $SUDO dnf install -y ca-certificates curl git xz tar python3 python3-pip
  elif command -v yum >/dev/null 2>&1 && can_root; then
    $SUDO yum install -y ca-certificates curl git xz tar python3 python3-pip
  elif command -v pacman >/dev/null 2>&1 && can_root; then
    $SUDO pacman -Sy --noconfirm ca-certificates curl git xz tar python python-pip
  else
    warn "No supported package manager or root privilege; install: ${need_pkgs[*]}"
  fi
  command -v python3 >/dev/null 2>&1 || die "python3 is required"
  python3 -c 'import venv, ensurepip' >/dev/null 2>&1 || die "python3 venv/ensurepip is required (install python3-venv)"
}

find_chromium() {
  local c p
  for c in chromium chromium-browser google-chrome google-chrome-stable; do
    p="$(command -v "$c" 2>/dev/null || true)"
    if [ -n "$p" ] && [ -x "$p" ]; then
      echo "$p"
      return 0
    fi
  done
  for p in /usr/bin/chromium /usr/bin/chromium-browser /usr/bin/google-chrome \
           /usr/bin/google-chrome-stable /snap/bin/chromium; do
    if [ -x "$p" ]; then
      echo "$p"
      return 0
    fi
  done
  return 1
}

install_chromium_if_missing() {
  CHROMIUM="$(find_chromium || true)"
  if [ -n "$CHROMIUM" ]; then
    log "Using Chromium/Chrome: $CHROMIUM"
    return 0
  fi
  if [ "$SKIP_SYSTEM" != 1 ] && can_root; then
    log "Chromium not found; attempting to install a system Chromium package"
    if command -v apt-get >/dev/null 2>&1; then
      $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends chromium || \
        $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends chromium-browser || true
    elif command -v dnf >/dev/null 2>&1; then
      $SUDO dnf install -y chromium || true
    elif command -v pacman >/dev/null 2>&1; then
      $SUDO pacman -S --noconfirm chromium || true
    fi
    CHROMIUM="$(find_chromium || true)"
  fi
  if [ -n "$CHROMIUM" ]; then
    log "Using Chromium/Chrome: $CHROMIUM"
  else
    warn "Chromium/Chrome was not found. Install chromium/google-chrome to enable screenshot capture, PDF export and browser MCPs."
  fi
}

node_ok() {
  command -v node >/dev/null 2>&1 || return 1
  command -v npm >/dev/null 2>&1 || return 1
  node -e '
    const [a, b] = process.versions.node.split(".").map(Number);
    const ok = (a === 20 && b >= 19) || (a === 22 && b >= 12) || a >= 23;
    process.exit(ok ? 0 : 1);
  ' >/dev/null 2>&1
}

ensure_node() {
  if node_ok; then
    log "Using Node.js $(node --version) at $(command -v node)"
    return 0
  fi
  if [ "$SKIP_SYSTEM" != 1 ] && can_root; then
    log "Node.js >=20.19 is required; trying the system package manager"
    if command -v apt-get >/dev/null 2>&1; then
      $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nodejs npm || true
    elif command -v dnf >/dev/null 2>&1; then
      $SUDO dnf install -y nodejs npm || true
    elif command -v pacman >/dev/null 2>&1; then
      $SUDO pacman -S --noconfirm nodejs npm || true
    fi
    if node_ok; then
      log "Using Node.js $(node --version) at $(command -v node)"
      return 0
    fi
  fi
  local arch node_arch version="${NODE_VERSION:-22.12.0}"
  case "$(uname -m)" in
    x86_64|amd64) node_arch="x64" ;;
    aarch64|arm64) node_arch="arm64" ;;
    *) die "Node.js >=20.19 is required; automatic install does not support $(uname -m). Set NODE_VERSION and install Node manually." ;;
  esac
  log "Downloading Node.js v${version} (${node_arch}) into .tools/node"
  command -v curl >/dev/null 2>&1 || die "curl is required to download Node.js"
  mkdir -p "$ROOT/.tools"
  local tarball="$ROOT/.tools/node-v${version}-linux-${node_arch}.tar.xz"
  curl -fsSL "https://nodejs.org/dist/v${version}/node-v${version}-linux-${node_arch}.tar.xz" -o "$tarball"
  rm -rf "$ROOT/.tools/node" "$ROOT/.tools/node.tmp"
  mkdir -p "$ROOT/.tools/node.tmp"
  if ! tar -xJf "$tarball" -C "$ROOT/.tools/node.tmp" --strip-components=1; then
    die "Could not extract Node.js archive (install xz-utils or set NODE_VERSION/install Node manually)"
  fi
  mv "$ROOT/.tools/node.tmp" "$ROOT/.tools/node"
  rm -f "$tarball"
  export PATH="$ROOT/.tools/node/bin:$PATH"
  node_ok || die "Downloaded Node.js is not usable; install Node.js >=20.19 manually"
  log "Using Node.js $(node --version) at $(command -v node)"
}

install_system_deps
log "Installing into: $ROOT"
install_chromium_if_missing

# --------------------------------------------------------------------------- Docker sandbox
DOCKER_OK=0
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  DOCKER_OK=1
fi
if [ "$DOCKER_OK" = 1 ]; then
  log "Docker is available"
  if [ "$SKIP_DOCKER_IMAGE" != 1 ] && ! docker image inspect redteam-harness-sandbox:latest >/dev/null 2>&1; then
    log "Building Docker sandbox image redteam-harness-sandbox:latest (this can take a few minutes)"
    if ! docker build -t redteam-harness-sandbox:latest "$ROOT/sandbox"; then
      warn "Docker image build failed; build it later with: docker build -t redteam-harness-sandbox:latest sandbox"
    fi
  fi
else
  warn "Docker is not available/running. The generated config will use engine.sandboxBackend: local."
fi

# --------------------------------------------------------------------------- Python venv + harness + MCPs
log "Setting up harness Python virtualenv (.venv)"
if [ ! -x "$ROOT/.venv/bin/python" ]; then
  python3 -m venv "$ROOT/.venv"
fi
"$ROOT/.venv/bin/python" -m pip install --quiet --upgrade pip setuptools wheel
"$ROOT/.venv/bin/pip" install --quiet -r "$ROOT/requirements.txt"
log "Installing bundled cyber-tool-enforcer MCP into .venv"
"$ROOT/.venv/bin/pip" install --quiet "$ROOT/sandbox/vendor/cyber_tool_enforcer_src"
RT_ROOT="$ROOT" "$ROOT/.venv/bin/python" - <<'PY'
import os
from pathlib import Path
import shutil
import cyber_tool_enforcer

root = Path(os.environ["RT_ROOT"])
src = root / "sandbox" / "vendor" / "cyber_tool_enforcer_src" / "src" / "cyber_tool_enforcer" / "data" / "tools.json"
dst = Path(cyber_tool_enforcer.__file__).resolve().parent / "data" / "tools.json"
dst.parent.mkdir(parents=True, exist_ok=True)
shutil.copyfile(src, dst)
print("cyber-tool-enforcer catalogue:", dst)
PY
[ -x "$ROOT/.venv/bin/cyber-tool-enforcer-mcp" ] || die "cyber-tool-enforcer-mcp entrypoint was not installed"
log "Installing ProofFrame MCP dependency (Pillow)"
"$ROOT/.venv/bin/pip" install --quiet -r "$ROOT/mcps/proofframe-mcp/requirements.txt"
[ -f "$ROOT/mcps/proofframe-mcp/server.py" ] || die "bundled ProofFrame MCP source is missing"

# --------------------------------------------------------------------------- MITM Studio + mitmproxy-mcp
mitm_python_compatible() {
  local py="$1"
  [ -x "$py" ] || return 1
  "$py" -c 'import sys; v=sys.version_info; raise SystemExit(0 if v.major == 3 and 12 <= v.minor < 14 else 1)' >/dev/null 2>&1
}

find_mitm_python() {
  local c path
  for c in python3.13 python3.12 python3 python3.11 /usr/bin/python3.13 /usr/bin/python3.12; do
    path="$(command -v "$c" 2>/dev/null || true)"
    [ -n "$path" ] || path="$c"
    if mitm_python_compatible "$path"; then
      echo "$path"
      return 0
    fi
  done
  if [ "$SKIP_SYSTEM" != 1 ] && can_root; then
    if command -v apt-get >/dev/null 2>&1; then
      $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3.13 python3.13-venv >/dev/null 2>&1 || true
      $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3.12 python3.12-venv >/dev/null 2>&1 || true
    elif command -v dnf >/dev/null 2>&1; then
      $SUDO dnf install -y python3.13 >/dev/null 2>&1 || $SUDO dnf install -y python3.12 >/dev/null 2>&1 || true
    fi
    for c in python3.13 python3.12 /usr/bin/python3.13 /usr/bin/python3.12; do
      path="$(command -v "$c" 2>/dev/null || true)"
      [ -n "$path" ] || path="$c"
      if mitm_python_compatible "$path"; then
        echo "$path"
        return 0
      fi
    done
  fi
  return 1
}

MITM_OK=0
if [ "$SKIP_MITM" != 1 ]; then
  log "Setting up MITM Studio + mitmproxy-mcp virtualenv (mcps/mitm-studio/venv)"
  mkdir -p "$ROOT/mcps/mitm-studio"
  MITM_PY="$(find_mitm_python || true)"
  if [ -z "$MITM_PY" ]; then
    warn "mitmproxy-mcp==0.6.1 requires Python 3.12 or 3.13, but no compatible interpreter was found. Skipping MITM Studio MCP install."
  else
    log "Using MITM Studio Python: $MITM_PY ($($MITM_PY --version 2>&1))"
    if [ -x "$ROOT/mcps/mitm-studio/venv/bin/python" ] && ! mitm_python_compatible "$ROOT/mcps/mitm-studio/venv/bin/python"; then
      rm -rf "$ROOT/mcps/mitm-studio/venv"
    fi
    if [ ! -x "$ROOT/mcps/mitm-studio/venv/bin/python" ]; then
      if ! "$MITM_PY" -m venv "$ROOT/mcps/mitm-studio/venv"; then
        warn "Could not create the MITM Studio venv with $MITM_PY (missing venv/ensurepip); skipping mitm-studio MCP config"
      fi
    fi
    if [ -x "$ROOT/mcps/mitm-studio/venv/bin/python" ]; then
      "$ROOT/mcps/mitm-studio/venv/bin/python" -m pip install --quiet --upgrade pip
      if "$ROOT/mcps/mitm-studio/venv/bin/pip" install -r "$ROOT/mcps/mitm-studio/requirements.txt"; then
        if [ -x "$ROOT/mcps/mitm-studio/venv/bin/mitmproxy-mcp" ]; then
          MITM_OK=1
        else
          warn "mitmproxy-mcp entrypoint missing after install; skipping mitm-studio MCP config"
        fi
      else
        warn "MITM Studio Python dependencies failed to install; skipping mitm-studio MCP config"
      fi
    fi
  fi
else
  log "Skipping MITM Studio virtualenv (--skip-mitm)"
fi

# --------------------------------------------------------------------------- Node + npm browser MCPs + console
PW_BIN=""
CD_BIN=""
if [ "$SKIP_BROWSER_MCPS" != 1 ] || [ "$SKIP_CONSOLE" != 1 ]; then
  ensure_node
fi
if [ "$SKIP_BROWSER_MCPS" != 1 ]; then
  log "Installing Playwright MCP + Chrome DevTools MCP into mcps/npm"
  mkdir -p "$ROOT/mcps/npm"
  if npm install --global --prefix "$ROOT/mcps/npm" --no-fund --no-audit \
      @playwright/mcp@0.0.86 chrome-devtools-mcp@1.15.0; then
    [ -x "$ROOT/mcps/npm/bin/playwright-mcp" ] && PW_BIN="$ROOT/mcps/npm/bin/playwright-mcp"
    [ -x "$ROOT/mcps/npm/bin/chrome-devtools-mcp" ] && CD_BIN="$ROOT/mcps/npm/bin/chrome-devtools-mcp"
    [ -n "$PW_BIN" ] || warn "playwright-mcp binary not found after npm install"
    [ -n "$CD_BIN" ] || warn "chrome-devtools-mcp binary not found after npm install"
  else
    warn "npm install for browser MCPs failed; those MCP servers will be omitted from config.yaml"
  fi
fi

if [ "$SKIP_CONSOLE" != 1 ]; then
  log "Installing console dependencies and building console"
  if (cd "$ROOT/console" && npm ci --no-audit --no-fund && npm run build); then
    :
  else
    warn "Console build failed; keeping the bundled console/dist build"
  fi
fi
if [ ! -f "$ROOT/console/dist/index.html" ]; then
  warn "console/dist/index.html is missing; the API will start without the bundled console UI"
fi

# --------------------------------------------------------------------------- starter config
if [ ! -f "$ROOT/config.yaml" ]; then
  log "Writing starter config.yaml for this checkout"
  mkdir -p "$ROOT/secrets"
  chmod 700 "$ROOT/secrets" 2>/dev/null || true
  RT_ROOT="$ROOT" RT_CHROMIUM="${CHROMIUM:-}" RT_DOCKER_OK="$DOCKER_OK" \
  RT_MITM_OK="$MITM_OK" RT_PW_BIN="$PW_BIN" RT_CD_BIN="$CD_BIN" \
  "$ROOT/.venv/bin/python" - <<'PY'
import os
from pathlib import Path
import shlex
import yaml

root = Path(os.environ["RT_ROOT"]).resolve()
cfg = yaml.safe_load((root / "config.example.yaml").read_text(encoding="utf-8"))
if not isinstance(cfg, dict):
    raise SystemExit("config.example.yaml is not a YAML mapping")
cfg["dataDir"] = "./data"
cfg["targets"] = []
engine = cfg.setdefault("engine", {})
extra = {}

py = str(root / ".venv" / "bin" / "python")
pf_server = root / "mcps" / "proofframe-mcp" / "server.py"
if pf_server.is_file():
    extra["proofframe"] = {
        "command": f"{shlex.quote(py)} {shlex.quote(str(pf_server))}",
        "timeoutSeconds": 120,
    }

mitm_bin = root / "mcps" / "mitm-studio" / "venv" / "bin" / "mitmproxy-mcp"
if os.environ.get("RT_MITM_OK") == "1" and mitm_bin.is_file():
    extra["mitm-studio"] = {
        "command": shlex.quote(str(mitm_bin)),
        "env": {
            "MITM_STUDIO_URL": "http://127.0.0.1:8082",
            "MITM_DB": str(root / "mcps" / "mitm-studio" / "mitm_mcp_traffic.db"),
        },
        "timeoutSeconds": 60,
    }

browser = os.environ.get("RT_CHROMIUM", "").strip()
pw_bin = os.environ.get("RT_PW_BIN", "").strip()
if pw_bin:
    cmd = f"{shlex.quote(pw_bin)} --headless --no-sandbox --isolated"
    if browser:
        cmd += f" --executable-path {shlex.quote(browser)}"
    extra["playwright"] = {"command": cmd, "timeoutSeconds": 180}

cd_bin = os.environ.get("RT_CD_BIN", "").strip()
if cd_bin:
    cmd = f"{shlex.quote(cd_bin)} --headless --isolated"
    if browser:
        cmd += f" --executablePath {shlex.quote(browser)}"
    cmd += (
        " --chromeArg=--no-sandbox --chromeArg=--disable-dev-shm-usage "
        "--chromeArg=--disable-gpu --usageStatistics=false --performanceCrux=false"
    )
    extra["chrome-devtools"] = {"command": cmd, "timeoutSeconds": 180}

engine["extraMcpServers"] = extra
engine["sandboxBackend"] = "docker" if os.environ.get("RT_DOCKER_OK") == "1" else "local"
reporting = cfg.setdefault("reporting", {})
reporting["proofframeServer"] = "proofframe" if "proofframe" in extra else ""
reporting["chromiumPath"] = browser
reporting.setdefault("browserProxy", "")
reporting.setdefault("browserUserAgent", "")
reporting.setdefault("captureTimeoutSeconds", 45.0)
reporting.setdefault("maxTokens", 6000)
(root / "config.yaml").write_text(
    yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True), encoding="utf-8"
)
try:
    os.chmod(root / "config.yaml", 0o600)
except OSError:
    pass
print("Configured extraMcpServers:", ", ".join(sorted(extra)) or "(none)")
print("sandboxBackend:", engine["sandboxBackend"], "| chromium:", browser or "(not found)")
PY
  "$ROOT/.venv/bin/python" "$ROOT/run.py" validate-config -c "$ROOT/config.yaml" >/dev/null || \
    warn "Generated config.yaml failed validation; inspect it before starting"
else
  log "Keeping existing config.yaml"
fi

CONFIGURED_MCPS="$(RT_ROOT="$ROOT" "$ROOT/.venv/bin/python" -c 'import os, yaml; from pathlib import Path; cfg = yaml.safe_load((Path(os.environ["RT_ROOT"]) / "config.yaml").read_text()) or {}; print(", ".join(sorted((cfg.get("engine") or {}).get("extraMcpServers") or {})) or "(none)")' 2>/dev/null || echo "(config.yaml not readable)")"
cat <<EOF

================================================================================
RedTeam Harness installation complete: $ROOT
================================================================================
Configured MCP servers: $CONFIGURED_MCPS
  - cybersecurity-tool-enforcer: .venv/bin/cyber-tool-enforcer-mcp (and sandbox image)
  - ProofFrame MCP:              .venv/bin/python mcps/proofframe-mcp/server.py
  - MITM Studio / mitmproxy-mcp: mcps/mitm-studio/venv/bin/mitmproxy-mcp
  - Playwright / Chrome DevTools MCP: mcps/npm/bin/ (when installed)

Start the MITM Studio companion (needed for mitm-studio MCP tools):
  ./mcps/mitm-studio/start.sh

Start the harness API + built console:
  .venv/bin/python run.py serve -c config.yaml --host 127.0.0.1 --port 8013
  # open http://127.0.0.1:8013/

Then open Settings -> LLM to add your API key (or set REDTEAM_LLM_API_KEY),
and add authorized targets in Settings -> Targets.

Optional development stack (API on 8013 + Vite console on 4291):
  ./start.sh
EOF
