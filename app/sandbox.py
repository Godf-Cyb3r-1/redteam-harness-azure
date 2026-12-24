"""Per-agent execution sandboxes with Docker, Instabox shell and local backends.

Every agent gets its own persistent execution environment:

* ``docker``  — a dedicated Docker container (host network, workdir ``/workspace``).
* ``instabox`` — shell commands run on an Instabox machine through ``ibx.sh``
  (``ibx.sh <account> <machine> <command> <timeoutSeconds>``) in a per-agent
  remote workspace directory.
* ``local``   — shell commands run directly on the harness host in a per-agent
  workspace directory under the harness data folder.

Commands chosen by the agent run via ``sh -lc`` in that environment. The
cybersecurity-tool-enforcer MCP server runs inside the Docker container for the
Docker backend, and as a local stdio process for the local and Instabox backends.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

DEFAULT_SANDBOX_IMAGE = "redteam-harness-sandbox:latest"
DEFAULT_COMMAND_TIMEOUT = 60
# Hard safety ceiling only for the low-level sandbox API; the engine validates each
# agent-requested timeout against engine.maxSandboxSeconds (default 3600, up to 86400).
MAX_COMMAND_TIMEOUT = 86400
MAX_STDOUT = 12_000
MAX_STDERR = 6_000
SANDBOX_BACKENDS = ("docker", "instabox", "local")
SANDBOX_PROXY_ENV_KEYS = (
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
    "http_proxy", "https_proxy", "all_proxy",
)
DEFAULT_SANDBOX_NO_PROXY = (
    "127.0.0.1,localhost,::1,169.254.169.254,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
)


class SandboxError(Exception):
    """Raised when the execution sandbox cannot be created or executed."""


def sandbox_image() -> str:
    return os.environ.get("REDTEAM_SANDBOX_IMAGE", "").strip() or DEFAULT_SANDBOX_IMAGE


def _sandbox_proxy_env() -> dict[str, str]:
    """Proxy environment injected into shell sandboxes when configured."""
    proxy = os.environ.get("REDTEAM_SANDBOX_PROXY", "").strip()
    if not proxy:
        return {}
    no_proxy = os.environ.get("REDTEAM_SANDBOX_NO_PROXY", "").strip() or DEFAULT_SANDBOX_NO_PROXY
    env = {key: proxy for key in SANDBOX_PROXY_ENV_KEYS}
    env["NO_PROXY"] = no_proxy
    env["no_proxy"] = no_proxy
    return env


def _safe_name(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_.-]+", "-", value).strip("-.")
    return cleaned[:58] or "agent"


def _trim(text: str, limit: int) -> tuple[str, bool]:
    text = str(text or "")
    if len(text) <= limit:
        return text, False
    return text[:limit] + f"\n…[truncated {len(text) - limit} chars]", True


def _kill_tree(proc: subprocess.Popen[str]) -> None:
    try:
        if os.name == "posix":
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            return
    except Exception:
        pass
    try:
        proc.kill()
    except Exception:
        pass


def local_mcp_launch() -> tuple[list[str], dict[str, str]]:
    """Return the command and extra environment for a host-local MCP server."""
    override = os.environ.get("REDTEAM_TOOL_ENFORCER_MCP", "").strip()
    if override:
        return shlex.split(override), {}
    sibling = Path(sys.executable).with_name("cyber-tool-enforcer-mcp")
    if sibling.exists():
        return [str(sibling)], {}
    found = shutil.which("cyber-tool-enforcer-mcp")
    if found:
        return [found], {}
    vendor_src = Path(__file__).resolve().parents[1] / "sandbox/vendor/cyber_tool_enforcer_src/src"
    if vendor_src.is_dir():
        env: dict[str, str] = {}
        existing = os.environ.get("PYTHONPATH", "")
        env["PYTHONPATH"] = str(vendor_src) + (os.pathsep + existing if existing else "")
        return [sys.executable, "-m", "cyber_tool_enforcer.mcp_server"], env
    raise SandboxError(
        "Tool-enforcer MCP is not installed on the harness host. Install "
        "sandbox/vendor/cyber_tool_enforcer_src (pip install .) or set REDTEAM_TOOL_ENFORCER_MCP."
    )


class AgentSandbox:
    """One persistent execution environment owned by one agent."""

    def __init__(self, *, run_id: str, target_id: str, agent_id: str, image: str | None = None,
                 backend: str = "docker", instabox_machine: str = "",
                 instabox_account: str = "", instabox_script: str = "",
                 workspace_root: str | Path = ""):
        self.run_id = run_id
        self.target_id = target_id
        self.agent_id = agent_id
        self.backend = str(backend or "docker").strip().lower()
        if self.backend not in SANDBOX_BACKENDS:
            raise SandboxError(
                f"Unknown sandbox backend '{self.backend}' (expected one of {', '.join(SANDBOX_BACKENDS)})."
            )
        self.image = image or sandbox_image()
        self.name = _safe_name(f"rt-sbx-{run_id[-6:]}-{agent_id}")
        self.instabox_machine = str(instabox_machine or os.environ.get("REDTEAM_INSTABOX_MACHINE") or "").strip()
        self.instabox_account = str(instabox_account or os.environ.get("REDTEAM_INSTABOX_ACCOUNT") or "").strip()
        self.instabox_script = str(instabox_script or os.environ.get("REDTEAM_IBX_SH") or "").strip()
        self.workspace_root = (Path(workspace_root) if workspace_root
                               else Path(tempfile.gettempdir()) / "redteam-harness-workspaces")
        self.workdir = ""
        self._ibx_account = ""
        self._ibx_machine = ""
        self._started = False
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ backend helpers
    def _docker(self, args: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                ["docker", *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=timeout, check=False,
            )
        except FileNotFoundError:
            raise SandboxError("Docker CLI is not installed or not on PATH.") from None
        except subprocess.TimeoutExpired:
            raise SandboxError(f"Docker command timed out after {timeout:g}s: docker {' '.join(args[:3])}") from None

    def _resolve_ibx(self) -> tuple[str, str, str]:
        """Return (script_path, account, machine) for the Instabox backend."""
        script = self.instabox_script
        if script:
            path = Path(script).expanduser()
            if not path.is_file():
                raise SandboxError(f"Instabox shell script not found: {path}")
            script_path = str(path.resolve())
        else:
            candidates = [
                Path(__file__).resolve().parents[1].parent / "ibx.sh",
                Path(__file__).resolve().parents[1] / "ibx.sh",
            ]
            found = shutil.which("ibx.sh")
            if found:
                candidates.append(Path(found))
            script_path = next((str(p.resolve()) for p in candidates if p.is_file()), "")
            if not script_path:
                raise SandboxError(
                    "Instabox backend requires ibx.sh. Set REDTEAM_IBX_SH to the script path "
                    "or place ibx.sh next to the harness folder."
                )
        raw = self.instabox_machine.strip()
        account = self.instabox_account.strip()
        machine = ""
        if ":" in raw:
            acct, machine = (part.strip() for part in raw.split(":", 1))
            account = account or acct
        else:
            parts = raw.split()
            if len(parts) == 2:
                account = account or parts[0]
                machine = parts[1]
            elif len(parts) == 1:
                machine = parts[0]
        if not account or not machine:
            raise SandboxError(
                "Instabox backend requires an account and machine: set engine.instaboxAccount "
                "and engine.instaboxMachine, or use 'account:machine' (for example 'jrpro:tesla-box')."
            )
        return script_path, account, machine

    def _ibx_exec(self, command: str, *, timeout: int) -> dict[str, Any]:
        script, account, machine = self._resolve_ibx()
        argv = ["bash", script, account, machine, command, str(int(timeout))]
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                  timeout=timeout + 20, check=False)
        except FileNotFoundError:
            raise SandboxError("bash is not installed or not on PATH (required for ibx.sh).") from None
        except subprocess.TimeoutExpired:
            return {"exitCode": -1, "stdout": "", "stderr": f"ibx.sh timed out after {timeout + 20}s",
                    "timedOut": True, "truncated": False}
        text = (proc.stdout or "").strip()
        try:
            data = json.loads(text) if text else {}
        except Exception:
            detail = (proc.stderr or proc.stdout or "no output").strip()[:600]
            raise SandboxError(f"ibx.sh returned invalid JSON (exit {proc.returncode}): {detail}") from None
        if not isinstance(data, dict):
            raise SandboxError("ibx.sh returned a non-object JSON response.")
        if data.get("error"):
            err = data["error"]
            msg = err.get("message") if isinstance(err, dict) else str(err)
            raise SandboxError(f"Instabox exec failed: {msg}")
        return {
            "exitCode": data.get("exitCode"),
            "stdout": str(data.get("stdout") or ""),
            "stderr": str(data.get("stderr") or ""),
            "timedOut": bool(data.get("timedOut")),
            "truncated": bool(data.get("truncated")),
        }

    def _run_process(self, argv: list[str], *, timeout: float,
                     stop_event: threading.Event | None = None,
                     cwd: str | None = None, env: dict[str, str] | None = None) -> dict[str, Any]:
        started = time.monotonic()
        try:
            proc = subprocess.Popen(
                argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                encoding="utf-8", errors="replace",
                cwd=cwd, env=env, start_new_session=(os.name == "posix"),
            )
        except FileNotFoundError:
            if argv and argv[0] == "docker":
                raise SandboxError("Docker CLI is not installed or not on PATH.") from None
            raise SandboxError(f"Executable not found: {argv[0] if argv else 'unknown'}") from None
        except Exception as exc:
            raise SandboxError(f"Could not execute command: {type(exc).__name__}: {exc}") from None
        deadline = started + timeout
        result: dict[str, Any] = {
            "exitCode": None, "stdout": "", "stderr": "", "timedOut": False,
            "stopped": False, "durationMs": 0, "truncated": False,
        }
        while True:
            try:
                stdout, stderr = proc.communicate(timeout=0.2)
                result["exitCode"] = proc.returncode
                result["stdout"] = stdout or ""
                result["stderr"] = stderr or ""
                break
            except subprocess.TimeoutExpired:
                if stop_event is not None and stop_event.is_set():
                    _kill_tree(proc)
                    stdout, stderr = proc.communicate()
                    result["stopped"] = True
                    result["stdout"] = stdout or ""
                    result["stderr"] = stderr or ""
                    break
                if time.monotonic() >= deadline:
                    _kill_tree(proc)
                    stdout, stderr = proc.communicate()
                    result["timedOut"] = True
                    result["exitCode"] = -1
                    result["stdout"] = stdout or ""
                    result["stderr"] = stderr or ""
                    break
        result["durationMs"] = int((time.monotonic() - started) * 1000)
        return result

    @staticmethod
    def _finalize(result: dict[str, Any], *, timeout: float) -> dict[str, Any]:
        out, cut_out = _trim(result.get("stdout") or "", MAX_STDOUT)
        err, cut_err = _trim(result.get("stderr") or "", MAX_STDERR)
        if result.get("timedOut"):
            err = (err + f"\n[command timed out after {timeout:g}s]").strip()
        if result.get("stopped"):
            err = (err + "\n[stopped by operator]").strip()
        result["stdout"] = out
        result["stderr"] = err
        result["truncated"] = bool(cut_out or cut_err or result.get("truncated"))
        return result

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        with self._lock:
            if self._started:
                return
            if self.backend == "docker":
                # Clear a stale container with the same generated name (e.g. after a crash).
                self._docker(["rm", "-f", self.name], timeout=15)
                run_args = [
                    "run", "-d", "--rm", "--name", self.name,
                    "--network", "host",
                    "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
                    "--workdir", "/workspace",
                    "--label", "redteam.harness=true",
                    "--label", f"redteam.run={self.run_id}",
                    "--label", f"redteam.target={self.target_id}",
                    "--label", f"redteam.agent={self.agent_id}",
                ]
                for key, value in _sandbox_proxy_env().items():
                    run_args.extend(["--env", f"{key}={value}"])
                run_args.extend([self.image, "sleep", "infinity"])
                result = self._docker(run_args, timeout=60)
                if result.returncode != 0:
                    detail = (result.stderr or result.stdout or "docker run failed").strip()[:600]
                    raise SandboxError(
                        f"Could not start sandbox container from image '{self.image}': {detail}"
                    )
                self.workdir = "/workspace"
                self._started = True
                return
            if self.backend == "local":
                root = self.workspace_root / _safe_name(self.run_id[-6:]) / _safe_name(self.agent_id)
                root.mkdir(parents=True, exist_ok=True)
                self.workdir = str(root.resolve())
                self._started = True
                return
            # instabox
            script, account, machine = self._resolve_ibx()
            self._ibx_account, self._ibx_machine = account, machine
            self.workdir = f"/tmp/{self.name}"
            res = self._ibx_exec(f"mkdir -p {shlex.quote(self.workdir)}", timeout=30)
            if res.get("timedOut") or res.get("exitCode") not in (0, None):
                detail = (res.get("stderr") or res.get("stdout") or "mkdir failed").strip()[:400]
                raise SandboxError(f"Could not prepare Instabox workspace '{self.workdir}': {detail}")
            self._started = True

    def exec(self, command: str, *, timeout_seconds: int | float = DEFAULT_COMMAND_TIMEOUT,
             stop_event: threading.Event | None = None) -> dict[str, Any]:
        if not command or not str(command).strip():
            raise SandboxError("Sandbox command is empty.")
        self.start()
        try:
            timeout = float(timeout_seconds or DEFAULT_COMMAND_TIMEOUT)
        except Exception:
            timeout = float(DEFAULT_COMMAND_TIMEOUT)
        timeout = max(1.0, min(timeout, float(MAX_COMMAND_TIMEOUT)))
        started = time.monotonic()
        if self.backend == "docker":
            result = self._run_process(
                ["docker", "exec", "-i", self.name, "sh", "-lc", str(command)],
                timeout=timeout, stop_event=stop_event,
            )
            return self._finalize(result, timeout=timeout)
        if self.backend == "local":
            proxy_env = _sandbox_proxy_env()
            env = {**os.environ, **proxy_env} if proxy_env else None
            result = self._run_process(
                ["sh", "-lc", str(command)], timeout=timeout, stop_event=stop_event,
                cwd=self.workdir, env=env,
            )
            return self._finalize(result, timeout=timeout)
        # instabox: run the command inside the per-agent remote workspace through ibx.sh
        remote = f"cd {shlex.quote(self.workdir)} && {{ {command}; }}"
        script, account, machine = self._resolve_ibx()
        argv = ["bash", script, account, machine, remote, str(int(timeout))]
        result = self._run_process(argv, timeout=timeout + 20, stop_event=stop_event)
        if result.get("stopped"):
            result["durationMs"] = int((time.monotonic() - started) * 1000)
            return self._finalize(result, timeout=timeout)
        if result.get("timedOut"):
            result["durationMs"] = int((time.monotonic() - started) * 1000)
            return self._finalize(result, timeout=timeout)
        text = (result.get("stdout") or "").strip()
        try:
            data = json.loads(text) if text else {}
        except Exception:
            detail = (result.get("stderr") or result.get("stdout") or "no output").strip()[:600]
            raise SandboxError(f"ibx.sh returned invalid JSON: {detail}") from None
        if not isinstance(data, dict):
            raise SandboxError("ibx.sh returned a non-object JSON response.")
        if data.get("error"):
            err = data["error"]
            msg = err.get("message") if isinstance(err, dict) else str(err)
            raise SandboxError(f"Instabox exec failed: {msg}")
        parsed = {
            "exitCode": data.get("exitCode"),
            "stdout": str(data.get("stdout") or ""),
            "stderr": str(data.get("stderr") or ""),
            "timedOut": bool(data.get("timedOut")),
            "stopped": False,
            "truncated": bool(data.get("truncated")),
            "durationMs": int((time.monotonic() - started) * 1000),
        }
        return self._finalize(parsed, timeout=timeout)

    def mcp_command(self) -> tuple[list[str], dict[str, str]] | None:
        """Command to run the tool-enforcer MCP for this backend (None = docker exec inside)."""
        if self.backend == "docker":
            return None
        return local_mcp_launch()

    def remove(self) -> None:
        with self._lock:
            if not self._started:
                return
            self._started = False
            if self.backend == "docker":
                try:
                    self._docker(["rm", "-f", self.name], timeout=20)
                except Exception:
                    pass
                return
            if self.backend == "local":
                try:
                    if self.workdir:
                        shutil.rmtree(self.workdir, ignore_errors=True)
                except Exception:
                    pass
                return
            try:
                if self.workdir:
                    self._ibx_exec(f"rm -rf {shlex.quote(self.workdir)}", timeout=20)
            except Exception:
                pass
