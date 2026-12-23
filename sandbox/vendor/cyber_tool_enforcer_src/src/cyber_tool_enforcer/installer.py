"""Choose the right install method for the current machine and run it safely."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
from dataclasses import dataclass
from typing import Any

from .catalogue import Catalogue, load
from .environment import Environment, detect_environment, probe_command

KIND_MANAGER = {
    "apt": "apt",
    "dnf": "dnf",
    "yum": "yum",
    "pacman": "pacman",
    "zypper": "zypper",
    "apk": "apk",
    "brew": "brew",
    "snap": "snap",
    "flatpak": "flatpak",
    "nix": "nix",
    "choco": "choco",
    "winget": "winget",
    "scoop": "scoop",
}

KIND_RUNTIME = {
    "go": "go",
    "pipx": "pipx",
    "uv": "uv",
    "cargo": "cargo",
    "npm": "npm",
    "docker": "docker",
    "git": "git",
}


@dataclass
class MethodStatus:
    method: dict[str, Any]
    available: bool
    runnable: bool
    reason: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.method.get("id"),
            "kind": self.method.get("kind"),
            "command": self.method.get("command"),
            "shell": _shell(self.method.get("command")),
            "package": self.method.get("package"),
            "requires_root": bool(self.method.get("requires_root")),
            "guide": self.method.get("guide"),
            "available": self.available,
            "runnable": self.runnable,
            "reason": self.reason,
        }


def _shell(command: list[str] | None) -> str | None:
    return shlex.join(command) if command else None


def assess_method(method: dict[str, Any], env: Environment) -> MethodStatus:
    kind = method.get("kind", "manual")
    command = method.get("command")
    available = True
    reason = ""

    if kind in KIND_MANAGER:
        manager = KIND_MANAGER[kind]
        available = manager in env.package_managers
        reason = f"{manager} is {'available' if available else 'not installed'}"
    elif kind in KIND_RUNTIME:
        runtime = KIND_RUNTIME[kind]
        available = runtime in env.runtimes
        reason = f"{runtime} is {'available' if available else 'not installed'}"
    elif kind in {"manual", "binary"}:
        available = True
        reason = "manual guide"
    elif kind == "script":
        available = True
        reason = "scripted installer"
    else:
        available = True
        reason = f"unknown installer kind {kind}"

    requires_root = bool(method.get("requires_root"))
    runnable = available
    if kind in {"manual", "binary"} or command is None:
        runnable = False
        if available:
            reason = "guide only; run the documented steps"
    elif requires_root and not env.can_elevate():
        runnable = False
        reason = (
            f"{reason}; needs root/elevation and passwordless sudo is unavailable"
            if available
            else reason
        )
    if not available:
        runnable = False
    return MethodStatus(method=method, available=available, runnable=runnable, reason=reason)


def assess_tool(tool: dict[str, Any], env: Environment) -> list[MethodStatus]:
    return [assess_method(method, env) for method in tool.get("install", [])]


def select_method(
    tool: dict[str, Any], env: Environment, method_id: str | None = None
) -> tuple[MethodStatus, list[MethodStatus]]:
    statuses = assess_tool(tool, env)
    if method_id:
        for status in statuses:
            if status.method.get("id") == method_id or status.method.get("kind") == method_id:
                return status, statuses
        raise KeyError(f"unknown install method {method_id!r} for {tool['id']}")

    # 1) directly runnable with a command, 2) guide-only, 3) blocked by elevation.
    for predicate in (
        lambda s: s.runnable and s.method.get("command"),
        lambda s: s.available and not s.method.get("command"),
        lambda s: s.available,
    ):
        for status in statuses:
            if predicate(status):
                return status, statuses
    if statuses:
        return statuses[0], statuses
    raise KeyError(f"{tool['id']} has no install methods")


def _installed_binaries(tool: dict[str, Any]) -> list[dict[str, Any]]:
    found = []
    for binary in tool.get("binaries", []):
        path = shutil.which(binary)
        if path:
            found.append({"binary": binary, "path": path})
    return found


def verify(tool: dict[str, Any]) -> dict[str, Any]:
    binaries = _installed_binaries(tool)
    probes: list[dict[str, Any]] = []
    verify_spec = tool.get("verify")
    contains = (verify_spec or {}).get("contains")
    pattern = (verify_spec or {}).get("regex")
    verified = False
    version: str | None = None

    if verify_spec:
        for command in verify_spec.get("commands", []):
            probe = probe_command(command)
            ok = probe["ok"] is True
            if contains:
                ok = ok and contains.lower() in probe["output"].lower()
            if pattern:
                ok = ok and re.search(pattern, probe["output"], re.IGNORECASE) is not None
            probe["matched"] = ok
            probes.append(probe)
            if ok:
                verified = True
                first = next((line for line in probe["output"].splitlines() if line.strip()), None)
                version = first[:200] if first else version

    if not verify_spec:
        verified = bool(binaries)

    return {
        "installed": bool(binaries) or any(p.get("matched") for p in probes),
        "verified": verified and bool(binaries),
        "binaries": binaries,
        "version": version,
        "probes": probes,
    }


def plan(tool_name: str, method_id: str | None = None, catalogue: Catalogue | None = None) -> dict[str, Any]:
    catalogue = catalogue or load()
    env = detect_environment()
    tool = catalogue.get(tool_name)
    status, statuses = select_method(tool, env, method_id)

    command = status.method.get("command")
    run_command = list(command) if command else None
    needs_elevation = bool(status.method.get("requires_root")) and not env.is_root
    if run_command and needs_elevation and env.sudo:
        run_command = ["sudo", "-n", *run_command]

    return {
        "tool": {
            "id": tool["id"],
            "name": tool["name"],
            "purpose": tool["purpose"],
            "homepage": tool.get("homepage"),
        },
        "environment": env.as_dict(),
        "selected": status.as_dict(),
        "selected_command": run_command,
        "selected_shell": _shell(run_command),
        "needs_elevation": needs_elevation,
        "runnable_now": bool(status.runnable and command and (not needs_elevation or env.can_elevate())),
        "alternatives": [s.as_dict() for s in statuses if s.method.get("id") != status.method.get("id")],
        "verification": verify(tool),
    }


def install(
    tool_name: str,
    method_id: str | None = None,
    *,
    dry_run: bool = True,
    allow_root: bool = False,
    timeout: int = 1200,
    catalogue: Catalogue | None = None,
) -> dict[str, Any]:
    catalogue = catalogue or load()
    env = detect_environment()
    tool = catalogue.get(tool_name)
    status, _ = select_method(tool, env, method_id)
    planned = plan(tool_name, status.method.get("id"), catalogue=catalogue)

    result: dict[str, Any] = {
        "tool": tool["id"],
        "name": tool["name"],
        "method": status.method.get("kind"),
        "dry_run": dry_run,
        "executed": False,
        "ok": False,
        "command": planned["selected_command"],
        "shell": planned["selected_shell"],
        "guide": status.method.get("guide"),
        "before": planned["verification"],
        "output": "",
        "returncode": None,
        "verification": planned["verification"],
    }

    if dry_run:
        result["ok"] = True
        result["reason"] = "dry run; no command executed"
        return result

    command = status.method.get("command")
    if not command:
        result["reason"] = "manual installation required; follow the guide or homepage"
        return result

    argv = list(command)
    if status.method.get("requires_root") and not env.is_root:
        if not allow_root:
            result["reason"] = (
                "this method needs root; re-run with allow_root=true after reviewing the command, "
                "or run it manually"
            )
            return result
        if env.sudo_passwordless:
            argv = ["sudo", "-n", *argv]
        else:
            result["reason"] = (
                "root is required but passwordless sudo is unavailable; run the command manually: "
                + (planned["selected_shell"] or "")
            )
            return result

    try:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
            text=True,
            env=os.environ.copy(),
        )
        output = (proc.stdout or "").strip()
        result.update(
            {
                "executed": True,
                "ok": proc.returncode == 0,
                "returncode": proc.returncode,
                "output": output[-12000:],
            }
        )
    except FileNotFoundError:
        result.update({"executed": True, "ok": False, "reason": f"command not found: {argv[0]}"})
        return result
    except subprocess.TimeoutExpired:
        result.update({"executed": True, "ok": False, "reason": f"timed out after {timeout}s"})
        return result
    except OSError as exc:
        result.update({"executed": True, "ok": False, "reason": str(exc)})
        return result

    result["verification"] = verify(tool)
    if not result["ok"] and result["verification"]["installed"]:
        # Some installers exit non-zero but the binary is usable.
        result["ok"] = True
        result["reason"] = "installer exited non-zero but the tool is now installed"
    return result


def check(tool_name: str, catalogue: Catalogue | None = None) -> dict[str, Any]:
    catalogue = catalogue or load()
    tool = catalogue.get(tool_name)
    state = verify(tool)
    return {"tool": tool["id"], "name": tool["name"], **state}
