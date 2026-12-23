"""Detect the local environment so install advice matches the machine in use."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any


def _read_os_release() -> dict[str, str]:
    data: dict[str, str] = {}
    for path in (Path("/etc/os-release"), Path("/usr/lib/os-release")):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            data[key.strip()] = value.strip().strip('"').strip("'")
        break
    return data


def _which(name: str) -> str | None:
    return shutil.which(name)


def _sudo_passwordless() -> bool:
    """Return True when `sudo -n true` succeeds (no password prompt)."""
    if os.environ.get("CI"):
        # Never block a CI run on an interactive sudo prompt.
        pass
    sudo = _which("sudo")
    if not sudo:
        return False
    try:
        proc = subprocess.run(
            [sudo, "-n", "true"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def _tool_version(argv: list[str]) -> str | None:
    try:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=8,
            check=False,
            text=True,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    first = next((line.strip() for line in proc.stdout.splitlines() if line.strip()), "")
    return first[:200] or None


@dataclass(frozen=True)
class Environment:
    os: str
    distro: str
    distro_like: list[str]
    arch: str
    kernel: str
    is_root: bool
    sudo: bool
    sudo_passwordless: bool
    package_managers: dict[str, str] = field(default_factory=dict)
    runtimes: dict[str, str] = field(default_factory=dict)
    path: str = ""

    @property
    def is_linux(self) -> bool:
        return self.os == "linux"

    @property
    def is_macos(self) -> bool:
        return self.os == "darwin"

    @property
    def is_windows(self) -> bool:
        return self.os == "windows"

    def can_elevate(self) -> bool:
        return self.is_root or self.sudo_passwordless

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


# name -> binary candidates that identify the package/source manager
_PACKAGE_MANAGERS: dict[str, tuple[str, ...]] = {
    "apt": ("apt-get",),
    "dnf": ("dnf",),
    "yum": ("yum",),
    "pacman": ("pacman",),
    "zypper": ("zypper",),
    "apk": ("apk",),
    "brew": ("brew",),
    "snap": ("snap",),
    "flatpak": ("flatpak",),
    "nix": ("nix-env",),
    "choco": ("choco",),
    "winget": ("winget",),
    "scoop": ("scoop",),
}

# name -> (binary, version argv)
_RUNTIMES: dict[str, tuple[str, list[str]]] = {
    "python": ("python3", ["python3", "--version"]),
    "pipx": ("pipx", ["pipx", "--version"]),
    "uv": ("uv", ["uv", "--version"]),
    "go": ("go", ["go", "version"]),
    "cargo": ("cargo", ["cargo", "--version"]),
    "rustc": ("rustc", ["rustc", "--version"]),
    "node": ("node", ["node", "--version"]),
    "npm": ("npm", ["npm", "--version"]),
    "git": ("git", ["git", "--version"]),
    "docker": ("docker", ["docker", "--version"]),
    "java": ("java", ["java", "-version"]),
    "ruby": ("ruby", ["ruby", "--version"]),
    "gem": ("gem", ["gem", "--version"]),
    "php": ("php", ["php", "--version"]),
    "make": ("make", ["make", "--version"]),
    "gcc": ("gcc", ["gcc", "--version"]),
}


@lru_cache(maxsize=1)
def detect_environment(refresh: bool = False) -> Environment:
    os_release = _read_os_release()
    system = platform.system().lower()
    if system.startswith("linux"):
        os_name = "linux"
    elif system == "darwin":
        os_name = "darwin"
    elif system.startswith("win"):
        os_name = "windows"
    else:
        os_name = system

    distro = os_release.get("ID", "")
    like = os_release.get("ID_LIKE", "").split()
    if not distro and os_name == "darwin":
        distro = "macos"

    managers: dict[str, str] = {}
    for name, candidates in _PACKAGE_MANAGERS.items():
        for candidate in candidates:
            found = _which(candidate)
            if found:
                managers[name] = found
                break

    runtimes: dict[str, str] = {}
    for name, (binary, argv) in _RUNTIMES.items():
        if _which(binary):
            runtimes[name] = _tool_version(argv) or "present"

    return Environment(
        os=os_name,
        distro=distro,
        distro_like=like,
        arch=platform.machine() or "unknown",
        kernel=platform.release(),
        is_root=hasattr(os, "geteuid") and os.geteuid() == 0,
        sudo=bool(_which("sudo")),
        sudo_passwordless=_sudo_passwordless(),
        package_managers=managers,
        runtimes=runtimes,
        path=os.environ.get("PATH", ""),
    )


def has_binary(name: str) -> bool:
    return _which(name) is not None


def binary_path(name: str) -> str | None:
    return _which(name)


def probe_command(argv: list[str], timeout: int = 10) -> dict[str, Any]:
    """Run a version/probe command and return a structured result."""
    try:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
            text=True,
        )
        output = (proc.stdout or "").strip()
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "output": output[-4000:],
            "command": argv,
        }
    except FileNotFoundError:
        return {"ok": False, "returncode": None, "output": "command not found", "command": argv}
    except subprocess.TimeoutExpired:
        return {"ok": False, "returncode": None, "output": "timed out", "command": argv}
    except OSError as exc:
        return {"ok": False, "returncode": None, "output": str(exc), "command": argv}
