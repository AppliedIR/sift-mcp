"""Environment detection: WSL, SIFT version, tool availability."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path

logger = logging.getLogger(__name__)


def is_wsl() -> bool:
    """Detect if running under WSL."""
    try:
        with open("/proc/version") as f:
            return "microsoft" in f.read().lower()
    except (FileNotFoundError, PermissionError, OSError) as e:
        logger.debug("Cannot read /proc/version for WSL detection: %s", e)
        return False


def get_sift_version() -> str | None:
    """Detect SIFT workstation version if installed."""
    version_file = Path("/etc/sift-version")
    try:
        if version_file.exists():
            return version_file.read_text().strip()
    except OSError as e:
        logger.debug("Cannot read SIFT version file: %s", e)
    # Check cast package
    try:
        result = subprocess.run(
            ["cast", "--version"], capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        logger.debug("SIFT cast version check failed: %s", e)
    except OSError as e:
        logger.debug("SIFT cast version check OS error: %s", e)
    return None


# Commands this package installs (pyproject [project.scripts]) that run_command runs
OWN_COMMANDS = frozenset({"vhir-mount-image"})


def find_binary(name: str, extra_paths: list[str] | None = None) -> str | None:
    """Find a binary on PATH or in common forensic tool locations."""
    # shutil.which checks PATH
    found = shutil.which(name)
    if found:
        return found

    # This package's own commands are next to its Python, which the gateway's
    # PATH needn't name: only those, never the rest of the venv (vhir, pip)
    if name in OWN_COMMANDS and extra_paths is None:
        candidate = Path(sys.executable).parent / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)

    # Check extra paths
    search_paths = extra_paths or [
        "/usr/local/bin",
        "/opt/zimmerman",
        "/opt/volatility3",
        "/opt/hayabusa",
    ]
    for d in search_paths:
        candidate = Path(d) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)

    return None


def get_environment_info() -> dict:
    """Collect environment information for diagnostics."""
    return {
        "wsl": is_wsl(),
        "sift_version": get_sift_version(),
        "platform": os.uname().sysname,
        "python": os.sys.version,
    }
