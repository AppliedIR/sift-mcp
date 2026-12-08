"""Configuration for sift-mcp."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from sift_common import resolve_case_dir  # noqa: F401


@dataclass
class SiftConfig:
    """Runtime configuration loaded from environment."""

    # Tool binary search paths
    tool_paths: list[str] = field(
        default_factory=lambda: [
            "/usr/local/bin",
            "/usr/bin",
            "/opt/zimmerman",
            "/opt/volatility3",
        ]
    )

    # Default execution timeout (seconds)
    default_timeout: int = 600

    # Max bytes captured from subprocess (safety limit for runaway processes)
    max_output_bytes: int = 52_428_800  # 50MB

    # Free bytes kept on a kept output's filesystem: its writing stops below it
    disk_floor_bytes: int = 2_147_483_648  # 2 GiB

    # Most bytes of one run's kept output: past it the run is stopped
    max_saved_bytes: int = 21_474_836_480  # 20 GiB

    # Max bytes of tool output returned in MCP response (~2,500 tokens)
    response_byte_budget: int = 10_240  # 10KB

    # Hayabusa install location
    hayabusa_dir: str = "/opt/hayabusa"

    # Case directory (from env)
    case_dir: str = ""

    # SMB share mount point for wintools extraction files
    share_root: str = ""

    @classmethod
    def from_env(cls) -> SiftConfig:
        cfg = cls()
        cfg.case_dir = resolve_case_dir()
        cfg.share_root = os.environ.get("VHIR_SHARE_ROOT", "")

        extra_paths = os.environ.get("SIFT_TOOL_PATHS", "")
        if extra_paths:
            cfg.tool_paths = extra_paths.split(":") + cfg.tool_paths

        timeout = os.environ.get("SIFT_TIMEOUT")
        if timeout and timeout.isdigit():
            cfg.default_timeout = int(timeout)

        hayabusa = os.environ.get("SIFT_HAYABUSA_DIR")
        if hayabusa:
            cfg.hayabusa_dir = hayabusa

        if os.environ.get("SIFT_RESPONSE_BUDGET"):
            try:
                cfg.response_byte_budget = int(os.environ["SIFT_RESPONSE_BUDGET"])
            except ValueError:
                pass

        if os.environ.get("SIFT_MAX_OUTPUT"):
            try:
                cfg.max_output_bytes = int(os.environ["SIFT_MAX_OUTPUT"])
            except ValueError:
                pass

        if os.environ.get("SIFT_DISK_FLOOR"):
            try:
                cfg.disk_floor_bytes = int(os.environ["SIFT_DISK_FLOOR"])
            except ValueError:
                pass

        if os.environ.get("SIFT_MAX_SAVED"):
            try:
                cfg.max_saved_bytes = int(os.environ["SIFT_MAX_SAVED"])
            except ValueError:
                pass

        return cfg


def get_config() -> SiftConfig:
    return SiftConfig.from_env()
