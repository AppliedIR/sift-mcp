"""The install summary never prints the gateway's bearer token.

A --remote install echoed the token in its summary, so it landed in the
terminal's scrollback and any captured install log, though remote clients
join with join codes and never need it. These run the installer's own
summary block, never the installer: the SIFT tools check is stubbed, and
gateway.yaml is read again by the Python running the tests, in place of the
installer's venv Python.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from setup_sift_script import SCRIPT, top_level

TOKEN = "vhir_gw_0123456789abcdef01234567"
# gateway.yaml as the summary reads it again: a fresh --remote install's has TLS
REMOTE_YAML = (
    "gateway:\n  host: 0.0.0.0\n  port: 4508\n  tls:\n"
    "    certfile: c.pem\n    keyfile: k.pem\n"
)
LOCAL_YAML = "gateway:\n  host: 127.0.0.1\n  port: 4508\n"


def _slice(text: str, start: str, end: str) -> str:
    i = text.index(start)
    return text[i : text.index(end, i)]


def _summary(tmp_path: Path, remote: bool) -> subprocess.CompletedProcess:
    (tmp_path / ".vhir").mkdir(exist_ok=True)
    yaml = REMOTE_YAML if remote else LOCAL_YAML
    (tmp_path / ".vhir" / "gateway.yaml").write_text(yaml)
    harness = "\n".join(
        [
            "set -euo pipefail",
            "RED= GREEN= YELLOW= BLUE= BOLD= NC=",
            'info(){ echo "[INFO] $*"; }; ok(){ echo "[OK] $*"; }',
            'warn(){ echo "[WARN] $*"; }; err(){ echo "[ERROR] $*"; }',
            'header(){ echo "=== $* ==="; }',
            # the SIFT tools check, the summary's one timeout: it finds nothing
            # (a stub to keep the test hermetic and fast, not product behaviour)
            "timeout(){ return 1; }",
            f'HOME="{tmp_path}"; VENV_PYTHON="{sys.executable}"; INSTALL_ERRORS=0',
            top_level("GW_READ"),
            f"TOKEN={TOKEN}; REMOTE_MODE={'true' if remote else 'false'}",
            # gateway.yaml's host and TLS as the installer read them earlier: a
            # fresh --remote install's binds 0.0.0.0 with TLS
            f"GW_HOST={'0.0.0.0' if remote else '127.0.0.1'}; "
            f"GW_TLS={'yes' if remote else 'no'}",
            # the Phase 13 block enabled the systemd service (the run's state)
            "GW_SERVICE_ENABLED=true; TIER_DISPLAY=x; EXAMINER_NAME=x; CASE_DIR=x",
            f'GATEWAY_PORT=4508; GATEWAY_CONFIG="{tmp_path}/.vhir/gateway.yaml"',
            "OPENSEARCH_SETUP_FAILED=; OPENSEARCH_SNAPSHOTS_FAILED=; EZ_FAILED=",
            "COMPOSE_FAILED=",
            "BWRAP_FAILED=; SOCAT_FAILED=; JOIN_FAILED=; WIN_JOIN_FAILED=",
            "PLATFORM=Linux",
            top_level("OPENSEARCH_KEPT_DATA"),
            _slice(SCRIPT.read_text(), "\n# Summary\n", "# Data Maintenance"),
        ]
    )
    return subprocess.run(
        ["bash", "-c", harness], capture_output=True, text=True, timeout=60
    )


@pytest.mark.parametrize("remote", [True, False], ids=["remote", "local"])
def test_the_summary_never_prints_the_token(tmp_path, remote):
    run = _summary(tmp_path, remote)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "=== Installation Complete ===" in run.stdout, run.stdout
    assert TOKEN not in run.stdout + run.stderr, run.stdout
    assert f"Token:       stored in {tmp_path}/.vhir/gateway.yaml" in run.stdout


def test_a_remote_summary_keeps_the_join_code_and_ca_lines(tmp_path):
    run = _summary(tmp_path, remote=True)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "Gateway:     https://0.0.0.0:4508" in run.stdout, run.stdout
    assert "Remote clients use join codes instead." in run.stdout
    assert f"TLS CA certificate:\n  {tmp_path}/.vhir/tls/ca-cert.pem" in run.stdout
