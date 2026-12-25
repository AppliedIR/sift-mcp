"""A failed OpenSearch setup fails the install, and the summary says so.

The setup's failure was a [WARN] mid-output: the summary was silent and the
installer exited 0, leaving an opensearch backend registered with no
cluster. These run the installer's own OpenSearch block, summary and exit,
never the installer: uv, git, docker, groups, sudo, sg and the summary's
SIFT tools check are stubbed, and the setup script exits as told. The
summary's python3 (gateway.yaml, here not there) is not stubbed.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from setup_sift_script import SCRIPT, apt_helpers, top_level


def _slice(text: str, start: str, end: str | None) -> str:
    i = text.index(start)
    return text[i : text.index(end, i)] if end else text[i:]


def _install(
    tmp_path: Path, setup_exit: int, docker_group: bool, compose: str = "there"
) -> subprocess.CompletedProcess:
    """`docker_group`: docker works directly, so the setup runs as `bash`.
    Otherwise the user is added to the group and it runs through `sg`.
    `compose`: Docker Compose v2 is "there", or missing and apt then installs it
    ("apt-ok"), fails ("apt-fails") or says it did with none there ("apt-none").
    Like the real setup script, the stub's stops without Compose."""
    os_dir = tmp_path / "opensearch-mcp"
    (os_dir / "scripts").mkdir(parents=True)
    setup = os_dir / "scripts" / "setup-opensearch.sh"
    has = tmp_path / "compose"
    if compose == "there":
        has.touch()
    setup.write_text(
        "#!/usr/bin/env bash\n"
        f'[ -e "{has}" ] || {{ echo "Error: Docker Compose (v2) is not available."; exit 1; }}\n'
        f"echo SETUP-RAN\nexit {setup_exit}\n"
    )
    text = SCRIPT.read_text()
    # `docker compose version` is the client's alone: it works without the daemon
    daemon = "return 0" if docker_group else "return 1"
    docker = f'docker(){{ if [[ "$1" == compose ]]; then [ -e "{has}" ]; return; fi; {daemon}; }}'
    # sudo runs apt-get as the case says, and anything else (usermod) works
    sudo = (
        f'sudo(){{ [[ "$1" == apt-get ]] || return 0; echo "$*" >> "{tmp_path}/apt"; '
        f'case {compose} in apt-ok) touch "{has}" ;; '
        'apt-fails) echo "E: Unable to locate package ${!#}"; return 100 ;; esac; }'
    )
    harness = "\n".join(
        [
            "set -euo pipefail",
            "RED= GREEN= YELLOW= BLUE= BOLD= NC=",
            'info(){ echo "[INFO] $*"; }; ok(){ echo "[OK] $*"; }',
            'warn(){ echo "[WARN] $*"; }; err(){ echo "[ERROR] $*"; }',
            'header(){ echo "=== $* ==="; }',
            apt_helpers(),
            "uv(){ return 0; }; git(){ return 0; }; " + docker,
            "groups(){ echo examiner; }; " + sudo,
            'sg(){ bash -c "$3"; }',
            # the SIFT tools check, the summary's one timeout: it finds nothing
            # (a stub to keep the test hermetic and fast, not product behaviour)
            "timeout(){ return 1; }",
            f'HOME="{tmp_path}"; INSTALL_DIR="{tmp_path}/sift-mcp"; OPENSEARCH_MCP_DIR="$INSTALL_DIR/../opensearch-mcp"; VENV_PYTHON=python3',
            "USER=examiner; INSTALL_OPENSEARCH_FLAG=true; INSTALL_ERRORS=0; LOCKED=()",
            "REMOTE_MODE=false; GW_SERVICE_ENABLED=true; TIER_DISPLAY=x; EXAMINER_NAME=x",
            "CASE_DIR=x; GATEWAY_PORT=4508; GATEWAY_CONFIG=x; EZ_FAILED=",
            "BWRAP_FAILED=; SOCAT_FAILED=; JOIN_FAILED=; WIN_JOIN_FAILED=",
            "PLATFORM=Linux",
            # the summary reads gateway.yaml again with the installer's own GW_READ
            top_level("GW_READ"),
            _slice(text, "# --- OpenSearch MCP", "# --- OpenCTI (optional)"),
            _slice(text, "\n# Summary\n", "# Data Maintenance"),
            _slice(text, "# Exit with error", None),
        ]
    )
    (tmp_path / "sift-mcp").mkdir()
    return subprocess.run(
        ["bash", "-c", harness], capture_output=True, text=True, timeout=60
    )


@pytest.mark.parametrize("docker_group", [True, False], ids=["bash", "sg"])
def test_a_failed_setup_fails_the_install(tmp_path, docker_group):
    run = _install(tmp_path, setup_exit=1, docker_group=docker_group)
    assert "SETUP-RAN" in run.stdout, run.stdout + run.stderr
    assert run.returncode == 1, run.stdout
    summary = run.stdout[run.stdout.index("=== Installation Complete ===") :]
    rerun = f"Re-run: bash {tmp_path}/sift-mcp/../opensearch-mcp/scripts/setup-opensearch.sh"
    assert "[ERROR] OpenSearch setup failed" in summary and rerun in summary, summary


@pytest.mark.parametrize("docker_group", [True, False], ids=["bash", "sg"])
def test_a_setup_that_works_leaves_the_install_alone(tmp_path, docker_group):
    run = _install(tmp_path, setup_exit=0, docker_group=docker_group)
    assert "SETUP-RAN" in run.stdout, run.stdout + run.stderr
    assert run.returncode == 0, run.stdout
    assert "[ERROR]" not in run.stdout


@pytest.mark.parametrize("docker_group", [True, False], ids=["bash", "sg"])
def test_a_setup_without_snapshots_says_so_not_that_indexing_fails(
    tmp_path, docker_group
):
    # setup-opensearch.sh exits 3 when OpenSearch runs but snapshots aren't set up
    run = _install(tmp_path, setup_exit=3, docker_group=docker_group)
    assert "SETUP-RAN" in run.stdout, run.stdout + run.stderr
    assert run.returncode == 1, run.stdout
    script = f"{tmp_path}/sift-mcp/../opensearch-mcp/scripts/setup-opensearch.sh"
    warn = "[WARN] OpenSearch is running, but its snapshots aren't set up (see above)."
    assert warn in run.stdout
    summary = run.stdout[run.stdout.index("=== Installation Complete ===") :]
    assert (
        "[ERROR] OpenSearch snapshots aren't set up: 'vhir backup --include-opensearch'"
        f" can't save indices. Re-run: bash {script}"
    ) in summary, summary
    assert "evidence indexing won't work" not in run.stdout


@pytest.mark.parametrize("docker_group", [True, False], ids=["bash", "sg"])
def test_a_setup_stopped_over_kept_data_says_to_bring_the_password_file_back(
    tmp_path, docker_group
):
    # setup-opensearch.sh exits 4 when OpenSearch has data but no
    # ~/.vhir/opensearch.yaml: it writes no new password and names the two ways on
    run = _install(tmp_path, setup_exit=4, docker_group=docker_group)
    assert "SETUP-RAN" in run.stdout, run.stdout + run.stderr
    assert run.returncode == 1, run.stdout
    script = f"{tmp_path}/sift-mcp/../opensearch-mcp/scripts/setup-opensearch.sh"
    warn = "[WARN] OpenSearch setup stopped: it has data but no ~/.vhir/opensearch.yaml (see above)."
    assert warn in run.stdout
    summary = run.stdout[run.stdout.index("=== Installation Complete ===") :]
    assert (
        "[ERROR] OpenSearch setup stopped: put the old ~/.vhir/opensearch.yaml back, or"
        f" reset its data (see its message above). Then re-run: bash {script}"
    ) in summary, summary
    assert "[ERROR] OpenSearch setup failed" not in run.stdout


APT_COMPOSE = (
    "apt-get -o DPkg::Lock::Timeout=600 install -y --no-install-recommends"
    " docker-compose-v2"
)


def _apt(tmp_path: Path) -> list[str]:
    f = tmp_path / "apt"
    return f.read_text().splitlines() if f.exists() else []


@pytest.mark.parametrize("docker_group", [True, False], ids=["bash", "sg"])
def test_without_compose_it_is_installed_and_the_setup_runs(tmp_path, docker_group):
    run = _install(tmp_path, 0, docker_group, compose="apt-ok")
    assert _apt(tmp_path) == [APT_COMPOSE]
    assert "[OK] docker-compose-v2 installed" in run.stdout
    assert "SETUP-RAN" in run.stdout, run.stdout + run.stderr
    assert run.returncode == 0, run.stdout
    assert "[ERROR]" not in run.stdout


@pytest.mark.parametrize(
    "compose, reason",
    [
        ("apt-fails", "E: Unable to locate package docker-compose-v2"),
        ("apt-none", "apt installed it, but 'docker compose version' still fails"),
    ],
)
@pytest.mark.parametrize("docker_group", [True, False], ids=["bash", "sg"])
def test_when_compose_wont_install_the_step_stops_naming_the_package(
    tmp_path, docker_group, compose, reason
):
    run = _install(tmp_path, 0, docker_group, compose=compose)
    assert _apt(tmp_path) == [APT_COMPOSE]
    assert "SETUP-RAN" not in run.stdout
    assert "Adding examiner to docker group" not in run.stdout
    step = run.stdout[: run.stdout.index("=== Installation Complete ===")]
    assert (
        "[WARN] Could not install docker-compose-v2. OpenSearch setup skipped.\n"
        "  Install manually: sudo apt install docker-compose-v2\n"
    ) in step, step
    assert run.returncode == 1, run.stdout
    summary = run.stdout[run.stdout.index("=== Installation Complete ===") :]
    assert (
        "[ERROR] Docker Compose v2 didn't install, so OpenSearch isn't set up and"
        f" evidence indexing won't work: {reason}. Install it with 'sudo apt install"
        " docker-compose-v2', then re-run setup-sift.sh."
    ) in summary, summary
    assert "[ERROR] OpenSearch setup failed" not in run.stdout


@pytest.mark.parametrize("docker_group", [True, False], ids=["bash", "sg"])
def test_anchor_with_compose_there_apt_is_never_asked(tmp_path, docker_group):
    run = _install(tmp_path, 0, docker_group)
    assert _apt(tmp_path) == []
    assert "SETUP-RAN" in run.stdout and run.returncode == 0, run.stdout
