"""A re-run of setup-sift.sh with --remote keeps an existing gateway.yaml's host
and TLS: the health check, the client URL and the summary say what gateway.yaml
has, and the summary says --remote wasn't applied, or that gateway.yaml couldn't
be read. The join text names the address the certificate holds."""

import re
import subprocess
import sys
from pathlib import Path

from setup_sift_script import address_helpers, apt_helpers, fake_box, make_cert

TEXT = (Path(__file__).resolve().parents[1] / "setup-sift.sh").read_text()


def _between(start: str, end: str) -> str:
    return TEXT.split(start, 1)[1].split(end, 1)[0]


def _reader() -> str:
    found = re.search(r"^GW_READ='(.+)'$", TEXT, re.M)
    assert found, "no GW_READ line"
    return found.group(1)


def _read(tmp_path, text: str) -> str:
    config = tmp_path / "gateway.yaml"
    config.write_text(text)
    out = subprocess.run(
        [sys.executable, "-I", "-c", _reader(), str(config)],
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout


def test_the_reader_gives_gateway_yamls_host_and_tls_and_no_secret(tmp_path):
    keys = "api_keys:\n  vhir_gw_0123456789abcdef01234567: {}\n"
    local = "gateway:\n  host: 127.0.0.1\n  port: 4508\n" + keys
    remote = (
        "gateway:\n  host: 0.0.0.0\n  tls:\n    certfile: c.pem\n    keyfile: k.pem\n"
        + keys
    )
    assert _read(tmp_path, local) == "127.0.0.1 no\n"
    assert _read(tmp_path, remote) == "0.0.0.0 yes\n"
    assert "vhir_gw_" not in _read(tmp_path, local) + _read(tmp_path, remote)


def test_the_reader_runs_after_gateway_yaml_is_written_and_before_the_health_check():
    at = TEXT.index("GW_READ='")
    assert TEXT.index('header "Gateway Configuration"') < at < TEXT.index("HEALTH_URL=")
    assert 'read -r GW_HOST GW_TLS < <("$VENV_PYTHON" -I -c "$GW_READ"' in TEXT


def test_the_health_check_uses_the_scheme_gateway_yaml_has():
    block = _between("# Determine protocol for health check", "# Check if gateway")
    assert 'if [[ "$GW_TLS" == yes ]]; then' in block and "REMOTE_MODE" not in block


def test_the_client_url_uses_the_scheme_gateway_yaml_has():
    block = _between('header "LLM Client Configuration"', "# Prompt for client")
    assert 'if [[ "$GW_TLS" == yes ]]; then' in block and "REMOTE_MODE" not in block


def test_the_summary_names_the_gateway_gateway_yaml_has():
    block = _between('header "Installation Complete"', 'echo "Tier:')
    assert 'BIND_ADDR="${GW_HOST:--}"' in block
    assert 'if [[ "${GW_TLS:-}" == yes ]]; then' in block
    assert "REMOTE_MODE" not in block


def test_a_config_not_read_is_said_so_not_shown_as_localhost():
    assert '"$GATEWAY_CONFIG" 2>/dev/null || echo "- no")' in TEXT
    block = _between('echo "Case dir:', 'echo "Auto-start:')
    assert 'if [[ "$BIND_ADDR" == - ]]; then' in block
    assert "couldn't read $GATEWAY_CONFIG" in block and "127.0.0.1" not in block


def test_a_rerun_with_remote_on_a_config_without_tls_says_it_was_not_applied():
    block = _between('echo "Case dir:', 'echo "Auto-start:')
    assert '$REMOTE_MODE && [[ "$BIND_ADDR" != - && "${GW_TLS:-}" != yes ]]' in block
    assert "--remote not applied" in block and "docs/librechat-setup.md" in block


def test_a_fresh_install_with_remote_writes_tls_into_gateway_yaml(tmp_path):
    # Phase 9 with no gateway.yaml yet, run under bash: the file it writes reads
    # as 0.0.0.0 with TLS, so --remote applies and join codes follow.
    block = _between('header "Gateway Configuration"', "# Phase 10")
    script = tmp_path / "phase9.sh"
    script.write_text(
        "set -euo pipefail\n"
        "info() { :; }; ok() { :; }\n"
        f'VENV_PYTHON="{sys.executable}"; REMOTE_MODE=true; GATEWAY_PORT=4508\n'
        "TOKEN=vhir_gw_0123456789abcdef01234567; EXAMINER_NAME=examiner\n"
        'GATEWAY_CONFIG="$HOME/.vhir/gateway.yaml"\n'
        "INSTALL_TRIAGE=false; INSTALL_RAG=false; INSTALL_OPENCTI=false\n"
        "INSTALL_OPENSEARCH=false; OPENCTI_URL=; OPENCTI_TOKEN=\n" + block
    )
    subprocess.run(
        ["/bin/bash", str(script)],
        env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)},
        check=True,
        capture_output=True,
    )
    config = tmp_path / ".vhir" / "gateway.yaml"
    out = subprocess.run(
        [sys.executable, "-I", "-c", _reader(), str(config)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert out.stdout == "0.0.0.0 yes\n"


def test_the_join_text_names_the_static_ip_the_certificate_holds(tmp_path):
    # the join block, from the address detection to the ssh line, on a box whose route
    # out is from another address: network.yaml's static IP, the one the certificate
    # names, is the address the join URL names
    (tmp_path / ".vhir").mkdir()
    (tmp_path / ".vhir" / "network.yaml").write_text("static_ip: 203.0.113.9\n")
    make_cert(tmp_path, "IP:203.0.113.9", "DNS:localhost", "IP:127.0.0.1")
    python = fake_box(tmp_path / "box", routes={"4": "198.51.100.7"})
    vhir = tmp_path / "venv" / "bin" / "vhir"
    vhir.parent.mkdir(parents=True)
    vhir.write_text("#!/bin/bash\necho 'Join code: ABCD-EFGH (expires in 2 hours)'\n")
    vhir.chmod(0o755)
    start = TEXT.index("    # Detect host IP for join instructions")
    script = tmp_path / "join.sh"
    script.write_text(
        "set -euo pipefail\nBOLD=; NC=\n"
        'info() { echo "[INFO] $*"; }; warn() { echo "[WARN] $*"; }\n'
        "prompt_yn() { return 1; }\n"
        f'VENV_PYTHON="{python}"; VENV_DIR="{tmp_path / "venv"}"; AUTO_YES=false\n'
        "GATEWAY_CONFIG=/nonexistent/gateway.yaml; GATEWAY_PORT=4508\n"
        "GW_TLS=yes; GW_HOST=0.0.0.0; GATEWAY_READY=true\n"
        + address_helpers()
        + apt_helpers()
        + TEXT[start : TEXT.index("\nfi\n", start) + 1]
    )
    out = subprocess.run(
        ["/bin/bash", str(script)],
        env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert out.returncode == 0, out.stderr
    assert "--sift=https://203.0.113.9:4508 --code=ABCD-EFGH" in out.stdout, out.stdout
    assert "198.51.100.7" not in out.stdout, out.stdout


def test_the_docs_uninstall_route_keeps_opensearchs_password_and_stops_a_direct_gateway():
    doc = (
        Path(__file__).resolve().parents[1] / "docs" / "librechat-setup.md"
    ).read_text()
    route = doc.split("### An existing local install", 1)[1].split("###", 1)[0]
    flat = " ".join(route.split())
    assert "copy `~/.vhir/opensearch.yaml` aside" in flat
    assert "put it back before running `setup-sift.sh --remote`" in flat
    assert "On a box without systemd" in flat and "ss -ltnp 'sport = :4508'" in flat
