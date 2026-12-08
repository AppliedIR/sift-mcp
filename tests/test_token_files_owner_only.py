"""The files the installers write a token into are their owner's alone (0600)
before the token goes in, whatever umask the install runs under and whatever
mode a file already had: never wider, not even until a chmod after the write.

- setup-sift.sh: a new gateway.yaml (the gateway's own key), and an existing
  one that a re-run adds backends to (a threat-intel token among them).
- quickstart-lite.sh: .mcp.json, new or already there, when its core entries
  are merged in, and when an optional server's entry (a token among them) is
  added.

The installers' own blocks run in tmp_path under umask 022. Python started by
them loads a sitecustomize that records the mode of each file json.dump or
yaml.dump writes into, as the write starts. Tokens are dummies.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys

import pytest
from test_quickstart_lite_no_loss import ADD_ALL, INTERACTIVE, SCRIPT, TOKENS, _phase5
from test_setup_sift_opencti_merge import GENERATE, MERGE

# json.dump and yaml.dump record "<mode> <path>" in $REC as each write starts
SITECUSTOMIZE = """\
import json, os, stat

def _recording(dump):
    def recorded(obj, stream=None, *a, **k):
        fileno = getattr(stream, "fileno", None)
        if fileno is not None:
            fd = fileno()
            mode = stat.S_IMODE(os.fstat(fd).st_mode)
            # by its path: a stream from os.fdopen is named by its fd number
            path = os.readlink(f"/proc/self/fd/{fd}")
            with open(os.environ["REC"], "a") as rec:
                rec.write(f"{mode:o} {path}\\n")
        return dump(obj, stream, *a, **k)
    return recorded

json.dump = _recording(json.dump)
try:
    import yaml
except ImportError:
    pass
else:
    yaml.dump = _recording(yaml.dump)
"""

GW_TOKEN = "vhir_gw_" + "0" * 24
CTI_TOKEN = "dummy-not-a-real-token-0000"


def _recorder(tmp_path) -> dict:
    """The environment that loads the recorder; its log starts empty."""
    site = tmp_path / "site"
    site.mkdir()
    (site / "sitecustomize.py").write_text(SITECUSTOMIZE)
    rec = tmp_path / "writes.log"
    rec.write_text("")
    return {"PYTHONPATH": str(site), "REC": str(rec)}


def _writes(env: dict) -> list[tuple[str, str]]:
    with open(env["REC"]) as f:
        return [tuple(line.rstrip("\n").split(" ", 1)) for line in f]


def _mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def _bash(tmp_path, body: str, env: dict) -> subprocess.CompletedProcess:
    run = tmp_path / "block.sh"
    run.write_text("umask 022\n" + body)
    return subprocess.run(
        ["/bin/bash", str(run)],
        env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), **env},
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
    )


# ---- setup-sift.sh: gateway.yaml ----


def _gateway_block(tmp_path, config, block, env) -> subprocess.CompletedProcess:
    return _bash(
        tmp_path,
        "\n".join(
            [
                "set -euo pipefail",
                'info() { echo "INFO $*"; }; ok() { echo "OK $*"; }',
                f'GATEWAY_CONFIG="{config}"; VENV_PYTHON="{sys.executable}"',
                f'REMOTE_MODE=false; TOKEN="{GW_TOKEN}"',
                'GATEWAY_PORT=4508; EXAMINER_NAME="tester"',
                "INSTALL_TRIAGE=false; INSTALL_RAG=false; INSTALL_OPENSEARCH=false",
                'INSTALL_OPENCTI=true; OPENCTI_URL="https://cti.example.test"',
                f'OPENCTI_TOKEN="{CTI_TOKEN}"',
                block,
            ]
        ),
        env,
    )


def test_a_new_gateway_yaml_is_0600_before_its_key_goes_in(tmp_path):
    config = tmp_path / "gateway.yaml"
    env = _recorder(tmp_path)
    p = _gateway_block(tmp_path, config, GENERATE, env)
    assert p.returncode == 0, p.stdout + p.stderr
    assert GW_TOKEN in config.read_text()
    assert _writes(env) == [("600", str(config))]
    assert _mode(config) == 0o600


def test_a_re_run_makes_an_existing_0644_gateway_yaml_0600_before_it_writes(tmp_path):
    """A re-run adds the threat-intel backend, its token with it, to a
    gateway.yaml someone left at 0644."""
    config = tmp_path / "gateway.yaml"
    config.write_text(
        f"api_keys:\n  {GW_TOKEN}:\n    examiner: tester\n"
        "backends:\n  sift-mcp:\n    type: stdio\n"
    )
    config.chmod(0o644)
    env = _recorder(tmp_path)
    p = _gateway_block(tmp_path, config, MERGE, env)
    assert p.returncode == 0, p.stdout + p.stderr
    assert CTI_TOKEN in config.read_text() and GW_TOKEN in config.read_text()
    assert _writes(env) == [("600", str(config))]
    assert _mode(config) == 0o600


def test_a_re_run_with_every_backend_present_leaves_gateway_yaml_0600(tmp_path):
    """A re-run that has nothing to add writes nothing, and the 0644
    gateway.yaml it found is its owner's alone (0600) after, byte for byte as
    it was."""
    config = tmp_path / "gateway.yaml"
    entry = "    type: stdio\n"
    config.write_text(
        f"api_keys:\n  {GW_TOKEN}:\n    examiner: tester\n"
        "backends:\n"
        "  forensic-mcp:\n    type: stdio\n"
        "    args: [-m, forensic_mcp, --deferred-tools]\n"
        + "".join(
            f"  {name}:\n{entry}"
            for name in ("sift-mcp", "case-mcp", "report-mcp", "threatintel-mcp")
        )
        + "# the examiner's own note\n"
    )
    config.chmod(0o644)
    before = config.read_bytes()
    env = _recorder(tmp_path)
    p = _gateway_block(tmp_path, config, MERGE, env)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "All expected backends already present." in p.stdout
    assert _writes(env) == []
    assert config.read_bytes() == before
    assert _mode(config) == 0o600


# ---- quickstart-lite.sh: .mcp.json ----

_m = SCRIPT.index('"$VENV_PYTHON" -c "\nimport json, sys, os\n\nmanaged')
CORE_MERGE = SCRIPT[_m : SCRIPT.index("\n# =====", _m)]


@pytest.mark.parametrize("existing", [None, "0644", "0600"])
def test_the_core_merge_writes_mcp_json_at_0600(tmp_path, existing):
    mcp = tmp_path / ".mcp.json"
    if existing:
        mcp.write_text('{"mcpServers": {"mine": {}}}\n')
        mcp.chmod(int(existing, 8))
    env = _recorder(tmp_path)
    p = _bash(
        tmp_path,
        "set -euo pipefail\n"
        'ok() { echo "OK $1"; }; warn() { echo "WARN $1"; }; '
        'fail() { echo "FAIL $1"; exit 1; }\n'
        f"VENV_PYTHON={json.dumps(shutil.which('python3'))}\n"
        f"MCP_JSON='{mcp}'\n"
        "_MANAGED_SERVERS='[\"forensic-rag\"]'\n"
        '_NEW_CORE=\'{"mcpServers": {"forensic-rag": {"command": "x"}}}\'\n'
        + CORE_MERGE,
        env,
    )
    assert p.returncode == 0 and "preserved" in p.stdout, p.stdout + p.stderr
    assert "forensic-rag" in json.loads(mcp.read_text())["mcpServers"]
    assert _writes(env) == [("600", str(mcp))]
    assert _mode(mcp) == 0o600


def test_an_optional_servers_token_goes_into_a_0600_mcp_json(tmp_path):
    """OpenCTI's and REMnux's entries, each with its token, are added to a
    .mcp.json left at 0644: each write is to the file at 0600."""
    env = _recorder(tmp_path)
    old = os.umask(0o022)
    try:
        rc, out, mcp = _phase5(
            tmp_path, '{"mcpServers": {"mine": {}}}\n', ADD_ALL, **INTERACTIVE, **env
        )
    finally:
        os.umask(old)
    assert rc == 0, out
    text = mcp.read_text()
    assert all(t in text for t in TOKENS)
    writes = [w for w in _writes(env) if w[1] == str(mcp)]
    assert len(writes) >= 2 and {m for m, _ in writes} == {"600"}, writes
    assert _mode(mcp) == 0o600
