"""A setup-sift re-run gives an existing forensic-mcp entry --deferred-tools.

The flag came in after v0.5.1: a box first installed before it kept a
forensic-mcp entry without it through every upgrade, so forensic-mcp ran in
resources mode, without the six tools the shipped text names. The merge adds
the flag to an entry that names neither mode flag and changes nothing else in
it or in any other entry; an entry that names a mode (--resources is the
examiner's own choice, or --deferred-tools already) leaves the file as it was.
Runs the installer's own merge block in tmp_path on dummy configs, and this
tree's forensic-mcp argument parsing in a subprocess.
"""

import json
import subprocess
import sys
from pathlib import Path

import yaml

TREE = Path(__file__).resolve().parent.parent
SCRIPT = (TREE / "setup-sift.sh").read_text()
_start = SCRIPT.rindex(
    'if [[ -f "$GATEWAY_CONFIG" ]]; then',
    0,
    SCRIPT.index("Existing gateway config found"),
)
_end = SCRIPT.index("MERGE_EOF\n", SCRIPT.index("<< 'MERGE_EOF'", _start)) + len(
    "MERGE_EOF\n"
)
MERGE = SCRIPT[_start:_end] + "fi\n"

# The tools registered only in tools mode that the shipped text names
SIX = {
    "get_investigation_framework",
    "list_playbooks",
    "get_playbook",
    "get_tool_guidance",
    "get_corroboration_suggestions",
    "get_checkpoint_requirements",
}
ENV = {
    "VHIR_CASE_DIR": "${VHIR_CASE_DIR}",
    "VHIR_ACTIVE_CASE": "${VHIR_ACTIVE_CASE}",
    "VHIR_EXAMINER": "${VHIR_EXAMINER}",
}

# This tree's packages, ahead of any installed copy
PATHS = [
    str(TREE / "packages" / name / "src")
    for name in ("forensic-mcp", "sift-common", "forensic-knowledge")
]
# Parses the args as forensic-mcp's main() does, with the server stubbed, then
# lists the tools a server in that mode registers
PROBE = """
import asyncio, json, sys
paths, args = json.loads(sys.argv[1])
sys.path[:0] = paths
from forensic_mcp import __main__ as entry
from forensic_mcp.server import create_server
seen = []
class _Server:
    def run(self):
        pass
def _create(reference_mode):
    seen.append(reference_mode)
    return _Server()
entry.setup_logging = lambda *a, **k: None
entry.create_server = _create
sys.argv = ["forensic_mcp", *args]
entry.main()
tools = asyncio.run(create_server(reference_mode=seen[0]).list_tools())
names = sorted(t.name for t in tools)
print(json.dumps({"file": entry.__file__, "mode": seen[0], "names": names}))
"""


def _entry(module, *extra, **env):
    return {
        "type": "stdio",
        "command": "/opt/dummy-venv/bin/python",
        "args": ["-m", module, *extra],
        "env": {**ENV, **env},
        "enabled": True,
    }


def _config(*forensic_extra):
    """A gateway.yaml as v0.5.0 wrote it (no flag), or with forensic_extra."""
    cases = {"VHIR_CASES_DIR": "${VHIR_CASES_DIR}"}
    return {
        "gateway": {"host": "127.0.0.1", "port": 4508},
        "api_keys": {"vhir_gw_000000000000000000000000": {"examiner": "tester"}},
        "backends": {
            "forensic-mcp": _entry("forensic_mcp", *forensic_extra, **cases),
            "sift-mcp": _entry("sift_mcp"),
            "case-mcp": _entry("case_mcp", **cases),
            "report-mcp": _entry("report_mcp", **cases),
        },
    }


def _merge(tmp_path, existing):
    config = tmp_path / "gateway.yaml"
    config.write_text(yaml.safe_dump(existing, sort_keys=False))
    before = config.read_bytes()
    body = "\n".join(
        [
            "set -euo pipefail",
            'info() { echo "INFO $*"; }',
            f'GATEWAY_CONFIG="{config}"; VENV_PYTHON="{sys.executable}"',
            'OPENCTI_URL=""; OPENCTI_TOKEN=""',
            MERGE,
        ]
    )
    p = subprocess.run(
        ["bash", "-c", body],
        env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)},
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert p.returncode == 0, p.stdout + p.stderr
    return before, config.read_bytes(), p.stdout


def _launch(tmp_path, args):
    """The mode this tree's forensic-mcp starts in with the entry's args, and
    the tools it then registers."""
    p = subprocess.run(
        [sys.executable, "-I", "-c", PROBE, json.dumps([PATHS, args[2:]])],
        env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)},
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert p.returncode == 0, p.stdout + p.stderr
    got = json.loads(p.stdout.strip().splitlines()[-1])
    assert got["file"].startswith(PATHS[0]), got["file"]  # this tree's copy
    return got["mode"], set(got["names"])


def test_a_v050_forensic_mcp_entry_gains_the_flag_on_a_rerun(tmp_path):
    old = _config()
    _, after, out = _merge(tmp_path, old)
    entry = yaml.safe_load(after)["backends"]["forensic-mcp"]
    assert entry["args"] == ["-m", "forensic_mcp", "--deferred-tools"], out
    was = old["backends"]["forensic-mcp"]
    rest = {k: v for k, v in entry.items() if k != "args"}
    assert rest == {k: v for k, v in was.items() if k != "args"}
    assert "--deferred-tools" in out


def test_the_flag_only_path_prints_one_line_naming_the_change(tmp_path):
    old = _config()
    _, after, out = _merge(tmp_path, old)
    line = (
        f"  Updated {tmp_path / 'gateway.yaml'}: set forensic-mcp to tools mode"
        " (--deferred-tools). Comments in that file are not kept."
    )
    said = [s for s in out.splitlines() if not s.startswith("INFO ")]
    assert said == [line], out
    was = old["backends"]["forensic-mcp"]
    want = {**was, "args": [*was["args"], "--deferred-tools"]}
    assert yaml.safe_load(after)["backends"]["forensic-mcp"] == want


def test_the_other_entries_and_keys_are_unchanged(tmp_path):
    old = _config()
    _, after, _ = _merge(tmp_path, old)
    new = yaml.safe_load(after)
    for name in ("sift-mcp", "case-mcp", "report-mcp"):
        assert new["backends"][name] == old["backends"][name], name
    assert new["gateway"] == old["gateway"] and new["api_keys"] == old["api_keys"]
    assert list(new["backends"]) == list(old["backends"])


def test_an_entry_with_the_flag_is_left_byte_for_byte(tmp_path):
    before, after, out = _merge(tmp_path, _config("--deferred-tools"))
    assert after == before
    assert "All expected backends already present." in out


def test_a_resources_entry_is_left_byte_for_byte_and_its_args_parse(tmp_path):
    before, after, out = _merge(tmp_path, _config("--resources"))
    assert after == before
    assert "All expected backends already present." in out
    args = yaml.safe_load(after)["backends"]["forensic-mcp"]["args"]
    assert _launch(tmp_path, args)[0] == "resources"


def test_the_upgraded_entry_serves_the_six_names_the_text_uses(tmp_path):
    old = _config()
    mode, names = _launch(tmp_path, old["backends"]["forensic-mcp"]["args"])
    assert mode == "resources" and not names >= SIX  # the defect
    _, after, _ = _merge(tmp_path, old)
    args = yaml.safe_load(after)["backends"]["forensic-mcp"]["args"]
    mode, names = _launch(tmp_path, args)
    assert mode == "tools" and names >= SIX
