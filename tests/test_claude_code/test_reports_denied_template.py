"""The full template denies the Edit tool on a case's reports/ (a speed bump:
an Edit rule covers the tools that write files, so no Write( rule), and the
case-data guard still lets a command write there, as `vhir report --save`
does. Every deny rule the template installs is one vhir's uninstall takes off
(vhir's _FORENSIC_DENY_RULES, read through the installed vhir_cli), so the two
lists can't drift."""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent.parent
HOOK = ROOT / "claude-code" / "shared" / "hooks" / "case-data-guard.sh"


def _deny():
    full = json.loads((ROOT / "claude-code" / "full" / "settings.json").read_text())
    return full["permissions"]["deny"]


def test_r7_the_template_denies_the_edit_tool_on_reports():
    deny = _deny()
    assert "Edit(**/reports/**)" in deny
    assert not [r for r in deny if r.startswith("Write(") and "reports" in r]


def test_every_template_deny_rule_is_one_vhir_removes():
    from vhir_cli.commands.client_setup import _FORENSIC_DENY_RULES

    assert sorted(set(_deny()) - _FORENSIC_DENY_RULES) == []


@pytest.mark.parametrize(
    "cmd",
    ("vhir report --full --save r.md", "vhir report --status-brief --save s.md"),
)
def test_the_guard_lets_the_cli_save_a_report(cmd):
    if not os.access("/var/tmp", os.W_OK):
        pytest.skip("needs a writable /var/tmp (cases must sit outside /tmp)")
    root = Path(tempfile.mkdtemp(dir="/var/tmp", prefix="guard-"))
    try:
        case = root / "cases" / "INC-1"
        (case / "reports").mkdir(parents=True)
        (case / "findings.json").write_text("[]")
        payload = {"session_id": "s", "cwd": str(case),
                   "hook_event_name": "PreToolUse", "tool_name": "Bash",
                   "tool_input": {"command": cmd, "description": "d"},
                   "tool_use_id": "t"}  # fmt: skip
        env = {"HOME": str(root), "PATH": "/usr/bin:/bin",
               "VHIR_CASES_DIR": str(root / "cases")}  # fmt: skip
        p = subprocess.run(["bash", str(HOOK)], input=json.dumps(payload),
                           capture_output=True, text=True, cwd=case, env=env,
                           timeout=30)  # fmt: skip
        assert p.returncode == 0 and p.stdout == "" and p.stderr == "", p.stderr
    finally:
        shutil.rmtree(root)
