"""Every reader of a case's audit/claude-code.jsonl in this repo reads the hook's
new lines as it read the old ones.

The lines are the real hook's: a Bash call, and the calls the hook records
since it recorded every tool (Read, Write, an MCP call, a failed Read, a
permission prompt's "requested" line with no id), beside a Bash line in the
shape the hook wrote before ("tool" absent). Each reader: forensic-mcp's
grading (_classify_provenance) and id scans (_tool_output_ids,
_audit_entries, _next_shell_seq), what a cited id ran (_what_ran, which keys
on a command, or on a tool and what it acted on), sift_common's provenance
(load_case, trace_artifact) and the portal's withdrawal count. Values are
synthetic.
"""

import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from case_dashboard import routes
from forensic_mcp.case import manager as mgr
from forensic_mcp.case.manager import CaseManager
from sift_common import provenance as pv

ROOT = Path(__file__).parent.parent.parent
HOOK = ROOT / "claude-code" / "shared" / "hooks" / "forensic-audit.sh"
OLD = {"ts": "2026-12-01T10:00:00Z", "source": "claude-code-hook", "tool_use_id": "t0",
       "audit_id": "hook-tester-20261201-01k9x3m5q7r8s9t0v1w2x3y4z5", "command": "ls -la",
       "output_hash": "0" * 64, "output_excerpt": "x", "output_bytes": 1, "cwd": "/w",
       "session_id": "s0"}  # fmt: skip


def _call(tool, tool_input, response=None, event="PostToolUse", **kw):
    p = {"hook_event_name": event, "session_id": "s1", "tool_use_id": f"tu-{tool}",
         "cwd": "/w", "tool_name": tool, "tool_input": tool_input}  # fmt: skip
    if response is not None:
        p["tool_response"] = response
    return p | kw


CALLS = [
    _call("Bash", {"command": "vol -f mem.raw windows.pslist"}, {"stdout": "x"}),
    _call("Read", {"file_path": "/case/a.txt"}, {"type": "text"}),
    _call("Read", {"file_path": "/case/b.txt"}, {"type": "text"}),
    _call("Write", {"file_path": "/case/out.md", "content": "c"}, {"type": "create"}),
    _call("mcp__forensic-mcp__get_findings", {}, [{"type": "text"}], mcp_server="x"),
    _call("Read", {"file_path": "/case/c.txt"}, None, "PostToolUseFailure", error="e"),
    _call("Write", {"file_path": "/case/w.md"}, None, "PermissionRequest"),
]


def _case(tmp_path):
    case = tmp_path / "cases" / "INC-1"
    (case / "audit").mkdir(parents=True)
    (case / "CASE.yaml").write_text("case_id: INC-1\n")
    (tmp_path / ".vhir").mkdir()
    (tmp_path / ".vhir" / "active_case").write_text(str(case))
    with open(case / "audit" / "claude-code.jsonl", "w") as f:
        f.write(json.dumps(OLD) + "\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("VHIR_")}
    env.update(HOME=str(tmp_path), VHIR_EXAMINER="tester")
    for call in CALLS:
        r = subprocess.run(["/bin/sh", str(HOOK)], input=json.dumps(call), text=True,
                           capture_output=True, env=env, timeout=30)  # fmt: skip
        assert r.returncode == 0, r.stderr
    lines = [json.loads(x) for x in (case / "audit" / "claude-code.jsonl").open()]
    assert len(lines) == 1 + len(CALLS)
    assert "audit_id" not in lines[-1] and lines[-1]["event"] == "requested"
    return case, lines


def _ids(lines):
    return [e["audit_id"] for e in lines if "audit_id" in e]


def test_grading_puts_every_hook_id_old_and_new_in_the_hook_tier(tmp_path):
    case, lines = _case(tmp_path)
    ids = _ids(lines)
    r = CaseManager()._classify_provenance(ids, case)
    assert sorted(r["hook"]) == sorted(ids) and r["summary"] == "HOOK", r


def test_the_id_scans_find_every_id_and_skip_the_requested_line(tmp_path):
    case, lines = _case(tmp_path)
    ids = set(_ids(lines))
    assert ids <= mgr._tool_output_ids(case, every_file=True)
    assert set(mgr._audit_entries(case)) == ids
    today = datetime.now(timezone.utc).strftime("%Y%m%d")
    assert isinstance(CaseManager()._next_shell_seq(case, "tester", today), int)


def test_what_ran_keys_a_command_or_a_tool_and_what_it_acted_on(tmp_path):
    case, lines = _case(tmp_path)
    entries = mgr._audit_entries(case)
    ran = [mgr._what_ran(entries[i]) for i in _ids(lines)]
    assert ran[0] == "ls -la"  # the old line
    assert ran[1] == "vol -f mem.raw windows.pslist"
    reads = ran[2:4]
    assert reads[0].startswith("Read ") and reads[0] != reads[1]  # two paths, two keys
    assert len(set(ran)) == len(ran)  # every call its own key


def test_provenance_indexes_every_id_and_never_grades_one_full(tmp_path):
    case, lines = _case(tmp_path)
    loaded = pv.load_case(case)
    for aid in _ids(lines):
        assert aid in loaded.by_id
        assert pv.trace_artifact(loaded, aid, "ok").grade != "FULL", aid


def test_the_portal_counts_no_withdrawal_from_hook_lines(tmp_path):
    case, _ = _case(tmp_path)
    withdrawn, *_ = routes._withdrawals(case)
    assert withdrawn == []
