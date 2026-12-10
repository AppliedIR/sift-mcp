"""Codex runs the audit hook before each shell or apply_patch call too, so a
call that never completes (still running, killed, aborted, denied, rejected)
still has a line: event "requested", with what it was requested for in
"call", and no audit_id or output, since nothing has run. A call that
completes has its completion line as well, with the only audit_id; the two
match by tool_use_id. Lite registers the hook for failed and denied
commands, as Claude Code full does. The hooks run from the clone with HOME
stubbed, in the order codex/requirements.toml lists them; values are
synthetic."""

import json
import os
import re
import subprocess

import pytest
from sift_common import provenance as pv
from test_forensic_mcp.test_finding_chains import c  # noqa: F401 (a fixture)
from vhir_cli import approval_checks

from .test_codex_audit import HOOKS, ROOT, _case, _lines
from .test_codex_audit_file import _scripts
from .test_codex_requirements import TEXT, _toml

NO_OUTPUT = ("audit_id", "output_hash", "output_excerpt", "output_bytes")
PATCH = "*** Begin Patch\n*** Add File: notes.md\n+x\n*** End Patch"


def _env(tmp_path, case=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("VHIR_")}
    env.update(HOME=str(tmp_path), VHIR_EXAMINER="tester")
    env.update(VHIR_CASES_DIR=str(case.parent if case else tmp_path / "cases"))
    return env | ({"VHIR_CASE_DIR": str(case)} if case else {})


def _chain(event, tool, payload, env):
    """Each hook codex/requirements.toml runs for `event` on `tool`."""
    scripts, out = _scripts(), []
    for table in _toml(TEXT)["hooks"][event]:
        if re.search(table["matcher"], tool):
            for hook in table["hooks"]:
                name, *args = hook["command"].removeprefix("{hooks}/").split()
                r = subprocess.run(
                    ["bash", str(scripts[name]), *args],
                    input=json.dumps(payload),
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=30,
                )
                out.append(r)
    return out


def _payload(event, case, call, command="ls", tool="Bash", **kw):
    p = {"hook_event_name": event, "tool_name": tool, "tool_use_id": call}
    p.update(tool_input={"command": command}, session_id="s1", cwd=str(case))
    return p | kw


def _pre(case, call, env, command="ls", tool="Bash"):
    return _chain(
        "PreToolUse", tool, _payload("PreToolUse", case, call, command, tool), env
    )


def _post(case, call, env, command, response):
    p = _payload("PostToolUse", case, call, command, tool_response=response)
    return _chain("PostToolUse", "Bash", p, env)


def _of(lines, call):
    return [e for e in lines if e.get("tool_use_id") == call]


@pytest.mark.parametrize(
    "tool, call", [("Bash", "shell"), ("apply_patch", "apply_patch")]
)
def test_a_call_gets_its_requested_line_before_it_runs(tmp_path, tool, call):
    case = _case(tmp_path)
    command = f"ls {case}" if tool == "Bash" else PATCH
    runs = _pre(case, "call_A", _env(tmp_path), command, tool)
    assert len(runs) >= 2 and all(r.returncode == 0 for r in runs), runs
    assert not any("deny" in r.stdout.lower() for r in runs), runs
    (e,) = _of(_lines(case), "call_A")
    assert (e["event"], e["call"], e["client"]) == ("requested", call, "codex"), e
    assert e["source"] == "claude-code-hook" and not set(NO_OUTPUT) & set(e), e


def test_the_hook_is_registered_before_bash_and_apply_patch_calls():
    for tool in ("Bash", "apply_patch"):
        tables = [
            x
            for x in _toml(TEXT)["hooks"]["PreToolUse"]
            if re.search(x["matcher"], tool)
        ]
        hooks = [h for x in tables for h in x["hooks"]]
        (h,) = [
            h
            for h in hooks
            if h["command"].endswith("forensic-audit.sh --client codex")
        ]
        assert h["timeout"] == 30, h


def _completed(lines, call):
    """The reader's rule: a call with a completion line completed."""
    return any(
        e.get("event") != "requested" and "audit_id" in e for e in _of(lines, call)
    )


def test_requested_completed_and_refused_calls_read_apart(tmp_path):
    case = _case(tmp_path)
    (case / "findings.json").write_text("[]\n")
    env = _env(tmp_path)
    _pre(case, "call_F", env)  # never completes
    _pre(case, "call_Z", env, "false")
    _post(case, "call_Z", env, "false", "Process exited with code 1")
    runs = _pre(case, "call_G", env, f"echo x > {case}/findings.json")
    lines = _lines(case)
    (f,) = _of(lines, "call_F")
    assert f["event"] == "requested" and not set(NO_OUTPUT) & set(f), f
    req, done = _of(lines, "call_Z")
    assert req["event"] == "requested" and "audit_id" not in req, req
    assert done["event"] == "shell" and re.fullmatch(
        r"hook-.*-[0-9a-z]{26}", done["audit_id"]
    )
    assert 2 in [r.returncode for r in runs], runs
    g = _of(lines, "call_G")
    assert sorted((e["source"], e["event"]) for e in g) == [
        ("case-data-guard", "refused"),
        ("claude-code-hook", "requested"),
    ]
    assert not any("audit_id" in e for e in g), g
    assert [_completed(lines, x) for x in ("call_Z", "call_F", "call_G")] == [
        True,
        False,
        False,
    ]


LITE = json.loads((ROOT / "claude-code" / "lite" / "settings.json").read_text())


@pytest.mark.parametrize(
    "event, says, key",
    [
        ("PostToolUseFailure", "failed", "error"),
        ("PermissionDenied", "denied", "denial_reason"),
    ],
)
def test_lite_audits_failed_and_denied_commands(tmp_path, event, says, key):
    (block,) = LITE["hooks"][event]
    assert block["matcher"] == "*"  # every tool, as full/settings.json
    assert block["hooks"] == [
        {
            "type": "command",
            "command": '"$CLAUDE_PROJECT_DIR"/hooks/forensic-audit.sh --lite',
        }
    ]
    case = _case(tmp_path)
    p = _payload(event, case, "t1", "false", error="Exit code 1", reason="r")
    r = subprocess.run(
        ["bash", str(HOOKS / "forensic-audit.sh")],
        input=json.dumps(p),
        capture_output=True,
        text=True,
        env=_env(tmp_path),
        timeout=30,
    )
    (e,) = _lines(case)
    assert (
        r.returncode == 0 and e["event"] == says and e[key] in ("Exit code 1", "r")
    ), e


def _completed_call(c, tmp_path):  # noqa: F811
    p = c.file("evidence/p.txt", "plant-line-1\n")
    c.register(p)
    env = _env(tmp_path, c.d)
    _pre(c.d, "call_C", env, f"cat {p}")
    _post(c.d, "call_C", env, f"cat {p}", "plant-line-1")
    lines = [json.loads(x) for x in (c.d / "audit" / "claude-code.jsonl").open()]
    (done,) = [e for e in _of(lines, "call_C") if "audit_id" in e]
    return done, lines


def test_a_completed_call_is_one_evidence_entry(c, tmp_path):  # noqa: F811
    done, lines = _completed_call(c, tmp_path)
    aid = done["audit_id"]
    res, st = c.find([{"content": "plant-line-1", "audit_id": aid}])
    assert res["status"] == "STAGED", res
    case = pv.load_case(c.d)
    assert len(case.by_id[aid]) == 1 and pv._one_entry(case, aid) is None
    assert st["artifacts"][0]["provenance_grade"] != "AMBIGUOUS", st
    assert approval_checks.audit_lines(c.d, {aid})[aid][1] == 1
    checks = approval_checks.check_item(c.d, st, "finding")
    assert "ENTRY_DUPLICATE" not in [i.get("code") for i in checks["items"]], checks


def test_a_requested_only_call_cant_be_cited(c, tmp_path):  # noqa: F811
    p = _payload("PreToolUse", c.d, "call_R", "sleep 600")
    _chain("PreToolUse", "Bash", p, _env(tmp_path, c.d))
    log = c.d / "audit" / "claude-code.jsonl"
    lines = _of([json.loads(x) for x in log.open()] if log.exists() else [], "call_R")
    assert not any("audit_id" in e for e in lines), lines
    cited = {"command": "sleep 600"} | p | {k: v for e in lines for k, v in e.items()}
    for value in {v for v in cited.values() if isinstance(v, str) and v}:
        res, _ = c.find([{"content": "plant-line-1", "audit_id": value}])
        assert "isn't in the audit trail" in res.get("error", ""), (value, res)


def test_a_requested_line_sharing_the_completion_id_is_caught(c, tmp_path):  # noqa: F811
    done, _ = _completed_call(c, tmp_path)
    with open(c.d / "audit" / "claude-code.jsonl", "a") as f:
        f.write(json.dumps(done | {"event": "requested"}) + "\n")
    aid = done["audit_id"]
    assert approval_checks.audit_lines(c.d, {aid})[aid][1] == 2
    res, st = c.find([{"content": "plant-line-1", "audit_id": aid}])
    assert st["artifacts"][0]["provenance_grade"] == "AMBIGUOUS", (res, st)
