"""A "hook-" id is minted only by the audit hooks, so its tier follows its
writer, not the file it sits in: HOOK when any of its entries was read from
claude-code.jsonl, else SHELL, never MCP, whatever order the logs are read in
and whatever the line's "source" says. A symlinked claude-code.jsonl is not
read. Lines without an audit_id (the guard's refusal, a requested call) stay
out of every index. The hook lines are written by running the clone's own
hooks; values are synthetic."""

import json
import os

import forensic_mcp.case.manager as _mgr
import pytest
from forensic_mcp.case.manager import CaseManager
from sift_common import provenance as pv
from test_claude_code.test_codex_audit import _call, _case, _lines, _run, _transcript

ULID = "01k9x3m5q7r8s9t0v1w2x3y4z5"
PATCH = "*** Begin Patch\n*** Add File: notes.md\n+x\n*** End Patch"
OTHER = ["codex", "anything-else", "sift-mcp", "forensic-mcp", "sift-gateway"]
OTHER += ["opensearch-ingest-123", "case-dashboard"]
SHELL = [*OTHER, "not-claude-code", "claude-code.jsonl.bak"]
_MADE: dict = {}


def _hook_lines(tmp_path):
    """Each line a hook writes: shell, apply_patch, write_stdin, Lite failed
    and denied (with an audit_id), and the requested and refused lines (none)."""
    if not _MADE:
        gen = tmp_path / "gen"
        case = _case(gen)
        _run("forensic-audit.sh", _call(case), gen, "--client", "codex")
        call = _call(case, "apply_patch", PATCH)
        _run("forensic-audit.sh", call, gen, "--client", "codex")
        stop = {"hook_event_name": "Stop", "session_id": "s1", "cwd": str(case)}
        stop["transcript_path"] = str(_transcript(gen, "echo x\n"))
        _run("codex-stdin-capture.sh", stop, gen)
        failed = {"hook_event_name": "PostToolUseFailure", "error": "Exit code 1"}
        _run("forensic-audit.sh", _call(case) | failed, gen)
        denied = {"hook_event_name": "PermissionDenied", "reason": "r"}
        _run("forensic-audit.sh", _call(case) | denied, gen)
        pre = {"hook_event_name": "PreToolUse", "tool_use_id": "call_R1"}
        _run("forensic-audit.sh", _call(case) | pre, gen, "--client", "codex")
        patch = f"*** Begin Patch\n*** Update File: {case}/findings.json\n*** End Patch"
        guard = _call(case, "apply_patch", patch) | pre | {"tool_use_id": "call_G1"}
        assert _run("case-data-guard.sh", guard, gen).returncode == 2
        text = (case / "audit" / "claude-code.jsonl").read_text().splitlines()
        lines = _lines(case)
        pairs = list(zip(text, lines, strict=True))
        _MADE["hook"] = [t for t, e in pairs if "audit_id" in e]
        _MADE["none"] = [t for t, e in pairs if "audit_id" not in e]
        events = [e["event"] for e in lines]
        assert events[:5] == ["shell", "apply_patch", "write_stdin", "failed", "denied"]
        assert events[5:] == ["requested", "refused"] and len(lines) == 7, lines
        assert all(e["audit_id"].startswith("hook-") for e in lines[:5]), lines
    return _MADE["hook"], _MADE["none"]


def _id(line):
    return json.loads(line)["audit_id"]


def _bare(path):
    (path / "audit").mkdir(parents=True)
    return path


def _put(case, name, *lines, mode="a"):
    with open(case / "audit" / f"{name}.jsonl", mode) as f:
        f.writelines(x + "\n" for x in lines)


def _grade(case, aid):
    r = CaseManager()._classify_provenance([aid], case)
    (tier,) = [k for k in ("mcp", "hook", "shell", "none", "unchecked") if aid in r[k]]
    return tier


def _order(monkeypatch, cc):
    """_scanned_logs yields claude-code.jsonl first or last, or as it does."""
    if cc:
        scan = _mgr._scanned_logs
        last = cc == "last"
        key = lambda p: (p.name == "claude-code.jsonl") == last  # noqa: E731
        monkeypatch.setattr(_mgr, "_scanned_logs", lambda d: sorted(scan(d), key=key))


@pytest.mark.parametrize("name", [*SHELL, "claude-code", "file-identity"])
def test_a_hook_line_alone_grades_by_its_writer(tmp_path, name):
    hook, _ = _hook_lines(tmp_path)
    want = {"claude-code": "hook", "file-identity": "none"}.get(name, "shell")
    got = []
    for i, line in enumerate(hook):
        case = _bare(tmp_path / f"b{i}")
        _put(case, name, line)
        got.append(_grade(case, _id(line)))
    assert got == [want] * len(hook), (name, got)


@pytest.mark.parametrize("cc", [None, "first", "last"])
@pytest.mark.parametrize("link", [os.link, os.symlink])
@pytest.mark.parametrize("name", ["sift-mcp", "codex"])
def test_a_log_linked_to_the_hooks_file_stays_hook(
    tmp_path, monkeypatch, cc, link, name
):
    hook, _ = _hook_lines(tmp_path)
    _order(monkeypatch, cc)
    case = _bare(tmp_path / "c")
    _put(case, "claude-code", hook[0])
    link(case / "audit" / "claude-code.jsonl", case / "audit" / f"{name}.jsonl")
    _put(case, "claude-code", hook[1])
    assert [_grade(case, _id(x)) for x in hook[:2]] == ["hook", "hook"]


@pytest.mark.parametrize("cc", [None, "first", "last"])
@pytest.mark.parametrize("name", ["anything-else", "codex", "sift-mcp", "zz-unlisted"])
def test_a_copy_beside_the_hooks_file_stays_hook(tmp_path, monkeypatch, cc, name):
    hook, _ = _hook_lines(tmp_path)
    _order(monkeypatch, cc)
    got = []
    for i, line in enumerate(hook):
        case = _bare(tmp_path / f"d{i}")
        _put(case, "claude-code", line)
        _put(case, name, line)
        got.append(_grade(case, _id(line)))
    assert got == ["hook"] * len(hook), (name, got)


def test_the_hooks_own_lines_are_hook(tmp_path):
    hook, _ = _hook_lines(tmp_path)
    case = _bare(tmp_path / "a")
    _put(case, "claude-code", *hook)
    assert [_grade(case, _id(x)) for x in hook] == ["hook"] * len(hook)


def _backend(aid, source="sift-mcp"):
    return json.dumps({"audit_id": aid, "source": source, "tool": "run_command"})


@pytest.mark.parametrize(
    "line, want",
    [
        (_backend(f"sift-hook-20261112-{ULID}"), "mcp"),  # an examiner named hook
        (_backend(f"sift-tester-20261112-{ULID}"), "mcp"),
        (_backend(f"sift-tester-20261112-{ULID}", "claude-code-hook"), "mcp"),
        (_backend(f"hookx-tester-20261112-{ULID}"), "mcp"),  # "hook-", with the dash
    ],
)
def test_a_backend_id_in_a_backend_file_stays_mcp(tmp_path, line, want):
    case = _bare(tmp_path / "e")
    _put(case, "sift-mcp", line)
    assert _grade(case, _id(line)) == want


def test_the_id_not_the_source_field_decides(tmp_path):
    hook, _ = _hook_lines(tmp_path)
    case = _bare(tmp_path / "s")
    line = json.dumps(json.loads(hook[0]) | {"source": "sift-mcp"})
    _put(case, "sift-mcp", line)
    assert _grade(case, _id(line)) == "shell"


def test_odd_ids_beside_a_hook_line_raise_nothing(tmp_path):
    hook, _ = _hook_lines(tmp_path)
    case = _bare(tmp_path / "o")
    _put(case, "sift-mcp", hook[0], '{"audit_id": 5}', '{"audit_id": null}')
    assert _grade(case, _id(hook[0])) == "shell"


def test_a_symlinked_hooks_file_is_not_read(tmp_path):
    hook, _ = _hook_lines(tmp_path)
    case = _bare(tmp_path / "r")
    _put(case, "sift-mcp", hook[0])
    os.symlink("sift-mcp.jsonl", case / "audit" / "claude-code.jsonl")
    assert _grade(case, _id(hook[0])) == "shell"


@pytest.mark.parametrize("name", [*SHELL, "claude-code"])
def test_a_hook_lines_chain_is_never_full(tmp_path, name):
    hook, _ = _hook_lines(tmp_path)
    case = _bare(tmp_path / "f")
    _put(case, name, *hook)
    loaded = pv.load_case(case)
    grades = {pv.trace_artifact(loaded, _id(x), "ok").grade for x in hook}
    assert "FULL" not in grades, (name, grades)


def test_an_aliased_hook_lines_chain_is_never_full(tmp_path):
    hook, _ = _hook_lines(tmp_path)
    case = _bare(tmp_path / "f")
    _put(case, "claude-code", *hook)
    os.link(case / "audit" / "claude-code.jsonl", case / "audit" / "sift-mcp.jsonl")
    loaded = pv.load_case(case)
    grades = {pv.trace_artifact(loaded, _id(x), "ok").grade for x in hook}
    assert grades == {"AMBIGUOUS"}, grades


@pytest.mark.parametrize("name", [*SHELL, "claude-code", "file-identity"])
def test_lines_without_an_id_are_never_indexed(tmp_path, name):
    _, none = _hook_lines(tmp_path)
    case = _bare(tmp_path / "n")
    _put(case, name, *none)
    loaded = pv.load_case(case)
    for call in ("call_R1", "call_G1"):
        assert call not in loaded.by_id and _grade(case, call) == "none", call


def test_no_backend_file_name_starts_with_hook():
    assert not [n for n in pv.BACKEND_AUDIT_FILES if n.startswith("hook")]
    assert not pv.is_backend_audit_file("hookx-mcp.jsonl")
