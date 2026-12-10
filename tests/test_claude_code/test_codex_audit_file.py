"""Codex's hooks write the case's audit to claude-code.jsonl only, so their
ids grade HOOK: a hook that wrote another file would grade SHELL there.
Outside a case, the audit hook writes ~/.vhir/logs/lookups.jsonl and
~/.vhir/logs/no-case-audit.jsonl, and the scan sees those too. The
scan reads every hook script codex/requirements.toml runs and counts each
.jsonl a script writes (a > or >> redirection, a tee, an open(..., "a"/"w"),
through the script's own assignments) or names in a *_FILE or *_LOG
assignment; a name only read or matched isn't counted."""

import json
import re

from forensic_mcp.case.manager import CaseManager

from .test_codex_audit import HOOKS, ROOT, _call, _case, _run, _transcript

JSONL = re.compile(r"[\w.<>-]*\.jsonl")
SET = re.compile(r"^\s*(?:export\s+|local\s+)?(\w+)\s*=(?!=)\s*(.*)")
WRITES = [
    re.compile(r"(?<![<>&0-9])[0-9&]?>>?\s*(\"[^\"]*\"|'[^']*'|[^\s;|&)]+)"),
    re.compile(r"\btee(?:\s+-a|\s+--append)?\s+(\"[^\"]*\"|'[^']*'|[^\s;|&)]+)"),
    re.compile(r"\bopen\((.+?),\s*[\"'][aw][+b]?[\"']\s*\)"),
]


def _written(text):
    """Each .jsonl name the script writes or sets in a *_FILE/*_LOG name."""
    sets = {}
    for line in text.splitlines():
        if m := SET.match(line):
            sets.setdefault(m[1], []).append(m[2])
    out = []
    for line in text.splitlines():
        if (m := SET.match(line)) and m[1].endswith(("_FILE", "_LOG")):
            out += JSONL.findall(m[2])
        for target in (t for w in WRITES for t in w.findall(line)):
            name = re.fullmatch(r"\$?\{?(\w+)\}?", target.strip("\"'"))
            values = sets.get(name[1], []) if name else [target]
            out += [n for v in values for n in JSONL.findall(v)]
    return [n.rsplit("/", 1)[-1] for n in out]


def _scripts():
    text = (ROOT / "codex" / "requirements.toml").read_text()
    names = sorted(set(re.findall(r"\{hooks\}/([\w.-]+)", text)))
    found = {p.name: p for p in ROOT.glob("claude-code/*/hooks/*") if p.name in names}
    assert sorted(found) == names, (names, found)
    return found


OUTSIDE = {"lookups.jsonl", "no-case-audit.jsonl"}  # ~/.vhir/logs, never a case


def test_every_codex_hook_writes_only_claude_code_jsonl_in_a_case():
    written = {n: _written(p.read_text()) for n, p in _scripts().items()}
    assert {n for w in written.values() for n in w} == {"claude-code.jsonl"} | OUTSIDE
    text = (HOOKS / "forensic-audit.sh").read_text()
    assert 'LOGS = os.path.expanduser("~/.vhir/logs")' in text
    for name in ("LOOKUPS_LOG", "NO_CASE_LOG"):  # written under ~/.vhir/logs only
        dirs = set(re.findall(rf"os\.path\.join\((\w+), {name}\)", text))
        assert dirs == {"LOGS"}, name
    joins = re.findall(r"os\.path\.join\((\w+), AUDIT_FILE\)", text)
    assert joins == ["audit_dir"], joins


def test_the_scan_reports_a_hook_that_writes_another_file(tmp_path):
    copy = tmp_path / "forensic-audit.sh"
    text = (HOOKS / "forensic-audit.sh").read_text()
    old = 'AUDIT_FILE = "claude-code.jsonl"'
    assert old in text
    copy.write_text(text.replace(old, 'AUDIT_FILE = "codex.jsonl"'))
    assert "codex.jsonl" in _written(copy.read_text())


def test_codex_hook_entries_are_hook_tier_in_claude_code_jsonl(tmp_path):
    case = _case(tmp_path)
    requested = _call(case) | {"hook_event_name": "PreToolUse"}
    _run("forensic-audit.sh", requested, tmp_path, "--client", "codex")
    _run("forensic-audit.sh", _call(case), tmp_path, "--client", "codex")
    t = _transcript(tmp_path, "echo x\n")
    stop = {"hook_event_name": "Stop", "session_id": "s1", "cwd": str(case)}
    stop["transcript_path"] = str(t)
    _run("codex-stdin-capture.sh", stop, tmp_path)
    patch = f"*** Begin Patch\n*** Update File: {case}/findings.json\n*** End Patch"
    pre = _call(case, "apply_patch", patch) | {"hook_event_name": "PreToolUse"}
    assert _run("case-data-guard.sh", pre, tmp_path).returncode == 2
    assert [p.name for p in (case / "audit").iterdir()] == ["claude-code.jsonl"]
    lines = [json.loads(x) for x in (case / "audit/claude-code.jsonl").open()]
    assert [e["event"] for e in lines][-1] == "refused" and len(lines) == 4, lines
    assert lines[0]["event"] == "requested" and "audit_id" not in lines[0], lines
    ids = [e["audit_id"] for e in lines if "audit_id" in e]
    r = CaseManager()._classify_provenance(ids, case)
    assert len(ids) == 2 and r["summary"] == "HOOK" and r["hook"] == ids, (r, lines)
