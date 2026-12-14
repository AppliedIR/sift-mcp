"""run_command adds no shell: shell syntax in an argument reaches the program as written.

A grep pattern, a python -c program or an awk field such as $(NF) may hold
; && || ` $( or ${: run_command adds no shell to parse them, and the run goes
ahead. What is refused is what run_command acts on: a denied binary, a flag
that makes a tool run a command or edit in place, awk's own command
constructs, and rm of case data.
The real run_command runs in-process on a scratch case under a scratch HOME.
"""

from __future__ import annotations

import asyncio
import json
import sys

import pytest
from sift_mcp.server import create_server

PY = sys.executable
LINE = "a||b;c&&d`e${f}g $(h) end"


@pytest.fixture
def case(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VHIR_EXAMINER", "examiner1")
    for var in ("VHIR_CASE_DIR", "VHIR_AUDIT_DIR", "VHIR_ACTIVE_CASE"):
        monkeypatch.delenv(var, raising=False)
    d = tmp_path / "cases" / "case-a"
    (d / "evidence").mkdir(parents=True)
    (d / "extractions").mkdir()
    (d / "CASE.yaml").write_text("case_id: case-a\nstatus: open\n")
    (d / "findings.json").write_text("[]")
    (d / "extractions" / "data.txt").write_text(LINE + "\n")
    (home / ".vhir" / "active_case").write_text(str(d))
    return d


# (command, with {data} and {case} filled in; "runs" with its stdout, or the
# refusal's reason)
ROWS = {
    "grep-or": (["grep", "-c", "-F", "||", "{data}"], "runs", "1"),
    "grep-semicolon": (["grep", "-c", "-F", ";", "{data}"], "runs", "1"),
    "grep-and": (["grep", "-c", "-F", "&&", "{data}"], "runs", "1"),
    "grep-backquote": (["grep", "-c", "-F", "`", "{data}"], "runs", "1"),
    "grep-dollar-paren": (["grep", "-c", "-F", "$(", "{data}"], "runs", "1"),
    "grep-dollar-brace": (["grep", "-c", "-F", "${", "{data}"], "runs", "1"),
    "python-join-or": ([PY, "-c", "print('||'.join(['a', 'b']))"], "runs", "a||b"),
    "python-semicolon": ([PY, "-c", "import sys; print(2)"], "runs", "2"),
    "awk-field-expr": (["awk", "{print $(NF)}", "{data}"], "runs", "end"),
    "bash-variable": (["bash", "-c", 'x=ok; echo "v=$x"'], "runs", "v=ok"),
    "bash-brace": (["bash", "-c", 'echo "${HOME:+set}"'], "runs", "set"),
    "bash-substitution": (["bash", "-c", "echo `echo bq` $(echo dp)"], "runs", "bq dp"),
    "bash-and-or": (["bash", "-c", "true && echo y || echo n"], "runs", "y"),
    "denied-binary": (["env"], "refused", "accident guard on the program name"),
    "dangerous-flag": (["perl", "-e", "print 1"], "refused", "dangerous flag '-e'"),
    "find-exec": (
        ["find", "{case}", "-name", "x", "-execdir", "cat", "{}", ";"],
        "refused",
        "dangerous flag '-execdir'",
    ),
    "sed-in-place": (["sed", "-i", "s/a/b/", "{data}"], "refused", "flag '-i'"),
    "awk-system": (["awk", 'BEGIN{system("true")}'], "refused", "awk construct"),
    "rm-case-record": (["rm", "{case}/findings.json"], "refused", "rm in"),
}


@pytest.mark.parametrize("row", list(ROWS))
def test_shell_syntax_is_data_and_the_other_refusals_stay(case, row):
    command, outcome, expected = ROWS[row]
    data = str(case / "extractions" / "data.txt")
    argv = [a.replace("{data}", data).replace("{case}", str(case)) for a in command]
    r = asyncio.run(
        create_server().call_tool("run_command", {"command": argv, "purpose": "t"})
    )
    r = r[0] if isinstance(r, tuple) else r
    resp = json.loads(r[0].text)
    if outcome == "runs":
        assert resp["success"] is True, resp.get("error")
        assert resp["data"]["stdout"].strip() == expected
    else:
        assert resp["success"] is False
        assert expected in resp["error"]
    assert (case / "findings.json").read_text() == "[]"


def test_description_names_the_commands_the_delete_overwrite_guard_checks():
    tools = asyncio.run(create_server().list_tools())
    desc = " ".join(
        next(t for t in tools if t.name == "run_command").description.split()
    )
    assert (
        "rm, shred, unlink and truncate on a path, tee onto one, mv from or "
        "onto one, cp, install, ln and rsync onto one, rsync --delete into one "
        "or --remove-source-files from one, zip changing an archive at one, and "
        "git clean in one are refused when that path resolves to case records, "
        "audit/, evidence files or a folder that holds them."
    ) in desc
