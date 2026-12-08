"""sift-mcp's commands protect the same case records as the Bash case-data
guard: the two lists are equal. The evidence registry's lock file is one: it
can't be deleted, overwritten or moved away. Another file at the case root
stays allowed."""

import re
from pathlib import Path
from unittest.mock import patch

import pytest
from sift_mcp import security
from sift_mcp.catalog import clear_catalog_cache
from sift_mcp.tools.generic import run_command

GUARD = (
    Path(__file__).parent.parent.parent
    / "claude-code"
    / "shared"
    / "hooks"
    / "case-data-guard.sh"
)


def test_sift_mcp_protects_the_records_the_bash_guard_protects():
    block = GUARD.read_text().split("\nRECORDS = {", 1)[1].split("}", 1)[0]
    guard = set(re.findall(r'"([^"]+)"', block))
    assert "findings.json" in guard, block  # the list was read
    assert set(security._CASE_RECORDS) == guard, (
        f"only sift-mcp: {sorted(set(security._CASE_RECORDS) - guard)}; "
        f"only the guard: {sorted(guard - set(security._CASE_RECORDS))}"
    )


@pytest.fixture
def case(tmp_path, monkeypatch):
    d = tmp_path / "cases" / "case-a"
    (d / "DELETE").mkdir(parents=True)
    (d / "CASE.yaml").write_text("case_id: case-a\n")
    (d / "evidence.json.lock").write_text("")
    (d / "notes.txt").write_text("x\n")
    monkeypatch.setenv("VHIR_CASES_DIR", str(tmp_path / "cases"))
    monkeypatch.setattr(security, "resolve_case_dir", lambda: str(d))
    return d


COMMANDS = [["rm"], ["cp", "/etc/hostname"], ["mv"]]


def _argv(case, cmd, name):
    target = str(case / name)
    if cmd == ["mv"]:
        return ["mv", target, str(case / "DELETE")]
    return cmd + [target]


@pytest.mark.parametrize("cmd", COMMANDS, ids=["rm", "cp onto", "mv away"])
def test_the_evidence_lock_is_a_case_record(case, cmd):
    with pytest.raises(ValueError, match="Blocked"):
        security.validate_case_data_targets(_argv(case, cmd, "evidence.json.lock"))


HOST_RECORDS = [
    "host-observations.jsonl",
    "host-decisions.jsonl",
    "host-ops.json",
    "host-dictionary.yaml",
]


@pytest.mark.parametrize("name", HOST_RECORDS)
@pytest.mark.parametrize("cmd", COMMANDS, ids=["rm", "cp onto", "mv away"])
def test_a_host_record_is_a_case_record(case, cmd, name):
    (case / name).write_text("x\n")
    with pytest.raises(ValueError, match="Blocked"):
        security.validate_case_data_targets(_argv(case, cmd, name))


@pytest.mark.parametrize("cmd", COMMANDS, ids=["rm", "cp onto", "mv away"])
def test_another_file_at_the_case_root_is_not(case, cmd):
    security.validate_case_data_targets(_argv(case, cmd, "notes.txt"))


@pytest.fixture
def tool_case(case, tmp_path, monkeypatch):
    """The case, for a command sent through run_command."""
    clear_catalog_cache()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "work.txt").write_text("w\n")
    yield case
    clear_catalog_cache()


def _through_run_command(argv):
    """run_command's answer, the command itself not run: "refused" (by the
    case-data check, before anything ran) or "allowed"."""
    ran = []

    def fake(cmd, **kw):
        ran.append(cmd)
        return {"exit_code": 0, "stdout": "", "stderr": "", "stdout_total_bytes": 0}

    with (
        patch(
            "sift_mcp.tools.generic.find_binary", side_effect=lambda b: "/usr/bin/" + b
        ),
        patch("sift_mcp.tools.generic.execute", side_effect=fake),
    ):
        try:
            run_command(argv)
        except ValueError as exc:
            assert not ran and "would delete or overwrite case data" in str(exc), exc
            return "refused"
    assert ran
    return "allowed"


@pytest.mark.parametrize("name", ["evidence.json.lock", *HOST_RECORDS])
@pytest.mark.parametrize("how", ["cp onto", "mv away"])
def test_run_command_neither_overwrites_nor_moves_the_record(tool_case, name, how):
    (tool_case / name).write_text("x\n")
    target = str(tool_case / name)
    if how == "cp onto":
        argv = ["cp", str(tool_case.parent.parent / "work.txt"), target]
    else:
        argv = ["mv", target, str(tool_case / "DELETE")]
    assert _through_run_command(argv) == "refused"


def test_run_command_moves_another_file_at_the_case_root_away(tool_case):
    argv = ["mv", str(tool_case / "notes.txt"), str(tool_case / "DELETE")]
    assert _through_run_command(argv) == "allowed"
