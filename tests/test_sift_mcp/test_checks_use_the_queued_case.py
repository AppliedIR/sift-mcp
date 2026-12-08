"""A run is checked against the case it was queued under, and only that case.

run_command pins the active case when it is called; a long run can start after
the examiner has switched to another case. The path and delete checks then read
the pinned case, never the case active when the run starts. Both cases sit
outside the cases dir here, so only the case checks stand between a command and
the case's data. The tool is never found, so a command that passes every check
ends in ExecutionError and nothing runs.
"""

import ast
from pathlib import Path
from unittest.mock import patch

import pytest
from sift_mcp import security
from sift_mcp.catalog import clear_catalog_cache
from sift_mcp.exceptions import ExecutionError
from sift_mcp.tools.generic import run_command

SRC = Path(security.__file__).parent


@pytest.fixture(autouse=True)
def clear_cache():
    clear_catalog_cache()
    yield
    clear_catalog_cache()


def _case(root: Path) -> Path:
    (root / "audit").mkdir(parents=True)
    (root / "evidence").mkdir()
    (root / "evidence" / "disk.E01").write_text("x")
    (root / "extractions" / "op-1").mkdir(parents=True)
    (root / "CASE.yaml").write_text(f"case_id: {root.name}\n")
    return root


@pytest.fixture
def cases(tmp_path, monkeypatch):
    (tmp_path / "cases").mkdir()
    monkeypatch.setenv("VHIR_CASES_DIR", str(tmp_path / "cases"))
    monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
    return _case(tmp_path / "case-a"), _case(tmp_path / "case-b")


def _run(command, queued: Path, active: Path):
    """Run command as a job queued under `queued` while `active` is the active case."""
    with (
        patch.object(security, "resolve_case_dir", lambda: str(active)),
        patch("sift_mcp.tools.generic.find_binary", return_value=None),
    ):
        run_command(
            command, case_dir=str(queued), cwd=str(queued / "extractions" / "op-1")
        )


def test_an_output_in_the_queued_case_passes_after_a_switch(cases):
    a, b = cases
    with pytest.raises(ExecutionError):  # every check passed
        _run(["sometool", "-o", str(a / "extractions" / "op-1" / "out.csv")], a, b)


def test_an_output_in_the_case_switched_to_is_refused(cases):
    a, b = cases
    with pytest.raises(ValueError, match="outside the case directory"):
        _run(["sometool", "-o", str(b / "extractions" / "out.csv")], a, b)


def test_rm_in_the_queued_cases_data_is_blocked_after_a_switch(cases):
    a, b = cases
    with pytest.raises(ValueError, match="Blocked"):
        _run(["rm", str(a / "evidence" / "disk.E01")], a, b)


@pytest.mark.parametrize(
    "command, refused",
    [
        (["sometool", "-o", "{a}/extractions/op-1/out.csv"], False),
        (["sometool", "-o", "{b}/extractions/out.csv"], True),
        (["rm", "{a}/evidence/disk.E01"], True),
    ],
    ids=["output-in-case", "output-in-other-case", "rm-evidence"],
)
def test_without_a_switch_the_checks_are_unchanged(cases, command, refused):
    a, b = cases
    command = [c.format(a=a, b=b) for c in command]
    with pytest.raises(ValueError if refused else ExecutionError):
        _run(command, a, a)


def _unpinned_calls(path: Path) -> list[int]:
    """Lines calling resolve_case_dir() outside an `if <name> is None:` branch."""
    tree = ast.parse(path.read_text())
    allowed = set()
    for node in ast.walk(tree):
        test = getattr(node, "test", None)
        if (
            isinstance(node, ast.If)
            and isinstance(test, ast.Compare)
            and isinstance(test.ops[0], ast.Is)
            and isinstance(test.comparators[0], ast.Constant)
            and test.comparators[0].value is None
        ):
            allowed |= {id(n) for b in node.body for n in ast.walk(b)}
    return [
        n.lineno
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and getattr(n.func, "id", None) == "resolve_case_dir"
        and id(n) not in allowed
    ]


@pytest.mark.parametrize("name", ["security.py", "executor.py"])
def test_the_active_case_is_read_only_when_no_case_was_pinned(name):
    # executor.py reads it only when case_dir is None: a call with no pin
    assert _unpinned_calls(SRC / name) == []
