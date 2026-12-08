"""Coverage rows for three branches of the save's
grounding that no other row reaches: a value made only of the punctuation a
sentence ends with, a TODO id cited while todos.json can't be read, and an
evidence registry that can't be read. All values are synthetic."""

from __future__ import annotations

import pytest

from .test_report_grounded import SHA_EVIDENCE, _finding, _refused, _saved, make  # noqa: F401


def test_a_value_of_only_sentence_end_marks_is_emptied():
    import report_mcp.server as rs

    assert rs._sentence_end("**.,;:") == ""


def test_a_todo_cited_while_todos_json_cant_be_read_is_refused(make):  # noqa: F811
    rs, case, tool = make()
    (case / "todos.json").write_text("{")
    got = tool["save_report"](
        filename="s.md",
        content="# Status\n\nTODO-tester-001 is open.\n",
        profile="status",
    )
    _refused(got, case, ["TODO-tester-001: todos.json"])


@pytest.mark.parametrize("registry", ["{", "[]"])
def test_an_unreadable_evidence_registry_grounds_nothing(make, registry):  # noqa: F811
    rs, case, tool = make(findings=[_finding("F-tester-001")])
    (case / "evidence.json").write_text(registry)
    got = tool["save_report"](
        filename="r.md", content="# Report\n\nSee F-tester-001.\n", profile="full"
    )
    _saved(got, case)
    got = tool["save_report"](
        filename="h.md",
        content=f"# Report\n\nSee F-tester-001: {SHA_EVIDENCE}.\n",
        profile="full",
    )
    assert got.get("status") != "saved" and SHA_EVIDENCE in got["error"], got
    assert not (case / "reports" / "h.md").exists()
