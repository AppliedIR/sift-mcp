"""Three rules. (1) An id
written in markdown emphasis (_F-..._, __IOC-...__) is judged like a plain
one. (2) The body's values are refanged as the sources' are, so a value
defanged with nested brackets is judged. (3) list_reports hashes a file under
a recorded name without holding it whole and without following a link, and a
MemoryError there doesn't escape the tool. All values are synthetic (RFC 5737
addresses)."""

from __future__ import annotations

import hashlib
import json
import tracemalloc
from types import SimpleNamespace

import pytest

from .test_report_grounded import (  # noqa: F401
    _finding,
    _ioc,
    _refused,
    _saved,
    _todo,
    make,
)


def _ids_case(make):  # noqa: F811
    return make(
        findings=[_finding("F-tester-001"), _finding("F-tester-002", status="DRAFT")],
        iocs=[_ioc("IOC-tester-002", "192.0.2.51", "ipv4-addr", status="DRAFT")],
        todos=[_todo("TODO-tester-001", "check the proxy")],
    )


# An id in underscore emphasis is refused as the plain id is (the
# plain forms are the control)
@pytest.mark.parametrize(
    "written, rid",
    [
        ("_F-tester-002_", "F-tester-002"),
        ("__IOC-tester-002__", "IOC-tester-002"),
        ("_TODO-tester-999_", "TODO-tester-999"),
        ("F-tester-002", "F-tester-002"),
        ("IOC-tester-002", "IOC-tester-002"),
        ("TODO-tester-999", "TODO-tester-999"),
    ],
    ids=["italic draft finding", "bold draft ioc", "italic missing todo",
         "plain draft finding", "plain draft ioc", "plain missing todo"],
)  # fmt: skip
def test_k1_an_id_in_underscore_emphasis_is_judged(make, written, rid):  # noqa: F811
    rs, case, tool = _ids_case(make)
    body = f"# Report\n\nThe intrusion is F-tester-001. Also {written}.\n"
    got = tool["save_report"](filename="r.md", content=body, profile="full")
    error = _refused(got, case, [rid])
    assert "F-tester-001" not in error, error


# The approved id in emphasis is cited and saves
def test_k1_the_approved_id_in_emphasis_saves(make):  # noqa: F811
    rs, case, tool = _ids_case(make)
    body = "# Report\n\nThe intrusion is _F-tester-001_ and __F-tester-001__.\n"
    _saved(tool["save_report"](filename="r.md", content=body, profile="full"), case)


# A value defanged with nested brackets that no source holds is
# refused (the single-bracket form is the control)
@pytest.mark.parametrize(
    "written",
    ["198[[.]]51[[.]]100[[.]]23", "198[.]51[.]100[.]23"],
    ids=["nested brackets", "single brackets"],
)
def test_k2_a_defanged_value_is_judged_however_deep(make, written):  # noqa: F811
    rs, case, tool = make(findings=[_finding("F-tester-001")])
    body = f"# Report\n\nF-tester-001: the host beaconed to {written}.\n"
    got = tool["save_report"](filename="r.md", content=body, profile="full")
    _refused(got, case, ["198.51.100.23"])


# The nested form of a value the finding holds saves
def test_k2_the_nested_form_of_a_grounded_value_saves(make):  # noqa: F811
    rs, case, tool = make(
        findings=[_finding("F-tester-001", observation="beacon to 198.51.100.23")]
    )
    body = "# Report\n\nF-tester-001: the beacon went to 198[[.]]51[[.]]100[[.]]23.\n"
    _saved(tool["save_report"](filename="r.md", content=body, profile="full"), case)


def _saved_r(make):  # noqa: F811
    rs, case, tool = make(findings=[_finding("F-tester-001")])
    _saved(
        tool["save_report"](
            filename="r.md", content="# R\n\nSee F-tester-001.\n", profile="full"
        ),
        case,
    )
    return rs, case, tool


def _notes(got: dict) -> dict:
    assert "reports" in got, got
    return {r["filename"]: r.get("note") for r in got["reports"]}


# A link put in place of a saved report, to a file with the saved
# bytes, is not the saved file: never "unchanged"
def test_k3_a_link_under_a_recorded_name_is_not_unchanged(make, tmp_path):  # noqa: F811
    rs, case, tool = _saved_r(make)
    saved = case / "reports" / "r.md"
    outside = tmp_path / "outside.md"
    outside.write_bytes(saved.read_bytes())
    saved.unlink()
    saved.symlink_to(outside)
    notes = _notes(tool["list_reports"]())
    assert "r.md" in notes, notes
    assert notes["r.md"] != "unchanged", notes


# A 256 MiB file under a recorded name is hashed without being
# held whole (its sha256 matches the record, so it is unchanged); the file is
# sparse, so it takes no disk
def test_k3_a_large_file_is_hashed_without_holding_it_whole(make):  # noqa: F811
    rs, case, tool = make(findings=[_finding("F-tester-001")])
    size = 256 << 20
    (case / "reports").mkdir()
    with (case / "reports" / "big.md").open("wb") as f:
        f.truncate(size)
    h = hashlib.sha256()
    chunk = bytes(1 << 20)
    for _ in range(size >> 20):
        h.update(chunk)
    del chunk
    entry = {
        "ts": "2026-12-01T00:00:00+00:00",
        "tool": "vhir report --save",
        "params": {"filename": "big.md"},
        "result_summary": {
            "status": "saved",
            "filename": "big.md",
            "sha256": h.hexdigest(),
        },
    }
    (case / "audit").mkdir(exist_ok=True)
    with (case / "audit" / "vhir-cli.jsonl").open("a") as f:
        f.write(json.dumps(entry) + "\n")
    tracemalloc.start()
    try:
        got = tool["list_reports"]()
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert _notes(got) == {"big.md": "unchanged"}, got
    assert peak < 64 << 20, peak


# A MemoryError while hashing doesn't escape list_reports
def test_k3_a_memory_error_while_hashing_is_answered(make, monkeypatch):  # noqa: F811
    rs, case, tool = _saved_r(make)

    def _no_memory(*a, **k):
        raise MemoryError

    monkeypatch.setattr(rs, "hashlib", SimpleNamespace(sha256=_no_memory))
    got = tool["list_reports"]()
    assert isinstance(got, dict), got
    if "error" not in got:
        assert _notes(got).get("r.md") != "unchanged", got
