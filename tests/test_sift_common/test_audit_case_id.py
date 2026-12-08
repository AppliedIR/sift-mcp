"""An audit entry's case_id is the id of the case it is written into.

It came from the case only when the caller passed case_dir; otherwise it was
VHIR_ACTIVE_CASE, else the active-case pointer's folder name, even when the
entry was resolved into, and written to, another case. An entry with no case
resolved says so with case_id "", an audit folder outside every case keeps the
resolved case's id, and a caller's case_id that differs from that id is kept
beside it as caller_case_id.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from sift_common.audit import AuditWriter

NAME = "test-mcp"
# Each folder's name differs from its CASE.yaml case_id, so a row tells the id read
# from CASE.yaml from the folder-name fallback; NOID's CASE.yaml has no case_id.
IDS = {"INC-1": "case_id: INC-1\n", "INC-2": "case_id: INC-2\n", "NOID": "x: 1\n"}
WANT = {"dir-INC-1": "INC-1", "dir-INC-2": "INC-2", "dir-NOID": "dir-NOID"}


@pytest.fixture
def cases(tmp_path, monkeypatch):
    for var in ("VHIR_ACTIVE_CASE", "VHIR_AUDIT_DIR", "VHIR_CASE_DIR", "VHIR_ANALYST"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home" / ".vhir").mkdir(parents=True)
    for name, yaml in IDS.items():
        (tmp_path / f"dir-{name}").mkdir()
        (tmp_path / f"dir-{name}" / "CASE.yaml").write_text(yaml)
    return {name: tmp_path / f"dir-{name}" for name in IDS}


def _point(tmp_path: Path, target: Path) -> None:
    (tmp_path / "home" / ".vhir" / "active_case").write_text(f"{target}\n")


def _last(folder: Path) -> dict:
    lines = (folder / f"{NAME}.jsonl").read_text().splitlines()
    return json.loads(lines[-1])


def _setup(kind, cases, tmp_path, monkeypatch) -> tuple[AuditWriter, Path]:
    """The writer for one setup and the case its entry is written into."""
    inc1, inc2 = cases["INC-1"], cases["INC-2"]
    if kind == "VHIR_CASE_DIR vs the pointer":
        monkeypatch.setenv("VHIR_CASE_DIR", str(inc2))
        _point(tmp_path, inc1)
        return AuditWriter(NAME), inc2
    if kind == "a server's case_dir_resolver":
        _point(tmp_path, inc1)
        return AuditWriter(NAME, case_dir_resolver=lambda: inc2), inc2
    if kind == "VHIR_ACTIVE_CASE vs VHIR_CASE_DIR":
        monkeypatch.setenv("VHIR_CASE_DIR", str(inc2))
        monkeypatch.setenv("VHIR_ACTIVE_CASE", "INC-1")
        return AuditWriter(NAME), inc2
    if kind == "a case with no case_id in CASE.yaml":
        monkeypatch.setenv("VHIR_CASE_DIR", str(cases["NOID"]))
        _point(tmp_path, inc1)
        return AuditWriter(NAME), cases["NOID"]
    if kind == "an explicit audit_dir in a case, the pointer elsewhere":
        _point(tmp_path, inc1)
        return AuditWriter(NAME, audit_dir=str(inc2 / "audit")), inc2
    if kind == "an explicit audit_dir in a case, no active case":
        return AuditWriter(NAME, audit_dir=str(inc2 / "audit")), inc2
    raise AssertionError(kind)


SETUPS = [
    "VHIR_CASE_DIR vs the pointer",
    "a server's case_dir_resolver",
    "VHIR_ACTIVE_CASE vs VHIR_CASE_DIR",
    "a case with no case_id in CASE.yaml",
    "an explicit audit_dir in a case, the pointer elsewhere",
    "an explicit audit_dir in a case, no active case",
]


@pytest.mark.parametrize("kind", SETUPS)
def test_the_entry_carries_the_id_of_the_case_it_is_written_into(
    kind, cases, tmp_path, monkeypatch
):
    writer, into = _setup(kind, cases, tmp_path, monkeypatch)
    outcome = writer.record("t", {}, {})
    entry = _last(into / "audit")
    # INC-1 and INC-2 by their CASE.yaml case_id; dir-NOID (none there) by its name
    got = (outcome.kind, entry["case_id"], (cases["INC-1"] / "audit").exists())
    assert got == ("recorded", WANT[into.name], False)


def test_a_case_yaml_nested_past_the_parser_s_depth_is_recorded_by_folder_name(
    tmp_path, monkeypatch
):
    for var in ("VHIR_ACTIVE_CASE", "VHIR_AUDIT_DIR", "VHIR_ANALYST"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    deep = tmp_path / "dir-DEEP"
    deep.mkdir()
    (deep / "CASE.yaml").write_text("case_id: [" + "[" * 5000 + "]" * 5000 + "]\n")
    (deep / "CASE.yaml").chmod(0o444)
    monkeypatch.setenv("VHIR_CASE_DIR", str(deep))
    try:
        kind = AuditWriter(NAME).record("t", {}, {}).kind
    except RecursionError:
        kind = "RecursionError raised"
    log = deep / "audit" / f"{NAME}.jsonl"
    entry = json.loads(log.read_text().splitlines()[-1]) if log.exists() else {}
    assert (kind, entry.get("case_id")) == ("recorded", "dir-DEEP")


def test_control_a_caller_given_case_dir_names_its_case(cases, tmp_path, monkeypatch):
    monkeypatch.setenv("VHIR_CASE_DIR", str(cases["INC-2"]))
    _point(tmp_path, cases["INC-1"])
    AuditWriter(NAME).record("t", {}, {}, case_dir=str(cases["INC-2"]))
    assert _last(cases["INC-2"] / "audit")["case_id"] == "INC-2"


@pytest.mark.parametrize("pointer", ["none", "a folder that is not a case"])
def test_an_entry_written_into_no_case_names_none(
    pointer, cases, tmp_path, monkeypatch
):
    aud = tmp_path / "aud"
    monkeypatch.setenv("VHIR_AUDIT_DIR", str(aud))
    monkeypatch.setenv("VHIR_ACTIVE_CASE", "INC-9")
    if pointer != "none":
        (tmp_path / "GONE").mkdir()
        _point(tmp_path, tmp_path / "GONE")
    outcome = AuditWriter(NAME).record("t", {}, {})
    entry = _last(aud)
    got = (outcome.kind, entry["case_id"], "caller_case_id" in entry)
    assert got == ("recorded", "", False)


@pytest.mark.parametrize(
    "given, where, want",
    [
        ("INC-1", "INC-2", ("INC-2", "INC-1")),  # differs: the caller's beside it
        ("INC-2", "INC-2", ("INC-2", None)),  # the same id: nothing beside it
        ("INC-1", "no case", ("", "INC-1")),  # written into no case
    ],
    ids=["differs", "the same", "no case"],
)
def test_a_caller_given_case_id_is_kept_beside_the_written_into_one(
    given, where, want, cases, tmp_path, monkeypatch
):
    if where == "no case":
        folder = tmp_path / "aud"
        monkeypatch.setenv("VHIR_AUDIT_DIR", str(folder))
    else:
        monkeypatch.setenv("VHIR_CASE_DIR", str(cases[where]))
        folder = cases[where] / "audit"
    AuditWriter(NAME).record("t", {}, {}, case_id=given)
    entry = _last(folder)
    assert (entry["case_id"], entry.get("caller_case_id")) == want


@pytest.mark.parametrize("active", ["the pointer", "VHIR_CASE_DIR vs the pointer"])
def test_an_audit_dir_outside_every_case_keeps_the_resolved_case_id(
    active, cases, tmp_path, monkeypatch
):
    aud = tmp_path / "aud"
    monkeypatch.setenv("VHIR_AUDIT_DIR", str(aud))
    _point(tmp_path, cases["INC-1"])
    want = "INC-1"
    if active != "the pointer":
        monkeypatch.setenv("VHIR_CASE_DIR", str(cases["INC-2"]))
        want = "INC-2"
    outcome = AuditWriter(NAME).record("t", {}, {})
    entry = _last(aud)
    got = (outcome.kind, entry["case_id"], "caller_case_id" in entry)
    assert got == ("recorded", want, False)
    assert not (cases["INC-1"] / "audit").exists()
