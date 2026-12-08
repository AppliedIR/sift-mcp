"""A folder a Windows tool reads, staged for it over the share by an ingest:
the tracer's contract for that input (a `folder` record with its digest), and
the order of a backend's entry by the gateway's start of the call, on the SIFT
clock, not by the backend's own clock."""

from __future__ import annotations

import os

import pytest
from sift_common import file_identity
from sift_common import provenance as pv

from .provenance_case import TrailCase, sha

WT = "wintools-steve-20261120-007"
STAGE = "opensearchingest-steve-20261120-001"
GW = "gateway-steve-20261120-003"
# the call: the gateway's entry is written when it ends (E), 300 ms after it
# started (S); the wintools entry is stamped on the Windows clock, 1.2 s behind
S, E = "2026-11-20T01:35:22+00:00", "2026-11-20T01:35:22.300000+00:00"
WIN_E = "2026-11-20T01:35:21.100000+00:00"
STAGED_JUST_BEFORE = "2026-11-20T01:35:21.500000+00:00"  # S - 0.5 s
STAGED_LONG_BEFORE = "2026-11-20T01:35:17+00:00"  # S - 5 s
STAGED_AFTER = "2026-11-20T01:35:22.382000+00:00"  # the base order, as measured


@pytest.fixture
def c(tmp_path):
    return TrailCase(tmp_path / "case")


def _staged(c: TrailCase, ts: str) -> tuple[str, list]:
    """Three registered prefetch files, one in a sub-folder, copied to
    extractions/stage1 by an ingest's staging step, as ops.staging_step
    records it: each original read (registered), each copy written, hashed."""
    names = ["A.pf", "B.pf", "sub/C.pf"]
    inputs, regs, outputs, pairs = [], [], [], []
    for n in names:
        orig = c.file(f"evidence/pf/{n}", f"prefetch {n}")
        reg = c.register(orig)
        copy = c.file(f"extractions/stage1/{n}", f"prefetch {n}")
        inputs.append({"path": orig, "realpath": os.path.realpath(orig)})
        regs.append({"path": reg["path"], "sha256": reg["sha256"]})
        outputs.append(
            {"path": copy, "sha256": sha(copy), "size": os.path.getsize(copy)}
        )
        pairs.append((n, sha(copy)))
    c.op("opensearch-mcp", STAGE, ts=ts, tool="stage_for_wintools",
         params={"tool": "PECmd.exe"}, result_summary="3 file(s) staged for PECmd.exe",
         inputs=inputs, input_registered=regs, outputs=outputs,
         input_files=[i["path"] for i in inputs],
         input_sha256s=[r["sha256"] for r in regs])  # fmt: skip
    return str(c.d / "extractions" / "stage1"), pairs


def _folder_input(folder: str, pairs, digest: bool = True) -> dict:
    """The wintools record of a folder input: its SIFT path relative to the
    case; with its digest (the contract), or `folder: true` (the base shape)."""
    rec = {"path": "C:\\case\\extractions\\stage1", "share_path": "\\extractions\\stage1",
           "sift_path": "extractions/stage1", "found": "catalog"}  # fmt: skip
    rec["folder"] = ({"files": len(pairs), "bytes": 0,
                      "sha256": file_identity.folder_digest(pairs)}
                     if digest else True)  # fmt: skip
    return rec


def _wintools(c: TrailCase, ts: str, record: dict) -> None:
    c.op("wintools-mcp", WT, ts=ts, tool="run_windows_command",
         params={"command": ["PECmd.exe", "-d", record["path"], "--csv", "C:\\out"]},
         result_summary={"exit_code": 0}, inputs=[record], elapsed_ms=250)  # fmt: skip


def _gateway(c: TrailCase, names: str = WT, **fields) -> None:
    """The gateway's own entry for the call, as server.py writes it."""
    entry = {"ts": E, "tool": "run_windows_command", "params": {},
             "result_summary": {}, "source": "gateway_proxy", "elapsed_ms": 300.0,
             "backend": "wintools-mcp", "backend_audit_id": names}  # fmt: skip
    entry.update(fields)
    c.op("sift-gateway", GW, **entry)


# R1 CONTRACT PIN: passes on both trees
def test_r1_a_digest_of_what_one_staging_step_wrote_traces_full(c):
    folder, pairs = _staged(c, STAGED_LONG_BEFORE)
    _wintools(c, WIN_E, _folder_input(folder, pairs))
    t = pv.trace_op(pv.load_case(c.d), WT)
    assert t.grade == "FULL", t.reason
    assert [link["method"] for link in t.links][-2:] == ["folder-digest", "recorded-id"]
    assert {r["path"] for r in t.roots} == {
        os.path.realpath(c.d / "evidence" / "pf" / n)
        for n in ("A.pf", "B.pf", "sub/C.pf")
    }


def test_r1_the_base_shape_folder_true_staged_after_is_broken(c):
    folder, pairs = _staged(c, STAGED_AFTER)
    _wintools(c, WIN_E, _folder_input(folder, pairs, digest=False))
    _gateway(c)
    t = pv.trace_op(pv.load_case(c.d), WT)
    assert t.grade == "BROKEN"
    assert t.break_["kind"] == "no-recorded-origin"


# R1b RED: the staging step 0.5 s before the gateway's start of a 300 ms call,
# the wintools entry's own ts 1.2 s behind; the folder input, and a file input
# staged the same way (the same clock fault)
@pytest.mark.parametrize("kind", ["folder", "file"])
def test_r1b_a_backend_entry_is_ordered_by_the_gateway_start(c, kind):
    folder, pairs = _staged(c, STAGED_JUST_BEFORE)
    if kind == "folder":
        record = _folder_input(folder, pairs)
    else:
        record = {"path": "C:\\case\\extractions\\stage1\\A.pf",
                  "share_path": "\\extractions\\stage1\\A.pf",
                  "sift_path": "extractions/stage1/A.pf", "size": 13,
                  "sha256": pairs[0][1], "found": "catalog"}  # fmt: skip
    _wintools(c, WIN_E, record)
    _gateway(c)
    t = pv.trace_op(pv.load_case(c.d), WT)
    assert t.grade == "FULL", t.reason


# R1c CONTROL: a backend entry no gateway entry gives a start for is ordered
# by its own ts, as today (the same case grades BROKEN: the staging step is
# after the wintools entry's own ts)
@pytest.mark.parametrize("gateway", [
    None,  # no gateway entry
    {"names": "wintools-steve-20261120-008"},  # one naming another call
    {"elapsed_ms": None},  # a gateway entry with no elapsed time (a reference)
    {"elapsed_ms": "300"},  # not a number
    {"elapsed_ms": True},  # a bool is not a number of ms
    {"elapsed_ms": float("inf")},  # nor is an infinite one
    {"ts": "not a time"},  # a ts that isn't a time
    {"ts": "2026-11-20T01:35:22.300000"},  # a time with no offset: no clock to say
], ids=["none", "other-id", "no-elapsed", "elapsed-str", "elapsed-bool", "elapsed-inf",
        "bad-ts", "naive-ts"])  # fmt: skip
def test_r1c_without_a_gateway_start_the_entry_keeps_its_own_ts(c, gateway):
    folder, pairs = _staged(c, STAGED_JUST_BEFORE)
    _wintools(c, WIN_E, _folder_input(folder, pairs))
    if gateway is not None:
        names = gateway.pop("names", WT)
        _gateway(c, names, **gateway)
    case = pv.load_case(c.d)
    ((entry, _line),) = case.by_id[WT]
    assert pv._when(case, entry)[0] == WIN_E
    assert pv.trace_op(case, WT).grade == "BROKEN"


def test_r1c_two_gateway_entries_naming_one_call_give_no_start(c):
    folder, pairs = _staged(c, STAGED_JUST_BEFORE)
    _wintools(c, WIN_E, _folder_input(folder, pairs))
    _gateway(c)
    _gateway(c)
    case = pv.load_case(c.d)
    ((entry, _line),) = case.by_id[WT]
    assert pv._when(case, entry)[0] == WIN_E


def test_r1c_the_gateway_entry_itself_keeps_its_own_ts(c):
    folder, pairs = _staged(c, STAGED_JUST_BEFORE)
    _wintools(c, WIN_E, _folder_input(folder, pairs))
    _gateway(c)
    case = pv.load_case(c.d)
    ((gw, _line),) = case.by_id[GW]
    assert pv._when(case, gw)[0] == E


# R5: the shared vector (the same pairs, the same hex, in wintools-mcp too)
VECTOR = [("a.pf", "aa" * 32), ("b.pf", "bb" * 32), ("sub/c.pf", "cc" * 32)]
VECTOR_HEX = "a66c8a027f0d0b941b3b182e5226a918c4aba831115bc22f47086b47be3179eb"


def test_r5_the_shared_folder_digest_vector():
    assert file_identity.folder_digest(VECTOR) == VECTOR_HEX
    assert file_identity.folder_digest(list(reversed(VECTOR))) == VECTOR_HEX


# R6 CONTROL: a file input to a wintools call (the SRUM shape, staged first,
# parse_srum.py:136) traces the same on both trees
def test_r6_a_staged_file_input_traces_full(c):
    db = c.file("evidence/srum/SRUDB.dat", "srum db")
    reg = c.register(db)
    copy = c.file("extractions/srum/host1/SRUDB.dat", "srum db")
    c.op("opensearch-mcp", STAGE, ts=STAGED_LONG_BEFORE, tool="stage_for_wintools",
         params={"tool": "SrumECmd.exe"}, result_summary="1 file(s) staged",
         inputs=[{"path": db, "realpath": os.path.realpath(db)}],
         input_registered=[{"path": reg["path"], "sha256": reg["sha256"]}],
         outputs=[{"path": copy, "sha256": sha(copy), "size": 7}],
         input_files=[db], input_sha256s=[reg["sha256"]])  # fmt: skip
    record = {"path": "C:\\case\\extractions\\srum\\host1\\SRUDB.dat",
              "share_path": "\\extractions\\srum\\host1\\SRUDB.dat",
              "sift_path": "extractions/srum/host1/SRUDB.dat", "size": 7,
              "sha256": sha(copy), "found": "catalog"}  # fmt: skip
    _wintools(c, WIN_E, record)
    _gateway(c)
    t = pv.trace_op(pv.load_case(c.d), WT)
    assert t.grade == "FULL", t.reason
    assert t.root["path"] == os.path.realpath(db)
