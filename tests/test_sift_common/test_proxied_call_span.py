"""A proxied call's span on the SIFT clock: a call
the gateway proxied runs from its start (the gateway entry's ts less its
elapsed_ms) to its end (that ts). As a reader it is dated by its start; as an
origin, by its end: a producer still running when the reader started is not
earlier, even with the same bytes; nor is a mount still running when the
reader started live. An entry no gateway entry names keeps its own ts, as
before. Every row goes through load_case and trace_op."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import pytest
from sift_common import file_identity
from sift_common import provenance as pv

from .provenance_case import TrailCase, sha

T0 = datetime(2026, 12, 2, 10, 0, 0, tzinfo=timezone.utc)
EV = "evidence/disk/r.bin"
NAMES = ("A.pf", "B.pf")
P0, P, C, W = (
    "sift-tester-001",  # the earlier producer, not proxied: its own ts
    "sift-tester-002",  # the overlapping producer: 10.1 s to 20.1 s
    "sift-tester-003",  # the reader: 15.1 s to 16.1 s
    "wintools-tester-004",  # a wintools call (the anchor's producer, or a reader)
)


def _t(ms: int) -> str:
    return (T0 + timedelta(milliseconds=ms)).isoformat()


@pytest.fixture
def c(tmp_path):
    c = TrailCase(tmp_path / "case")
    c.register(c.file(EV, "registered evidence"))
    return c


def _proxied(c: TrailCase, aid: str, start: int, ms: int) -> None:
    """The gateway's entry for backend call `aid`, as server.py writes it:
    stamped when the call ends (start + ms, on the SIFT clock)."""
    c.op("sift-gateway", f"gateway-tester-{aid}", ts=_t(start + ms), tool="t",
         params={}, result_summary={}, source="gateway_proxy",
         elapsed_ms=float(ms), backend="b", backend_audit_id=aid)  # fmt: skip


def _produce(c: TrailCase, aid: str, ts: str, kind: str, log: str = "sift-mcp") -> str:
    """A run_command that read the registered evidence and wrote, with the same
    bytes each time, one file (kind "file") or a folder of two ("folder")."""
    rels = ["extractions/x.csv"] if kind == "file" else [
        f"extractions/stage1/{n}" for n in NAMES]  # fmt: skip
    outs = [c.file(r, f"rows of {r}") for r in rels]
    c.op(log, aid, ts=ts, tool="run_command",
         params={"command": ["parse", str(c.d / EV)], "purpose": "p"},
         input_files=[str(c.d / EV)], input_sha256s=[""],
         input_detection_method="parsed",
         result_summary={"exit_code": 0, "output_files": outs,
                         "output_sha256s": [sha(o) for o in outs]})  # fmt: skip
    return outs[0] if kind == "file" else str(c.d / "extractions" / "stage1")


def _read(c: TrailCase, ts: str, kind: str, made: str) -> str:
    """The reader: a run_command reading the file, or a wintools call reading
    the folder (its record with the members' digest). Its audit id."""
    if kind == "file":
        c.run(C, ["cat", made], [made], "read", ts=ts)
        return C
    pairs = [(n, sha(os.path.join(made, n))) for n in NAMES]
    rec = {"path": "C:\\case\\extractions\\stage1", "share_path": "\\extractions\\stage1",
           "sift_path": "extractions/stage1", "found": "catalog",
           "folder": {"files": 2, "bytes": 0, "sha256": file_identity.folder_digest(pairs)}}  # fmt: skip
    c.op("wintools-mcp", W, ts=ts, tool="run_windows_command",
         params={"command": ["PECmd.exe", "-d", rec["path"]]},
         result_summary={"exit_code": 0}, inputs=[rec])  # fmt: skip
    return W


def _overlap(c: TrailCase, kind: str) -> str:
    """codex's case: the producer runs 10.1-20.1 s and writes at its end; the
    reader runs 15.1-16.1 s. A sift backend stamps its own entry at its end;
    the wintools reader's own ts is on the Windows clock, 1.2 s behind."""
    made = _produce(c, P, _t(20_100), kind)
    _proxied(c, P, 10_100, 10_000)
    reader = _read(c, _t(16_100 if kind == "file" else 14_900), kind, made)
    _proxied(c, reader, 15_100, 1_000)
    return reader


# (a) RED: a producer that overlaps the reader is not its origin, even with the
# same bytes: base BROKEN, head (dated by its start) FULL
@pytest.mark.parametrize("kind", ["file", "folder"])
def test_a_an_overlapping_producer_is_not_earlier(c, kind):
    reader = _overlap(c, kind)
    t = pv.trace_op(pv.load_case(c.d), reader)
    assert t.grade == "BROKEN", (t.grade, t.reason)
    assert t.break_["kind"] == "no-recorded-origin"


# (b) RED: with an earlier valid producer too, the trace names that one: base
# FULL, head AMBIGUOUS (a false refusal)
@pytest.mark.parametrize("kind", ["file", "folder"])
def test_b_an_earlier_producer_is_not_made_ambiguous_by_an_overlapping_one(c, kind):
    _produce(c, P0, _t(5_000), kind)
    reader = _overlap(c, kind)
    t = pv.trace_op(pv.load_case(c.d), reader)
    assert t.grade == "FULL", (t.grade, t.reason, t.candidates)
    assert P0 in {link["audit_id"] for link in t.links}
    assert P not in {link["audit_id"] for link in t.links}


# (c) ANCHOR: a proxied wintools producer that finished
# before the reader started still links, though the Windows clock runs 1.2 s
# ahead and its own ts falls after the reader's (base BROKEN; head and fix FULL)
def test_c_a_wintools_producer_done_before_the_reader_links(c):
    ev = c.d / EV
    out = c.file("extractions/out/r.csv", "csv rows")
    rec_in = {"path": "C:\\case\\evidence\\disk\\r.bin", "share_path": "\\evidence\\disk\\r.bin",
              "sift_path": EV, "size": os.path.getsize(ev), "sha256": sha(ev),
              "found": "catalog"}  # fmt: skip
    rec_out = {"path": "C:\\case\\extractions\\out\\r.csv", "share_path": "\\extractions\\out\\r.csv",
               "sift_path": "extractions/out/r.csv", "size": os.path.getsize(out),
               "sha256": sha(out)}  # fmt: skip
    c.op("wintools-mcp", W, ts=_t(13_200), tool="run_windows_command",
         params={"command": ["Tool.exe", "-f", rec_in["path"]]},
         result_summary={"exit_code": 0}, inputs=[rec_in], outputs=[rec_out])  # fmt: skip
    _proxied(c, W, 10_000, 2_000)  # 10.0-12.0 s on the SIFT clock
    c.run(C, ["cat", out], [out], "read", ts=_t(12_800))
    _proxied(c, C, 12_500, 300)  # 12.5-12.8 s
    t = pv.trace_op(pv.load_case(c.d), C)
    assert t.grade == "FULL", (t.grade, t.reason)
    assert W in {link["audit_id"] for link in t.links}
    assert t.root["path"] == os.path.realpath(ev)


# (c) ANCHOR: a cross-log tie stays as before: a proxied producer that ended at
# the very instant the reader started (another log) is not ruled out
def test_c_a_producer_that_ended_as_the_reader_started_links(c):
    made = _produce(c, P, _t(12_000), "file", log="other-mcp")
    _proxied(c, P, 10_000, 2_000)  # ends at 12.0 s
    c.run(C, ["cat", made], [made], "read", ts=_t(12_300))
    _proxied(c, C, 12_000, 300)  # starts at 12.0 s
    case = pv.load_case(c.d)
    ((reader, _line),) = case.by_id[C]
    assert pv._when(case, reader)[0] == _t(12_000)
    t = pv.trace_op(case, C)
    assert t.grade == "FULL", (t.grade, t.reason)


# (d) CONTROL: with no gateway entry, each entry keeps its own ts, as on the
# base: earlier links, later doesn't; a tie across logs isn't ruled out; in
# one log, the trail's order decides
@pytest.mark.parametrize("producer_ms, reader_ms, same_log, grade", [
    (5_000, 6_000, False, "FULL"),  # the producer's ts before the reader's
    (7_000, 6_000, False, "BROKEN"),  # after it
    (6_000, 6_000, False, "FULL"),  # a tie across logs
    (6_000, 6_000, True, "BROKEN"),  # a tie in one log, the producer's line after
], ids=["earlier", "later", "tie-across-logs", "tie-same-log-after"])  # fmt: skip
def test_d_unproxied_entries_keep_their_own_order(
    c, producer_ms, reader_ms, same_log, grade
):
    made = str(c.d / "extractions" / "x.csv")
    c.file("extractions/x.csv", "rows of extractions/x.csv")
    log = "sift-mcp" if same_log else "other-mcp"
    c.run(C, ["cat", made], [made], "read", ts=_t(reader_ms))
    c.op(log, P, ts=_t(producer_ms), tool="run_command",
         params={"command": ["parse", str(c.d / EV)], "purpose": "p"},
         input_files=[str(c.d / EV)], input_sha256s=[""], input_detection_method="parsed",
         result_summary={"exit_code": 0, "output_files": [made],
                         "output_sha256s": [sha(made)]})  # fmt: skip
    case = pv.load_case(c.d)
    for aid, ms in ((P, producer_ms), (C, reader_ms)):
        ((entry, _line),) = case.by_id[aid]
        assert pv._when(case, entry)[0] == _t(ms)
    assert pv.trace_op(case, C).grade == grade


def _mount_read(
    c: TrailCase, mount: tuple[int, int], read: tuple[int, int]
) -> pv.Trace:
    """A registered image mounted by a proxied call and a file under it read by
    another: each (start ms, elapsed ms) on the SIFT clock, each backend entry
    stamped at its call's end."""
    img = c.file("evidence/imgA.raw", "image A")
    c.register(img)
    mp = str(c.d / "mnt")
    sec = c.file("mnt/Windows/System32/winevt/Logs/Security.evtx", "evtx inside A")
    c.mount(P, img, mp, 2049, ts=_t(sum(mount)))
    _proxied(c, P, *mount)
    c.run(C, ["EvtxECmd", "-f", sec], [sec], "4624 alice\n", input_realpaths=[sec],
          input_st_devs=[2049], ts=_t(sum(read)))  # fmt: skip
    _proxied(c, C, *read)
    return pv.trace_op(pv.load_case(c.d), C)


# (e) RED: a mount must be in place before the read: a mount call still running
# when the reader started isn't live (base: mount-mismatch; head: FULL)
def test_e_an_overlapping_proxied_mount_is_not_live(c):
    t = _mount_read(c, (10_000, 4_000), (12_000, 500))
    assert t.grade == "BROKEN", (t.grade, t.reason)
    assert t.break_["kind"] == "mount-mismatch"


# (e) ANCHOR: a proxied mount whose call ended before the read started, or as
# it started (a tie: its line first in the one log), is live
@pytest.mark.parametrize("read", [(11_500, 500), (11_000, 500)], ids=["before", "tie"])
def test_e_a_proxied_mount_that_ended_before_the_read_is_live(c, read):
    t = _mount_read(c, (10_000, 1_000), read)
    assert t.grade == "FULL", (t.grade, t.reason)
    assert ("recorded-mount", P) in {
        (link["method"], link["audit_id"]) for link in t.links
    }
