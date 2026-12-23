"""How the grader matches an input to the operation that wrote it when the
reading input names that operation in ``produced_by``: os stages a folder on
this box and wintools reads it on the Windows machine, whose clock differs.
Entries are written in the trail's format: os's steps in its own log,
wintools' runs in wintools-mcp.jsonl.

- A producer the input names, one of the pair in wintools' log and the other
  not, counts as earlier when the read is at most 5 minutes before it by the
  clocks. A time that doesn't parse, or one with no zone, waives nothing.
- A call the gateway dates (its span on this machine's clock) gets no 5
  minutes: a named producer still running when the read started, or a
  named staging done after a dated read started, is not earlier.
- When exactly one match is named, it's the origin; two named stay AMBIGUOUS,
  and a name inside one log picks nothing (one clock).
- The link waives the clock test only: the folder's digest still binds, and
  an input the AI declared gets no waiver.
- With no wintools log, nothing is waived.
- ``produced_by``: a string is one id, a list keeps its strings, anything
  else names none.
- A linked input that breaks because the step it names, with its bytes, is
  more than 5 minutes after the read says to check the Windows machine's
  clock; one that breaks for any other reason gets the unlinked reply.
- The hooks' entries ("Z" times, no inputs or outputs) change no grade.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from sift_common import file_identity as fi
from sift_common import provenance as pv

from .provenance_case import TrailCase, sha

STAGED = "extractions/Prefetch-RD01"
CSV = "extractions/wintools-out/PECmd_Output.csv"
CLOCK = ("this input names the step that made it, but the two times are on different clocks: the case's audit/wintools-mcp.jsonl has the Windows "
         "machine's time and the other logs in audit/ have this SIFT machine's. Ask the examiner to check the Windows machine's clock, then run the tool again")  # fmt: skip
FOLDER_FIX = "give the tool the files themselves, or a folder holding exactly what one recorded run wrote"
FILE_FIX = ("re-make it with run_command from registered evidence or a recorded output; or, for a finding only, declare how it "
            "was made with log_external_action, naming registered evidence or recorded outputs in input_files and this file in "
            "output_files. Declare first: reads made before the declaration don't link, so re-run them after it or cite the "
            "declaration's audit_id. Never register a file you or a tool made as evidence: only the examiner's originals are "
            "evidence")  # fmt: skip
JOB = "hash-00000000000000aa"
T0 = datetime(2026, 11, 1, 0, 0, 0, tzinfo=timezone.utc)


def _ts(sec: float) -> str:
    return (T0 + timedelta(seconds=sec)).isoformat()


@pytest.fixture
def c(tmp_path):
    c = TrailCase(tmp_path / "case")
    (c.d / "CASE.yaml").write_text("case_id: CASE-1\n")
    c.pf = [
        c.file(f"evidence/vol/Prefetch/PROG{k}.EXE-{k:08X}.pf", f"pf{k}")
        for k in range(2)
    ]
    for p in c.pf:
        c.register(p)
    return c


def _stage(
    c, aid: str, sec: float, log="opensearch-ingest-1", job=None, twice=False
) -> dict:
    """os's staging step: the registered files copied into the case (`job`: their
    hashes recorded pending on that background job; `twice`: each file recorded
    again in its output_files)."""
    outs = []
    for p in c.pf:
        name = p.rsplit("/", 1)[1]
        h = f"pending:{job}" if job else sha(p)
        outs.append(
            {"path": c.file(f"{STAGED}/{name}", open(p, "rb").read()), "sha256": h}
        )
    rs = {"result_summary": {"output_files": [o["path"] for o in outs], "output_sha256s": [o["sha256"] for o in outs]}}  # fmt: skip
    c.op(log, aid, ts=_ts(sec), tool="ingest_prefetch", outputs=outs, **(rs if twice else {}),
         inputs=[{"path": p, "sha256": sha(p)} for p in c.pf])  # fmt: skip
    return {"files": len(outs), "bytes": sum(len(open(o["path"], "rb").read()) for o in outs),
            "sha256": fi.folder_digest([(o["path"].rsplit("/", 1)[1], sha(o["path"])) for o in outs])}  # fmt: skip


def _close(c, job: str, paths, sec: float) -> None:
    """The background job's close, giving each file its hash."""
    c.op("file-identity", "fileidentity-1", ts=_ts(sec), tool="hash_complete", job_id=job,
         files=[{"path": p, "sha256": sha(p)} for p in paths])  # fmt: skip


def _read(
    c,
    aid: str,
    sec: float,
    folder: dict,
    names=None,
    log="wintools-mcp",
    outputs=(),
    found="catalog",
    **extra,
):
    """wintools' run reading the staged folder, naming `names` (None: no
    produced_by); its trace."""
    i = {"path": "C:\\share\\" + STAGED.replace("/", "\\"), "sift_path": STAGED,
         "folder": folder, "found": found}  # fmt: skip
    if names is not None:
        i["produced_by"] = names
    c.op(log, aid, ts=_ts(sec), tool="run_windows_command", inputs=[i], outputs=list(outputs),
         params={"command": ["PECmd.exe", "-d", i["path"]]}, **extra)  # fmt: skip
    return pv.trace_op(pv.load_case(c.d), aid)


def _csv_step(c, run_sec: float, step_sec: float, names, job=None, twice=False):
    """A wintools run writing its CSV (`job`: its hash recorded pending on that
    job, which then closes; `twice`: recorded again in its output_files), then
    os's step reading the CSV and naming `names`. Returns the run's and the
    step's traces."""
    folder = _stage(c, "os-1", 0.0)
    out = c.file(CSV, "SourceFilename,RunCount\nCMD.EXE,1\n")
    rec = {
        "path": "C:\\share\\" + CSV.replace("/", "\\"),
        "sift_path": CSV,
        "sha256": f"pending:{job}" if job else sha(out),
    }
    rs = {"result_summary": {"output_files": [out], "output_sha256s": [rec["sha256"]]}}
    run = _read(
        c, "wt-1", run_sec, folder, ["os-1"], outputs=[rec], **(rs if twice else {})
    )
    if job:
        _close(c, job, [out], run_sec + 1.0)
    c.op("opensearch-ingest-1", "os-2", ts=_ts(step_sec), tool="ingest_prefetch",
         inputs=[{"path": out, "sha256": sha(out), "produced_by": names}])  # fmt: skip
    return run, pv.trace_op(pv.load_case(c.d), "os-2")


def _fix(t) -> str:
    return (t.break_ or {}).get("fix", "")


def _ids(t) -> list:
    return [x.get("audit_id") for x in t.links]


# ------------------------------------------------------------ the time bound
@pytest.mark.parametrize(("off", "grade"), [
    (1.5, "FULL"), (-1.5, "FULL"), (-300.0, "FULL"), (-300.000001, "BROKEN"), (-360.0, "BROKEN")])  # fmt: skip
def test_a_named_staging_counts_as_earlier_within_five_minutes(c, off, grade):
    folder = _stage(c, "os-1", 0.0)
    assert _read(c, "wt-1", off, folder, ["os-1"]).grade == grade


def test_an_unnamed_staging_after_the_read_is_no_origin(c):
    folder = _stage(c, "os-1", 0.0)
    assert _read(c, "wt-1", -1.5, folder).grade == "BROKEN"


@pytest.mark.parametrize("ts", ["not a time", "2026-11-01T00:00:01.500000"])
def test_a_staging_time_that_doesnt_parse_or_has_no_zone_waives_nothing(c, ts):
    folder = _stage(c, "os-1", 0.0)
    raw = (c.d / "audit/opensearch-ingest-1.jsonl").read_text().replace(_ts(0.0), ts)
    (c.d / "audit/opensearch-ingest-1.jsonl").write_text(raw)
    assert _read(c, "wt-1", 0.0, folder, ["os-1"]).grade == "BROKEN"


def test_a_named_staging_with_other_bytes_is_no_origin(c):
    folder = _stage(c, "os-1", 0.0)
    other = {**folder, "sha256": sha(c.pf[0])}
    assert _read(c, "wt-1", -1.5, other, ["os-1"]).grade == "BROKEN"


@pytest.mark.parametrize(("off", "grade"), [(-1.5, "BROKEN"), (1.5, "DECLARED")])
def test_an_input_the_ai_declared_gets_no_waiver(c, off, grade):
    folder = _stage(c, "os-1", 0.0)
    assert _read(c, "wt-1", off, folder, ["os-1"], found="declared").grade == grade


# ------------------------------------------------------------ the owner pick
def test_of_two_stagings_of_a_folder_the_named_one_is_the_origin(c):
    """A re-ingest: the second staging is 1 s after the read by the clocks."""
    folder = _stage(c, "os-1", 0.0)
    assert _stage(c, "os-2", 10.0) == folder
    t = _read(c, "wt-0", 9.0, folder)  # no link: ordered by the clocks
    assert t.grade == "FULL" and "os-1" in _ids(t) and "os-2" not in _ids(t), t
    t = _read(c, "wt-1", 20.0, folder)
    assert t.grade == "AMBIGUOUS"
    t = _read(c, "wt-2", 9.0, folder, ["os-2"])
    assert t.grade == "FULL" and "os-2" in _ids(t) and "os-1" not in _ids(t), t


def test_two_named_stagings_stay_ambiguous(c):
    folder = _stage(c, "os-1", 0.0)
    _stage(c, "os-2", 10.0)
    t = _read(c, "wt-1", 9.0, folder, ["os-1", "os-2"])
    assert t.grade == "AMBIGUOUS" and {x["audit_id"] for x in t.candidates} == {
        "os-1",
        "os-2",
    }


def test_a_name_inside_one_log_picks_nothing(c):
    folder = _stage(c, "os-1", 0.0)
    _stage(c, "os-2", 10.0)
    t = _read(c, "os-3", 20.0, folder, ["os-2"], log="opensearch-ingest-1")
    assert t.grade == "AMBIGUOUS"


def _proxied(c, aid: str, start: float, sec: float) -> None:
    """The gateway's entry for backend call `aid`, stamped at the call's end on
    this machine's clock: that span, not the 5 minutes, dates the call."""
    c.op("sift-gateway", f"gateway-{aid}", ts=_ts(start + sec), tool="t", params={},
         result_summary={}, source="gateway_proxy", elapsed_ms=sec * 1000.0,
         backend="b", backend_audit_id=aid)  # fmt: skip


@pytest.mark.parametrize(("end", "grade"), [(12.0, "BROKEN"), (9.5, "FULL")],
                         ids=["running-at-the-read", "done-before-it"])  # fmt: skip
def test_a_named_writer_the_gateway_dates_is_earlier_only_by_its_span(c, end, grade):
    """The wintools run that wrote the CSV ran 8 s to `end` on this machine's
    clock; os's step reads it at 10 s, naming the run."""
    _proxied(c, "wt-1", 8.0, end - 8.0)
    _run, step = _csv_step(c, 9.0, 10.0, ["wt-1"])
    assert step.grade == grade and _fix(step) != CLOCK, step


@pytest.mark.parametrize(("staged", "grade"), [(10.5, "BROKEN"), (9.5, "FULL")],
                         ids=["staged-after-the-read-started", "staged-before"])  # fmt: skip
def test_a_named_staging_is_earlier_than_a_read_the_gateway_dates_only_by_its_start(
    c, staged, grade
):
    """wintools' run ran 10 s to 11 s on this machine's clock (its own ts, 9 s,
    is the Windows machine's)."""
    folder = _stage(c, "os-1", staged)
    _proxied(c, "wt-1", 10.0, 1.0)
    t = _read(c, "wt-1", 9.0, folder, ["os-1"])
    assert t.grade == grade and _fix(t) != CLOCK, t


def test_of_two_writers_of_a_file_the_named_one_is_the_origin(c):
    """os's step reads the CSV 1.5 s before the wintools run that wrote it, by
    the clocks; an earlier run here wrote the same bytes to the same place."""
    out = c.file(CSV, "SourceFilename,RunCount\nCMD.EXE,1\n")
    c.op("sift-mcp", "sift-1", ts=_ts(-5.0), tool="run_command",
         inputs=[{"path": c.pf[0], "sha256": sha(c.pf[0])}],
         outputs=[{"path": out, "sha256": sha(out)}])  # fmt: skip
    run, step = _csv_step(c, 10.0, 8.5, ["wt-1"])
    assert run.grade == "FULL"
    assert (
        step.grade == "FULL" and "wt-1" in _ids(step) and "sift-1" not in _ids(step)
    ), step


@pytest.mark.parametrize(
    "older", [False, True], ids=["alone", "with an earlier writer"]
)
def test_a_named_writer_that_records_the_file_twice_is_the_origin(c, older):
    """The run records its CSV in outputs and again in its output_files: one
    operation, so its name still picks it."""
    out = c.file(CSV, "SourceFilename,RunCount\nCMD.EXE,1\n")
    if older:
        c.op("sift-mcp", "sift-1", ts=_ts(-5.0), tool="run_command",
             inputs=[{"path": c.pf[0], "sha256": sha(c.pf[0])}],
             outputs=[{"path": out, "sha256": sha(out)}])  # fmt: skip
    _run, step = _csv_step(c, 10.0, 8.5, ["wt-1"], twice=True)
    assert (
        step.grade == "FULL" and "wt-1" in _ids(step) and "sift-1" not in _ids(step)
    ), step


# ---------------------------------------------------------- the guest's log
def test_with_no_wintools_log_nothing_is_waived(c):
    folder = _stage(c, "os-1", 0.0)
    t = _read(c, "sift-1", -1.5, folder, ["os-1"], log="sift-mcp")
    assert pv.load_case(c.d).remote is None and t.grade == "BROKEN"


# ------------------------------------------------------- produced_by's forms
@pytest.mark.parametrize(("names", "grade"), [
    ("os-1", "FULL"), (["os-1", 3, None], "FULL"), ({"os-1": 1}, "BROKEN"), (7, "BROKEN"),
    ([], "BROKEN")])  # fmt: skip
def test_produced_by_a_string_is_one_id_and_a_list_keeps_its_strings(c, names, grade):
    folder = _stage(c, "os-1", 0.0)
    assert _read(c, "wt-1", -1.5, folder, names).grade == grade


# ------------------------------------------------------------ the clock advice
def test_a_linked_folder_input_that_breaks_names_the_clock(c):
    """The Windows clock 6 minutes behind: the folder reply."""
    folder = _stage(c, "os-1", 0.0)
    assert _fix(_read(c, "wt-1", -360.0, folder, ["os-1"])) == FOLDER_FIX + "; " + CLOCK
    assert _fix(_read(c, "wt-2", -360.0, folder)) == FOLDER_FIX


def test_a_folder_staged_with_each_file_recorded_twice_names_the_clock(c):
    folder = _stage(c, "os-1", 0.0, twice=True)
    assert _read(c, "wt-1", -1.5, folder, ["os-1"]).grade == "FULL"
    assert _fix(_read(c, "wt-2", -360.0, folder, ["os-1"])) == FOLDER_FIX + "; " + CLOCK


def test_a_linked_file_input_that_breaks_names_the_clock(c):
    """The Windows clock 6 minutes ahead: os reads the CSV 6 minutes before
    the run it names, by the clocks; the file reply. The run is FULL."""
    run, step = _csv_step(c, 360.0, 0.5, ["wt-1"])
    assert run.grade == "FULL" and step.grade == "BROKEN", step
    assert _fix(step) == FILE_FIX + "; " + CLOCK


@pytest.mark.parametrize("off", [-1.5, -360.0])
@pytest.mark.parametrize("names", [["os-1"], ["no-such-id"]])
def test_a_folder_that_breaks_for_another_reason_gets_no_clock_advice(c, names, off):
    """The named staging holds other bytes, or the name is of no step."""
    folder = _stage(c, "os-1", 0.0)
    if names == ["os-1"]:
        folder = {**folder, "sha256": sha(c.pf[0])}
    t = _read(c, "wt-1", off, folder, names)
    assert t.grade == "BROKEN" and _fix(t) == FOLDER_FIX, t


# ------------------------------------------------------------ hashes taken in the background
def _staged(c) -> list:
    return [str(c.d / STAGED / p.rsplit("/", 1)[1]) for p in c.pf]


def test_a_staging_hashed_in_the_background_names_the_clock_once_its_job_closes(c):
    folder = _stage(c, "os-1", 0.0, job=JOB)
    _close(c, JOB, _staged(c), 1.0)
    assert _fix(_read(c, "wt-1", -360.0, folder, ["os-1"])) == FOLDER_FIX + "; " + CLOCK


def test_with_clocks_that_agree_a_staging_hashed_in_the_background_is_the_origin(c):
    folder = _stage(c, "os-1", 0.0, job=JOB)
    _close(c, JOB, _staged(c), 1.0)
    t = _read(c, "wt-1", -1.5, folder, ["os-1"])
    assert t.grade == "FULL" and {"os-1", "fileidentity-1"} <= set(_ids(t)), t


@pytest.mark.parametrize(("off", "fix"), [
    (-1.5, "its hash job hasn't ended: wait for it (evidence_verify fills in a registered "
           "file's hash) before relying on this step"),  # the staging's own break
    (-360.0, FOLDER_FIX),  # set aside by the time test: no origin
])  # fmt: skip
def test_a_staging_whose_job_hasnt_closed_gets_no_clock_advice(c, off, fix):
    t = _read(c, "wt-1", off, _stage(c, "os-1", 0.0, job=JOB), ["os-1"])
    assert t.grade == "BROKEN" and _fix(t) == fix, t


@pytest.mark.parametrize(("run_sec", "grade", "fix"), [
    (360.0, "BROKEN", FILE_FIX + "; " + CLOCK),
    (10.0, "FULL", ""),
])  # fmt: skip
def test_a_file_hashed_in_the_background_is_matched_once_its_job_closes(c, run_sec, grade, fix):  # fmt: skip
    run, step = _csv_step(c, run_sec, 8.5, ["wt-1"], job=JOB)
    assert step.grade == grade and _fix(step) == fix, step


def test_an_all_empty_staging_named_late_gets_no_clock_advice(c):
    """Its digest matches, but an all-empty folder never links: no clock is to blame."""
    outs = [{"path": (p := c.file(f"{STAGED}/E{k}.pf", b"")), "sha256": sha(p)} for k in range(2)]  # fmt: skip
    c.op("opensearch-ingest-1", "os-1", ts=_ts(0.0), tool="ingest_prefetch", outputs=outs,
         inputs=[{"path": p, "sha256": sha(p)} for p in c.pf])  # fmt: skip
    folder = {"files": 2, "bytes": 0,
              "sha256": fi.folder_digest([(o["path"].rsplit("/", 1)[1], o["sha256"]) for o in outs])}  # fmt: skip
    assert _fix(_read(c, "wt-1", -360.0, folder, ["os-1"])) == FOLDER_FIX


@pytest.mark.parametrize("run_sec", [10.0, 360.0])
@pytest.mark.parametrize("names", [["wt-1"], ["no-such-id"]])
def test_a_file_that_breaks_for_another_reason_gets_no_clock_advice(c, names, run_sec):
    """The named run wrote other bytes, or the name is of no step."""
    folder = _stage(c, "os-1", 0.0)
    out = c.file(CSV, "SourceFilename,RunCount\nCMD.EXE,1\n")
    rec = {
        "path": "C:\\share\\" + CSV.replace("/", "\\"),
        "sift_path": CSV,
        "sha256": sha(out),
    }
    _read(c, "wt-1", run_sec, folder, ["os-1"], outputs=[rec])
    if names == ["wt-1"]:
        c.file(CSV, "SourceFilename,RunCount\nOTHER.EXE,2\n")
    c.op("opensearch-ingest-1", "os-2", ts=_ts(8.5), tool="ingest_prefetch",
         inputs=[{"path": out, "sha256": sha(out), "produced_by": names}])  # fmt: skip
    t = pv.trace_op(pv.load_case(c.d), "os-2")
    assert t.grade == "BROKEN" and _fix(t) == FILE_FIX, t


# ------------------------------------------------------------ the hooks' lines
@pytest.mark.parametrize(("run_sec", "step_sec"), [(10.0, 8.5), (10.0, 11.5)])
def test_hook_entries_change_no_grade(c, run_sec, step_sec):
    """forensic-audit.sh's and the stdin capture's shapes, at the run's and the
    step's seconds and naming the CSV: every trace is the same with them."""
    _csv_step(c, run_sec, step_sec, ["wt-1"])
    ids = ["os-1", "wt-1", "os-2"]
    before = [pv.trace_op(pv.load_case(c.d), i) for i in ids]
    csv = str(c.d / CSV)
    with open(c.d / "audit/claude-code.jsonl", "a") as f:
        for k, sec in enumerate((0.0, run_sec, step_sec)):
            z = (T0 + timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%SZ")
            f.write(json.dumps({"ts": z, "source": "claude-code-hook", "tool_use_id": f"toolu_{k}",
                                "audit_id": f"hook-tester-20261101-{k:03d}", "command": f"head {csv}",
                                "output_hash": "0" * 64, "cwd": str(c.d)}) + "\n")  # fmt: skip
            f.write(json.dumps({"ts": z, "source": "claude-code-hook", "client": "codex",
                                "event": "write_stdin", "audit_id": f"hook-tester-20261101-1{k:02d}",
                                "command": f"cat {csv}\n", "cwd": str(c.d)}) + "\n")  # fmt: skip
    case = pv.load_case(c.d)
    assert (
        len([i for i in case.by_id if i.startswith("hook-")]) == 6
    )  # the grader loads them
    assert [pv.trace_op(case, i) for i in ids] == before


# ------------------------------------------------------------ which clock each time is on
@pytest.mark.parametrize(("run", "writer", "reader", "grade"), [
    (12.0, None, None, "FULL"), (311.0, None, None, "BROKEN"),
    (12.0, None, (10.0, 1.0), "FULL"), (311.0, None, (10.0, 1.0), "BROKEN"),
    (9.0, (8.0, 4.0), None, "BROKEN"), (9.0, (8.0, 1.5), None, "FULL"),
    (9.0, (8.0, 4.0), (10.0, 1.0), "BROKEN"), (9.0, (8.0, 1.5), (10.0, 1.0), "FULL")],
    ids=["neither-dated-within", "neither-dated-beyond", "only-the-read-dated-within",
         "only-the-read-dated-beyond", "only-the-run-dated-running", "only-the-run-dated-done",
         "both-dated-running", "both-dated-done"])  # fmt: skip
def test_the_five_minutes_are_allowed_exactly_when_the_two_times_are_on_different_clocks(
    c, run, writer, reader, grade
):
    """The wintools run that wrote the CSV is at `run` on the Windows machine's
    clock unless the gateway dates it (`writer`: start, seconds, on this
    machine's clock); os's step reads it at 10 s on this machine's clock, dated
    by the gateway or not (`reader`), naming the run."""
    for aid, span in (("wt-1", writer), ("os-2", reader)):
        if span:
            _proxied(c, aid, *span)
    _run, step = _csv_step(c, run, 10.0, ["wt-1"])
    assert step.grade == grade, step


@pytest.mark.parametrize(("read", "grade"), [(9.0, "FULL"), (-291.0, "BROKEN")])
def test_a_staging_the_gateway_dates_gets_the_five_minutes_against_the_guests_own_clock(
    c, read, grade
):
    """os's staging ran 10 s to 10.5 s on this machine's clock; wintools' read
    has only its own time, on the Windows machine's clock."""
    folder = _stage(c, "os-1", 10.0)
    _proxied(c, "os-1", 10.0, 0.5)
    assert _read(c, "wt-1", read, folder, ["os-1"]).grade == grade


@pytest.mark.parametrize(("sec", "grade"), [(600.0, "BROKEN"), (200.0, "FULL")],
                         ids=["done-past-the-five-minutes", "done-within-them"])  # fmt: skip
def test_a_staging_the_gateway_dates_is_dated_by_its_end_against_the_guests_own_clock(
    c, sec, grade
):
    """os's staging ran from 10 s for `sec` seconds on this machine's clock;
    wintools' read has only its own time, 9 s, on the Windows machine's clock.
    The staging counts as earlier only when it was done at most 5 minutes
    after the read: one still running past that isn't, though it began first."""
    folder = _stage(c, "os-1", 10.0)
    _proxied(c, "os-1", 10.0, sec)
    assert _read(c, "wt-1", 9.0, folder, ["os-1"]).grade == grade


@pytest.mark.parametrize(("sec", "grade"), [(600.0, "BROKEN"), (200.0, "FULL")],
                         ids=["done-past-the-five-minutes", "done-within-them"])  # fmt: skip
def test_a_file_a_gateway_dated_run_wrote_is_dated_by_the_runs_end(c, sec, grade):
    """os's run wrote the CSV from registered evidence, from 10 s for `sec`
    seconds on this machine's clock; wintools' run reads the file, naming os's,
    with only its own time, 9 s, on the Windows machine's clock."""
    out = c.file(CSV, "SourceFilename,RunCount\nCMD.EXE,1\n")
    c.op("opensearch-ingest-1", "os-1", ts=_ts(10.0), tool="ingest_prefetch",
         inputs=[{"path": c.pf[0], "sha256": sha(c.pf[0])}],
         outputs=[{"path": out, "sha256": sha(out)}])  # fmt: skip
    _proxied(c, "os-1", 10.0, sec)
    i = {"path": "C:\\share\\" + CSV.replace("/", "\\"), "sift_path": CSV,
         "sha256": sha(out), "produced_by": ["os-1"]}  # fmt: skip
    c.op("wintools-mcp", "wt-1", ts=_ts(9.0), tool="run_windows_command", inputs=[i],
         outputs=[], params={"command": ["PECmd.exe", "-f", i["path"]]})  # fmt: skip
    assert pv.trace_op(pv.load_case(c.d), "wt-1").grade == grade


@pytest.mark.parametrize(("us", "grade"), [(0, "FULL"), (1, "BROKEN")],
                         ids=["done-exactly-five-minutes-after", "done-a-microsecond-later"])  # fmt: skip
def test_a_staging_done_five_minutes_after_the_read_is_earlier_and_no_later_one_is(
    c, us, grade
):
    """os's staging ran from 10 s on this machine's clock and was done exactly
    5 minutes after wintools' read at 9 s on the Windows machine's clock, then
    `us` microseconds more: the 5 minutes are inclusive, and not a microsecond
    past them."""
    end = T0 + timedelta(seconds=309, microseconds=us)
    folder = _stage(c, "os-1", 10.0)
    _proxied(c, "os-1", 10.0, (end - T0).total_seconds() - 10.0)
    assert c.d.joinpath("audit/sift-gateway.jsonl").read_text().count(end.isoformat()) == 1  # fmt: skip
    assert _read(c, "wt-1", 9.0, folder, ["os-1"]).grade == grade


def test_two_times_with_no_zone_name_nothing(c):
    """The staging is 5 s after the read, both times with no zone."""
    folder = _stage(c, "os-1", 5.0)
    _read(c, "wt-1", 0.0, folder, ["os-1"])
    for log, sec in (("opensearch-ingest-1", 5.0), ("wintools-mcp", 0.0)):
        p = c.d / f"audit/{log}.jsonl"
        p.write_text(p.read_text().replace(_ts(sec), _ts(sec)[: -len("+00:00")]))
    assert pv.trace_op(pv.load_case(c.d), "wt-1").grade == "BROKEN"


def test_a_time_out_of_range_names_nothing_and_raises_nothing(c):
    """The staging's time is the earliest a time can be: the name changes
    nothing, so the read is graded as one naming nothing."""
    folder = _stage(c, "os-1", 0.0)
    p = c.d / "audit/opensearch-ingest-1.jsonl"
    p.write_text(p.read_text().replace(_ts(0.0), "0001-01-01T00:00:00+00:00"))
    plain = _read(c, "wt-0", 1.0, folder)
    assert _read(c, "wt-1", 1.0, folder, ["os-1"]).grade == plain.grade


# ------------------------------------------------------------ a folder's runs
def test_a_folder_is_held_only_by_a_run_that_wrote_exactly_it(c):
    """os-1 wrote a; os-2 wrote a and b, each from registered evidence; the
    folder read holds only b, naming os-1. os-2 wrote more than the folder holds,
    so no run holds exactly it: no recorded origin, not a trace through os-2."""
    a = c.file(f"{STAGED}/a.pf", "a")
    ev = [{"path": c.pf[0], "sha256": sha(c.pf[0])}]
    b = c.file(f"{STAGED}/b.pf", "b")
    c.op("opensearch-ingest-1", "os-1", ts=_ts(0.0), tool="ingest_prefetch",
         inputs=ev, outputs=[{"path": a, "sha256": sha(a)}])  # fmt: skip
    c.op("opensearch-ingest-1", "os-2", ts=_ts(1.0), tool="ingest_prefetch",
         inputs=ev, outputs=[{"path": a, "sha256": sha(a)}, {"path": b, "sha256": sha(b)}])  # fmt: skip
    folder = {"files": 1, "bytes": 1, "sha256": fi.folder_digest([("b.pf", sha(b))])}
    t = _read(c, "wt-1", 5.0, folder, ["os-1"])
    assert (
        t.grade == "BROKEN" and (t.break_ or {}).get("kind") == "no-recorded-origin"
    ), t
