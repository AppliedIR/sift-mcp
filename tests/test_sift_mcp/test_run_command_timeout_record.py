"""A run that times out records what it read and what it wrote by then.

A finding can cite the partial output of a run killed at its timeout, so its
entry names the run's inputs (the registered evidence included) and the files
it wrote in its own folder and under an output flag, each hashed, as a
finished run's does, with the timeout noted. The real run_command runs
in-process with a real short timeout on a scratch case under a scratch HOME.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .test_run_command_record import PY, case, run  # noqa: F401  (fixture)

# reads the evidence, writes one file in its own folder and one under --csv,
# then outlives its timeout
SLOW = (
    "import sys, time\n"
    "open(sys.argv[1], 'rb').read()\n"
    "open('partial.raw', 'w').write('part')\n"
    "open(sys.argv[3] + '/rows.csv', 'w').write('a,b')\n"
    "time.sleep(30)\n"
)


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def test_a_timed_out_run_records_its_inputs_and_what_it_wrote(case):  # noqa: F811
    evidence = case / "evidence" / "disk.raw"
    evidence.write_bytes(b"EVIDENCE")
    (case / "evidence.json").write_text(
        json.dumps(
            {"files": [{"path": str(evidence.resolve()), "sha256": _sha(evidence)}]}
        )
    )
    out = case / "extractions" / "ez"
    out.mkdir()
    resp, e = run(case, [PY, "-c", SLOW, str(evidence), "--csv", str(out)], timeout=2)
    assert resp["success"] is False and "timed out" in json.dumps(resp)
    assert "timed out" in e["result_summary"]["error"]  # the timeout noted
    assert e["input_files"] == [str(evidence.resolve())]
    assert e["input_registered"] == [
        {"path": str(evidence.resolve()), "sha256": _sha(evidence)}
    ]
    assert [i["realpath"] for i in e["inputs"]] == [str(evidence.resolve())]
    outs = {Path(o["path"]).name: o for o in e["outputs"]}
    partial = case / "extractions" / e["audit_id"] / "partial.raw"
    assert outs["partial.raw"]["sha256"] == _sha(partial)  # in its own folder
    assert outs["rows.csv"]["sha256"] == _sha(out / "rows.csv")  # under --csv


def test_a_timed_out_runs_partial_output_traces_to_the_registered_evidence(case):  # noqa: F811
    from sift_common import provenance as pv

    evidence = case / "evidence" / "disk.raw"
    evidence.write_bytes(b"EVIDENCE")
    (case / "evidence.json").write_text(
        json.dumps(
            {"files": [{"path": str(evidence.resolve()), "sha256": _sha(evidence)}]}
        )
    )
    out = case / "extractions" / "ez"
    out.mkdir()
    _, e = run(case, [PY, "-c", SLOW, str(evidence), "--csv", str(out)], timeout=2)
    partial = case / "extractions" / e["audit_id"] / "partial.raw"
    t = pv.trace_file(pv.load_case(case), str(partial), _sha(partial))
    assert t.grade == "FULL", t.as_dict()
    assert [r["path"] for r in t.roots] == [str(evidence.resolve())]


def test_a_run_that_never_started_records_no_inputs(case):  # noqa: F811
    """Only a run killed at its timeout read anything: one whose program
    couldn't be started names no inputs."""
    evidence = case / "evidence" / "disk.raw"
    evidence.write_bytes(b"EVIDENCE")
    missing = case / "evidence" / "no-such-tool"  # not there: never started
    resp, e = run(case, [str(missing), str(evidence)])
    assert resp["success"] is False and "error" in e["result_summary"]
    assert not e.get("input_files") and not e.get("inputs") and not e.get("outputs")


def test_a_timed_out_run_is_recorded_when_its_outputs_cant_be_listed(case, monkeypatch):  # noqa: F811
    from sift_common import file_place

    def fail(*a, **k):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(file_place, "output_records", fail)
    evidence = case / "evidence" / "disk.raw"
    evidence.write_bytes(b"EVIDENCE")
    out = case / "extractions" / "ez"
    out.mkdir()
    resp, e = run(case, [PY, "-c", SLOW, str(evidence), "--csv", str(out)], timeout=2)
    assert resp["success"] is False
    assert "timed out" in e["result_summary"]["error"]
    assert "can't start new thread" in e["result_summary"]["outputs_error"]
    assert e["input_files"] == [str(evidence.resolve())] and not e.get("outputs")
