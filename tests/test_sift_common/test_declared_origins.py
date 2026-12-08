"""How the grader record_finding uses names the origin of a file the AI
declared with log_external_action. Each row calls the tools as a client does
(evidence_register, log_external_action, run_command) and grades a cite of a
later read with pv.trace_artifact.

- A declaration naming earlier ones in `supersedes` replaces them as the
  file's origin: the AI correcting its own account. A recorded run is never
  replaced, the result is never FULL, and a correction made after the read
  changes nothing for it. A `supersedes` that isn't a list of ids names none.
- A folder in output_files, in the case, is recorded as its files (never
  through a symlink), named in `folders`, however long the entry's line. Such
  a member record never competes with an earlier record of the same file, nor
  with any recorded run's. A file added or changed after the declaration stays
  unrecorded.
- A folder it can't record as its files (empty, outside the case, a symlink,
  or over the file cap) keeps one unhashed record, and the reply says why none
  of its files were recorded.
"""

import asyncio
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml
from sift_common import file_identity as fi
from sift_common import provenance as pv

READ = "import sys\nfor p in sys.argv[1:]:\n    print('row ' + open(p).read().strip())"
WRITE = (
    "import sys\nopen(sys.argv[1]).read()\n"
    "open(sys.argv[3], 'w').write('recovered payload\\n')\n"
)
PAYLOAD = "row recovered payload"
READ_ALL = (
    "import os, sys\np = sys.argv[1]\n"
    "fs = [os.path.join(r, n) for r, _, ns in sorted(os.walk(p)) for n in sorted(ns)]\n"
    "for f in fs:\n    print('row ' + os.path.basename(f) + ':' + open(f).read())\n"
)
PRODUCE = (
    "import os, sys\nopen(sys.argv[1]).read()\n"
    "for kv in sys.argv[4:]:\n    n, _, v = kv.partition('=')\n"
    "    open(os.path.join(sys.argv[3], n), 'w').write(v)\n"
)


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


@pytest.fixture
def case(tmp_path, monkeypatch):
    for var in ("CASE_DIR", "CASES_DIR", "ACTIVE_CASE", "AUDIT_DIR"):
        monkeypatch.delenv(f"VHIR_{var}", raising=False)
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    cd = tmp_path / "cases" / "CASE-1"
    for sub in ("evidence", "extractions/manual", "audit"):
        (cd / sub).mkdir(parents=True)
    meta = {"case_id": "CASE-1", "name": "t", "status": "open", "examiner": "tester",
            "case_uuid": "0123456789abcdef0123456789abcdef",
            "created": datetime.now(timezone.utc).isoformat()}  # fmt: skip
    (cd / "CASE.yaml").write_text(yaml.dump(meta))
    (cd / "evidence.json").write_text('{"files": []}')
    (home / ".vhir" / "active_case").write_text(str(cd))
    monkeypatch.setenv("VHIR_CASES_DIR", str(cd.parent))
    monkeypatch.setenv("VHIR_CASE_DIR", str(cd))
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    import case_mcp.server as cs

    monkeypatch.setattr(cs, "_ACTIVE_CASE_FILE", home / ".vhir" / "active_case")
    neutral = tmp_path / "neutral"
    neutral.mkdir()
    monkeypatch.chdir(neutral)
    return cd


def _call(srv, name, args) -> dict:
    try:
        r = asyncio.run(srv.call_tool(name, args))
    except Exception as e:  # a refused argument, as a client sees it
        return {"error": f"{type(e).__name__}: {e}"}
    blocks = r[0] if isinstance(r, tuple) else r
    text = "".join(b.text for b in blocks)
    try:
        return json.loads(text)
    except ValueError:
        return {"error": text}


def _cm():
    from case_mcp.server import create_server

    return create_server()


def _register(path) -> dict:
    return _call(_cm(), "evidence_register", {"path": str(path), "description": "d"})


def _declare(inputs, outputs, summary="wrote the file", **more) -> dict:
    return _call(_cm(), "log_external_action", {
        "command": "ntfscat -f / 7z x", "output_summary": summary, "purpose": "recover",
        "input_files": [str(i) for i in inputs], "output_files": [str(o) for o in outputs],
        **more})  # fmt: skip


def _run(command) -> dict:
    from sift_mcp.server import create_server

    args = {"command": [str(c) for c in command], "purpose": "t"}
    return _call(create_server(), "run_command", args)


def _read(*paths) -> str:
    return _run([sys.executable, "-c", READ, *paths])["audit_id"]


def _grade(cd, aid, content) -> pv.Trace:
    return pv.trace_artifact(pv.load_case(cd), aid, content)


def _entry(cd, aid) -> dict:
    for f in sorted((cd / "audit").glob("*.jsonl")):
        for line in f.read_text().splitlines():
            e = json.loads(line)
            if e.get("audit_id") == aid:
                return e
    return {}


def _outputs(cd, aid) -> list:
    return [o.get("path") for o in _entry(cd, aid).get("outputs") or []]


def _file(p: Path, data: bytes) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return p


def _evidence(case, name="triage.7z", data=b"7z bytes\n"):
    z = _file(case / "evidence" / name, data)
    assert "error" not in _register(z)
    return z


def _folder(case, name="manual-msgtrk", n=3):
    ex = case / "extractions" / name
    return ex, [_file(ex / f"MSGTRK{i}.LOG", f"log {i}\n".encode()) for i in range(n)]


# ------------------------------------------------------------- supersedes
def test_a_redeclaration_supersedes_the_first(case):
    z = _evidence(case)
    rec = _file(case / "extractions/manual/payload.bin", b"recovered payload\n")
    d1 = _declare([z], [rec])
    assert _grade(case, _read(rec), PAYLOAD).grade == "DECLARED"
    d2 = _declare([z], [rec], supersedes=[d1["audit_id"]])
    t = _grade(case, _read(rec), PAYLOAD)
    assert "error" not in d2 and t.grade == "DECLARED", (d2, t)
    # a server that drops it says nothing
    assert d2.get("supersedes") == [d1["audit_id"]]
    assert f"{d2['audit_id']} supersedes {d1['audit_id']}" in t.reason


@pytest.mark.parametrize("names", ["file", "folder"])
def test_a_declaration_from_an_intermediate_is_replaced_by_one_from_it(case, names):
    z = _evidence(case)
    raw = _file(case / "extractions/manual/part.raw", b"raw partition\n")
    ex = case / "extractions/mail"
    rec = _file(ex / "payload.bin", b"recovered payload\n")
    d1 = _declare([raw], [rec])  # the intermediate, which has no origin
    assert _grade(case, _read(rec), PAYLOAD).grade == "BROKEN"
    _declare([z], [rec if names == "file" else ex], supersedes=[d1["audit_id"]])
    t = _grade(case, _read(rec), PAYLOAD)
    assert t.grade == "DECLARED", t


def test_a_recorded_run_is_never_superseded(case):
    z = _evidence(case)
    rec = case / "extractions/manual/payload.bin"
    r = _run([sys.executable, "-c", WRITE, z, "-o", rec])
    _declare([z], [rec], supersedes=[r["audit_id"]])
    assert _grade(case, _read(rec), PAYLOAD).grade == "AMBIGUOUS"


def test_a_supersede_cant_launder_a_forged_input(case):
    z = _evidence(case)
    fake = _file(case / "extractions/manual/forged.bin", b"forged origin\n")
    rec = _file(case / "extractions/manual/payload.bin", b"recovered payload\n")
    d1 = _declare([z], [rec])
    _declare([fake], [rec], supersedes=[d1["audit_id"]])
    assert _grade(case, _read(rec), PAYLOAD).grade not in ("FULL", "DECLARED")


def test_a_supersede_from_a_declaration_that_doesnt_make_the_file_drops_nothing(case):
    z = _evidence(case)
    rec = _file(case / "extractions/manual/payload.bin", b"recovered payload\n")
    other = _file(case / "extractions/manual/other.bin", b"other\n")
    d1 = _declare([z], [rec])
    _declare([z], [rec])
    _declare([z], [other], supersedes=[d1["audit_id"]])
    assert _grade(case, _read(rec), PAYLOAD).grade == "AMBIGUOUS"


def test_a_supersede_after_the_read_drops_nothing_for_it(case):
    z = _evidence(case)
    rec = _file(case / "extractions/manual/payload.bin", b"recovered payload\n")
    d1 = _declare([z], [rec])
    _declare([z], [rec])
    r = _read(rec)
    _declare([z], [rec], supersedes=[d1["audit_id"]])
    assert _grade(case, r, PAYLOAD).grade == "AMBIGUOUS"


def test_a_superseded_declaration_never_grades_full(case):
    z = _evidence(case)
    rec = _file(case / "extractions/manual/payload.bin", b"recovered payload\n")
    d1 = _declare([z], [rec])
    _declare([z], [rec], supersedes=[d1["audit_id"]])
    assert _grade(case, _read(rec), PAYLOAD).grade != "FULL"


@pytest.mark.parametrize("bad", [[""], [3], ["x"] * 51, ["x" * 600]])
def test_supersedes_takes_up_to_50_non_empty_audit_ids(case, bad):
    z = _evidence(case)
    rec = _file(case / "extractions/manual/payload.bin", b"recovered payload\n")
    assert "supersedes" in _declare([z], [rec], supersedes=bad).get("error", "")


# ---------------------------------------------------------- folder members
def test_members_of_a_declared_folder_grade_declared(case):
    z = _evidence(case, "mail.7z", b"mail bytes\n")
    ex, files = _folder(case)
    reply = _declare([z], [ex], "extracted 3 files")
    assert "files_warning" not in reply
    assert _entry(case, reply["audit_id"])["folders"] == [os.path.realpath(ex)]
    assert _grade(case, _read(files[1]), "row log 1").grade == "DECLARED"


def test_a_file_added_after_the_declaration_stays_broken(case):
    z = _evidence(case, "mail.7z", b"mail bytes\n")
    ex, _ = _folder(case)
    _declare([z], [ex], "extracted 3 files")
    late = _file(ex / "LATE.LOG", b"added later\n")
    assert _grade(case, _read(late), "row added later").grade == "BROKEN"


def test_a_member_changed_after_the_declaration_stays_broken(case):
    z = _evidence(case, "mail.7z", b"mail bytes\n")
    ex, files = _folder(case)
    _declare([z], [ex], "extracted 3 files")
    files[1].write_bytes(b"changed after\n")
    assert _grade(case, _read(files[1]), "row changed after").grade == "BROKEN"


def test_a_symlink_in_a_declared_folder_is_not_a_member(case, tmp_path):
    z = _evidence(case, "mail.7z", b"mail bytes\n")
    ex, _ = _folder(case)
    outside = _file(tmp_path / "elsewhere" / "planted.txt", b"planted\n")
    (ex / "PLANTED.LOG").symlink_to(outside)
    _declare([z], [ex], "extracted 3 files")
    assert _grade(case, _read(ex / "PLANTED.LOG"), "row planted").grade == "BROKEN"


def test_registering_extractions_stays_refused(case):
    rec = _file(case / "extractions/manual/payload.bin", b"recovered payload\n")
    ex, _ = _folder(case)
    assert "error" in _register(rec) and "error" in _register(ex)


def test_a_run_command_extraction_is_full(case):
    z = _evidence(case)
    rec = case / "extractions/manual/payload.bin"
    _run([sys.executable, "-c", WRITE, z, "-o", rec])
    assert _grade(case, _read(rec), PAYLOAD).grade == "FULL"


def test_a_run_output_stays_full_after_a_declaration_of_its_folder(case):
    z = _evidence(case)
    m = _evidence(case, "mail.7z", b"mail bytes\n")
    ex = case / "extractions/mail"
    _file(ex / "MSGTRK0.LOG", b"log 0\n")
    run = _run([sys.executable, "-c", WRITE, z, "-o", ex / "RUN.LOG"])
    assert _grade(case, _read(ex / "RUN.LOG"), PAYLOAD).grade == "FULL"
    _declare([m], [ex], "extracted the mail logs")
    assert _grade(case, _read(ex / "RUN.LOG"), PAYLOAD).grade == "FULL"
    _declare([m], [ex], "extracted the mail logs", supersedes=[run["audit_id"]])
    assert _grade(case, _read(ex / "RUN.LOG"), PAYLOAD).grade == "FULL"


def test_declaring_the_extractions_folder_leaves_every_earlier_run_full(case):
    z = _evidence(case)
    m = _evidence(case, "mail.7z", b"mail bytes\n")
    out = case / "extractions/manual/payload.bin"
    _run([sys.executable, "-c", WRITE, z, "-o", out])
    own = _run([sys.executable, "-c", WRITE, z, "-o", "carved.bin"])  # its own folder
    owned = case / "extractions" / own["audit_id"] / "carved.bin"
    _file(case / "extractions/mail/MSGTRK0.LOG", b"log 0\n")
    _declare([m], [case / "extractions"], "extracted the mail logs")
    assert owned.is_file()
    assert _grade(case, _read(out), PAYLOAD).grade == "FULL"
    assert _grade(case, _read(owned), PAYLOAD).grade == "FULL"


def test_a_run_after_a_folder_declaration_is_the_files_origin(case):
    z = _evidence(case)
    m = _evidence(case, "mail.pst", b"pst bytes\n")
    ex = case / "extractions/mail"
    rec = _file(ex / "payload.bin", b"recovered payload\n")
    _declare([m], [ex])
    _run([sys.executable, "-c", WRITE, z, "-o", rec])
    assert _grade(case, _read(rec), PAYLOAD).grade == "FULL"


def test_a_run_after_a_file_declaration_leaves_two_origins(case):
    z = _evidence(case)
    m = _evidence(case, "mail.pst", b"pst bytes\n")
    rec = _file(case / "extractions/mail/payload.bin", b"recovered payload\n")
    _declare([m], [rec])
    _run([sys.executable, "-c", WRITE, z, "-o", rec])
    assert _grade(case, _read(rec), PAYLOAD).grade == "AMBIGUOUS"


def test_a_wintools_run_after_a_folder_declaration_is_the_files_origin(case):
    """The run is written as wintools writes one, in its own log, between the
    declaration and the read (sift_path on each record)."""
    z = _evidence(case)
    m = _evidence(case, "mail.pst", b"pst bytes\n")
    ex = case / "extractions/mail"
    rec = _file(ex / "payload.bin", b"recovered payload\n")
    d = _declare([m], [ex])
    time.sleep(0.05)
    reader = _read(rec)
    t_d = datetime.fromisoformat(_entry(case, d["audit_id"])["ts"])
    t_r = datetime.fromisoformat(_entry(case, reader)["ts"])
    ts = (t_d + (t_r - t_d) / 2).astimezone(timezone.utc).isoformat()
    w = {"ts": ts, "audit_id": "wintools-tester-20261031-001", "mcp": "wintools-mcp",
         "tool": "run_windows_command", "examiner": "tester",
         "params": {"tool": "Example.exe", "arguments": ["-f"]},
         "inputs": [{"path": "C:\\case\\evidence\\triage.7z", "sift_path": "evidence/triage.7z",
                     "sha256": _sha(z.read_bytes()), "found": "parsed"}],
         "outputs": [{"path": "C:\\case\\extractions\\mail\\payload.bin",
                      "sift_path": "extractions/mail/payload.bin",
                      "sha256": _sha(rec.read_bytes())}]}  # fmt: skip
    (case / "audit/wintools-mcp.jsonl").write_text(json.dumps(w) + "\n")
    assert _entry(case, d["audit_id"])["ts"] < ts < _entry(case, reader)["ts"]
    assert _grade(case, reader, PAYLOAD).grade == "FULL"


def test_a_member_declared_then_its_folder_stays_declared(case):
    z = _evidence(case, "mail.7z", b"mail bytes\n")
    ex, files = _folder(case, "mail")
    _declare([z], [files[1]], "extracted one log")
    _declare([z], [ex], "extracted the folder")
    assert _grade(case, _read(files[1]), "row log 1").grade == "DECLARED"


def test_a_run_output_declared_again_as_a_file_stays_ambiguous(case):
    z = _evidence(case)
    out = case / "extractions/manual/payload.bin"
    _run([sys.executable, "-c", WRITE, z, "-o", out])
    _declare([z], [out])
    assert _grade(case, _read(out), PAYLOAD).grade == "AMBIGUOUS"


def test_the_same_folder_declared_twice_stays_declared(case):
    m = _evidence(case, "mail.7z", b"mail bytes\n")
    ex, files = _folder(case, "mail")
    _declare([m], [ex], "extracted the mail logs")
    _declare([m], [ex], "extracted the mail logs again")
    assert _grade(case, _read(files[0]), "row log 0").grade == "DECLARED"


def test_an_earlier_run_of_other_bytes_drops_nothing(case):
    z = _evidence(case)
    m = _evidence(case, "mail.7z", b"mail bytes\n")
    ex = case / "extractions/mail"
    f = ex / "A.LOG"
    _file(ex / "B.LOG", b"b\n")
    _run([sys.executable, "-c", WRITE, z, "-o", f])
    f.write_bytes(b"changed\n")  # outside the audit: the run's record is of other bytes
    _declare([m], [ex], "extracted the mail logs")
    assert _grade(case, _read(f), "row changed").grade == "DECLARED"


# ------------------------------------- a folder read whole, its files declared
def _read_folder(path) -> str:
    return _run([sys.executable, "-c", READ_ALL, path])["audit_id"]


def _produced_folder(case):
    """A run writes two files into a folder from registered evidence; the AI
    then declares the folder."""
    z = _evidence(case, "disk.raw", b"DISK")
    out = case / "extractions/out"
    out.mkdir(parents=True)
    run = _run([sys.executable, "-c", PRODUCE, z, "--csv", out, "a.csv=alpha", "b.csv=bravo"])  # fmt: skip
    d = _declare([z], [out], "annotated")
    assert "error" not in d and d.get("audit_id"), d
    return out, run["audit_id"]


def test_a_member_of_a_folder_a_run_wrote_then_declared_traces_to_the_run(case):
    out, run = _produced_folder(case)
    t = _grade(case, _read(out / "a.csv"), "row alpha")
    assert t.grade == "FULL" and run in [x["audit_id"] for x in t.links], t


def test_a_folder_a_run_wrote_then_declared_traces_to_the_run(case):
    """The folder read whole keeps the run its members' own traces keep."""
    out, run = _produced_folder(case)
    t = _grade(case, _read_folder(out), "row a.csv:alpha")
    assert t.grade == "FULL" and run in [x["audit_id"] for x in t.links], t


def test_a_folder_declared_twice_the_second_superseding_is_declared(case):
    z = _evidence(case, "disk.raw", b"DISK")
    out = case / "extractions/made"
    _file(out / "a.csv", b"alpha")
    _file(out / "b.csv", b"bravo")
    first = _declare([z], [out], "made by hand")
    second = _declare([z], [out], "made by hand, corrected", supersedes=[first["audit_id"]])  # fmt: skip
    assert "error" not in first and "error" not in second, (first, second)
    t = _grade(case, _read_folder(out), "row a.csv:alpha")
    assert t.grade == "DECLARED", t
    assert f"{second['audit_id']} supersedes {first['audit_id']}" in t.reason, t


def _nested(case):
    ex = case / "extractions/mail"
    for p in ("a.bin", "sub/b.bin", "sub/c.bin"):
        _file(ex / p, b"recovered payload\n")
    return ex


OVERLAPS = {"a folder, then its subfolder": ["", "sub"],
            "a subfolder, then its folder": ["sub", ""],
            "a folder, then a file in it": ["", "sub/b.bin"],
            "a file, then its folder": ["sub/b.bin", ""]}  # fmt: skip


@pytest.mark.parametrize("names", OVERLAPS.values(), ids=OVERLAPS.keys())
def test_one_declaration_naming_a_file_twice_records_it_once(case, names):
    z, ex = _evidence(case), _nested(case)
    aid = _declare([z], [ex / n for n in names])["audit_id"]
    got = sorted(os.path.relpath(p, ex) for p in _outputs(case, aid))
    assert got == ["a.bin", "sub/b.bin", "sub/c.bin"], got


@pytest.mark.parametrize("names", OVERLAPS.values(), ids=OVERLAPS.keys())
def test_a_file_one_declaration_names_twice_has_one_origin(case, names):
    z, ex = _evidence(case), _nested(case)
    aid = _declare([z], [ex / n for n in names])["audit_id"]
    t = _grade(case, _read(ex / "sub/b.bin"), PAYLOAD)
    assert t.grade == "DECLARED", (aid, t)


def test_two_declarations_of_one_file_still_need_a_supersede(case):
    z = _evidence(case)
    rec = _file(case / "extractions/manual/payload.bin", b"recovered payload\n")
    d1, d2 = _declare([z], [rec]), _declare([z], [rec], "wrote it again")
    assert [_outputs(case, d["audit_id"]) for d in (d1, d2)] == [[str(rec)]] * 2
    assert _grade(case, _read(rec), PAYLOAD).grade == "AMBIGUOUS"
    _declare([z], [rec], "wrote it", supersedes=[d1["audit_id"], d2["audit_id"]])
    assert _grade(case, _read(rec), PAYLOAD).grade == "DECLARED"


@pytest.mark.parametrize("names", [["", "/sub"], ["/sub", ""], ["/sub", "/"], ["/sub/", "/"]],
                         ids=["folder first", "subfolder first", "folder/ last", "both with /"])  # fmt: skip
def test_a_file_named_twice_by_its_folders_is_recorded_once(case, names):
    z, ex = _evidence(case), _nested(case)
    files = [ex / p for p in ("a.bin", "sub/b.bin", "sub/c.bin")]
    d = _declare([z], [f"{ex}{n}" for n in names])
    got = sorted(os.path.relpath(p, ex) for p in _outputs(case, d["audit_id"]))
    assert got == ["a.bin", "sub/b.bin", "sub/c.bin"] and "files_warning" not in d, d
    assert _grade(case, _read(files[0]), PAYLOAD).grade == "DECLARED"


def test_the_reason_names_the_declaration_that_supersedes(case):
    z = _evidence(case)
    rec = _file(case / "extractions/manual/payload.bin", b"recovered payload\n")
    da, d1 = _declare([z], [rec], "first account"), _declare([z], [rec], "second")
    d2 = _declare([z], [rec.parent], supersedes=[d1["audit_id"]])
    t = _grade(case, _read(rec), PAYLOAD)
    assert t.grade == "DECLARED" and f"{da['audit_id']} supersedes" not in t.reason, t
    assert f"{d2['audit_id']} supersedes {d1['audit_id']}" in t.reason, t


def test_the_reason_names_each_declaration_a_later_one_supersedes(case):
    z = _evidence(case)
    rec = _file(case / "extractions/manual/payload.bin", b"recovered payload\n")
    d1, d2 = _declare([z], [rec], "one"), _declare([z], [rec], "two")
    _run([sys.executable, "-c", WRITE, z, "-o", rec])
    d3 = _declare([z], [rec.parent], supersedes=[d1["audit_id"], d2["audit_id"]])
    t = pv.trace_file(pv.load_case(case), rec, _sha(rec.read_bytes()))
    for d in (d1, d2):
        assert f"{d3['audit_id']} supersedes {d['audit_id']}" in t.reason, t


# ------------------------------------------- a producer the reader names
def _guest_read(case, f: Path, names=None) -> pv.Trace:
    """A wintools run reading `f`, in its own log, naming `names` in
    produced_by (none: no produced_by); its trace."""
    rel = f.relative_to(case).as_posix()
    i = {"path": "C:\\case\\" + rel.replace("/", "\\"), "sift_path": rel,
         "sha256": _sha(f.read_bytes()), "found": "parsed"}  # fmt: skip
    if names is not None:
        i["produced_by"] = names
    log = case / "audit/wintools-mcp.jsonl"
    n = len(log.read_text().splitlines()) if log.exists() else 0
    w = {"ts": datetime.now(timezone.utc).isoformat(), "audit_id": f"wintools-tester-20261101-{n + 1:03d}",
         "mcp": "wintools-mcp", "tool": "run_windows_command", "examiner": "tester",
         "params": {"tool": "Example.exe", "arguments": ["-f"]}, "inputs": [i], "outputs": []}  # fmt: skip
    with open(log, "a") as out:
        out.write(json.dumps(w) + "\n")
    return pv.trace_op(pv.load_case(case), w["audit_id"])


def _same(a: pv.Trace, b: pv.Trace) -> bool:
    ids = [[c.get("audit_id") for c in t.candidates or []] for t in (a, b)]
    same = (a.grade, a.reason, a.root) == (b.grade, b.reason, b.root)
    return same and ids[0] == ids[1]


def test_a_named_member_declaration_never_outranks_a_recorded_run(case):
    """The run's record stands: a name the reader passes never overrides it."""
    z = _evidence(case)
    m = _evidence(case, "mail.7z", b"mail bytes\n")
    ex = case / "extractions/mail"
    ex.mkdir(parents=True)
    run = _run([sys.executable, "-c", WRITE, z, "-o", ex / "payload.bin"])
    d = _declare([m], [ex], "extracted the mail folder")
    t = _guest_read(case, ex / "payload.bin", [d["audit_id"]])
    assert t.grade == "FULL" and d["audit_id"] not in t.reason, t
    assert run["audit_id"] in [x.get("audit_id") for x in t.links]


def test_the_reason_names_every_supersede_among_the_producers(case, monkeypatch):
    """The run read a declared file, so its trace is DECLARED; the reason keeps
    the folder's supersede of the file, which the run's trace didn't make."""
    z = _evidence(case)
    part = _file(case / "extractions/manual/part.raw", b"raw partition\n")
    da = _declare([z], [part])
    rec = _file(case / "extractions/manual/out/payload.bin", b"recovered payload\n")
    d1 = _declare([z], [rec])
    d2 = _declare([z], [rec.parent], supersedes=[d1["audit_id"]])
    run = _run([sys.executable, "-c", WRITE, part, "-o", rec])
    calls, real = [], pv._superseded
    monkeypatch.setattr(pv, "_superseded", lambda c, p: calls.append(r := real(c, p)) or r)  # fmt: skip
    t = _guest_read(case, rec, [run["audit_id"]])
    said = [x for x in t.reason.split("; ") if "supersedes" in x]
    assert t.grade == "DECLARED" and f"{da['audit_id']} supersedes" not in t.reason, t
    assert said == [f"{d2['audit_id']} supersedes {d1['audit_id']}"], t
    assert said == [f"{q} supersedes {p}" for _, ps in calls for q, p in ps], calls


@pytest.mark.parametrize("left", [1, 2])
def test_a_named_producer_filtered_out_leaves_the_unnamed_result(case, left):
    z = _evidence(case)
    rec = _file(case / "extractions/manual/payload.bin", b"recovered payload\n")
    d1 = _declare([z], [rec])
    for _ in range(left):
        _declare([z], [rec], supersedes=[d1["audit_id"]])
    named, unnamed = _guest_read(case, rec, [d1["audit_id"]]), _guest_read(case, rec)
    assert named.grade == ("DECLARED", "AMBIGUOUS")[left - 1], named
    assert _same(named, unnamed), (named, unnamed)


def _set_supersedes(case, aid, value):
    log = case / "audit/case-mcp.jsonl"
    lines = [json.loads(x) for x in log.read_text().splitlines()]
    for e in lines:
        if e.get("audit_id") == aid:
            e["supersedes"] = value
    log.write_text("".join(json.dumps(e) + "\n" for e in lines))


@pytest.mark.parametrize("form", ["int", "string"])
@pytest.mark.parametrize("holder", ["named", "later"])
def test_a_supersedes_that_isnt_a_list_of_ids_names_none(case, form, holder):
    """A hand-edited line, on the producer the read names or on a later
    declaration: its supersedes counts as absent."""
    z = _evidence(case)
    rec = _file(case / "extractions/manual/payload.bin", b"recovered payload\n")
    e = _declare([z], [rec])
    d1 = _declare([z], [rec])
    d2 = _declare(
        [z], [rec], supersedes=[d1["audit_id"]] if holder == "named" else None
    )
    names = [e["audit_id"]] if holder == "named" else None
    absent = _guest_read(case, rec, names)
    bad = 7 if form == "int" else "x" + d1["audit_id"] + "x"
    _set_supersedes(case, h := (e if holder == "named" else d2)["audit_id"], bad)
    t = _guest_read(case, rec, names)
    assert f"{h} supersedes" not in t.reason and _same(t, absent), (t, absent)


# ------------------------------------------------ folders it can't record
def test_over_the_file_cap_the_reply_says_none_were_recorded(case):
    z = _evidence(case, "mail.7z", b"mail bytes\n")
    ex = case / "extractions/big"
    for i in range(fi.FOLDER_FILES + 1):
        _file(ex / f"f{i:05d}.log", f"line {i}\n".encode())
    d = _declare([z], [ex], "extracted many logs")
    assert _outputs(case, d["audit_id"]) == [str(ex)]
    w = d.get("files_warning", "")
    assert f"{ex} is a folder of more than {fi.FOLDER_FILES:,} files (the cap): " \
           "none of its files were recorded." in w  # fmt: skip


def test_folders_it_doesnt_expand_keep_the_reply(case, tmp_path):
    z = _evidence(case, "mail.7z", b"mail bytes\n")
    real = case / "extractions/real"
    _file(real / "A.LOG", b"a\n")
    link = case / "extractions/linked"
    link.symlink_to(real)
    outside = tmp_path / "outside"
    _file(outside / "B.LOG", b"b\n")
    empty = case / "extractions/empty"
    empty.mkdir(parents=True)
    for f in (link, outside, empty):
        d = _declare([z], [f], "wrote it")
        assert _outputs(case, d["audit_id"]) == [str(f)]
        w = d.get("files_warning", "")
        assert f"{f} is a folder: its files weren't recorded" in w


def test_member_records_are_written_whole_however_long_the_line(case):
    """10,000 members with long (but legal) paths in one entry: every one is
    recorded, and the entry's line reads back."""
    z = _evidence(case, "mail.7z", b"mail bytes\n")
    deep = case / "extractions/deep" / ("a" * 250) / ("b" * 250) / ("c" * 250)
    deep.mkdir(parents=True)
    names = [f"{i:05d}" + "x" * 200 for i in range(fi.FOLDER_FILES)]
    for n in names:
        (deep / n).write_bytes(b"x\n")
    d = _declare([z], [case / "extractions/deep"], "extracted deep logs")
    assert "error" not in d and "files_warning" not in d, d
    assert _outputs(case, d["audit_id"]) == [str(deep / n) for n in names]


def test_two_folders_in_one_call_are_both_recorded(case):
    z = _evidence(case, "mail.7z", b"mail bytes\n")
    a, b = case / "extractions/a", case / "extractions/b"
    fa = [_file(a / f"f{i:02d}.log", b"x\n") for i in range(20)]
    fb = [_file(b / f"f{i:02d}.log", b"y\n") for i in range(20)]
    d = _declare([z], [a, b], "extracted two folders")
    assert "files_warning" not in d, d
    assert _outputs(case, d["audit_id"]) == [str(p) for p in fa + fb]
