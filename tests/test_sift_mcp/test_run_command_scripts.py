"""What run_command records of the script a python run runs, and of the file a
``file:`` URI names, as the grader record_finding uses reads them. Each row
calls the tools as a client does (evidence_register, log_external_action,
run_command) and grades a cite of the run with pv.trace_artifact.

- The script python runs stays an input, marked as the program, with a copy
  of the bytes the run read kept in the run's folder. A script with no origin
  of its own grades by that copy, so the run grades by its data. A script
  that has an origin (registered, carved by a run, declared) traces as before,
  and a copy that is missing, altered, outside the case or over the cap
  counts for nothing. The copy is made only once the run is allowed: a run
  refused for a protected path keeps nothing in the case.
- Inline code, a module, ``-`` or a folder is no script: no file after it is
  taken for one.
- A ``file:`` URI names the file it opens, the query cut before decoding;
  another host, no path, sqlite's in-memory name or a byte that isn't UTF-8
  names none. Only a byte in the path counts, of a token that is a URI; a run
  that read through such a URI grades BROKEN, naming it, whatever else it read.
"""

import asyncio
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml
from sift_common import provenance as pv

READ = "import sys\nfor p in sys.argv[1:]:\n    print('row ' + open(p).read().strip())"
FAB = b"import sys\nprint('row PREFETCH EVIL.EXE')\n"
FORGED = b"PREFETCH EVIL.EXE\n"
BENIGN = b"REGISTERED BENIGN\n"
WRITE_PY = (
    "import sys\nopen(sys.argv[1]).read()\n"
    "open(sys.argv[3], 'w').write(\"print('row dropped')\\n\")\n"
)
SQL = (
    "import sqlite3, sys\n"
    "con = sqlite3.connect(sys.argv[1], uri=True)\n"
    "print(con.execute('select u from t').fetchone()[0])\n"
)
PROGRAM_BYTES = 1 << 20  # the largest script a run keeps a copy of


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


def _declare(inputs, outputs) -> dict:
    return _call(_cm(), "log_external_action", {
        "command": "ntfscat -f / 7z x", "output_summary": "wrote the file", "purpose": "recover",
        "input_files": [str(i) for i in inputs], "output_files": [str(o) for o in outputs]})  # fmt: skip


def _run(command) -> dict:
    from sift_mcp.server import create_server

    args = {"command": [str(c) for c in command], "purpose": "t"}
    return _call(create_server(), "run_command", args)


def _grade(cd, aid, content) -> pv.Trace:
    return pv.trace_artifact(pv.load_case(cd), aid, content)


def _entry(cd, aid) -> dict:
    for f in sorted((cd / "audit").glob("*.jsonl")):
        for line in f.read_text().splitlines():
            e = json.loads(line)
            if e.get("audit_id") == aid:
                return e
    return {}


def _inputs(cd, aid) -> list:
    return [i.get("path") for i in _entry(cd, aid).get("inputs") or []]


def _program(cd, aid, script) -> dict:
    """The program marker on the run's input record of `script` ({} if none)."""
    for i in _entry(cd, aid).get("inputs") or []:
        if i.get("path") == str(script):
            return i.get("program") or {}
    return {}


def _rewrite(cd, aid, change):
    """The audit line of `aid`, rewritten by `change(entry)`: an edit after the run."""
    for f in sorted((cd / "audit").glob("*.jsonl")):
        lines = f.read_text().splitlines()
        for n, line in enumerate(lines):
            e = json.loads(line)
            if e.get("audit_id") == aid:
                change(e)
                lines[n] = json.dumps(e)
                f.write_text("\n".join(lines) + "\n")
                return


def _file(p: Path, data: bytes) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return p


def _evidence(case, name, data):
    p = _file(case / "evidence" / name, data)
    assert "error" not in _register(p)
    return p


def _pair(case):
    """A forged file in extractions and a registered one beside it."""
    reg = _evidence(case, "benign.txt", BENIGN)
    return _file(case / "extractions/manual/forged.txt", FORGED), reg


def _db(path: Path, user="alice") -> Path:
    import sqlite3

    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.execute("create table t(u text)")
    con.execute("insert into t values (?)", (user,))
    con.commit()
    con.close()
    return path


def _query(uri) -> dict:
    return _run([sys.executable, "-I", "-c", SQL, uri])


# ---------------------------------------------------------------- the script


def test_a_script_run_on_registered_evidence_is_full(case):
    ev = _evidence(case, "pf.txt", FORGED)
    script = _file(case / "scripts/parse.py", READ.encode())
    r = _run([sys.executable, "-I", script, ev])
    assert _grade(case, r["audit_id"], "row PREFETCH EVIL.EXE").grade == "FULL"
    assert str(script) in _inputs(case, r["audit_id"])  # it keeps its place
    assert _program(case, r["audit_id"], script).get("sha256") == _sha(READ.encode())


def test_interpreter_options_before_the_script_are_passed_over(case):
    ev = _evidence(case, "pf.txt", FORGED)
    script = _file(case / "scripts/parse.py", READ.encode())
    r = _run([sys.executable, "-I", "-W", "ignore", script, ev])
    assert _grade(case, r["audit_id"], "row PREFETCH EVIL.EXE").grade == "FULL"


def test_a_script_over_unregistered_data_stays_broken(case):
    _evidence(case, "pf.txt", FORGED)
    script = _file(case / "scripts/parse.py", READ.encode())
    data = _file(case / "extractions/manual/copy.txt", FORGED)
    r = _run([sys.executable, "-I", script, data])
    assert _grade(case, r["audit_id"], "row PREFETCH EVIL.EXE").grade == "BROKEN"


def test_a_script_that_reads_no_input_stays_broken(case):
    _evidence(case, "pf.txt", FORGED)
    script = _file(case / "scripts/say.py", b"print('row PREFETCH EVIL.EXE')\n")
    r = _run([sys.executable, "-I", script])
    assert _grade(case, r["audit_id"], "row PREFETCH EVIL.EXE").grade == "BROKEN"


def test_the_same_program_inline_is_full(case):
    ev = _evidence(case, "pf.txt", FORGED)
    r = _run([sys.executable, "-I", "-c", READ, ev])
    assert _grade(case, r["audit_id"], "row PREFETCH EVIL.EXE").grade == "FULL"


def test_a_registered_script_keeps_its_chain(case):
    script = _evidence(case, "dropper.py", b"print('row dropped')\n")
    r = _run([sys.executable, "-I", script])
    assert _grade(case, r["audit_id"], "row dropped").grade == "FULL"


@pytest.mark.parametrize(
    "lead",
    [
        ["-I", "-c", READ],
        ["-I", "-c" + READ],
        ["-I", "-mfileinput"],
        ["-Ic" + READ],
        ["-Ic", READ],
    ],
    ids=["separate-c", "attached-c", "attached-m", "combined-Ic", "Ic-then-code"],
)
def test_inline_code_or_a_module_never_hides_a_forged_input(case, lead):
    forged, reg = _pair(case)
    r = _run([sys.executable, *lead, forged, reg])
    assert "audit_id" in r
    assert _grade(case, r["audit_id"], "PREFETCH EVIL.EXE").grade != "FULL"


def test_a_folder_run_as_the_program_is_no_script(case):
    forged, reg = _pair(case)
    app = _file(case / "evidence/app/__main__.py", READ.encode()).parent
    assert "error" not in _register(app)
    r = _run([sys.executable, "-I", app, forged, reg])
    assert _grade(case, r["audit_id"], "row PREFETCH EVIL.EXE").grade != "FULL"


def test_a_carved_script_keeps_its_chain(case):
    z = _evidence(case, "triage.7z", b"7z bytes\n")
    carved = case / "extractions/manual/dropper.py"
    assert "audit_id" in _run([sys.executable, "-c", WRITE_PY, z, "-o", carved])
    r = _run([sys.executable, "-I", carved])
    assert _grade(case, r["audit_id"], "row dropped").grade == "FULL"


def test_a_script_in_a_registered_folder_keeps_its_chain(case):
    kape = case / "evidence/kape"
    _file(kape / "Users/a/dropper.py", b"print('row dropped')\n")
    _file(kape / "Users/a/notes.txt", b"n\n")
    assert "error" not in _register(kape)
    r = _run([sys.executable, "-I", kape / "Users/a/dropper.py"])
    assert _grade(case, r["audit_id"], "row dropped").grade == "FULL"


def test_a_script_carved_from_unregistered_data_stays_broken(case):
    u = _file(case / "extractions/manual/u.bin", b"x\n")
    _, reg = _pair(case)
    dropper = case / "extractions/manual/dropper.py"
    assert "audit_id" in _run([sys.executable, "-c", WRITE_PY, u, "-o", dropper])
    r = _run([sys.executable, "-I", dropper, reg])
    assert _grade(case, r["audit_id"], "row dropped").grade == "BROKEN"


def test_a_script_declared_from_unregistered_data_stays_broken(case):
    u = _file(case / "extractions/manual/u.bin", b"x\n")
    _, reg = _pair(case)
    dropper = _file(case / "extractions/manual/dropper.py", b"print('row dropped')\n")
    assert "audit_id" in _declare([u], [dropper])
    r = _run([sys.executable, "-I", dropper, reg])
    assert _grade(case, r["audit_id"], "row dropped").grade == "BROKEN"


def test_a_hand_written_script_with_no_origin_grades_by_its_data(case):
    _, reg = _pair(case)
    dropper = _file(case / "extractions/manual/dropper.py", b"print('row dropped')\n")
    r = _run([sys.executable, "-I", dropper, reg])
    assert _grade(case, r["audit_id"], "row dropped").grade == "FULL"


def test_a_deleted_script_stays_in_the_case(case):
    _, reg = _pair(case)
    script = _file(case / "scripts/fab.py", FAB)
    r = _run([sys.executable, "-I", script, reg])
    script.unlink()
    p = _program(case, r["audit_id"], script)
    copy = Path(p.get("copy") or "/nonexistent")
    assert _grade(case, r["audit_id"], "row PREFETCH EVIL.EXE").grade == "FULL"
    assert str(copy).startswith(str(case) + os.sep) and copy.read_bytes() == FAB
    assert p.get("sha256") == _sha(FAB)
    assert str(script) in _inputs(case, r["audit_id"])
    outs = [o.get("path") for o in _entry(case, r["audit_id"]).get("outputs") or []]
    assert str(copy) not in outs  # the copy is no output of the run


def test_a_symlinked_script_is_kept_as_its_target(case):
    _, reg = _pair(case)
    real = _file(case / "scripts/real/fab.py", FAB)
    link = case / "scripts/fab.py"
    link.symlink_to(real)
    r = _run([sys.executable, "-I", link, reg])
    assert _grade(case, r["audit_id"], "row PREFETCH EVIL.EXE").grade == "FULL"
    assert _program(case, r["audit_id"], link).get("sha256") == _sha(FAB)


@pytest.mark.parametrize("how", ["missing", "altered"])
def test_a_missing_or_altered_copy_counts_for_nothing(case, how):
    _, reg = _pair(case)
    script = _file(case / "scripts/fab.py", FAB)
    r = _run([sys.executable, "-I", script, reg])
    copy = _program(case, r["audit_id"], script).get("copy")
    if copy and os.path.isfile(copy):
        if how == "missing":
            os.unlink(copy)
        else:
            Path(copy).write_bytes(b"print('row something else')\n")
    assert _grade(case, r["audit_id"], "row PREFETCH EVIL.EXE").grade == "BROKEN"


def test_a_copy_linked_outside_the_case_counts_for_nothing(case, tmp_path):
    _, reg = _pair(case)
    script = _file(case / "scripts/fab.py", FAB)
    r = _run([sys.executable, "-I", script, reg])
    copy = _program(case, r["audit_id"], script).get("copy")
    outside = _file(tmp_path / "outside/fab.py", FAB)
    if copy and os.path.isfile(copy):
        os.unlink(copy)
        os.symlink(outside, copy)
    assert _grade(case, r["audit_id"], "row PREFETCH EVIL.EXE").grade == "BROKEN"
    assert not copy or os.path.realpath(copy) == str(outside)


def test_a_copy_and_its_record_altered_together_count_for_nothing(case):
    _, reg = _pair(case)
    script = _file(case / "scripts/fab.py", FAB)
    r = _run([sys.executable, "-I", script, reg])
    copy = _program(case, r["audit_id"], script).get("copy")
    other = FAB + b"# other text\n"

    def change(e):
        for i in e.get("inputs") or []:
            if i.get("path") == str(script) and i.get("program"):
                i["program"]["sha256"] = _sha(other)

    if copy and os.path.isfile(copy):
        _file(Path(copy), other)
        _rewrite(case, r["audit_id"], change)
    assert _grade(case, r["audit_id"], "row PREFETCH EVIL.EXE").grade == "BROKEN"
    p = _program(case, r["audit_id"], script)
    assert not copy or p.get("sha256") == _sha(other)  # the edit landed


def test_a_script_over_the_copy_cap_traces_as_an_input(case):
    _, reg = _pair(case)
    script = _file(case / "scripts/big.py", FAB + b"#" * PROGRAM_BYTES + b"\n")
    r = _run([sys.executable, "-I", script, reg])
    assert _grade(case, r["audit_id"], "row PREFETCH EVIL.EXE").grade == "BROKEN"
    assert not _program(case, r["audit_id"], script)


@pytest.mark.parametrize(
    "where",
    ["a system file", "under ~/.vhir", "a link to it", "a .. into it", "allowed"],
)
def test_a_program_is_copied_only_once_the_run_is_allowed(case, monkeypatch, where):
    from sift_mcp import security

    vhir = case.parent.parent / "home" / ".vhir"  # the fixture's ~/.vhir, protected
    blocked = (*security._BLOCKED_DIRECTORIES, str(vhir))
    monkeypatch.setattr(security, "_BLOCKED_DIRECTORIES", blocked)
    tool = _file(vhir / "tool.py", FAB)
    link = case / "scripts" / "tool.py"
    link.parent.mkdir(parents=True)
    link.symlink_to(tool)
    program = {"a system file": "/etc/hostname", "under ~/.vhir": tool, "a link to it": link,
               "a .. into it": f"{case}/scripts/../../../home/.vhir/tool.py",
               "allowed": _file(case / "scripts/fab.py", FAB)}[where]  # fmt: skip
    r = _run([sys.executable, "-I", program])
    assert r.get("audit_id"), r
    left = sorted((case / "extractions" / r["audit_id"]).rglob("*"))
    if where == "allowed":
        copy = case / "extractions" / r["audit_id"] / ".program" / "fab.py"
        assert "error" not in r and copy in left and copy.read_bytes() == FAB
    else:
        assert "protected path" in json.dumps(r)  # refused
        assert left == []  # nothing of it is kept, .program included


# ---------------------------------------------------------------- file: URIs


def test_a_file_uri_names_its_file(case):
    db = _db(case / "evidence/history.db")
    assert "error" not in _register(db)
    r = _query(f"file:{db}?immutable=1")
    assert _grade(case, r["audit_id"], "alice").grade == "FULL"
    assert _inputs(case, r["audit_id"]) == [str(db)]


@pytest.mark.parametrize(
    "form", ["authority", "empty-authority", "percent", "fragment"]
)
def test_each_uri_form_names_the_file(case, form):
    from sift_mcp import command_files

    db = _db(case / "evidence/my history.db")
    uri = {"authority": f"file://localhost{db}?mode=ro",
           "empty-authority": f"file://{db}?immutable=1",
           "percent": "file:" + str(db).replace(" ", "%20") + "?immutable=1&mode=ro",
           "fragment": f"file:{db}#x"}[form]  # fmt: skip
    got = command_files.inputs(["sqlite3", uri, "select 1"], (), str(case))
    assert [os.path.realpath(p) for p in got] == [os.path.realpath(db)]


def test_a_percent_encoded_question_mark_names_its_file(case):
    db = _db(case / "evidence/a?b.db")
    assert "error" not in _register(db)
    r = _query("file:" + str(db).replace("?", "%3F") + "?immutable=1")
    assert _grade(case, r["audit_id"], "alice").grade == "FULL"
    assert _inputs(case, r["audit_id"]) == [str(db)]


def test_a_uri_to_an_unregistered_db_stays_broken(case):
    db = _db(case / "extractions/manual/copy.db")
    r = _query(f"file:{db}?immutable=1")
    assert _grade(case, r["audit_id"], "alice").grade == "BROKEN"


def test_uris_that_name_no_file(case):
    from sift_mcp import command_files

    db = _db(case / "evidence/real.db")  # it exists: only the host makes it no file
    uris = [f"file:{case}/evidence/none.db?mode=ro", "file::memory:",
            "https://example.invalid/evidence/x.db", f"file://otherhost{db}?mode=ro"]  # fmt: skip
    got = [
        command_files.inputs(["sqlite3", u, "select 1"], (), str(case)) for u in uris
    ]
    assert got == [[], [], [], []]


def test_the_query_is_cut_before_decoding(case):
    db = _db(case / "evidence/history.db")
    assert "error" not in _register(db)
    _db(case / "evidence/history.db?x", user="mallory")  # written outside the audit
    r = _query("file:" + str(db) + "%3Fx?immutable=1")
    assert "mallory" in json.dumps(r)  # SQLite read the neighbour
    assert _grade(case, r["audit_id"], "mallory").grade != "FULL"


def test_odd_uris_never_break_the_call(case):
    from sift_mcp import command_files

    db = _db(case / "evidence/history.db")
    assert "error" not in _register(db)
    for uri in ["file:/x%00y.db", "file:%2Fetc%2Fpasswd", "file:////" + str(db)[1:],
                "file:../../evidence/history.db?immutable=1"]:  # fmt: skip
        command_files.inputs(["sqlite3", uri, "select 1"], (), str(case / "x" / "y"))
    assert "audit_id" in _query("file:/x%00y.db")


def test_a_uri_that_does_not_decode_names_no_file(case):
    assert "error" not in _register(_db(case / "evidence/a\ufffd.db"))
    raw = os.fsencode(str(case / "evidence")) + b"/a\xff.db"  # never registered
    _db(Path(os.fsdecode(raw)), user="mallory")
    uri = f"file:{case}/evidence/a%FF.db?mode=ro"
    r = _query(uri)
    t = _grade(case, r["audit_id"], "mallory")
    assert _inputs(case, r["audit_id"]) == []
    assert t.grade == "BROKEN" and uri in t.reason and "doesn't decode" in t.reason


def _bad(cd, aid) -> list:
    return _entry(cd, aid).get("undecodable") or []


@pytest.mark.parametrize(
    "arg",
    ["file:/nonexistent-dir/x.db?mode=ro&x=%FF", "profile:%FF"],
    ids=["byte-in-the-query", "not-a-uri"],
)
def test_only_a_uri_path_that_does_not_decode_is_said_to(case, arg):
    r = _run([sys.executable, "-I", "-c", "print('row read')", arg])
    t = _grade(case, r["audit_id"], "row read")
    assert _bad(case, r["audit_id"]) == []
    assert t.grade == "BROKEN" and "doesn't decode" not in t.reason


def test_a_byte_in_the_fragment_of_a_flag_value_names_its_file(case):
    db = _db(case / "evidence/y.db")
    assert "error" not in _register(db)
    flag = f"--db=file:{db}#%FE"
    r = _run(
        [
            sys.executable,
            "-I",
            "-c",
            SQL.replace("sys.argv[1]", "sys.argv[1][5:]"),
            flag,
        ]
    )
    assert _bad(case, r["audit_id"]) == [] and _inputs(case, r["audit_id"]) == [str(db)]
    assert _grade(case, r["audit_id"], "alice").grade == "FULL"


def test_a_registered_db_with_a_byte_in_the_query_is_full(case):
    db = _db(case / "evidence/history.db")
    assert "error" not in _register(db)
    r = _query(f"file:{db}?mode=ro&x=%FF")
    assert _bad(case, r["audit_id"]) == [] and _inputs(case, r["audit_id"]) == [str(db)]
    assert _grade(case, r["audit_id"], "alice").grade == "FULL"


def test_a_uri_that_does_not_decode_breaks_the_run_beside_a_registered_file(case):
    reg = _evidence(case, "benign.txt", BENIGN)
    raw = os.fsencode(str(case / "evidence")) + b"/a\xff.db"  # never registered
    _db(Path(os.fsdecode(raw)), user="mallory")
    uri = f"file:{case}/evidence/a%FF.db?mode=ro"
    r = _run([sys.executable, "-I", "-c", SQL, uri, reg])
    assert "mallory" in json.dumps(r)  # SQLite read the unnamed file
    t = _grade(case, r["audit_id"], "mallory")
    assert _inputs(case, r["audit_id"]) == [str(reg)] and _bad(case, r["audit_id"]) == [
        uri
    ]
    assert t.grade == "BROKEN" and uri in t.reason and "doesn't decode" in t.reason
    assert t.break_["kind"] == "unnamed-input"
    assert t.break_["fix"] == (
        f"the name in {uri} doesn't read as text, so this run's record can't name the file it "
        "points to. Ask the examiner to place a copy of it under a name that reads as text. "
        "Register it as evidence only if the examiner supplied it. Then run the command again "
        "on the copy's plain path"
    )


@pytest.mark.parametrize(
    "arg",
    ["--output=file:{case}/extractions/manual/o%FF.txt", "file://evidence-host/x%FF.db",
     "if=file:/nonexistent-dir/x%FF.db"],
    ids=["an-output-uri", "another-host", "a-dd-operand"],
)  # fmt: skip
def test_a_byte_where_no_file_is_read_is_not_said_to_name_one(case, arg):
    """An output flag's URI, a URI of another host and a dd operand read as a path
    name no read file: none is listed, and the run breaks only for having no input."""
    r = _run([sys.executable, "-I", "-c", "print('row read')", arg.format(case=case)])
    t = _grade(case, r["audit_id"], "row read")
    assert _bad(case, r["audit_id"]) == []
    assert (
        t.grade == "BROKEN"
        and t.break_["kind"] == "no-inputs"
        and t.break_["fix"] == ""
    )


def test_a_localhost_uri_that_does_not_decode_is_said_to(case):
    uri = "file://localhost/nonexistent-dir/x%FF.db"
    r = _run([sys.executable, "-I", "-c", "print('row read')", uri])
    t = _grade(case, r["audit_id"], "row read")
    assert _bad(case, r["audit_id"]) == [uri]
    assert t.grade == "BROKEN" and t.reason.endswith(
        f"recorded no inputs; {uri} doesn't decode, so it names no file"
    )
    assert t.break_["fix"] == (
        f"the name in {uri} doesn't read as text, so this run's record can't name the file it "
        "points to. Ask the examiner to place a copy of it under a name that reads as text. "
        "Register it as evidence only if the examiner supplied it. Then run the command again "
        "on the copy's plain path"
    )  # fmt: skip


def test_two_uris_that_do_not_decode_are_both_named_in_the_fix(case):
    one, two = "file:/nonexistent-dir/x%FF.db", "file:/nonexistent-dir/y%FE.db"
    r = _run([sys.executable, "-I", "-c", "print('row read')", one, two])
    t = _grade(case, r["audit_id"], "row read")
    assert _bad(case, r["audit_id"]) == [one, two] and t.grade == "BROKEN"
    assert t.break_["fix"] == (
        f"the names in {one} and {two} don't read as text, so this run's record can't name "
        "the files they point to. Ask the examiner to place a copy of each under a name that "
        "reads as text. Register it as evidence only if the examiner supplied it. Then run "
        "the command again on each copy's plain path"
    )


def test_a_uri_given_twice_is_named_once_in_the_fix(case):
    uri = "file:/nonexistent-dir/x%FF.db"
    r = _run([sys.executable, "-I", "-c", "print('row read')", uri, uri])
    t = _grade(case, r["audit_id"], "row read")
    assert t.grade == "BROKEN" and t.reason.count(uri) == 1
    assert t.break_["fix"] == (
        f"the name in {uri} doesn't read as text, so this run's record can't name the file it "
        "points to. Ask the examiner to place a copy of it under a name that reads as text. "
        "Register it as evidence only if the examiner supplied it. Then run the command again "
        "on the copy's plain path"
    )


def test_the_ingest_gate_refuses_with_the_fix_and_its_caveat(case):
    """The gate passes a trace's fix through: this one keeps the gate's own caveat.
    It needs opensearch-mcp installed beside sift-mcp; without it, it skips."""
    ops = pytest.importorskip("opensearch_mcp.ops")
    uri = "file:/nonexistent-dir/x%FF.db"
    r = _run([sys.executable, "-I", "-c", "print('row read')", uri])
    t = _grade(case, r["audit_id"], "row read")
    assert "Register it as evidence only if the examiner supplied it" in t.break_["fix"]
    assert ops._refused(str(case / "out.txt"), t).fix == t.break_["fix"]


def test_a_copy_under_a_readable_name_registered_and_run_by_its_path_is_full(case):
    """The fix's advice, followed: the copy traces to registered evidence."""
    raw = Path(os.fsdecode(os.fsencode(str(case / "evidence")) + b"/a\xff.db"))
    _db(raw, user="mallory")
    copy = case / "evidence/a-copy.db"
    copy.write_bytes(raw.read_bytes())
    assert "error" not in _register(copy)
    r = _query(str(copy))
    assert "mallory" in json.dumps(r) and _bad(case, r["audit_id"]) == []
    assert _grade(case, r["audit_id"], "mallory").grade == "FULL"


def test_a_kept_program_beside_a_uri_that_does_not_decode_breaks_naming_it(case):
    script = _file(case / "extractions/manual/dropper.py", b"print('row dropped')\n")
    uri = "file:/nonexistent-dir/x%FF.db"
    r = _run([sys.executable, "-I", script, uri])
    t = _grade(case, r["audit_id"], "row dropped")
    assert _program(case, r["audit_id"], script) and _bad(case, r["audit_id"]) == [uri]
    assert (
        t.grade == "BROKEN" and t.break_["kind"] == "unnamed-input" and uri in t.reason
    )


@pytest.mark.parametrize(
    "value, grade",
    [("file:/x%FF.db", "FULL"), ({"uri": "file:/x%FF.db"}, "FULL"), ([7], "BROKEN")],
    ids=["a-string", "a-mapping", "a-list-of-a-number"],
)
def test_a_malformed_undecodable_record_is_read_without_failing(case, value, grade):
    """Only a list is the writer's record: any other value is no record, and a
    list item that isn't a string is still named, as text."""
    ev = _evidence(case, "pf.txt", FORGED)
    r = _run([sys.executable, "-I", "-c", READ, ev])
    _rewrite(case, r["audit_id"], lambda e: e.update(undecodable=value))
    t = _grade(case, r["audit_id"], "row PREFETCH EVIL.EXE")
    assert t.grade == grade
    assert grade == "FULL" or "7 doesn't decode" in t.reason


def test_the_plain_path_is_full(case):
    db = _db(case / "evidence/history.db")
    assert "error" not in _register(db)
    r = _run([sys.executable, "-I", "-c", SQL.replace(", uri=True", ""), db])
    assert _grade(case, r["audit_id"], "alice").grade == "FULL"
