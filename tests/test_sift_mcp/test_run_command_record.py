"""run_command records what a run read and wrote, from the command itself.

The inputs are the files and folders the command names (bare, or as a
--flag=value; never an output flag's value), each with where it is (realpath,
st_dev, mount id) and its hash. The real run_command runs in-process on a
scratch case under a scratch HOME.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sys
from pathlib import Path

import pytest
from sift_mcp.server import create_server

PY = sys.executable


@pytest.fixture
def case(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VHIR_EXAMINER", "examiner1")
    for var in ("VHIR_CASE_DIR", "VHIR_AUDIT_DIR", "VHIR_ACTIVE_CASE"):
        monkeypatch.delenv(var, raising=False)
    d = tmp_path / "cases" / "case-a"
    (d / "evidence").mkdir(parents=True)
    (d / "extractions").mkdir()
    (d / "CASE.yaml").write_text("case_id: case-a\nstatus: open\n")
    (home / ".vhir" / "active_case").write_text(str(d))
    return d


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def run(case: Path, command: list[str], **kw) -> tuple[dict, dict]:
    """(the response, the run's entry)."""
    r = asyncio.run(
        create_server().call_tool(
            "run_command", {"command": command, "purpose": "t", **kw}
        )
    )
    r = r[0] if isinstance(r, tuple) else r
    resp = json.loads(r[0].text)
    lines = (case / "audit" / "sift-mcp.jsonl").read_text().splitlines()
    entries = [json.loads(x) for x in lines if x.strip()]
    return resp, [e for e in entries if e["tool"] == "run_command"][-1]


def _register(case: Path, *files: Path) -> None:
    rows = [{"path": str(f.resolve()), "sha256": _sha(f)} for f in files]
    (case / "evidence.json").write_text(json.dumps({"files": rows}))


def _by_real(entry: dict) -> dict:
    return {i["realpath"]: i for i in entry["inputs"]}


def test_the_input_is_the_file_the_command_names_not_the_ais_list(case):
    s1 = case / "extractions" / "sample1.raw"
    s1.write_bytes(b"S1")
    s2 = case / "extractions" / "sample2.raw"
    s2.write_bytes(b"S2")
    _, e = run(case, [PY, "-c", "pass", "-f", str(s2)], input_files=[str(s1)])
    assert e["input_files"] == [str(s2.resolve())]
    assert e["input_sha256s"] == [_sha(s2)]
    assert _by_real(e)[str(s2.resolve())]["sha256"] == _sha(s2)


def test_each_input_records_where_it_is(case):
    f = case / "evidence" / "a.raw"
    f.write_bytes(b"A")
    _, e = run(case, [PY, "-c", "pass", str(f)])
    (i,) = e["inputs"]
    st = os.stat(f)
    assert i["path"] == str(f) and i["realpath"] == str(f.resolve())
    assert i["st_dev"] == st.st_dev and isinstance(i["mnt_id"], int)
    assert i["sha256"] == _sha(f)


def test_a_flag_value_is_an_input_and_an_output_flags_value_is_not(case):
    a = case / "evidence" / "a.evtx"
    a.write_bytes(b"A")
    out = case / "extractions" / "out"
    out.mkdir()
    (out / "earlier.csv").write_text("x")
    _, e = run(case, [PY, "-c", "pass", f"--file={a}", "--csv", str(out)])
    assert list(_by_real(e)) == [str(a.resolve())]


def test_a_registered_input_links_by_its_path_and_a_folder_is_unhashed(case):
    img = case / "evidence" / "disk.E01"
    img.write_bytes(b"E01")
    _register(case, img)
    folder = case / "evidence" / "logs"
    folder.mkdir()
    _, e = run(case, [PY, "-c", "pass", str(img), str(folder)])
    ins = _by_real(e)
    assert "sha256" not in ins[str(img.resolve())]
    assert e["input_registered"] == [{"path": str(img.resolve()), "sha256": _sha(img)}]
    assert "sha256" not in ins[str(folder.resolve())]
    assert e["input_sha256s"] == [_sha(img), ""]


def test_dd_style_operands_read_if_and_never_of(case):
    src = case / "evidence" / "src.raw"
    src.write_bytes(b"SRC")
    dst = case / "extractions" / "old.dd"
    dst.write_bytes(b"OLD")
    _, e = run(case, [PY, "-c", "pass", f"if={src}", f"of={dst}"])
    assert list(_by_real(e)) == [str(src.resolve())]


def test_a_file_only_the_ai_listed_is_recorded_as_declared(case):
    s1 = case / "extractions" / "sample1.raw"
    s1.write_bytes(b"S1")
    s2 = case / "extractions" / "sample2.raw"
    s2.write_bytes(b"S2")
    _, e = run(case, [PY, "-c", "pass", "-f", str(s2)], input_files=[str(s1), str(s2)])
    ins = _by_real(e)
    assert ins[str(s1.resolve())]["found"] == "declared"
    assert ins[str(s1.resolve())]["sha256"] == _sha(s1)
    assert "found" not in ins[str(s2.resolve())]  # the command names it
    assert e["input_files"] == [str(s2.resolve())]


def test_the_tool_doesnt_ask_for_files_the_command_already_names(case):
    doc = create_server()._tool_manager._tools["run_command"].fn.__doc__
    assert "Pass the paths you" not in doc and "declared" in doc
    _, e = run(case, [PY, "-c", "pass"])
    resp, _ = run(case, ["ls", "-1"])  # names nothing that exists
    assert "pass input_files" not in json.dumps(resp)
    resp, _ = run(case, [PY, "-c", "pass"], input_files=["/nonexistent/x.raw"])
    assert "/nonexistent/x.raw" in resp["input_files_warning"]


def test_the_shared_guidance_doesnt_ask_for_input_files_on_every_call():
    root = Path(__file__).resolve().parents[2]
    agents = (root / "AGENTS.md").read_text()
    assert "Pass `input_files` on every" not in agents
    assert "recorded as declared" in agents


def test_a_run_works_in_its_own_empty_folder_named_by_its_audit_id(case):
    code = "import os\nprint(sorted(os.listdir('.')))\nopen('made.txt', 'w').write('x')"
    resp, e = run(case, [PY, "-c", code])
    folder = case / "extractions" / e["audit_id"]
    assert resp["audit_id"] == e["audit_id"]
    assert (folder / "made.txt").read_text() == "x"
    assert e["result_summary"]["stdout_head"].strip() == "[]"


def test_without_a_case_a_run_keeps_the_process_folder(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    for var in ("VHIR_CASE_DIR", "VHIR_AUDIT_DIR", "VHIR_ACTIVE_CASE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.chdir(tmp_path)
    r = asyncio.run(
        create_server().call_tool(
            "run_command",
            {"command": [PY, "-c", "import os\nprint(os.getcwd())"], "purpose": "t"},
        )
    )
    r = r[0] if isinstance(r, tuple) else r
    assert str(tmp_path) in r[0].text


def test_a_relative_path_names_a_file_in_the_runs_folder(case):
    code = "import sys\nprint(open(sys.argv[1]).read())"
    resp, e = run(case, [PY, "-c", code, "../earlier/a.raw"])
    assert not e.get("inputs")  # nothing there yet
    earlier = case / "extractions" / "earlier"
    earlier.mkdir()
    (earlier / "a.raw").write_text("A")
    resp, e = run(case, [PY, "-c", code, "../earlier/a.raw"])
    (i,) = e["inputs"]
    assert i["realpath"] == str((earlier / "a.raw").resolve())
    print("RESP", json.dumps(resp)[:1500])
    assert resp["success"] is True


def test_a_relative_path_reaching_the_audit_is_refused(case):
    log = case / "audit" / "sift-mcp.jsonl"
    run(case, [PY, "-c", "pass"])  # the audit exists
    resp, _ = run(case, ["rm", "../../audit/sift-mcp.jsonl"])
    assert resp["success"] is False and "Blocked" in resp["error"]
    assert log.exists()
    resp, _ = run(case, ["cp", "/etc/hostname", "../../evidence.json"])
    assert resp["success"] is False and "Blocked" in resp["error"]


def test_a_relative_output_path_is_checked_where_the_run_writes(case):
    code = "import sys\nopen(sys.argv[2], 'w').write('csv')"
    resp, _ = run(case, [PY, "-c", code, "--csv", "../mine.csv"])
    assert resp["success"] is True, resp.get("error")
    assert (case / "extractions" / "mine.csv").read_text() == "csv"


def test_an_attached_output_flag_is_checked_as_an_output(case, tmp_path):
    resp, _ = run(case, [PY, "-c", "pass", f"-o{tmp_path / 'outside'}"])
    assert resp["success"] is False and "outside the case" in resp["error"]
    resp, _ = run(case, [PY, "-c", "pass", "-o../mine"])
    assert resp["success"] is True, resp.get("error")


def test_an_attached_output_flags_path_is_where_the_command_writes():
    from sift_mcp import command_files

    reads, writes = command_files.named(
        ["7z", "x", "/c/a.7z", "-o/c/out", "-ofoo"], frozenset({"-o"}), "/c/op"
    )
    assert reads == ["/c/op/x", "/c/a.7z"]
    assert writes == ["/c/out", "/c/op/foo"]


def _outs(entry: dict) -> dict:
    return {Path(o["path"]).name: o for o in entry.get("outputs", [])}


WRITE = (
    "import os, sys\n"
    "for p in sys.argv[1:]:\n"
    "    os.makedirs(os.path.dirname(p) or '.', exist_ok=True)\n"
    "    open(p, 'w').write(os.path.basename(p))\n"
)


def test_the_files_a_run_writes_in_its_folder_are_its_outputs(case):
    resp, e = run(case, [PY, "-c", WRITE + "print('done')", "s1.raw", "sub/s2.raw"])
    folder = case / "extractions" / e["audit_id"]
    outs = _outs(e)
    for name, p in (
        ("s1.raw", folder / "s1.raw"),
        ("s2.raw", folder / "sub" / "s2.raw"),
    ):
        o = outs[name]
        st = os.stat(p)
        assert o["sha256"] == _sha(p) and o["size"] == st.st_size
        assert o["st_ino"] == st.st_ino and o["mtime_ns"] == st.st_mtime_ns
    # the saved stdout is the run's output_file, not listed twice
    assert e["result_summary"]["output_file"]
    assert Path(e["result_summary"]["output_file"]).name not in outs


def test_new_and_changed_files_under_an_output_flag_are_outputs(case):
    out = case / "extractions" / "ez"
    out.mkdir()
    (out / "earlier.csv").write_text("old")
    (out / "changed.csv").write_text("old")
    code = (
        "import sys\n"
        "open(sys.argv[2] + '/new.csv', 'w').write('new')\n"
        "open(sys.argv[2] + '/changed.csv', 'w').write('changed!')\n"
    )
    _, e = run(case, [PY, "-c", code, "--csv", str(out)])
    outs = _outs(e)
    assert set(outs) == {"new.csv", "changed.csv"}
    assert outs["new.csv"]["sha256"] == _sha(out / "new.csv")
    assert outs["changed.csv"]["sha256"] == _sha(out / "changed.csv")


def test_an_output_flags_file_is_an_output(case):
    target = case / "extractions" / "one.json"
    code = "import sys\nopen(sys.argv[1].split('=', 1)[1], 'w').write('{}')"
    _, e = run(case, [PY, "-c", code, f"--json={target}"])
    assert _outs(e)["one.json"]["sha256"] == _sha(target)


def test_large_outputs_are_hashed_in_one_background_job(case, monkeypatch):
    from sift_common import file_identity as fi

    monkeypatch.setattr(fi, "INLINE_LIMIT", 5)
    _, e = run(case, [PY, "-c", WRITE, "a.raw", "bigger.raw"])
    outs = _outs(e)
    assert outs["a.raw"]["sha256"] == _sha(
        case / "extractions" / e["audit_id"] / "a.raw"
    )
    assert outs["bigger.raw"]["sha256"].startswith("pending:hash-")


def test_rm_reads_a_relative_target_in_the_runs_folder(case):
    other = case / "extractions" / "other.txt"
    other.write_text("keep")
    resp, _ = run(case, ["rm", "../other.txt"])
    assert resp["success"] is False and "Blocked: rm in case directory" in resp["error"]
    assert other.read_text() == "keep"


def test_a_dd_style_output_outside_the_runs_folder_is_an_output(case):
    src = case / "evidence" / "src.raw"
    src.write_bytes(b"SRC")
    dst = case / "extractions" / "img.dd"
    code = (
        "import sys\n"
        "args = dict(a.split('=', 1) for a in sys.argv[1:])\n"
        "open(args['of'], 'wb').write(open(args['if'], 'rb').read())\n"
    )
    _, e = run(case, [PY, "-c", code, f"if={src}", f"of={dst}"])
    assert _outs(e)["img.dd"]["sha256"] == _sha(dst)


def test_what_a_run_wrote_in_its_folder_can_be_read_over_the_share(case, tmp_path):
    """Tools write some outputs 0600 or inside 0700 folders (a memory dump
    through mkstemp, an archive's restored modes); the share can't read
    those. After the run, its own folder's files gain group read and its
    folders group search, never anything for other users. A link's target
    outside is left as it was."""
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"O")
    outside.chmod(0o600)
    tool = tmp_path / "tool.py"
    tool.write_text(
        "import os, sys\n"
        "open('dump.dmp', 'wb').write(b'D')\n"
        "os.chmod('dump.dmp', 0o600)\n"
        "os.mkdir('iso')\n"
        "open('iso/f.txt', 'wb').write(b'F')\n"
        "os.chmod('iso/f.txt', 0o600)\n"
        "os.chmod('iso', 0o700)\n"
        "os.symlink(sys.argv[1], 'link')\n"
    )
    resp, e = run(case, [PY, str(tool), str(outside)])
    assert resp["success"] is True
    op = case / "extractions" / e["audit_id"]
    for name in ("dump.dmp", "iso/f.txt"):
        assert (op / name).stat().st_mode & 0o077 == 0o040, name
    assert (op / "iso").stat().st_mode & 0o077 == 0o050
    assert (op / "link").is_symlink()
    assert outside.stat().st_mode & 0o777 == 0o600


def test_a_hard_linked_output_is_not_shared_and_the_record_says_so(case, tmp_path):
    """A file in the run's folder with another name (a hard link) shares its
    mode with that name, which may be outside the run's folder: it is left as
    written, and the run's record names it."""
    outside = tmp_path / "outside.bin"
    tool = tmp_path / "tool.py"
    tool.write_text(
        "import os, sys\n"
        "open('dump.dmp', 'wb').write(b'D')\n"
        "os.chmod('dump.dmp', 0o600)\n"
        "os.link('dump.dmp', sys.argv[1])\n"
    )
    resp, e = run(case, [PY, str(tool), str(outside)])
    assert resp["success"] is True
    op = case / "extractions" / e["audit_id"]
    assert outside.stat().st_mode & 0o777 == 0o600
    assert (op / "dump.dmp").stat().st_mode & 0o777 == 0o600
    paths = [x["path"] for x in e.get("not_shared", [])]
    assert str(op / "dump.dmp") in paths, e.get("not_shared")
    said = [x["path"] for x in resp.get("not_shared", [])]
    assert str(op / "dump.dmp") in said, resp.get("not_shared")


# a stand-in for tshark: it writes one object into --export-objects' folder
EXPORTS = (
    "import os, sys\n"
    "args = sys.argv[1:]\n"
    "for i, a in enumerate(args):\n"
    "    if a == '--export-objects':\n"
    "        value = args[i + 1]\n"
    "    elif a.startswith('--export-objects='):\n"
    "        value = a.split('=', 1)[1]\n"
    "folder = value.split(',', 1)[1]\n"
    "os.makedirs(folder, exist_ok=True)\n"
    "open(os.path.join(folder, 'object.html'), 'w').write('O')\n"
)


@pytest.mark.parametrize("spaced", [True, False], ids=["spaced", "eq"])
def test_files_tshark_exports_into_the_case_are_its_outputs(
    case, tmp_path, monkeypatch, spaced
):
    """--export-objects <protocol>,<folder> writes into the folder: what it
    writes there is on the run's record, wherever the folder is in the case."""
    from sift_mcp.tools import generic

    tool = tmp_path / "tshark"
    tool.write_text(f"#!{sys.executable}\n" + EXPORTS)
    tool.chmod(0o755)
    monkeypatch.setattr(generic, "find_binary", lambda b: str(tool))
    folder = case / "extractions" / "objects"
    value = f"http,{folder}"
    words = ["--export-objects", value] if spaced else [f"--export-objects={value}"]
    resp, e = run(case, ["tshark", "-r", "c.pcap", *words])
    assert resp["success"] is True, resp
    written = folder / "object.html"
    assert written.read_text() == "O"
    assert _outs(e)["object.html"]["sha256"] == _sha(written), e.get("outputs")


# a stand-in for tshark that writes one object into each --export-objects folder
EACH_EXPORT = (
    "import os, sys\n"
    "args = sys.argv[1:]\n"
    "for i, a in enumerate(args):\n"
    "    if a == '--export-objects':\n"
    "        folder = args[i + 1].split(',', 1)[1]\n"
    "        os.makedirs(folder, exist_ok=True)\n"
    "        open(os.path.join(folder, 'object.html'), 'w').write('O')\n"
)


def test_a_folder_exported_to_twice_records_each_file_once(case, tmp_path, monkeypatch):
    """Two spellings of one export folder: each file it holds is one output."""
    from sift_mcp.tools import generic

    tool = tmp_path / "tshark"
    tool.write_text(f"#!{sys.executable}\n" + EACH_EXPORT)
    tool.chmod(0o755)
    monkeypatch.setattr(generic, "find_binary", lambda b: str(tool))
    folder = case / "extractions" / "objects"
    again = f"{case}/extractions/./objects"  # pathlib would drop the "."
    resp, e = run(
        case,
        [
            "tshark", "-r", "c.pcap",
            "--export-objects", f"http,{folder}",
            "--export-objects", f"smb,{again}",
        ],
    )  # fmt: skip
    assert resp["success"] is True, resp
    named = [o for o in e.get("outputs", []) if Path(o["path"]).name == "object.html"]
    assert len(named) == 1, named


def _shape_fails(*_a, **_k):
    raise RuntimeError("shaping failed")


def _hint_fails(*_a, **_k):
    raise RuntimeError("after the run")


@pytest.mark.parametrize(
    "where, broken",
    [
        ("sift_mcp.tools.generic._shape", _shape_fails),
        ("sift_mcp.server._detect_artifact_context", _hint_fails),
    ],
    ids=["output-not-shaped", "an-error-after-the-run"],
)
def test_a_run_that_fails_after_it_ran_still_records_and_shares_its_files(
    case, tmp_path, monkeypatch, where, broken
):
    """A run that raised after its command ran ends finished, with a warning:
    its own folder's files are still shared and recorded as its outputs, and
    a hard link left unshared is named in its record and its reply."""
    monkeypatch.setattr(where, broken)
    outside = tmp_path / "outside.bin"
    tool = tmp_path / "tool.py"
    tool.write_text(
        "import os, sys\n"
        "open('dump.dmp', 'wb').write(b'D')\n"
        "os.chmod('dump.dmp', 0o600)\n"
        "open('kept.dmp', 'wb').write(b'K')\n"
        "os.chmod('kept.dmp', 0o600)\n"
        "os.link('kept.dmp', sys.argv[1])\n"
    )
    resp, e = run(case, [PY, str(tool), str(outside)])
    assert resp["warning"].startswith("it ran (exit 0)"), resp
    op = case / "extractions" / e["audit_id"]
    assert (op / "dump.dmp").stat().st_mode & 0o077 == 0o040
    assert _outs(e)["dump.dmp"]["sha256"] == _sha(op / "dump.dmp")
    assert (op / "kept.dmp").stat().st_mode & 0o777 == 0o600
    paths = [x["path"] for x in e.get("not_shared", [])]
    assert str(op / "kept.dmp") in paths, e.get("not_shared")
    said = [x["path"] for x in resp.get("not_shared", [])]
    assert str(op / "kept.dmp") in said, resp.get("not_shared")


# every reply that follows a run names what it wrote (its outputs), as its
# record does and as a timed-out run's reply does: a finished run's too, and
# one that failed after it ran
def test_red_a_finished_runs_reply_names_its_outputs(case):
    resp, e = run(case, [PY, "-c", WRITE, "s1.raw"])
    assert resp["success"] is True, resp
    said = {Path(o["path"]).name: o for o in resp.get("outputs", [])}
    assert "s1.raw" in said, resp.get("outputs")
    assert said["s1.raw"]["sha256"] == _outs(e)["s1.raw"]["sha256"]


def test_red_a_finished_run_that_wrote_nothing_says_so(case):
    resp, _ = run(case, [PY, "-c", "print('done')"])
    assert resp["success"] is True, resp
    assert resp.get("outputs") == [], resp


@pytest.mark.parametrize(
    "where, broken",
    [
        ("sift_mcp.tools.generic._shape", _shape_fails),
        ("sift_mcp.server._detect_artifact_context", _hint_fails),
    ],
    ids=["output-not-shaped", "an-error-after-the-run"],
)
def test_red_a_run_that_fails_after_it_ran_names_its_outputs_in_its_reply(
    case, monkeypatch, where, broken
):
    monkeypatch.setattr(where, broken)
    resp, e = run(case, [PY, "-c", WRITE, "s1.raw"])
    assert resp["warning"].startswith("it ran (exit 0)"), resp
    assert "timed_out" not in resp, resp
    said = {Path(o["path"]).name: o for o in resp.get("outputs", [])}
    assert "s1.raw" in said, resp.get("outputs")
    assert said["s1.raw"]["sha256"] == _outs(e)["s1.raw"]["sha256"]


# each way a run's reply can end: finished, and the two that failed after it
# ran (its output not shaped, an error after the run)
REPLY_FORMS = [
    pytest.param(None, None, id="finished"),
    pytest.param("sift_mcp.tools.generic._shape", _shape_fails, id="output-not-shaped"),
    pytest.param(
        "sift_mcp.server._detect_artifact_context",
        _hint_fails,
        id="an-error-after-the-run",
    ),
]


def _ends(resp: dict, where) -> None:
    """The reply's form for how the run ended: a finished run's success, or
    the warning of one that failed after it ran; never a timeout."""
    if where is None:
        assert resp["success"] is True, resp
    else:
        assert resp["warning"].startswith("it ran (exit 0)"), resp
    assert "timed_out" not in resp, resp


# several outputs: the reply names each, with the record its entry holds
@pytest.mark.parametrize("where, broken", REPLY_FORMS)
def test_a_reply_names_each_of_several_outputs_with_its_record(
    case, monkeypatch, where, broken
):
    if where:
        monkeypatch.setattr(where, broken)
    resp, e = run(case, [PY, "-c", WRITE, "s1.raw", "sub/s2.raw", "s3.raw"])
    _ends(resp, where)
    assert len(resp["outputs"]) == 3, resp["outputs"]
    said = {Path(o["path"]).name: o for o in resp["outputs"]}
    recorded = _outs(e)
    for name in ("s1.raw", "s2.raw", "s3.raw"):
        assert name in said, resp["outputs"]
        assert said[name] == recorded[name], (said[name], recorded[name])


def _listing_fails(*_a, **_k):
    raise RuntimeError("listing failed")


# its outputs can't be listed (output_records raises; it is called after the
# run only): the reply says it ran, lists none, and says why
@pytest.mark.parametrize("where, broken", REPLY_FORMS)
def test_a_reply_whose_outputs_could_not_be_listed_says_so(
    case, monkeypatch, where, broken
):
    if where:
        monkeypatch.setattr(where, broken)
    monkeypatch.setattr("sift_common.file_place.output_records", _listing_fails)
    resp, _ = run(case, [PY, "-c", WRITE, "s1.raw"])
    _ends(resp, where)
    assert resp["outputs"] == [], resp
    want = "it ran (exit 0); its outputs couldn't be listed: listing failed"
    assert resp["outputs_error"] == want, resp


def test_7z_so_is_a_switch_so_the_archive_it_names_is_read_not_written():
    """7-Zip's one-dash words are each one switch: -so (write to stdout) holds
    no -o, so the archive after it is what the run reads. Its output flag
    counts only with the path attached (-o<folder>)."""
    from sift_mcp import command_files
    from sift_mcp.security import get_output_flags

    for z in ("7z", "7za", "7zr", "7zz"):
        out = get_output_flags(z)
        reads, writes = command_files.named(
            [z, "e", "-so", "/c/a.zip", "m.txt"], out, "/c/op"
        )
        assert "/c/a.zip" in reads and writes == [], z
        reads, writes = command_files.named(
            [z, "x", "/c/a.7z", "-o/c/out"], out, "/c/op"
        )
        assert writes == ["/c/out"] and "/c/a.7z" in reads, z
    # a tool that clusters short options still reads -so as -s and -o <path>
    _, writes = command_files.named(
        ["sometool", "-so", "/c/x"], frozenset({"-o"}), "/c/op"
    )
    assert writes == ["/c/x"]


def test_a_7z_stdout_extraction_records_the_registered_archive(case):
    import shutil

    if not shutil.which("7z"):
        pytest.skip("7z not installed")
    import zipfile

    z = case / "evidence" / "a.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("m.txt", "member text\n")
    _register(case, z)
    _, e = run(case, ["7z", "e", "-so", str(z), "m.txt"])
    assert e["input_detection_method"] == "parsed"
    assert e["input_files"] == [str(z.resolve())]


def test_a_catalog_tool_naming_no_existing_input_is_recorded_as_none(case):
    """A catalog tool whose parse finds no input says so in its entry and its
    reply, instead of recording nothing (it was "" for any tool with no
    input_flag, which hid a read the parse missed)."""
    resp, e = run(case, ["7z", "l", str(case / "evidence" / "missing.7z")])
    assert e["input_detection_method"] == "none"
    assert "records no inputs" in resp.get("input_files_warning", "")
