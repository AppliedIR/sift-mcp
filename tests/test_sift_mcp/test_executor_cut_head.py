"""A head cut at a byte count is shown up to its last whole UTF-8 character.

The output limit (no kept file) and the held head of a kept output (in a
case, or with save_output) cut stdout at a byte count, which can fall inside
a character. The reply took the split character's bytes for bytes that
aren't UTF-8: it showed them as \\udcxx and added the note. A cut head now
shows only its whole characters; a byte invalid in itself (an encoded
surrogate's too, as in a WTF-8 name) is still shown and noted, cut or not.
"""

from __future__ import annotations

import sys

import pytest
from sift_common import NOTE
from sift_mcp.catalog import ToolDefinition
from sift_mcp.executor import execute
from sift_mcp.tools import generic

from .test_run_command_record import case  # noqa: F401  (fixture)

LIMIT = 16  # SIFT_MAX_OUTPUT: the output limit, and a kept output's held head


@pytest.fixture
def no_case(monkeypatch, tmp_path):
    monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
    monkeypatch.setattr("sift_mcp.executor.resolve_case_dir", lambda: "")
    monkeypatch.setenv("SIFT_MAX_OUTPUT", str(LIMIT))
    monkeypatch.setenv("SIFT_DISK_FLOOR", "0")  # a kept file is never stopped here
    monkeypatch.delenv("SIFT_MAX_SAVED", raising=False)
    return tmp_path


def _writes(out: bytes) -> list[str]:
    return [sys.executable, "-c", f"import sys; sys.stdout.buffer.write({out!r})"]


def _run(how: str, out: bytes, tmp_path) -> dict:
    if how == "held head":  # the file whole, the reply its first LIMIT bytes
        r = execute(_writes(out), save_output=True, save_dir=str(tmp_path / "out"))
        assert r["held_bytes"] == LIMIT, r
        return r
    r = execute(_writes(out))  # cut at the output limit
    assert r.get("truncated") and r["stdout_total_bytes"] == LIMIT, r
    return r


HOW = ["output limit", "held head"]
# each multi-byte character, the cut after each of its bytes but the last
SPLITS = [(ch, k) for ch in ("é", "€", "😀") for k in range(1, len(ch.encode()))]
IDS = [f"{len(c.encode())}-byte-cut-after-{k}" for c, k in SPLITS]


@pytest.mark.parametrize("how", HOW)
@pytest.mark.parametrize("ch, k", SPLITS, ids=IDS)
def test_a_character_the_cut_splits_is_left_out_not_noted(no_case, how, ch, k):
    out = b"x" * (LIMIT - k) + ch.encode() + b" tail\n"
    r = _run(how, out, no_case)
    assert (r["stdout"], r.get("note")) == ("x" * (LIMIT - k), None)


# holds on the code before this change: a whole character before the cut is
# shown; a byte invalid in itself is shown and noted, in a cut head too, and at
# the end of an output nothing cut
@pytest.mark.parametrize("how", HOW)
def test_a_whole_character_before_the_cut_is_shown(no_case, how):
    out = b"x" * (LIMIT - 2) + "é".encode() + b" tail\n"
    r = _run(how, out, no_case)
    assert (r["stdout"], r.get("note")) == ("x" * (LIMIT - 2) + "é", None)


@pytest.mark.parametrize("how", HOW)
def test_a_byte_invalid_in_itself_in_a_cut_head_is_noted(no_case, how):
    out = b"x" * 4 + b"\xff" + b"y" * 40
    r = _run(how, out, no_case)
    assert r["stdout"] == "xxxx\\udcff" + "y" * (LIMIT - 5)
    assert r["note"] == NOTE


# an encoded surrogate (ED A0..BF, as in a WTF-8 name) can't begin a UTF-8
# character: a head cut after its first two bytes shows them and is noted
@pytest.mark.parametrize("how", HOW)
@pytest.mark.parametrize("held", [b"\xed\xa0", b"\xed\xbf"], ids=["ed-a0", "ed-bf"])
def test_an_encoded_surrogate_the_cut_splits_is_shown_and_noted(no_case, how, held):
    out = b"x" * (LIMIT - 2) + held + b"\x80 tail\n"
    r = _run(how, out, no_case)
    shown = "".join(f"\\udc{b:02x}" for b in held)
    assert (r["stdout"], r.get("note")) == ("x" * (LIMIT - 2) + shown, NOTE)


# holds on the code before this change: ED 80..9F begins a character (U+D7FF
# here), so the one the cut splits is left out, not noted
@pytest.mark.parametrize("how", HOW)
@pytest.mark.parametrize("k", [1, 2], ids=["cut-after-1", "cut-after-2"])
def test_a_split_character_led_by_ed_is_left_out_not_noted(no_case, how, k):
    out = b"x" * (LIMIT - k) + "퟿".encode() + b" tail\n"
    r = _run(how, out, no_case)
    assert (r["stdout"], r.get("note")) == ("x" * (LIMIT - k), None)


def test_a_split_sequence_ending_an_output_nothing_cut_is_noted(no_case):
    r = execute(_writes(b"ab\xc3"))
    assert "truncated" not in r and "held_bytes" not in r, r
    assert (r["stdout"], r["note"]) == ("ab\\udcc3", NOTE)


# --- the parsed path: a held head's rows, its cut last line left out ----------

HEAD = 4096


def _parsed_reply(case, monkeypatch, data: bytes, err: bytes = b"") -> dict:
    """run_command's reply for a CSV whose 4096-byte held head is parsed; with
    err, the tool also writes err to stderr."""
    monkeypatch.setenv("SIFT_MAX_OUTPUT", str(HEAD))
    monkeypatch.setenv("SIFT_RESPONSE_BUDGET", "8192")
    src = case / "evidence" / "rows.out"
    src.write_bytes(data)
    if err:  # cat, and err on stderr
        tool = case.parent / "cat-and-stderr"
        tool.write_text(
            f"#!{sys.executable}\nimport sys\n"
            "sys.stdout.buffer.write(open(sys.argv[1], 'rb').read())\n"
            f"sys.stderr.buffer.write({err!r})\n"
        )
        tool.chmod(0o755)
        monkeypatch.setattr(generic, "find_binary", lambda b: str(tool))
    td = ToolDefinition(name="cat", binary="cat", category="test", output_format="csv")
    monkeypatch.setattr(generic, "get_tool_def", lambda b: td)
    out = generic.run_command(["cat", str(src)], cwd=str(case), case_dir=str(case))
    assert out.get("held_bytes") == HEAD and "_parsed" in out, out.get("held_bytes")
    return out


def _csv(cut_line: bytes) -> bytes:
    head = b"Name,Value\n" + b"".join(b"item%d,%d\n" % (i, i) for i in range(300))
    line = cut_line + b"a" * (HEAD - 1 - len(head) - len(cut_line))
    return head + line + "é".encode() * 10 + b"\n" + b"end,1\n" * 3000


def test_a_parsed_head_cut_inside_a_character_has_no_note(case, monkeypatch):
    data = _csv(b"tail,")
    assert data[HEAD - 1 : HEAD] == b"\xc3"  # the head ends inside an é
    assert _parsed_reply(case, monkeypatch, data).get("note") is None


def test_a_bad_byte_only_in_the_left_out_last_line_has_no_note(case, monkeypatch):
    # the parsed rows leave the cut last line out: the note would name a byte
    # the reply doesn't hold
    data = _csv(b"tail\xff,")
    assert data[HEAD - 1 : HEAD] == b"\xc3"
    assert _parsed_reply(case, monkeypatch, data).get("note") is None


# holds on the code before this change: a byte invalid in itself in a parsed
# line before the cut is noted
def test_a_byte_invalid_in_itself_in_a_parsed_head_is_noted(case, monkeypatch):
    data = _csv(b"bad\xff,1\ntail,")
    assert data[HEAD - 1 : HEAD] == b"\xc3"
    assert _parsed_reply(case, monkeypatch, data).get("note") == NOTE


# holds on the code before this change: a bad byte in stderr alone, the
# parsed head clean, is noted
def test_a_bad_byte_only_in_stderr_of_a_parsed_head_is_noted(case, monkeypatch):
    data = _csv(b"tail,")
    assert data[HEAD - 1 : HEAD] == b"\xc3"
    out = _parsed_reply(case, monkeypatch, data, err=b"warn \xff\n")
    assert "\\udcff" in out["stderr"] and out.get("note") == NOTE


# the parsed reply keeps the executor's note on its stderr: a bad byte whose
# \udcxx text the stderr cut splits begins in the reply, as on the other path
def test_a_bad_byte_the_stderr_cut_splits_in_a_parsed_reply_is_noted(case, monkeypatch):
    data = _csv(b"tail,")
    cap = HEAD // 10  # the reply's stderr: SIFT_MAX_OUTPUT // 10 characters
    out = _parsed_reply(case, monkeypatch, data, err=b"e" * (cap - 2) + b"\xff\n")
    assert out["stderr"].startswith("e" * (cap - 2) + "\\u\n... [truncated")
    assert out.get("note") == NOTE


# holds on the code before this change: a bad byte in a kept line and one in
# the left-out line: the kept one is noted
def test_bad_bytes_in_a_kept_and_the_left_out_line_are_noted(case, monkeypatch):
    data = _csv(b"bad\xff,1\ntail\xff,")
    assert data[HEAD - 1 : HEAD] == b"\xc3"
    assert _parsed_reply(case, monkeypatch, data).get("note") == NOTE


# --- the reply's stderr, cut to SIFT_MAX_OUTPUT // 10 characters ---------------

ERR_CAP = 100


@pytest.fixture
def err_cap(no_case, monkeypatch):
    monkeypatch.setenv("SIFT_MAX_OUTPUT", str(ERR_CAP * 10))
    return no_case


def _stderr(err: bytes) -> dict:
    code = f"import sys; sys.stderr.buffer.write({err!r})"
    return execute([sys.executable, "-c", code])


def test_a_bad_byte_only_past_the_stderr_cut_is_not_noted(err_cap):
    r = _stderr(b"e" * (ERR_CAP + 50) + b"\xff\n")
    assert r["stderr"] == "e" * ERR_CAP + f"\n... [truncated at {ERR_CAP} chars]"
    assert r.get("note") is None


# holds on the code before this change: a bad byte the shown stderr holds is
# noted, and so is one whose \udcxx text the cut splits (it begins in the reply)
def test_a_bad_byte_in_the_shown_stderr_is_noted(err_cap):
    r = _stderr(b"e" * 10 + b"\xff" + b"e" * 200)
    assert r["stderr"].startswith("e" * 10 + "\\udcff") and r["note"] == NOTE


def test_a_bad_byte_the_stderr_cut_splits_is_noted(err_cap):
    r = _stderr(b"e" * (ERR_CAP - 2) + b"\xff" + b"e" * 50)
    assert r["stderr"].startswith("e" * (ERR_CAP - 2) + "\\u\n... [truncated")
    assert r["note"] == NOTE
