"""One shown form for text holding bytes that aren't UTF-8, owned by sift_common.

A lone surrogate (a byte a name decoded with surrogateescape) is shown as the
text \\udcxx, the form opensearch-mcp's evtx parser already writes. Every tool
reply goes out in that form with one line telling the AI what it means; a
hash or a log line keeps the exact text. Before, each of these raised
UnicodeEncodeError or lost the byte to U+FFFD.
"""

from __future__ import annotations

import hashlib
import json
from collections import deque, namedtuple

import pydantic_core
import pytest
import sift_common
from mcp.server.fastmcp import FastMCP
from shown_replies import NOTE, holds, noted, reply
from sift_common import host_identity, provenance
from sift_common.content_hash import canonical_fields, content_hash

BYTE = "a\udcff.db"  # the name a\xff.db as Python reads it from disk
SHOWN = "a\\udcff.db"  # as a reply shows it
TWIN = "\\udcff"  # a name that is the text \udcff: the byte \xff alone reads the same
# Each kind pydantic-core 2.50.1 to_json writes as a JSON list, as a list does
# (src/serializers/infer.rs:450-453); a generator too (:497), but it is read once
KINDS = {"tuple": tuple, "set": set, "frozenset": frozenset, "deque": deque}
Pair = namedtuple("Pair", "first second")  # built from its fields, not an iterable


def _shown_form():
    f = getattr(sift_common, "visible_surrogates", None)
    assert callable(f), "sift_common has no visible_surrogates"
    return f


@pytest.mark.parametrize(
    "value, want",
    [
        (BYTE, SHOWN),
        ("a.db", "a.db"),
        ("C:\\Windows\\a.db", "C:\\Windows\\a.db"),  # a backslash stays one
        ({BYTE: [BYTE, 7, None]}, {SHOWN: [SHOWN, 7, None]}),
        (7, 7),
    ],
    ids=["byte", "ascii", "backslash", "nested", "not-text"],
)
def test_the_shown_form(value, want):
    assert _shown_form()(value) == want


def _probe():
    srv = FastMCP("probe")

    @srv.tool()
    def name_of() -> dict:
        return {"name": BYTE}

    @srv.tool()
    async def name_later() -> dict:
        return {"names": [BYTE]}

    @srv.tool()
    def in_a_tuple() -> dict:
        return {"names": (BYTE, "b.db")}

    @srv.tool()
    def in_a_pair() -> dict:
        return {"names": Pair(BYTE, "b.db")}

    @srv.tool()
    def in_a(kind: str, plain: bool = False) -> dict:
        return {"names": KINDS[kind](["c.db" if plain else BYTE, "b.db"])}

    @srv.tool()
    def plain(text: str = "a.db") -> dict:
        return {"name": text}

    @srv.tool()
    def twins() -> dict:
        return {"names": {"\udcff": "from the byte", TWIN: "from the text"}}

    @srv.tool()
    def twins_in_two() -> dict:
        return {"a": {"\udcff": 1, TWIN: 2}, "b": {"\udcff": 3, TWIN: 4}}

    show = getattr(sift_common, "show_tool_replies", None)
    assert callable(show), "sift_common has no show_tool_replies"
    show(srv)
    return srv


@pytest.mark.parametrize("tool", ["name_of", "name_later", "in_a_tuple", "in_a_pair"])
def test_a_reply_holding_a_byte_is_shown_and_says_so_once(tool):
    texts = reply(_probe(), tool)
    assert holds(texts, SHOWN)
    assert noted(texts) == 1


@pytest.mark.parametrize("kind", list(KINDS))
def test_the_shown_form_of_each_kind_sent_as_a_list(kind):
    seen = _shown_form()(KINDS[kind]([BYTE, "b.db"]))
    assert isinstance(seen, KINDS[kind]) and sorted(seen) == [SHOWN, "b.db"]


@pytest.mark.parametrize("kind", list(KINDS))
def test_a_reply_holding_a_byte_in_each_kind_sent_as_a_list_is_shown_once(kind):
    texts = reply(_probe(), "in_a", kind=kind)
    assert holds(texts, SHOWN)
    assert noted(texts) == 1


@pytest.mark.parametrize("kind", list(KINDS))
def test_a_reply_with_nothing_to_show_in_each_kind_sent_as_a_list_says_nothing(kind):
    texts = reply(_probe(), "in_a", kind=kind, plain=True)
    assert holds(texts, "c.db") and holds(texts, "b.db")
    assert noted(texts) == 0


@pytest.mark.parametrize("kind", list(KINDS))
def test_each_kind_sent_as_a_list_is_measured_as_opensearch_mcp_measures_a_reply(kind):
    """opensearch-mcp sizes a reply as to_json of its shown form (_reply_bytes)."""
    seen = _shown_form()({"names": KINDS[kind]([BYTE, "b.db"])})
    sent = json.loads(pydantic_core.to_json(seen, fallback=str, indent=2))
    assert sorted(sent["names"]) == [SHOWN, "b.db"]  # a set's order is its own


@pytest.mark.parametrize("kind", list(KINDS))
def test_the_byte_note_names_the_field_in_each_kind_sent_as_a_list(kind):
    names = KINDS[kind]([BYTE, "b.db"])
    i = list(names).index(BYTE)  # its place as the reply sends it
    assert sift_common.byte_note({"names": names}) == f"In names[{i}]: {NOTE}"


def test_a_reply_with_nothing_to_show_is_unchanged():
    texts = reply(_probe(), "plain", text="b.db")
    assert holds(texts, "b.db")
    assert noted(texts) == 0 and not holds(texts, NOTE)


def test_a_content_hash_is_of_the_exact_text():
    rec = {"title": BYTE}
    text = json.dumps(canonical_fields(rec), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)  # fmt: skip
    want = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    assert content_hash(rec) == want
    assert content_hash(rec) != content_hash({"title": SHOWN})


def test_a_host_log_line_holding_a_byte_is_written_and_read_back():
    rec = {"raw": "WKS\udcff01", "unit": "u1"}
    assert host_identity._parse(host_identity._encode(rec).rstrip(b"\n")) == rec


def test_the_quote_check_reads_saved_output_as_the_reply_showed_it(tmp_path):
    out = tmp_path / "out.txt"
    out.write_bytes(b"listing\na\xff.db\n")
    sha = hashlib.sha256(out.read_bytes()).hexdigest()
    found, _ = provenance._found_in(str(out), sha, [SHOWN], None)
    assert found == {SHOWN}
    values, _ = provenance._saved_values(str(out), sha)
    assert any(SHOWN in v for v in values)


@pytest.mark.parametrize("first", ["byte", "text"])
def test_a_name_that_reads_as_another_once_shown_keeps_both_entries(first):
    """The key holding the byte \\xff and the key that is the text \\udcff read
    the same once shown: neither entry is dropped, and the text keeps its name."""
    items = [("\udcff", 1), (TWIN, 2)]
    seen = _shown_form()(dict(items if first == "byte" else items[::-1]))
    assert seen == {TWIN: 2, f"{TWIN} [not UTF-8]": 1}, seen


def test_a_marked_name_never_takes_a_name_already_there():
    seen = _shown_form()({"\udcff": 1, TWIN: 2, f"{TWIN} [not UTF-8]": 3})
    assert seen == {TWIN: 2, f"{TWIN} [not UTF-8]": 3, f"{TWIN} [not UTF-8 2]": 1}


def test_two_names_holding_bytes_that_read_the_same_once_shown_keep_both_entries():
    seen = _shown_form()({"\udcff\\udcfe": 1, "\\udcff\udcfe": 2})
    both = "\\udcff\\udcfe"
    assert seen == {both: 1, f"{both} [not UTF-8]": 2}, seen


@pytest.mark.parametrize("kind", [set, frozenset])
def test_a_member_that_reads_as_another_once_shown_keeps_both(kind):
    seen = _shown_form()(kind(["\udcff", TWIN]))
    assert seen == kind([TWIN, f"{TWIN} [not UTF-8]"]), seen


def _json_blocks(texts: list[str]) -> list:
    out = []
    for t in texts:
        try:
            out.append(json.loads(t))
        except ValueError:
            pass
    return out


def test_a_reply_keeps_both_names_that_read_alike_and_its_note_names_the_marked_one():
    texts = reply(_probe(), "twins")
    (names,) = [b["names"] for b in _json_blocks(texts) if isinstance(b, dict)]
    marked = f"{TWIN} [not UTF-8]"
    assert names == {marked: "from the byte", TWIN: "from the text"}, names
    assert noted(texts) == 1
    assert any(NOTE in t and marked in t for t in texts), texts


def test_a_name_marked_in_two_places_is_named_once_in_the_note():
    texts = reply(_probe(), "twins_in_two")
    (note,) = [t for t in texts if NOTE in t]
    assert note.count(f"{TWIN} [not UTF-8]") == 1, note


@pytest.mark.parametrize("first", ["byte", "text"])
def test_the_byte_note_names_a_byte_key_by_its_marked_name(first):
    """Its unmarked shown name is the text key's, which holds no byte."""
    items = [("\udcff", "x"), (TWIN, "y")]
    value = dict(items if first == "byte" else items[::-1])
    assert sift_common.byte_note(value) == f"In {TWIN} [not UTF-8]: {NOTE}"


def test_the_quote_check_finds_each_value_of_two_names_that_read_the_same(tmp_path):
    """A saved reply's JSON escape \\udcff is the byte again once decoded."""
    out = tmp_path / "reply.json"
    out.write_bytes(
        b'{"names": {"\\udcff": "from the byte", "\\\\udcff": "from the text"}}'
    )
    sha = hashlib.sha256(out.read_bytes()).hexdigest()
    values, _ = provenance._saved_values(str(out), sha)
    assert provenance._in_values(["from the byte"], values), values
    assert provenance._in_values(["from the text"], values), values
