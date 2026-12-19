"""A command's output holding bytes that aren't UTF-8 is shown, not lost.

The executor turned each such byte into U+FFFD, so two names differing only
in that byte read the same and neither could be quoted. Now the response
shows the byte as the text \\udcxx, and a listing that holds one says so. A
folder holding both a\\xff.db and a file literally named a\\udcff.db lists
both the same way: the line tells the AI the name isn't one it can pass back.
"""

from __future__ import annotations

import json
import sys

import pytest
from shown_replies import holds, noted, reply
from sift_mcp.executor import execute
from sift_mcp.server import create_server

from test_sift_mcp.test_run_command_record import case  # noqa: F401

SHOWN = "a\\udcff.db"


def test_the_response_shows_the_byte(monkeypatch):
    monkeypatch.setattr("sift_mcp.executor.resolve_case_dir", lambda: "")
    code = "import sys; sys.stdout.buffer.write(b'a\\xff.db\\n')"
    r = execute([sys.executable, "-c", code])
    assert r["stdout"] == SHOWN + "\n"
    assert "�" not in r["stdout"]


def test_a_listing_of_two_names_shown_alike_says_so(case):  # noqa: F811
    d = case / "evidence" / "amb"
    d.mkdir()
    (d / "a\udcff.db").write_bytes(b"BYTE")  # a\xff.db on disk
    (d / SHOWN).write_bytes(b"LITERAL")
    texts = reply(create_server(), "run_command", command=["ls", str(d)], purpose="t")
    out = next(json.loads(t) for t in texts if t.lstrip().startswith("{"))
    assert out["data"]["stdout"].split() == [SHOWN, SHOWN]
    assert noted(texts) == 1
    assert holds(texts, SHOWN)


@pytest.mark.parametrize("budget", ["10240", "10"], ids=["as text", "as a preview"])
def test_a_reply_naming_the_byte_says_so_once(case, monkeypatch, budget):  # noqa: F811
    """Its output sent as text or, past the reply budget, as a preview."""
    monkeypatch.setenv("SIFT_RESPONSE_BUDGET", budget)
    d = case / "evidence" / "one"
    d.mkdir()
    (d / "a\udcff.db").write_bytes(b"BYTE")  # a\xff.db on disk
    (d / "b-past-the-budget.db").write_bytes(b"")
    texts = reply(create_server(), "run_command", command=["ls", str(d)], purpose="t")
    assert holds(texts, SHOWN)
    assert noted(texts) == 1
