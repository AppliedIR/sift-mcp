"""What the executor knows of the bytes it replaced stays on the server.

A reply that shows a byte that isn't UTF-8 carries the note. The executor
leaves the facts behind that note (where the first such byte begins, whether
stderr showed one) in its result's private ``_replaced`` key, for the parse
of a held head. The key is never sent: not in a reply sent as text, as a
preview, from a held head either way, or from a run stopped at its timeout.
Each call goes through FastMCP's own call path, read as the AI gets it.
"""

from __future__ import annotations

import json
import re

import pytest
from shown_replies import noted, reply
from sift_mcp.server import create_server

from .test_run_command_record import PY, case  # noqa: F401  (fixture)

LINE = b"a\xffb\n"  # a byte that isn't UTF-8 in the first line: shown, noted
LONG = LINE + b"x" * 200 + b"\n"  # past a 64-byte held head
# the key, quoted as a reply carries it: a path never matches, though the case's
# own paths hold the word (pytest names tmp_path after the test)
KEY = re.compile(r"""["']_replaced["']""")

PATHS = {
    "as text": ({}, LINE, {}),
    "as a preview": ({"SIFT_RESPONSE_BUDGET": "4"}, LINE * 20, {}),
    "a held head as text": ({"SIFT_MAX_OUTPUT": "64"}, LONG, {"save_output": True}),
    "a held head as a preview": (
        {"SIFT_MAX_OUTPUT": "64", "SIFT_RESPONSE_BUDGET": "4"},
        LONG,
        {"save_output": True},
    ),
}


def _sent(command: list[str], **args) -> list[str]:
    texts = reply(create_server(), "run_command", command=command, purpose="t", **args)
    assert noted(texts) == 1, texts  # the note is set: the key was there to leak
    return texts


@pytest.mark.parametrize("path", list(PATHS))
def test_the_replaced_facts_are_never_sent(case, monkeypatch, path):  # noqa: F811
    env, out, args = PATHS[path]
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    code = f"import sys; sys.stdout.buffer.write({out!r})"
    texts = _sent([PY, "-c", code], **args)
    assert not [t for t in texts if KEY.search(t)]


def test_the_replaced_facts_of_a_timed_out_run_are_never_sent(case):  # noqa: F811
    code = (
        "import sys, time\n"
        f"sys.stdout.buffer.write({LINE!r}); sys.stdout.flush()\n"
        "time.sleep(30)\n"
    )
    texts = _sent([PY, "-c", code], timeout=2)
    sent = json.loads(next(t for t in texts if t.lstrip().startswith("{")))
    assert sent["timed_out"] is True
    assert not [t for t in texts if KEY.search(t)]
