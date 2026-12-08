"""A tool reply as the AI gets it: called through FastMCP's own call path, so
the reply is serialized as it is sent, and read back as every text block and
every string a JSON block holds.

A name holding bytes that aren't UTF-8 is shown as the text \\udcxx, and a
reply whose text that changed carries NOTE once.
"""

from __future__ import annotations

import asyncio
import json

NOTE = (
    "A name shown with \\udcxx holds bytes that aren't UTF-8. Tools can't take it"
    " back as a name: work on its folder, or ask the examiner for a working copy"
    " under a readable name."
)


def reply(server, name: str, **args) -> list[str]:
    """The text blocks of one call of tool `name` on a FastMCP `server`."""
    r = asyncio.run(server.call_tool(name, args))
    content = r[0] if isinstance(r, tuple) else r
    return [getattr(c, "text", "") for c in content]


def _leaves(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from _leaves(v)
    elif isinstance(value, list):
        for v in value:
            yield from _leaves(v)


def shown(texts: list[str]) -> list[str]:
    """Each block, then each string inside a block that is JSON."""
    out = []
    for t in texts:
        out.append(t)
        try:
            out.extend(_leaves(json.loads(t)))
        except ValueError:
            pass
    return out


def holds(texts: list[str], text: str) -> bool:
    return any(text in s for s in shown(texts))


def noted(texts: list[str]) -> int:
    """How many times the reply says NOTE."""
    return sum(s.count(NOTE) for s in texts) or sum(s.count(NOTE) for s in shown(texts))
