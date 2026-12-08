"""Case text the served Portal page puts inside a quoted attribute stays inside
that attribute: a value with a double quote, or with a single quote and a `>`,
is one attribute value with none of `"`, `'`, `<` or `>` left raw.

The page is read as the Portal serves it, through its own route, and its own
functions run under node with a `document` stub that escapes as a browser does.
"""

from __future__ import annotations

import functools
import json
import os
import re
import shutil
import subprocess
import tempfile
from unittest import mock

import pytest

PAYLOADS = ('x" onmouseover="alert(1)', "x' onmouseover='alert(1)'>")
ESCAPES = ("escapeHtml", "escapeRaw", "escapeAttr")
# An attribute built around one of the escape functions' output, on one line
# or across two
_SINK = re.compile(r"""([\w-]+)="([^"<>']*)'\s*\+\s*(""" + "|".join(ESCAPES) + r")\(")
# Any attribute opened in a JS string literal and continued by a joined value
_OPEN = re.compile(r"""([\w-]+)="((?:[^"'<>\\]|\\.)*)'\s*\+""")
# A joined value's first name
_HEAD = re.compile(r"""\(?\s*!?\s*([A-Za-z_][\w.]*)""")
# An attribute value with nothing raw in it that could end it or start a tag
_ONE_VALUE = re.compile(r"""<x [\w-]+="[^"'<>]*">""")
# A browser's textContent -> innerHTML: &, < and > only, never quotes
_DOCUMENT = (
    "var document = {createElement: function() { var t = '';"
    " return {set textContent(v) { t = String(v); }, get innerHTML() {"
    " return t.replace(/&/g, '&amp;').replace(/</g, '&lt;')"
    ".replace(/>/g, '&gt;'); }}; }};\n"
)
# Values built into attributes without an escape call: each is a fixed word,
# a number or a value escaped where it is made, never case text as is
FIXED = {
    "pg.color": "provGrade's colour, one of three fixed values",
    "gradeColor": "a fixed colour",
    "ag.color": "provGrade's colour, one of three fixed values",
    "color": "the timeline's colour for a fixed event type",
    "cls": "a fixed class",
    "openClass": "a fixed class",
    "isCurrent": "a fixed class, by a test",
    "descMod": "a fixed class, by a test",
    "gap.minutes": "a fixed class, by a test",
    "verifClassFor": "verifClassFor's fixed classes",
    "l": "a fixed class from the commit lines",
    "o": "one of the four fixed confidence words",
    "r.ok": "a fixed colour, by a test",
    "tab": "a fixed tab name",
    "i": "a number",
    "at": "a number",
    "d.page": "a number",
    "idx": "a number",
    "evIdx": "a number",
    "pct": "a number",
    "pctReviewed": "a number",
    "c.pct.toFixed": "a number",
    "w": "a number",
    "isFocused": "a fixed class, ' focused' or none",
    "ef": "escapeJsString's output, made just before",
    "hf": "escapeHtml's output, made just before",
    "titleAttr": "escapeHtml's output, made just before",
    "CSS.escape": "a selector passed to querySelector, not markup",
}


def _page_function(js: str, name: str) -> str:
    start = js.index(f"\nfunction {name}(")
    return js[start : js.index("\n}\n", start) + 3]


@functools.cache
def _served() -> str:
    """The page as the Portal serves it, with no case and no vhir home."""
    import case_dashboard.routes as routes
    from starlette.testclient import TestClient

    with tempfile.TemporaryDirectory() as home:
        with mock.patch.dict(os.environ, {"HOME": home}):
            served = TestClient(routes.create_dashboard_v2_app()).get("/")
    assert served.status_code == 200, served.text[:200]
    return served.text


def _js() -> str:
    return "\n" + "".join(re.findall(r"<script>([\s\S]*?)</script>", _served()))


def _reached(js: str, root: str, stubs: tuple = ()) -> str:
    """The served page's function ``root`` and every page function it calls,
    by name, except ``stubs``."""
    names, todo = [], [root]
    while todo:
        name = todo.pop()
        names.append(name)
        for called in re.findall(
            r"(?<![.\w])([A-Za-z_]\w*)\(", _page_function(js, name)
        ):
            if (
                f"\nfunction {called}(" in js
                and called not in names + todo
                and called not in stubs
            ):
                todo.append(called)
    return "".join(_page_function(js, n) for n in names)


def _node(script: str) -> str:
    node = shutil.which("node") or pytest.skip("node isn't installed")
    out = subprocess.run(
        [node, "-e", script], capture_output=True, text=True, timeout=60
    )
    assert out.returncode == 0, out.stderr[-800:]
    return out.stdout


@functools.cache
def _escaped(fn: str, value: str) -> str:
    js = _js()
    return _node(
        _DOCUMENT
        + _reached(js, fn)
        + f"\nprocess.stdout.write({fn}({json.dumps(value)}));"
    )


def _sinks():
    text = _served()
    for m in _SINK.finditer(text):
        n = text.count("\n", 0, m.start()) + 1
        for k, value in enumerate(PAYLOADS):
            yield pytest.param(
                m.group(1), m.group(2), m.group(3), value,
                id=f"index.html:{n}:{m.group(1)}:{m.group(3)}:payload{k + 1}",
            )  # fmt: skip


@pytest.mark.parametrize("attr, before, fn, value", list(_sinks()))
def test_case_text_stays_inside_each_attribute_of_the_served_page(
    attr, before, fn, value
):
    rendered = f'<x {attr}="{before}{_escaped(fn, value)}">'
    assert _ONE_VALUE.fullmatch(rendered), rendered


def test_the_served_page_has_the_known_sinks():
    """The sink pattern still finds the page's attributes: the rows above
    aren't empty because it stopped matching."""
    found = {p.id.rsplit(":", 1)[0] for p in _sinks()}
    assert len(found) >= 40, sorted(found)
    for fn in ESCAPES:
        assert any(f":{fn}" in i for i in found), (fn, sorted(found))


def _string_end(text: str, pos: int) -> int:
    """Just past the JS string literal that starts at ``pos``."""
    quote, pos = text[pos], pos + 1
    while text[pos] != quote:
        pos += 2 if text[pos] == "\\" else 1
    return pos + 1


def _joined(text: str, pos: int):
    """From just after a `+` that joins a value into an attribute: (offset,
    term) for each term joined after it, up to the string literal that closes
    the attribute or the end of the expression."""
    while True:
        while text[pos].isspace():
            pos += 1
        start, depth, last = pos, 0, None
        while True:
            c = text[pos]
            if c in "'\"`":
                pos = _string_end(text, pos)
                continue
            if c in "([{":
                depth += 1
            elif c in ")]}" and depth:
                depth -= 1
            elif depth == 0 and c in ")]};,?:+":
                last = c
                break
            pos += 1
        term = text[start:pos].strip()
        if term[:1] in "'\"`" and _string_end(term, 0) == len(term):
            if '"' in term[1:-1]:  # the literal that closes the attribute
                return
        else:
            yield start, term
        if last != "+":
            return
        pos += 1


def _open_values(text: str) -> list:
    """Each value the page joins into an attribute that isn't an escape
    function's output or one FIXED names: "index.html:<line> <attr>= <name>"."""
    open_ = []
    for m in _OPEN.finditer(text):
        line = text[text.rfind("\n", 0, m.start()) + 1 : text.find("\n", m.end())]
        if "querySelector" in line:  # a selector, not markup
            continue
        for at, term in _joined(text, m.end()):
            head = _HEAD.match(term)
            head = head[1] if head else term[:40]
            if head in ESCAPES or head == "escapeJsString" or head in FIXED:
                continue
            n = text.count("\n", 0, at) + 1
            open_.append(f"index.html:{n} {m.group(1)}= {head}")
    return open_


def test_every_attribute_built_around_a_value_is_escaped_or_fixed():
    """Every value joined into each attribute the served page builds passes
    through an escape function, or is one FIXED names."""
    open_ = _open_values(_served())
    assert not open_, open_


def _accounts(confidence: str) -> str:
    """The served page's renderAccounts on one finding: the HTML it writes."""
    js = _js()
    findings = [{"id": "F-1", "affected_account": "alice", "confidence": confidence}]
    return _node(
        _DOCUMENT.replace(
            "var document = {",
            "var out = {}; var document = {getElementById: function(id) {"
            " return {set innerHTML(v) { out[id] = v; }}; }, ",
        )
        + f"var findings = {json.dumps(findings)};\nfunction setBadge() {{}}\n"
        + _reached(js, "renderAccounts", stubs=("setBadge",))
        + "\nrenderAccounts(); process.stdout.write(out.accountsBody);"
    )


@pytest.mark.parametrize("value", PAYLOADS, ids=("payload1", "payload2"))
def test_the_accounts_tab_keeps_a_confidence_inside_its_badge_class(value):
    out = _accounts(value)
    badge = re.search(r'<span class="badge conf-[^>]*>', out)
    assert badge, out
    assert re.fullmatch(r"""<span class="[^"'<>]*">""", badge[0]), out
    tags = re.sub(r'="[^"]*"', '=""', out)  # quoted attribute values are inert
    assert "onmouseover" not in "".join(re.findall(r"<[^>]*>", tags)), out
