"""The Accounts tab's Highest Confidence names the account's highest
finding confidence, HIGH included; an account name is shown as text."""

from __future__ import annotations

import html
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

PAGE = (
    Path(__import__("case_dashboard").__file__).parent / "static" / "v2" / "index.html"
)
# the page's own functions renderAccounts reads through: never a copy that drifts
FUNCTIONS = (
    "function safeStr(v, sep) {",
    "function shownText(s) {",  # escapeHtml draws a byte in its shown form
    "function escapeRaw(s) {",  # and escapes through it
    "function escapeHtml(s) {",
    "function escapeAttr(s) {",
    "function escapeJsString(s) {",
    "function renderAccounts() {",
)
ROW = re.compile(r'<strong>([^<]*)</strong>[\s\S]*class="badge (conf-[a-z]+)"')


def _page_function(page: str, head: str) -> str:
    start = page.index(head)
    return page[start : page.index("\n}\n", start) + 3]


def _rendered(findings, swap: dict | None = None) -> str:
    """Run the page's renderAccounts on findings: the HTML it writes. ``swap``
    replaces a page function (by its head) with other source: a mutation."""
    node = shutil.which("node") or pytest.skip("node isn't installed")
    page = PAGE.read_text()
    for head, source in (swap or {}).items():
        page = page.replace(_page_function(page, head), source)
    script = (
        f"var findings = {json.dumps(findings)};"
        " function formatTimeShort(s) { return s; }"
        " function setBadge() {} var out = '';"
        # a div's text as a browser serializes it: &, < and > escaped
        " var document = {getElementById: function() {"
        " return {set innerHTML(v) { out += v; }}; },"
        " createElement: function() { var t = '';"
        " return {set textContent(v) { t = String(v); }, get innerHTML() {"
        " return t.replace(/&/g, '&amp;').replace(/</g, '&lt;')"
        ".replace(/>/g, '&gt;'); }}; }};\n"
        + "".join(_page_function(page, head) for head in FUNCTIONS)
        + "\nrenderAccounts(); process.stdout.write(out);"
    )
    out = subprocess.run(
        [node, "-e", script], capture_output=True, text=True, timeout=60
    )
    assert out.returncode == 0, out.stderr[-800:]
    return out.stdout


def _badges(findings):
    """{account: badge class}, from the rendered rows."""
    rows = {}
    for row in _rendered(findings).split("</tr>"):
        m = ROW.search(row)
        if m:
            rows[m[1]] = m[2]
    return rows


def test_highest_confidence_shows_high():
    findings = [
        {"id": "F-1", "affected_account": "alice", "confidence": "HIGH"},
        {"id": "F-2", "affected_account": "bob", "confidence": "MEDIUM"},
        {"id": "F-3", "affected_account": "bob", "confidence": "HIGH"},
        {"id": "F-4", "affected_account": "carol", "confidence": "LOW"},
        {"id": "F-5", "affected_account": "carol", "confidence": "MEDIUM"},
        {"id": "F-6", "affected_account": "dave", "confidence": "HIGH"},
        {"id": "F-7", "affected_account": "dave", "confidence": "LOW"},
    ]
    assert _badges(findings) == {
        "alice": "conf-high",
        "bob": "conf-high",
        "carol": "conf-medium",
        "dave": "conf-high",
    }


def test_an_account_name_with_markup_is_shown_as_text():
    name = "<img src=x onerror=alert(1)>"
    out = _rendered([{"id": "F-1", "affected_account": name, "confidence": "HIGH"}])
    assert "<strong>&lt;img src=x onerror=alert(1)&gt;</strong>" in out, out
    assert "<img" not in out, out


# quotes of both kinds, a backslash and a character reference
PAYLOAD = "a'b\"c\\d&amp;e"
# escapeJsString's form of it: inside the onclick's double-quoted attribute,
# a JS string in single quotes that the HTML parser leaves alone
CLICK = r"searchQuery='a\'b\x22c\\d\x26amp;e';"


def _payload_kept(out: str) -> None:
    """The row's click searches for the account name exactly, and its cell
    shows the name exactly."""
    assert CLICK in out, out
    shown = re.search(r"<strong>(.*?)</strong>", out)
    assert shown and html.unescape(shown[1]) == PAYLOAD, out


def test_an_account_name_with_quotes_a_backslash_and_an_entity_is_kept():
    _payload_kept(_rendered([{"id": "F-1", "affected_account": PAYLOAD}]))


def test_an_escape_js_string_without_its_protections_fails_the_row_above():
    """The mutation: escapeJsString as String(s) alone."""
    bare = {"function escapeJsString(s) {": "function escapeJsString(s) {\n"
            "  return String(s);\n}\n"}  # fmt: skip
    out = _rendered([{"id": "F-1", "affected_account": PAYLOAD}], swap=bare)
    with pytest.raises(AssertionError):
        _payload_kept(out)


def _served_escape(tmp_path, monkeypatch, page_dir=None) -> str:
    """The page as the Portal serves it, read through its own route: it defines
    escapeRaw, and escapeHtml run on the served functions it reaches (no other
    page function, so a call to one the page lacks fails) escapes markup and
    both quotes."""
    import case_dashboard.routes as routes
    from starlette.testclient import TestClient

    node = shutil.which("node") or pytest.skip("node isn't installed")
    monkeypatch.setenv("HOME", str(tmp_path))
    if page_dir is not None:
        monkeypatch.setattr(routes, "_V2_STATIC_DIR", page_dir)
    served = TestClient(routes.create_dashboard_v2_app()).get("/")
    assert served.status_code == 200, served.text[:200]
    js = "\n" + "".join(re.findall(r"<script>([\s\S]*?)</script>", served.text))
    for name in ("escapeHtml", "escapeRaw"):
        assert f"\nfunction {name}(" in js, f"the served page has no {name}"
    names, todo = [], ["escapeHtml"]
    while todo:
        name = todo.pop()
        names.append(name)
        body = _page_function(js, f"\nfunction {name}(")
        for called in re.findall(r"(?<![.\w])([A-Za-z_]\w*)\(", body):
            if f"\nfunction {called}(" in js and called not in names + todo:
                todo.append(called)
    script = (
        "var document = {createElement: function() { var t = '';"
        " return {set textContent(v) { t = String(v); }, get innerHTML() {"
        " return t.replace(/&/g, '&amp;').replace(/</g, '&lt;')"
        ".replace(/>/g, '&gt;'); }}; }};\n"
        + "".join(_page_function(js, f"\nfunction {n}(") for n in names)
        + "\nprocess.stdout.write(escapeHtml('<b a=\"1\">\\'</b>'));"
    )
    out = subprocess.run(
        [node, "-e", script], capture_output=True, text=True, timeout=60
    )
    assert out.returncode == 0, out.stderr[-800:]
    return out.stdout


def test_the_served_page_defines_what_escape_html_calls(tmp_path, monkeypatch):
    out = _served_escape(tmp_path, monkeypatch)
    assert out == "&lt;b a=&quot;1&quot;&gt;&#39;&lt;/b&gt;", out


def test_a_served_page_without_escape_raw_fails_the_row_above(tmp_path, monkeypatch):
    """The mutation: the served page with escapeRaw taken out."""
    page = PAGE.read_text()
    cut = page.replace(_page_function(page, "function escapeRaw(s) {"), "")
    assert "function escapeRaw(" not in cut
    (tmp_path / "v2").mkdir()
    (tmp_path / "v2" / "index.html").write_text(cut)
    with pytest.raises(AssertionError, match="the served page has no escapeRaw"):
        _served_escape(tmp_path, monkeypatch, page_dir=tmp_path / "v2")
