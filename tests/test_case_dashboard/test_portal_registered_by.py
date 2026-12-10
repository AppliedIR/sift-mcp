"""The Evidence tab's By column says who registered each entry: the AI for the
examiner, the examiner, or unknown for an entry that doesn't record it; and a
root without a stored label says the same. The page's own script runs under
node with a stand-in `document`."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

PAGE = (
    Path(__import__("case_dashboard").__file__).parent / "static" / "v2" / "index.html"
)
BY = "sansforensics"
STAT = {"size": 4, "mtime_ns": 1, "ctime_ns": 1, "st_dev": 1, "st_ino": 1}
ROWS = [
    ({"path": "/e/ai.csv", "registered_via": "mcp", **STAT}, f"AI (for {BY})"),
    ({"path": "/e/cli.csv", "registered_via": "cli", **STAT}, BY),
    ({"path": "/e/kape", "kind": "folder", "file_count": 2}, BY),
    # before registered_via was recorded: the AI's or the examiner's
    ({"path": "/e/old.csv"}, f"unknown (stored: {BY})"),
    ({"path": "/e/stat.csv", **STAT}, f"unknown (stored: {BY})"),
    ({"path": "/e/note.csv", "hash_note": "changed while hashing"},
     f"unknown (stored: {BY})"),
]  # fmt: skip


def _fn(page: str, name: str) -> str:
    start = page.index(f"function {name}(")
    return page[start : page.index("\n}\n", start) + 3]


def _run(body: str) -> str:
    node = shutil.which("node") or pytest.skip("node isn't installed")
    page = PAGE.read_text()
    script = (
        "var out = {innerHTML: ''}; var evidenceSortCol = 'path', evidenceSortAsc = true;"
        "var document = {getElementById: function() { return out; },"
        " querySelectorAll: function() { return []; },"
        " createElement: function() { return {set textContent(s) { this.innerHTML = String(s); }}; }};"
        "function formatTime(t) { return t || ''; } function escapeJsString(s) { return s; }\n"
        + "".join(
            _fn(page, n)
            for n in (
                "safeStr",
                "shownText",
                "escapeRaw",
                "escapeHtml",
                "evRegistrant",
                "evRegisteredBy",
                "evRootLabel",
                "provRootLabel",
                "renderEvidence",
            )
            if f"function {n}(" in page  # a page without the helpers: as it was
        )
        + body
    )
    r = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr[-500:]
    return r.stdout


def test_the_by_column_says_who_registered_each_entry():
    rows = [{**e, "sha256": "ab" * 32, "registered_by": BY} for e, _ in ROWS]
    html = _run(
        f"var evidenceData = {json.dumps(rows)};"
        "renderEvidence(); process.stdout.write(out.innerHTML);"
    )
    shown = {
        e["path"]: next(r for r in html.split("<tr>") if "<td>" + e["path"] in r)
        for e, _ in ROWS
    }
    for e, who in ROWS:
        assert f"<td>{who}</td>" in shown[e["path"]], shown[e["path"]]


def test_a_root_without_a_label_says_who_registered_it():
    roots = [{"path": "/e/x", "registered_via": "mcp"},
             {"path": "/e/x", "registered_via": "cli"},
             {"path": "/e/x"}, {"path": "/e/x", **STAT}]  # fmt: skip
    got = _run(
        f"process.stdout.write(JSON.stringify({json.dumps(roots)}.map(provRootLabel)));"
    )
    assert json.loads(got) == [
        "AI-registered",
        "examiner-registered",
        "registrant unknown",
        "registrant unknown",
    ]
