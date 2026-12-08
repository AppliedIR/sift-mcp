"""A finding's or an IOC's confidence that isn't text (true, 2024: what an
edit can store) never breaks the Portal: every confidence read that calls a
string method goes through the page's safeStr, and so does confClassFor.

portal_confidence_red.js extracts each such read from index.html and runs it
with a non-text confidence (a static extract plus a node eval, not a browser
run); it exits 1 if any read throws, 2 if its own controls fail.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

PAGE = (
    Path(__import__("case_dashboard").__file__).parent / "static" / "v2" / "index.html"
)
SCRIPT = Path(__file__).parent / "portal_confidence_red.js"


def _node() -> str:
    return shutil.which("node") or pytest.skip("node isn't installed")


def test_every_confidence_read_survives_a_non_text_value():
    out = subprocess.run(
        [_node(), str(SCRIPT), str(PAGE)], capture_output=True, text=True, timeout=60
    )
    summary = [ln for ln in out.stdout.splitlines() if ln.startswith("SUMMARY ")]
    assert out.returncode == 0, out.stdout[-2000:] + out.stderr[-800:]
    assert summary and "throwing_on_bool=0" in summary[0], out.stdout[-2000:]
    assert "control_throwing_on_string=0" in summary[0], summary


def _page_function(page: str, head: str) -> str:
    start = page.index(head)
    return page[start : page.index("\n}\n", start) + 3]


@pytest.mark.parametrize("value", [True, 2024, "HIGH", None])
def test_conf_class_for_takes_any_value(value):
    page = PAGE.read_text()
    script = (
        _page_function(page, "function safeStr(v, sep) {")
        + _page_function(page, "function confClassFor(conf) {")
        + f"process.stdout.write(JSON.stringify(confClassFor({json.dumps(value)})));"
    )
    out = subprocess.run(
        [_node(), "-e", script], capture_output=True, text=True, timeout=60
    )
    assert out.returncode == 0, out.stderr[-800:]
    want = {True: "conf-true", 2024: "conf-2024", "HIGH": "conf-high", None: "conf-low"}
    assert json.loads(out.stdout) == want[value]
