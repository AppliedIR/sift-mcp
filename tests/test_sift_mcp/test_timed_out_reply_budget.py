"""A run stopped at its timeout replies within the output budget, as others do.

The reply carries a preview of what the run wrote, no more than the budget;
the full output is in the saved file the reply names. The real run_command
runs in-process with a real short timeout on a scratch case under a scratch
HOME.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from .test_run_command_record import PY, case, run  # noqa: F401  (fixture)

BUDGET = 2000
LINES = 20000
WROTE = "".join(f"line {i}\n" for i in range(LINES)).encode()


def _slow(lines: int) -> str:
    """Writes `lines` lines, then outlives its timeout."""
    return (
        "import sys, time\n"
        f"sys.stdout.write(''.join(f'line {{i}}\\n' for i in range({lines})))\n"
        "sys.stdout.flush()\n"
        "time.sleep(30)\n"
    )


@pytest.fixture
def budget(monkeypatch):
    monkeypatch.setenv("SIFT_RESPONSE_BUDGET", str(BUDGET))


@pytest.mark.usefixtures("budget")
def test_a_timed_out_run_past_the_budget_replies_with_a_preview(case):  # noqa: F811
    resp, _ = run(case, [PY, "-c", _slow(LINES)], timeout=2)
    assert (resp["timed_out"], resp["stopped"]) == (True, "timeout")
    # the full output, in the saved file the reply names
    assert Path(resp["full_output_path"]).read_bytes() == WROTE
    assert resp["full_output_bytes"] == len(WROTE)
    # the reply: a preview within the budget, not the output
    assert f"line {LINES - 1}" not in json.dumps(resp)
    assert resp["output_format"] == "parsed_text"
    assert resp["data"]["total_lines"] == LINES + 1  # the last line is empty
    assert len("\n".join(resp["data"]["lines"]).encode()) <= BUDGET


@pytest.mark.usefixtures("budget")
def test_a_timed_out_run_within_the_budget_replies_with_its_output(case):  # noqa: F811
    resp, _ = run(case, [PY, "-c", _slow(3)], timeout=2)
    assert (resp["timed_out"], resp["stopped"]) == (True, "timeout")
    assert resp["data"]["stdout"] == "line 0\nline 1\nline 2\n"
