"""setup-sift.sh offers Codex and refuses Claude Desktop; Other / manual is gone.

Only the client block runs, in a scratch HOME; nothing is installed.
"""

from pathlib import Path

import pytest
from installer_rig import cut, fn, run

TEXT = (Path(__file__).resolve().parents[1] / "setup-sift.sh").read_text()
BLOCK = cut(
    TEXT,
    "# Prompt for client if not set via --client flag",
    "# setup client lists the backends from the gateway",
)
PROLOGUE = (
    "set -euo pipefail\nRED=; NC=\n"
    'err() { echo "ERROR $*"; }\nprompt() { echo "$CHOICE"; }\n'
)
REAL_PROMPT = "READ_FROM=/dev/null; BOLD=\n" + fn(TEXT, "prompt() {")


def _run(tmp_path, client="", choice="1", auto="false", answers=None):
    p, reads = run(
        tmp_path,
        PROLOGUE + ("" if answers is None else REAL_PROMPT)
        + f'CLIENT="{client}"\nAUTO_YES={auto}\n' + BLOCK + 'echo "CLIENT=$CLIENT"\n',
        env={"HOME": str(tmp_path), "CHOICE": choice}, answers=answers,
    )  # fmt: skip
    return p.returncode, p.stdout + p.stderr, reads


@pytest.mark.parametrize("choice,client", [("1", "claude-code"), ("2", "codex"),
                                           ("3", "librechat")])  # fmt: skip
def test_the_menu_offers_codex_and_no_desktop(tmp_path, choice, client):
    rc, out, _ = _run(tmp_path, choice=choice)
    assert rc == 0 and f"CLIENT={client}" in out, out
    assert "Claude Desktop" not in out


def test_claude_desktop_is_refused_with_the_way_forward(tmp_path):
    rc, out, _ = _run(tmp_path, client="claude-desktop")
    assert rc == 1
    assert "Claude Desktop is no longer supported" in out and "--client=codex" in out
    assert "CLIENT=" not in out


def test_other_manual_is_gone_and_a_dropped_answer_is_asked_again(tmp_path):
    assert 'CLIENT="other"' not in TEXT and "Other / manual" not in TEXT
    rc, out, reads = _run(tmp_path, answers="4 2")
    assert rc == 0 and "CLIENT=codex" in out and reads == 2, out
