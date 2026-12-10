"""Codex's developer_instructions fit their budget.

`vhir setup client --client=codex` writes the AGENTS.md core, the forensic
discipline and `codex/OVERLAY.md`, joined, into the profile's
developer_instructions; on another machine (remote), `codex/REMOTE.md` too.
Together they stay within 28 KiB. That cap is our own always-on budget, not a
Codex limit: Codex's documentation sets none on developer_instructions (checked
for codex-cli 0.138 and 0.158), and the profile sets project_doc_max_bytes = 0
and inlines the text. It rose from 24 KiB for the section on a failed tool,
to 26 KiB for the line that sends vhir update to the examiner, and to 27 KiB
for the long-run collector and the refusal/failure rule, and to 28 KiB
to keep the controls check at session start.
The agents pointer and the knowledge-lookup text are inside that budget too.
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PARTS = ["AGENTS.md", "claude-code/full/FORENSIC_DISCIPLINE.md", "codex/OVERLAY.md"]


def test_the_codex_instructions_fit_in_28_kib_remote_too():
    text = "\n\n".join((ROOT / p).read_text().strip() for p in PARTS) + "\n"
    remote = text + "\n" + (ROOT / "codex" / "REMOTE.md").read_text().strip() + "\n"
    assert len(remote.encode()) <= 28 * 1024


def test_the_overlay_names_the_profile_and_never_a_start_subfolder():
    overlay = (ROOT / "codex" / "OVERLAY.md").read_text()
    assert "codex -p valhuntir" in overlay
    for part in ("OVERLAY.md", "REMOTE.md"):
        assert "work/" not in (ROOT / "codex" / part).read_text()


def _rules():
    # one rule per "- **" bullet, up to the next one
    overlay = (ROOT / "codex" / "OVERLAY.md").read_text()
    return ["- **" + r for r in overlay.split("\n- **")[1:]]


def test_one_rule_keeps_escalation_requests_to_the_examiner():
    # an approval can't widen the profile, so the model must not ask for one
    terms = ("escalat", "examiner", "sandbox")
    assert [r for r in _rules() if all(t in r.lower() for t in terms)]


def test_the_shell_rule_sends_forensic_tools_to_run_command():
    shell = [" ".join(r.split()) for r in _rules() if r.startswith("- **Your shell")]
    want = (
        "forensic tools through sift-mcp run_command; the shell only for ls, cat, file"
    )
    assert len(shell) == 1 and want in shell[0]


@pytest.mark.parametrize(
    "counterpart,terms",
    [("`DELETE/`", ("list", "ask", "DELETE/")),
     ("`save_output: true` to `run_command`", ("save_output", "true", "run_command")),
     ("`vhir setup test`", ("vhir setup test",))],
    ids=["rule-one", "save-output", "controls-check"],
)  # fmt: skip
def test_the_overlay_carries_each_claude_md_only_rule(counterpart, terms):
    # each rule holds its terms, and no rule says rm (RULE ONE moves, never removes)
    assert counterpart in (ROOT / "claude-code" / "full" / "CLAUDE.md").read_text()
    hits = [r for r in _rules() if all(t in r for t in terms)]
    assert hits and not [r for r in hits if re.search(r"\brm\b", r)]


@pytest.mark.parametrize(
    "rules",
    [lambda: [r for r in _rules() if r.startswith("- **Controls check")],
     lambda: [(ROOT / "claude-code" / "full" / "CLAUDE.md").read_text()
              .split("## Session Start", 1)[1].split("\n---", 1)[0]]],
    ids=["codex", "claude-code"],
)  # fmt: skip
def test_missing_controls_are_told_acknowledged_then_repeated_never_refused(rules):
    # one behaviour for both clients: tell at once, wait for the acknowledgement,
    # then one line at the head of every reply; work goes on
    (rule,) = rules()
    said = " ".join(rule.split())
    assert "acknowledge" in said
    assert "begin every reply with one line" in said
    assert "isn't running within Valhuntir's design" in said
    assert "Never refuse work over it." in said
