"""The case start has one owner, the vhir-start-case procedure.

Its steps keep their order, it says what the examiner and the tools need
(depth, unpacking, inventory, checkpoint, coverage) in words a client of any
kind can follow, and the always-on texts point to it instead of carrying an
evidence survey of their own.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml
from sift_common.instructions import FORENSIC_MCP

ROOT = Path(__file__).resolve().parents[2]
SKILL = ROOT / "skills" / "vhir-start-case" / "SKILL.md"
TEXT = SKILL.read_text(encoding="utf-8")
BODY = TEXT.split("---\n", 2)[2]

STEPS = [
    "Resume",
    "Context and evidence",
    "Depth",
    "Unpack",
    "Inventory",
    "Checkpoint",
    "Ingest",
    "Coverage",
    "Analysis",
    "Close-out",
]

# What the procedure must say, by the part that says it
GUARDS = {
    "depth": ["standard", "comprehensive", "Case depth:"],
    "ingest": ["tier=2", "tier=3", "full=true", "all_logs=true", "vss=true", "tier 1"],
    "unpack": ["as the archive", "7z", "once", "never re-spelled"],
    "listing": ["encrypted", '".."', "evidence_verify", "free space"],
    "password": ["password=", "lands in the case audit", "transcript"],
    "long runs": ["get_sift_run", "never send", "timeout"],
    "images": ["E01", "VHDX", "VMDK", "raw", "iso", "dmg", "idx_ingest_memory"],
    "no parser": ["no parser:"],
    "no opensearch": ["file-based analysis", "Without the `idx_*` tools"],
    "inventory": ["mismatch", "never moves, splits, renames or regroups"],
    "checkpoint": [
        "ALLOWED before",
        "FORBIDDEN before",
        "Checkpoint: inventory shown",
        "complete_todo",
    ],
    "coverage": ["Coverage:", "names that host", "not examined:", "at most once"],
    "close-out": ['list_todos(status="open")', '"not examined"'],
}


def test_the_steps_keep_their_order():
    assert re.findall(r"^## (.+)$", BODY, re.M) == STEPS


def test_the_description_is_short():
    front = yaml.safe_load(TEXT.split("---\n")[1])
    assert len(front["description"]) <= 300


def test_the_procedure_says_each_part():
    missing = [(part, s) for part, ss in GUARDS.items() for s in ss if s not in BODY]
    assert missing == []


def test_the_integrity_check_reads_no_image_twice():
    # the registered hash covers the image; a second full read is not asked for
    assert "ewfverify" not in BODY
    # evidence_verify rereads every registered file, so it runs once, not per layer
    assert "`evidence_verify` once, before the first extraction" in BODY
    assert "nothing rereads" not in BODY


def test_without_opensearch_every_layer_is_extracted():
    # no idx_ingest takes an archive there, so the archive rules alone leave no path
    assert "Unpack extracts every archive layer with `run_command`" in BODY


def test_without_opensearch_the_checkpoint_runs_close_nothing():
    # listing, counting and ewfinfo name the path and succeed before any analysis
    assert "parser or analysis `run_command`, run after the go-ahead" in BODY


def test_split_raw_is_not_claimed_for_idx_ingest():
    # idx_ingest's container detection has no .001 suffix
    assert "split raw" not in BODY


def _section(name: str) -> str:
    return BODY.split(f"## {name}\n", 1)[1].split("\n## ", 1)[0]


def test_the_checkpoint_todo_comes_before_the_inventory():
    # a turn that ends on the inventory text never reaches a later add_todo
    part = _section("Checkpoint")
    todo = part.index('`add_todo` with "Checkpoint: inventory shown')
    assert todo < part.index("show the inventory in full")
    assert "the turn ends on the inventory" in part


def test_the_client_shell_never_touches_evidence():
    # a client-shell listing has no audit_id, and it isn't in the allowed list
    part = _section("Checkpoint")
    forbidden = part.split("FORBIDDEN before", 1)[1].split("\n\n")[0]
    shell = "the client's own shell or file tools on anything under evidence/"
    assert shell in forbidden


def test_a_refusal_is_never_split():
    # one command per call is another spelling of the refused one
    assert "never re-spelled or split into parts" in BODY


def test_the_password_stays_out_of_every_audited_call():
    passwords = _section("Unpack").split("### Passwords", 1)[1].split("###", 1)[0]
    assert "It goes in no other call either: not `log_reasoning`" in passwords
    assert '"<password>" in its place' in passwords
    # the go-ahead quote is where the examiner's message brings it
    go_ahead = _section("Checkpoint").split("On the go-ahead:", 1)[1].split("\n")[0]
    assert '"<password>"' in go_ahead


def test_the_password_stays_out_of_the_client_task_tools():
    # the client saves a task's text in its own files, outside the case's audit
    passwords = _section("Unpack").split("### Passwords", 1)[1].split("###", 1)[0]
    line = passwords.split("It goes in no other call either:", 1)[1].split("\n")[0]
    for tool in ("TaskCreate", "TaskUpdate", "TodoWrite", "update_plan"):
        assert tool in line, tool


def test_checkpoint_commands_take_no_shell_wrapper():
    # a bash -c string hides its program from run_command's argv[0] checks
    part = _section("Checkpoint")
    allowed = part.split("ALLOWED before", 1)[1].split("\n\n")[0]
    assert "list-form, no shell wrapper" in allowed
    assert "never `bash -c` or `sh -c`" in allowed


def test_a_sudo_warning_is_a_refused_row():
    # the dry_run refuses nothing: it carries a warning, and the row says so
    assert "carries a warning that mounting needs sudo" in BODY
    assert 'never "planned"' in BODY


def test_every_unpacked_layer_gets_a_coverage_item():
    part = _section("Coverage")
    assert "each unpacked archive layer included" in part
    assert "(unpacked)" in part


def test_a_failed_run_keeps_its_error():
    part = _section("Coverage")
    assert "keeps its item open with the run's error" in part
    assert "never written in place of it" in part


def test_an_ingest_entry_leaves_coverage_open_and_a_search_or_analysis_closes_it():
    # Coverage is kept by the client from the audit, not computed in code: a case
    # whose audit has only idx_ingest for a host leaves that host's items open
    part = _section("Coverage")
    assert "An ingest entry (an `idx_ingest*` call) never closes an item" in part
    assert "successful search, parser or analysis call on that host's data" in part
    assert "made after the go-ahead, names that host" in part


def test_evidence_verify_is_waited_for_before_extracting():
    part = BODY.split("**Integrity:**", 1)[1].split("\n", 1)[0]
    assert "PENDING with a job_id" in part and "call it again later" in part
    assert "extract only once it reports a result" in part


def test_volatility_counts_each_plugin_as_a_tool():
    part = _section("Analysis")
    assert "Each tool (for Volatility, each plugin) runs at most once per host" in part


def test_the_examiner_hears_which_hosts_need_their_own_confirm():
    # a host named only by an argument is skipped by Confirm all
    assert "needs its own Confirm" in _section("Ingest")


def test_the_procedure_is_neutral():
    low = BODY.lower()
    for word in ("claude", "codex", "librechat", "skill.md"):
        assert word not in low, word
    assert "SPEC-" not in BODY
    assert not re.search(r"\bF-\d", BODY)


def test_forensic_mcp_points_to_the_case_start():
    assert "vhir-start-case" in FORENSIC_MCP
    assert "ls evidence" not in FORENSIC_MCP


def test_agents_md_lists_the_case_start():
    assert "`vhir-start-case`" in (ROOT / "AGENTS.md").read_text(encoding="utf-8")


def test_the_ingest_procedure_hands_the_case_start_over():
    ingest = (ROOT / "skills" / "vhir-ingest" / "SKILL.md").read_text(encoding="utf-8")
    assert "AFTER EVIDENCE SURVEY" not in ingest
    assert "tier 2 recommended" not in ingest
    assert "vhir-start-case" in ingest
