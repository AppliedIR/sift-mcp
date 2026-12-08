"""The skeptic looks a field value's meaning up, the bare field-meaning reminders say where, and
suggest_tools serves the investigation patterns the case summary's hints point at.

The skeptic's agent copies are held to SKILL.md by tests/test_skills/test_skeptic_agents.py, so
these rows read SKILL.md; a change to one copy only fails there.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MEANING = re.compile(r"\b(field|value)s?\b.*\bmean", re.I | re.S)
UNFOUND = re.compile(r"\b(not found|finds nothing|no entry|nothing (is )?found|unverified|"
                     r"can'?t (be )?(found|confirm)|isn'?t (found|documented))", re.I)  # fmt: skip
# what the lookup tools are, by the backend that serves them
LOOKUPS = {
    "search_knowledge",
    "get_tool_guidance",
    "get_tool_help",
    "get_windows_tool_help",
    "get_false_positive_context",
    "suggest_tools",
}
# where the fields a tool writes are looked up: the tool's own help, which carries their meanings
# (get_tool_guidance serves the interpretation of the triage and search tools, not a parser's fields)
FIELD_HELP = (
    "get_tool_help on sift-mcp for the fields a tool writes",
    "get_windows_tool_help for a Windows tool",
)
# a field each parser's help gives the meaning of
PARSER_FIELDS = [("mftecmd", "SequenceNumber"), ("amcacheparser", "SHA1"), ("evtxecmd", "EventId"),
                 ("recmd", "KeyPath"), ("hayabusa", "RuleTitle")]  # fmt: skip
# the artifact a hint names, and the knowledge entry whose patterns it points at
OWNERS = [("usn", "usn_journal"), ("mft", "mft"), ("evtx", "event_logs_security")]
PATTERN_KEYS = ("investigation_patterns", "cross_artifact_correlation")


def paragraphs(text):
    return [p for p in re.split(r"\n\s*\n", text) if p.strip()]


def skeptic_part():
    text = (ROOT / "skills/finding-skeptic/SKILL.md").read_text()
    return text[text.index("## The skeptic's part") :]


def skeptic_tools():
    head = (ROOT / "agents/finding-skeptic/claude.md").read_text().split("\n---", 1)[0]
    line = next(line for line in head.splitlines() if line.startswith("tools:"))
    return {t.strip().rsplit("__", 1)[-1] for t in line[len("tools:") :].split(",")}


def instructions():
    path = ROOT / "packages/sift-common/src/sift_common/instructions.py"
    spec = importlib.util.spec_from_file_location("instructions_under_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def lookup_paragraphs():
    part = skeptic_part()
    judged = part[
        : part.index("**Report each check**")
    ]  # before the report shape, where it judges
    held = skeptic_tools() & LOOKUPS
    return [
        p for p in paragraphs(judged) if MEANING.search(p) and any(t in p for t in held)
    ], held


def test_the_skeptic_part_has_one_paragraph_on_looking_up_a_values_meaning():
    found, held = lookup_paragraphs()
    assert len(found) == 1, (
        f"{len(found)} paragraphs; lookup tools the skeptic holds: {sorted(held)}"
    )
    assert UNFOUND.search(found[0]), (
        f"says nothing of a lookup that finds nothing: {found[0]}"
    )


def bare_reminders():
    """Every bare 'verify field meanings' reminder an investigator reads, by where it is."""
    out = {}
    resp = (ROOT / "packages/sift-mcp/src/sift_mcp/response.py").read_text()
    out["response.py rotating"] = re.search(
        r'"Verify field meanings[^"]*"', resp
    ).group(0)
    sift = instructions().SIFT_MCP
    out["instructions.SIFT_MCP"] = next(
        p for p in sift.split("\n") if "VERIFY FIELD MEANINGS" in p
    )
    # full/ keeps its short line: the Codex instructions it goes into have no room
    for ladder in ("lite",):
        text = (ROOT / f"claude-code/{ladder}/FORENSIC_DISCIPLINE.md").read_text()
        out[f"{ladder}/FORENSIC_DISCIPLINE.md"] = next(
            line for line in text.splitlines() if "**Verify meaning**" in line
        )
    return out


# The reminders' lengths before they said where (measured): a location phrase adds at most 165.
BASE_LEN = {"response.py rotating": 113, "instructions.SIFT_MCP": 398,
            "lite/FORENSIC_DISCIPLINE.md": 65}  # fmt: skip


@pytest.mark.parametrize("where", sorted(BASE_LEN))
def test_each_bare_reminder_says_where_a_meaning_is_looked_up_in_a_short_phrase(where):
    text = bare_reminders()[where]
    named = [t for t in LOOKUPS if t in text]
    assert named, f"{where} names no lookup: {text}"
    assert len(text) <= BASE_LEN[where] + 165, (
        f"{where} grew {len(text) - BASE_LEN[where]}: {text}"
    )


def test_the_reminders_point_where_the_skeptic_paragraph_points():
    found, _ = lookup_paragraphs()
    assert found
    named = {t for t in LOOKUPS if t in found[0]}
    off = {w: t for w, t in bare_reminders().items() if not any(n in t for n in named)}
    assert not off, off


def lookup_places():
    """Each place that says where a meaning is looked up: the bare reminders and the skeptic
    paragraph's three copies."""
    out = bare_reminders()
    for rel in ("skills/finding-skeptic/SKILL.md", "agents/finding-skeptic/claude.md",
                "agents/finding-skeptic/codex.toml"):  # fmt: skip
        text = (ROOT / rel).read_text()
        out[rel] = next(p for p in paragraphs(text) if "**Look up what a value" in p)
    return out


@pytest.mark.parametrize("where", sorted(lookup_places()))
def test_each_place_sends_the_fields_a_tool_writes_to_its_own_help(where):
    text = " ".join(lookup_places()[where].replace("`", "").split())
    missing = [p for p in FIELD_HELP if p not in text]
    assert not missing, f"{where} lacks {missing}: {text}"
    assert "get_tool_guidance" not in text, f"{where}: {text}"


@pytest.mark.parametrize("tool,field", PARSER_FIELDS)
def test_a_parsers_help_gives_the_meaning_of_its_fields(tool, field):
    from sift_mcp.tools.discovery import get_tool_help

    meanings = get_tool_help(tool).get("field_meanings") or {}
    assert meanings.get(field), f"{tool} help has no {field}: {sorted(meanings)}"


def patterns(owner, with_query=False):
    from forensic_knowledge import loader

    data = loader.get_artifact(owner)
    return [
        p
        for key in PATTERN_KEYS
        for p in data.get(key, [])
        if p.get("query") or not with_query
    ]


@pytest.mark.parametrize("artifact,owner", OWNERS)
def test_suggest_tools_serves_the_investigation_patterns_the_hints_point_at(
    artifact, owner
):
    from sift_mcp.tools.discovery import suggest_tools

    names = [p.get("name") or p.get("pattern") for p in patterns(owner)]
    assert names, f"the knowledge entry {owner} holds no patterns"
    reply = str(suggest_tools(artifact))
    missing = [n for n in names if n not in reply]
    assert not missing, f"suggest_tools({artifact!r}) omits {missing}"


@pytest.mark.parametrize("artifact,owner", OWNERS)
def test_suggest_tools_serves_the_patterns_without_their_query_strings(artifact, owner):
    """A pattern's field forms depend on how the case was ingested, so its query is left out."""
    from sift_mcp.tools.discovery import suggest_tools

    queried = patterns(owner, with_query=True)
    assert queried, f"the knowledge entry {owner} holds no query strings"
    reply = str(suggest_tools(artifact))
    served = [p["query"] for p in queried if p["query"] in reply]
    assert not served, f"suggest_tools({artifact!r}) serves {served}"
    told = [p.get("name") or p.get("pattern") for p in queried]
    assert all(d in reply for d in told), "the patterns themselves, said in words"
