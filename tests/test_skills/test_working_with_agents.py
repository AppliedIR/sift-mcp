"""The tool reference says what agents working at the same time share, and
that content passes between agents unchanged; AGENTS.md points to it.

Nothing said which tools wait for each other, so an AI running agents side by
side found the limits by hitting them, and retyped the skeptic's checks and a
draft's quotes between agents. The advice gives the meaning, what to do and
where the limit is set, never call syntax: no code blocks, no WRONG/RIGHT
lines, no call with its arguments. That sift-mcp runs one run_command or
check_tools call at a time is shown on its real server: a call sent while the
other runs waits, then says it did not start, and a case run sent while
another runs is queued and starts once that one has ended. The facts about windows-triage
and threat-intel are read from the code they name, so the advice can't outlive
it. OpenSearch's tools live in another repo and aren't read here.
The skill and the full reference carry the same text, and the lite reference
the same parallel-calls advice without the pointer to a section it lacks.
"""

from __future__ import annotations

import asyncio
import json
import re
import sys
import threading
from pathlib import Path

import pytest
import sift_common
from sift_deadline import patch_deadline
from sift_mcp.server import create_server

ROOT = Path(__file__).resolve().parents[2]
SKILL = ROOT / "skills" / "vhir-tool-reference" / "SKILL.md"
FULL = ROOT / "claude-code" / "full" / "TOOL_REFERENCE.md"
LITE = ROOT / "claude-code" / "lite" / "TOOL_REFERENCE.md"
SKEPTIC = ROOT / "skills" / "finding-skeptic" / "SKILL.md"
AGENTS = ROOT / "AGENTS.md"
PACKAGES = ROOT / "packages"
TRIAGE_SERVER = PACKAGES / "windows-triage" / "src" / "windows_triage" / "server.py"
INTEL_SERVER = PACKAGES / "opencti" / "src" / "opencti_mcp" / "server.py"
INTEL_POOLS = INTEL_SERVER.parent / "providers" / "__init__.py"
POINTER = "Agents working at the same time share some tools: see Working with agents.\n"


def _section(text, heading):
    """The text under `heading`, up to the next heading of its level or above."""
    level = heading.split(" ", 1)[0]
    m = re.search(rf"^{re.escape(heading)}\n(.*?)(?=^#{{1,{len(level)}}} |\Z)",
                  text, re.M | re.S)  # fmt: skip
    assert m, heading
    return m.group(1)


def _no_syntax(text):
    assert "```" not in text
    assert not re.search(r"\b(WRONG|RIGHT):", text)
    assert not re.search(r"\b\w+\(\w*=", text)  # a call with its arguments


def test_the_skill_says_what_agents_share():
    body = _section(SKILL.read_text(), "## Working with agents")
    for said in ("hunts and drafts", "unchanged", "take turns",
                 "Threat-intel lookups run alongside", "one at a time", "three"):  # fmt: skip
        assert said in body, said
    _no_syntax(body)


def test_the_skill_description_names_working_with_agents():
    head = SKILL.read_text().split("\n---\n", 1)[0]
    assert "agents" in head


def test_agents_md_points_to_the_section():
    (line,) = [ln for ln in AGENTS.read_text().splitlines()
               if ln.startswith("**Working with agents:**")]  # fmt: skip
    assert '`vhir-tool-reference` skill\'s "Working with agents" section' in line
    _section(SKILL.read_text(), "## Working with agents")
    _no_syntax(line)


def test_parallel_tool_calls_hold_no_syntax():
    for doc in (SKILL, FULL, LITE):
        _no_syntax(_section(doc.read_text(), "### 2. Parallel Tool Calls"))


def test_the_lite_reference_names_no_section_it_lacks():
    assert "Working with agents" not in LITE.read_text()


B = 1  # the front wait the sift-mcp rows set (s)


@pytest.fixture
def sift_home(tmp_path, monkeypatch):
    """A scratch HOME with no active case, and B made 1 s."""
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VHIR_EXAMINER", "examiner1")
    for var in ("VHIR_CASE_DIR", "VHIR_AUDIT_DIR", "VHIR_ACTIVE_CASE"):
        monkeypatch.delenv(var, raising=False)
    patch_deadline(monkeypatch, deadline=sift_common.MARGIN + B)
    return home


def _check_tools_waits_for(monkeypatch, go: threading.Event) -> list:
    """check_tools' own check, made to wait for ``go``: the calls it got."""
    from sift_mcp.tools import discovery

    calls = []

    def check(tool_names=None):
        calls.append(tool_names)
        go.wait(30)
        return {"checked": True}

    monkeypatch.setattr(discovery, "check_tools", check, raising=True)
    return calls


async def _call(server, name: str, **args) -> dict:
    """The tool's reply; an error result as {"_error": its text}."""
    r = await server.call_tool(name, args)
    if hasattr(r, "isError"):
        assert r.isError
        return {"_error": " ".join(getattr(c, "text", "") for c in r.content)}
    r = r[0] if isinstance(r, tuple) else r
    return json.loads(r[0].text)


async def test_a_run_command_sent_while_check_tools_runs_waits_its_turn(
    tmp_path, sift_home, monkeypatch
):
    go = threading.Event()
    calls = _check_tools_waits_for(monkeypatch, go)
    marker = tmp_path / "ran"
    script = tmp_path / "tool.py"
    script.write_text(f"open({str(marker)!r}, 'w').close()\n")
    cmd = [sys.executable, str(script)]
    server = create_server()
    first = asyncio.create_task(_call(server, "check_tools"))
    try:
        for _ in range(500):
            if calls:
                break
            await asyncio.sleep(0.01)
        assert calls, "check_tools never started"
        reply = await _call(server, "run_command", command=cmd, purpose="test")
    finally:
        go.set()
    said = reply["_error"]
    assert (
        "run_command did not start: the call's time limit was used up before it "
        f"could run: it waited {B} s for check_tools"
    ) in said
    assert "Nothing ran. Send it again." in said
    assert not marker.exists()
    assert await first == {"checked": True}


def _active_case(tmp_path, home) -> Path:
    case = tmp_path / "cases" / "case-a"
    case.mkdir(parents=True)
    (case / "CASE.yaml").write_text("case_id: case-a\nstatus: open\n")
    (home / ".vhir" / "active_case").write_text(str(case))
    return case


def _waits_for(script: Path, release: Path, then: Path | None = None) -> list:
    """A command that waits up to 30 s for ``release``, then makes ``then``."""
    made = f"open({str(then)!r}, 'w').close()\n" if then else ""
    script.write_text(
        "import os, time\n"
        "end = time.monotonic() + 30\n"
        f"while not os.path.exists({str(release)!r}) and time.monotonic() < end:\n"
        "    time.sleep(0.05)\n" + made
    )
    return [sys.executable, str(script)]


async def _ended(server, run_id: str) -> dict:
    """get_sift_run's reply once the run is no longer queued or running."""
    for _ in range(10):
        ended = await _call(server, "get_sift_run", run_id=run_id, wait=10)
        if ended.get("state") not in ("queued", "running"):
            break
    return ended


async def test_check_tools_sent_while_a_case_run_runs_waits_its_turn(
    tmp_path, sift_home, monkeypatch
):
    go = threading.Event()
    go.set()  # a check that starts ends at once
    calls = _check_tools_waits_for(monkeypatch, go)
    _active_case(tmp_path, sift_home)
    release = tmp_path / "release"
    cmd = _waits_for(tmp_path / "tool.py", release)
    server = create_server()
    try:
        started = await _call(server, "run_command", command=cmd, purpose="test")
        assert started["state"] == "running"
        reply = await _call(server, "check_tools")
    finally:
        release.write_text("")
    run_id = started["run_id"]
    said = reply["_error"]
    assert (
        "check_tools did not start: the call's time limit was used up before it "
        f"could run: it waited {B} s for {run_id}"
    ) in said
    assert "Nothing ran. Send it again." in said
    assert calls == []
    assert (await _ended(server, run_id))["state"] == "finished"
    assert await _call(server, "check_tools") == {"checked": True}


async def test_a_case_run_sent_while_another_runs_is_queued_until_it_ends(
    tmp_path, sift_home
):
    """The second run is queued, not refused: it starts once the first has
    ended, and both are collected as finished."""
    _active_case(tmp_path, sift_home)
    release, first_ended = tmp_path / "release", tmp_path / "first-ended"
    first = _waits_for(tmp_path / "first.py", release, then=first_ended)
    seen = tmp_path / "seen"  # whether the first had ended when the second ran
    script = tmp_path / "second.py"
    script.write_text(
        "import os\n"
        f"open({str(seen)!r}, 'w').write(str(os.path.exists({str(first_ended)!r})))\n"
    )
    second = [sys.executable, str(script)]
    server = create_server()
    try:
        one = await _call(server, "run_command", command=first, purpose="test")
        two = await _call(server, "run_command", command=second, purpose="test")
        ran_early = seen.exists()  # read before the first is let go
    finally:
        release.write_text("")
    assert one["state"] == "running"
    assert two["state"] == "queued" and two["run_id"] != one["run_id"]
    assert "The run_command run is queued." in two["message"]
    assert not ran_early
    assert (await _ended(server, one["run_id"]))["state"] == "finished"
    assert (await _ended(server, two["run_id"]))["state"] == "finished"
    assert seen.read_text() == "True"


async def test_the_last_case_run_the_queue_holds_is_queued_and_one_more_is_refused(
    tmp_path, sift_home
):
    """The boundary pair: behind a run, the QUEUE_LIMIT-th waiting run is still
    queued; the one after it is refused with the queue-full text, and never
    runs. The queued ones all finish once the first is let go."""
    from sift_mcp.runs import QUEUE_LIMIT

    _active_case(tmp_path, sift_home)
    release = tmp_path / "release"
    first = _waits_for(tmp_path / "first.py", release)
    (tmp_path / "quick.py").write_text("print('queued')\n")
    quick = [sys.executable, str(tmp_path / "quick.py")]
    marker = tmp_path / "one-too-many-ran"
    (tmp_path / "over.py").write_text(f"open({str(marker)!r}, 'w').close()\n")
    over = [sys.executable, str(tmp_path / "over.py")]
    server = create_server()
    try:
        one = await _call(server, "run_command", command=first, purpose="test")
        queued = [
            await _call(server, "run_command", command=quick, purpose="test")
            for _ in range(QUEUE_LIMIT)
        ]
        refused = await _call(server, "run_command", command=over, purpose="test")
    finally:
        release.write_text("")
    assert one["state"] == "running"
    assert [q["state"] for q in queued] == ["queued"] * QUEUE_LIMIT  # the last too
    assert (refused["success"], refused["state"]) == (False, "failed")
    assert "run_id" not in refused
    assert refused["error"] == (
        f"sift-mcp: run_command did not start: it waited 0 s for {one['run_id']} "
        f"(deadline {sift_common.DEADLINE} s; queue full). Nothing ran. Send it "
        f"again. {QUEUE_LIMIT} runs are waiting already."
    )
    for r in [one, *queued]:
        assert (await _ended(server, r["run_id"]))["state"] == "finished"
    assert not marker.exists()


@pytest.mark.parametrize("code", [0, 3], ids=["exit 0", "exit 3"])
async def test_a_case_run_is_finished_whatever_it_exits_and_its_reply_has_the_code(
    tmp_path, sift_home, code
):
    """A run that ran to its end is finished, whatever its exit code; the
    collected reply carries that code, untranslated, in metadata.exit_code."""
    _active_case(tmp_path, sift_home)
    release = tmp_path / "release"
    script = tmp_path / "tool.py"
    cmd = _waits_for(script, release)
    script.write_text(script.read_text() + f"raise SystemExit({code})\n")
    server = create_server()
    try:
        started = await _call(server, "run_command", command=cmd, purpose="test")
    finally:
        release.write_text("")
    assert started["state"] == "running", started
    ended = await _ended(server, started["run_id"])
    assert ended["state"] == "finished", ended
    assert (ended.get("metadata") or {}).get("exit_code") == code, ended


def test_the_skeptic_step_says_to_ask_again_not_retype():
    step = _section(SKEPTIC.read_text(), "## The investigator's part")
    assert "never retyped" in step
    assert "ask the skeptic again" in step


HAND_ON = (
    "- **Hand content on unchanged.** Pass a drafted finding's quotes and the"
    " skeptic's checks on exactly as they were produced, never retyped or"
    " summarized. When record_finding grades an artifact other than FULL, or"
    " stores a challenge as not_challenged, tell the examiner which artifact or"
    " check and why, and read the reason it gives, and each such artifact's"
    " break: its detail names where the chain stops, its fix what to do. Follow"
    " the reply's repair line: a staged finding is never recorded again to"
    " change its grade. Ask the agent or the skeptic"
    " again, rather than mending the text yourself, when the reason names"
    " something they can fix: a quote the cited run didn't produce, an audit id"
    " no entry records, or a malformed challenge. Some grades are expected for"
    " the source and stay however often you ask: a threat-intel or baseline"
    " citation is graded as reference data, not evidence; an input only the AI"
    " declared is graded DECLARED; a finding no isolated skeptic could run on is"
    " stored as not_challenged. Keep these, say so in the finding, and don't"
    " drop the intel."
)


STAYS = ("reference data", "DECLARED", "not_challenged", "don't drop the intel")


def _hand_on(doc):
    body = _section(doc.read_text(), "## Working with agents")
    m = re.search(r"^- \*\*Hand content on unchanged\.\*\*.*?(?=^- \*\*|\Z)",
                  body, re.M | re.S)  # fmt: skip
    assert m, doc
    return " ".join(m.group(0).split())


def test_the_hand_on_bullet_says_its_text():
    for doc in (SKILL, FULL):
        assert _hand_on(doc) == HAND_ON, doc


def test_asking_again_is_only_for_what_the_agent_can_fix():
    for doc in (SKILL, FULL):
        ask, stay = _hand_on(doc).split("Some grades are expected", 1)
        again = ask.split("Ask the agent or the skeptic again", 1)[1]
        for kept in ("reference", "DECLARED", "threat-intel", "baseline"):
            assert kept not in again, (doc, kept)
        for kept in STAYS:
            assert kept in stay, (doc, kept)


def test_the_skeptic_step_asks_again_only_for_a_malformed_challenge():
    step = " ".join(_section(SKEPTIC.read_text(), "## The investigator's part").split())
    assert "or a malformed challenge is stored as `not_challenged`, tell the" in step


def test_no_copy_says_opensearch_or_triage_calls_run_alongside():
    for doc in (SKILL, FULL, LITE):
        text = doc.read_text()
        assert "don't wait for each other" not in text, doc
        assert "Queries run side by side" not in text, doc
        parallel = " ".join(_section(text, "### 2. Parallel Tool Calls").split())
        assert "calls to one backend still take turns" in parallel, doc


def test_the_skill_and_the_full_reference_say_the_same():
    for heading in ("## Working with agents", "### 2. Parallel Tool Calls"):
        skill, full = (_section(d.read_text(), heading) for d in (SKILL, FULL))
        assert skill == full, heading


def test_the_lite_parallel_advice_is_the_skills_without_the_pointer():
    skill = _section(SKILL.read_text(), "### 2. Parallel Tool Calls")
    assert POINTER in skill
    lite = _section(LITE.read_text(), "### 2. Parallel Tool Calls")
    assert lite == skill.replace(POINTER, "")


def test_windows_triage_runs_its_checks_on_the_event_loop_and_threat_intel_does_not():
    triage = TRIAGE_SERVER.read_text()
    assert "to_thread" not in triage and "run_in_executor" not in triage
    assert "await asyncio.to_thread(self._lookup_ioc" in INTEL_SERVER.read_text()


INTEL_SAYS = (
    "a few at a time on each platform",
    '"timed out"',
    "not a tool failure",
    "Look up a handful of IOCs at once, not dozens.",
)


def test_threat_intel_takes_a_few_lookups_at_a_time_on_each_platform():
    pools = INTEL_POOLS.read_text()
    m = re.search(r"^MAX_IN_FLIGHT = (\d+)$", pools, re.M)
    assert m and 2 <= int(m.group(1)) <= 8, "a few"
    assert '"timed out"' in pools
    for doc in (SKILL, FULL):
        body = " ".join(_section(doc.read_text(), "## Working with agents").split())
        for said in INTEL_SAYS:
            assert said in body, (doc, said)
