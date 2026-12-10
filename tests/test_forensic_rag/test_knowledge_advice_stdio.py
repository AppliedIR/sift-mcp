"""What the knowledge-search tools tell the AI about the index, read as a
client reads it: the server as the gateway runs it, a separate process over
stdio, on stores built in scratch in each state an install can be left in.

Every store text says what search lacks, what the AI does next and where the
examiner finds the steps, and carries no command: the commands change, so the
guide holds them. A fix the examiner runs in another process clears the text
in the same server process; the ones the guide follows with a restart clear
in a new one.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import subprocess
import sys
from contextlib import asynccontextmanager
from pathlib import Path

import pytest

pytest.importorskip("chromadb")
pytest.importorskip("sentence_transformers")
pytest.importorskip("mcp")

from mcp import ClientSession, StdioServerParameters  # noqa: E402
from mcp.client.stdio import stdio_client  # noqa: E402

from . import knowledge_world as kw  # noqa: E402

TOOLS = ("search_knowledge", "list_knowledge_sources", "get_knowledge_stats")
STORE_KEYS = ("warning", "notice", "message")
SYNTAX = {
    "python -m or -c": r"python3? -[mc]\b",
    "a module path": r"rag_mcp\.",
    "a backtick": r"`",
    "a flag": r"(?<![\w-])--[a-z]",
    "a home path": r"~/",
    "the venv": r"\.vhir/venv",
    "pip install": r"pip install",
    "a vhir command": r"\bvhir (service|update|setup)\b",
    "a variable": r"\$\{?[A-Z_]{2,}",
    "an assignment": r"\b[A-Z][A-Z_]{2,}=",
    "the download script": r"download_index",
    "systemctl": r"\bsystemctl\b",
    "sudo": r"\bsudo\b",
    "a move": r"\bmv \S+ \S+",
}
NOTE_HIT = {"source": "user_probe-note", "text": kw.NOTE}
FIXED = {"document_count": 3, "user_document_count": 1}


@pytest.fixture
def world(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    know = tmp_path / "knowledge"
    (know / "notes").mkdir(parents=True)
    (know / "notes" / "probe-note.md").write_text(kw.NOTE)
    (tmp_path / "pkg").mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    monkeypatch.setenv("ANONYMIZED_TELEMETRY", "False")
    monkeypatch.setenv("RAG_KNOWLEDGE_DIR", str(know))
    monkeypatch.setenv("WORLD_PACKAGE_DIR", str(tmp_path / "pkg"))
    for var in (
        "VHIR_CASE_DIR",
        "VHIR_AUDIT_DIR",
        "VHIR_ACTIVE_CASE",
        "RAG_INDEX_DIR",
        "RAG_MODEL_NAME",
    ):
        monkeypatch.delenv(var, raising=False)

    class World:
        knowledge = know
        release = tmp_path / "release"

        def build(self, state: str) -> Path:
            data = tmp_path / state
            _world("build", state, str(data))
            return data

        def refresh(self, data: Path, fault: str = "") -> subprocess.CompletedProcess:
            return _world("refresh", str(data), check=False, fault=fault)

        def download(self, data: Path, fault: str = "") -> subprocess.CompletedProcess:
            if not self.release.exists():
                pytest.importorskip("zstandard")
                _world("bundle", str(self.release))
            return _world(
                "download", str(data), str(self.release), check=False, fault=fault
            )

        def unreadable_file(self) -> Path:
            bad = know / "a-bad.md"
            bad.write_text("Examiner note the refresh can't read.")
            bad.chmod(0)
            return bad

        def edit_note(self) -> None:
            (know / "notes" / "probe-note.md").write_text(kw.EDITED)

        def new_note(self) -> None:
            (know / "notes" / "recent-note.md").write_text(kw.NEW_NOTE)

    yield World()
    for path in tmp_path.rglob("*"):  # a state left unreadable, for cleanup
        if path.is_dir() and not os.access(path, os.R_OK | os.X_OK):
            path.chmod(0o755)


def _world(
    *args: str, check: bool = True, fault: str = ""
) -> subprocess.CompletedProcess:
    done = subprocess.run(
        [sys.executable, kw.__file__, *args],
        capture_output=True,
        text=True,
        timeout=600,
        env={**os.environ, "WORLD_FAULT": fault},
    )
    if check:
        assert done.returncode == 0, done.stdout + done.stderr
    return done


def _object(pairs):
    keys = [k for k, _ in pairs]
    assert len(keys) == len(set(keys)), f"duplicate key in {keys}"
    return dict(pairs)


def _read(result) -> dict:
    """The reply as the client sees it: one text item holding one JSON object
    with no key given twice, and no protocol error."""
    assert not result.isError
    assert [item.type for item in result.content] == ["text"]
    reply = json.loads(result.content[0].text, object_pairs_hook=_object)
    assert isinstance(reply, dict)
    return reply


@asynccontextmanager
async def serving(data: Path):
    env = {**os.environ, "RAG_INDEX_DIR": str(data)}
    params = StdioServerParameters(
        command=sys.executable, args=[kw.__file__, "serve"], env=env
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            async def probe() -> dict[str, dict]:
                replies = {}
                for tool in TOOLS:
                    args = {"query": kw.NOTE} if tool == "search_knowledge" else {}
                    replies[tool] = _read(await session.call_tool(tool, args))
                return replies

            yield probe


def run(scenario):
    """The scenario's own failure, not the task groups the client wraps it in."""
    try:
        return asyncio.run(asyncio.wait_for(scenario(), timeout=300))
    except Exception as exc:
        while len(getattr(exc, "exceptions", ())) == 1:
            exc = exc.exceptions[0]
        raise exc from None


def _probe_once(data: Path) -> dict[str, dict]:
    async def scenario():
        async with serving(data) as probe:
            return await probe()

    return run(scenario)


def _no_syntax(reply: dict) -> None:
    text = json.dumps({k: v for k, v in reply.items() if k != "query"})
    found = [name for name, pattern in SYNTAX.items() if re.search(pattern, text)]
    assert found == [], (found, text)


def _store(reply: dict) -> dict:
    return {k: reply[k] for k in STORE_KEYS if k in reply}


def _healthy(replies: dict[str, dict], note: str = kw.NOTE) -> None:
    """No store text, the shipped records and the examiner's note searched."""
    for tool, reply in replies.items():
        assert _store(reply) == {} and "error" not in reply, (tool, reply)
        _no_syntax(reply)
    stats = replies["get_knowledge_stats"]
    assert {k: stats[k] for k in FIXED} == FIXED
    found = replies["search_knowledge"]["results"]
    hit = {**NOTE_HIT, "text": note}
    assert {k: found[0][k] for k in hit} == hit


def _warned(replies: dict[str, dict], text: str) -> None:
    for tool, reply in replies.items():
        assert "error" not in reply, (tool, reply)
        assert _store(reply) == {"warning": text}, tool
        _no_syntax(reply)


# --- each state, every tool --------------------------------------------------


@pytest.mark.parametrize("state", ["no-index", "no-collection", "shipped-garbage"])
def test_an_index_that_is_missing_or_can_t_be_opened_says_so(world, state):
    replies = _probe_once(world.build(state))
    for tool, reply in replies.items():
        assert reply["error"] == "internal_error", tool
        assert _store(reply) == {"message": kw.NOT_INSTALLED}, tool
        _no_syntax(reply)


@pytest.mark.parametrize(
    "state, text",
    [
        ("uncommitted-a", kw.UNFINISHED),
        ("uncommitted-b", kw.UNFINISHED),
        ("mismatch-model", kw.EMBEDDED_UNLIKE),
        ("mismatch-space", kw.EMBEDDED_UNLIKE),
        ("unreadable-garbage", kw.CANT_OPEN),
        ("unreadable-nocoll", kw.CANT_OPEN),
        ("unreadable-perm", kw.CANT_OPEN),
    ],
)
def test_what_search_lacks_is_said_with_the_next_step_and_where(world, state, text):
    replies = _probe_once(world.build(state))
    for tool, reply in replies.items():
        assert "error" not in reply, (tool, reply)
        assert _store(reply) == {"warning": text}, tool
        assert reply["warning"].endswith(kw.GUIDE)
        _no_syntax(reply)


@pytest.mark.parametrize("state", ["legacy", "two-store"])
def test_a_store_whose_records_are_all_searched_says_nothing(world, state):
    replies = _probe_once(world.build(state))
    for tool, reply in replies.items():
        assert _store(reply) == {} and "error" not in reply, (tool, reply)
        _no_syntax(reply)
    found = replies["search_knowledge"]["results"]
    assert {k: found[0][k] for k in NOTE_HIT} == NOTE_HIT


# --- the fix in the same server process ---------------------------------------


def _same_process(world, state: str, fix: str, knowledge_empty: bool = False):
    data = world.build(state)
    if knowledge_empty:
        (world.knowledge / "notes" / "probe-note.md").unlink()

    async def scenario():
        async with serving(data) as probe:
            before = await probe()
            done = getattr(world, fix)(data)
            return before, done, await probe()

    return (data, *run(scenario))


@pytest.mark.parametrize(
    "state, fix",
    [
        ("mismatch-model", "refresh"),
        ("mismatch-space", "refresh"),
        ("mismatch-model", "download"),
        ("uncommitted-a", "refresh"),
        ("uncommitted-b", "refresh"),
        ("unreadable-nocoll", "refresh"),
        ("legacy", "refresh"),
        ("no-index", "download"),
        ("no-collection", "download"),
    ],
)
def test_the_examiner_s_fix_clears_the_text_in_the_running_server(world, state, fix):
    _, before, done, after = _same_process(world, state, fix)
    assert done.returncode == 0, done.stdout + done.stderr
    if state != "legacy":
        assert any(_store(r) for r in before.values())
    _healthy(after)


@pytest.mark.parametrize(
    "state, fix",
    [
        ("mismatch-model", "refresh"),
        ("mismatch-space", "refresh"),
        ("mismatch-model", "download"),
    ],
)
def test_the_mismatch_fix_commits_with_no_document_in_the_folder(world, state, fix):
    data, _, done, after = _same_process(world, state, fix, knowledge_empty=True)
    assert done.returncode == 0, done.stdout + done.stderr
    for tool, reply in after.items():
        assert _store(reply) == {} and "error" not in reply, (tool, reply)
    stats = after["get_knowledge_stats"]
    assert (stats["document_count"], stats["user_document_count"]) == (3, 0)
    meta = json.loads((data / "user" / "metadata.json").read_text())
    assert (meta["model"], meta["hnsw:space"], meta["record_count"]) == (
        kw.MODEL,
        "cosine",
        0,
    )


# --- the fixes the guide follows with a restart -------------------------------


@pytest.mark.parametrize(
    "state, fix",
    [
        ("unreadable-garbage", "refresh"),
        ("unreadable-perm", "refresh"),
        ("shipped-garbage", "download"),
    ],
)
def test_after_the_guide_s_fix_and_a_restart_the_text_is_gone(world, state, fix):
    data = world.build(state)
    if fix == "refresh":  # the store that can't be opened is moved aside first
        (data / "user" / "chroma").chmod(0o755)
        (data / "user").rename(data.with_name(data.name + "-aside"))
    done = getattr(world, fix)(data)
    assert done.returncode == 0, done.stdout + done.stderr
    _healthy(_probe_once(data))


# --- a rebuild that stops part way ----------------------------------------------

FAILURE_STARTS = ("Examiner store not", "Your documents could not", "Nothing was")


def _failure_lines(done: subprocess.CompletedProcess) -> list[str]:
    """The lines of the writer's output that start a failure text."""
    lines = done.stdout.splitlines()
    return [ln for ln in lines if ln.startswith(FAILURE_STARTS)]


def _after_release(done: subprocess.CompletedProcess) -> list[str]:
    """Everything a failed download prints after naming the release."""
    lines = done.stdout.splitlines()
    last = max(i for i, ln in enumerate(lines) if ln.startswith("Release:"))
    return lines[last + 1 :]


def _stopped(done: subprocess.CompletedProcess, how: str) -> None:
    if how == "kill":
        assert done.returncode == -9, done.stdout + done.stderr
    else:
        assert done.returncode not in (0, -9), done.stdout + done.stderr


def _fault_sequence(world, data: Path, fix: str, fault: str = ""):
    """Probe, run the writer beside the same server, probe again; then a new
    server process on what it left."""

    async def first():
        async with serving(data) as probe:
            await probe()
            done = getattr(world, fix)(data, fault)
            return done, await probe()

    done, after = run(first)
    return done, after, _probe_once(data)


@pytest.mark.parametrize(
    "state, fix",
    [
        ("unreadable-nocoll", "refresh"),
        ("mismatch-model", "refresh"),
        ("mismatch-model", "download"),
    ],
)
def test_a_rebuild_that_fails_part_way_reads_as_incomplete(world, state, fix):
    data = world.build(state)
    done, after, again = _fault_sequence(world, data, fix, "add:raise")
    _stopped(done, "raise")
    error = "[Errno 28] No space left on device"
    if fix == "download":
        assert _after_release(done) == [ln.format(error) for ln in kw.NOT_DOWNLOADED]
    else:
        assert _failure_lines(done) == [kw.NOT_UPDATED.format(error)]
    _warned(after, kw.UNFINISHED)
    _warned(again, kw.UNFINISHED)


def _named(
    done: subprocess.CompletedProcess, rel: str, error: str, said: str = kw.NOT_INDEXED
) -> None:
    """The writer finished and named the file it couldn't read, with why, in
    the line ``said``."""
    assert done.returncode == 0, done.stdout + done.stderr
    lines = [ln.strip() for ln in done.stdout.splitlines()]
    assert said.format(rel, error) in lines, done.stdout + done.stderr


@pytest.mark.parametrize(
    "state, fix",
    [
        ("unreadable-nocoll", "refresh"),
        ("mismatch-model", "refresh"),
        ("mismatch-model", "download"),
    ],
)
def test_a_rebuild_names_a_file_it_can_t_read_and_indexes_the_rest(world, state, fix):
    data = world.build(state)
    bad = world.unreadable_file()
    done, after, again = _fault_sequence(world, data, fix)
    # rebuilt, and no store holds the file's records
    error = f"[Errno 13] Permission denied: '{bad}'"
    _named(done, bad.name, error, kw.NOT_INDEXED_UNHELD)
    _healthy(after)
    _healthy(again)


@pytest.mark.parametrize("state", ["unreadable-nocoll", "mismatch-model"])
@pytest.mark.parametrize("point", ["reset", "add", "added"])
def test_a_rebuild_killed_part_way_reads_as_incomplete_until_rebuilt(
    world, state, point
):
    data = world.build(state)
    done, after, again = _fault_sequence(world, data, "refresh", point)
    _stopped(done, "kill")
    _warned(after, kw.UNFINISHED)
    _warned(again, kw.UNFINISHED)

    async def rebuilt():
        async with serving(data) as probe:
            await probe()
            done = world.refresh(data)
            return done, await probe()

    done, after = run(rebuilt)
    assert done.returncode == 0, done.stdout + done.stderr
    _healthy(after)
    _healthy(_probe_once(data))


@pytest.mark.parametrize("point", ["reset", "add", "added"])
def test_a_first_update_killed_part_way_is_seen_by_the_running_server(world, point):
    """The update creates the examiner folder and stops before its commit point,
    so no metadata.json changes; the running server still reads the new folder."""
    data = world.build("legacy")
    done, after, again = _fault_sequence(world, data, "refresh", point)
    _stopped(done, "kill")
    _warned(after, kw.UNFINISHED)
    _warned(again, kw.UNFINISHED)


@pytest.mark.parametrize("point", ["add", "added"])
@pytest.mark.parametrize("how", ["kill", "raise"])
def test_a_committed_store_stopped_while_written_reads_as_incomplete(world, point, how):
    data = world.build("two-store")
    world.edit_note()
    fault = point if how == "kill" else f"{point}:raise"
    done, after, again = _fault_sequence(world, data, "refresh", fault)
    _stopped(done, how)
    if how == "raise":
        error = "[Errno 28] No space left on device"
        assert _failure_lines(done) == [kw.NOT_UPDATED.format(error)]
    _warned(after, kw.UNFINISHED)
    _warned(again, kw.UNFINISHED)
    done = world.refresh(data)
    assert done.returncode == 0, done.stdout + done.stderr
    _healthy(_probe_once(data), note=kw.EDITED)


# --- a failure before anything is written leaves the store committed ----------


def _committed_after(world, data: Path, done, after, again, error: str = ""):
    if error:
        assert _failure_lines(done)[0] == kw.NOT_UPDATED.format(error)
    assert (data / "user" / "metadata.json").exists()
    _healthy(after)
    _healthy(again)


@pytest.mark.parametrize("fix", ["refresh", "download"])
def test_a_new_file_that_can_t_be_read_leaves_the_store_committed(world, fix):
    data = world.build("two-store")
    bad = world.unreadable_file()
    done, after, again = _fault_sequence(world, data, fix)
    _named(done, bad.name, f"[Errno 13] Permission denied: '{bad}'")
    _committed_after(world, data, done, after, again)


@pytest.mark.parametrize(
    "change, point, error",
    [
        ("new_note", "hash", "[Errno 5] Input/output error"),
        ("edit_note", "read", "[Errno 5] Input/output error"),
        ("edit_note", "encode", "CUDA out of memory"),
        ("new_note", "encodenew", "CUDA out of memory"),
    ],
)
@pytest.mark.parametrize("how", ["kill", "raise"])
def test_a_read_or_encode_that_fails_leaves_the_store_committed(
    world, change, point, error, how
):
    data = world.build("two-store")
    getattr(world, change)()
    fault = point if how == "kill" else f"{point}:raise"
    done, after, again = _fault_sequence(world, data, "refresh", fault)
    if how == "raise" and point in ("hash", "read"):  # named, as a failed read is
        note = "recent-note.md" if change == "new_note" else "probe-note.md"
        _named(done, f"notes/{note}", error)
        error = ""
    else:
        _stopped(done, how)
    _committed_after(world, data, done, after, again, error if how == "raise" else "")


@pytest.mark.parametrize("how", ["kill", "raise"])
def test_an_encode_that_fails_on_a_new_file_after_an_edited_one_keeps_the_commit(
    world, how
):
    data = world.build("two-store")
    world.edit_note()
    world.new_note()
    fault = "encodenew" if how == "kill" else "encodenew:raise"
    done, after, again = _fault_sequence(world, data, "refresh", fault)
    _stopped(done, how)
    error = "CUDA out of memory" if how == "raise" else ""
    _committed_after(world, data, done, after, again, error)
