"""run_command and get_sift_run through the real server.

Every first answer comes within B (DEADLINE - MARGIN), inside the gateway's
deadline, so no run's result is lost to a call timeout. A run in a case still
going at B answers running, or queued behind another, with a run_id that
get_sift_run collects; the run_id is the audit_id of the collected result. A
caseless run has no case to keep a result for later, so the whole call
answers within B: a timeout above B is refused before it starts, a run with no
timeout of its own is stopped a reserve before B (its stop and reply take the
rest) and returns what it produced, one that can't start within B says so, and
one whose reply isn't ready by B says that: whether its command had started,
and the id its outcome is recorded under when it has one. One still preparing
then never starts, even with time left, and the call sent again runs as any
other. Its time limit is what is left of its call when its command launches;
one whose preparation runs past its stop, or past its reply, never launches.
A run that didn't start names the run it waited on, never itself.

A run stopped at its own timeout returns its partial stdout and the files it
wrote by then, with timed_out, as data.

A run whose command ran is finished, with its exit code (stopped, if its time
limit stopped it), whatever fails after it (listing its outputs, writing its
audit entry), and the reply names what failed as a warning. A run whose
thread can't be started ends failed, saying it didn't start, with its end
entry, and the lock is free for the next run; its call, queued before that
start failed, never runs when a worker frees. One a worker took before the
start failed runs on, holding the lock, and ends as it ran.

B is made 1 s here (but in the rows that keep the default). The tools are
small Python scripts run by run_command in scratch cases under a scratch HOME.
"""

from __future__ import annotations

import asyncio
import errno
import hashlib
import inspect
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import sift_common
import sift_mcp.server as server_mod
from sift_deadline import patch_deadline
from sift_mcp import command_files, response, runs, security
from sift_mcp.config import SiftConfig
from sift_mcp.server import create_server

B = 1  # the front wait these rows set (s)
CALL_B = 3  # the front wait the whole-call rows set (s)
CALL_RESERVE = 1  # what those rows keep from a caseless run for its stop (s)


def patch_reserve(monkeypatch, seconds):
    # not raising: a renamed reserve keeps its 15 s, in which no row here runs
    monkeypatch.setattr(runs, "RESERVE", seconds, raising=False)


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VHIR_EXAMINER", "examiner1")
    for var in ("VHIR_CASE_DIR", "VHIR_AUDIT_DIR", "VHIR_ACTIVE_CASE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.delenv("SIFT_MAX_OUTPUT", raising=False)
    return home


@pytest.fixture
def short_b(monkeypatch):
    patch_deadline(monkeypatch, deadline=sift_common.MARGIN + B)
    patch_reserve(monkeypatch, B / 4)


@pytest.fixture
def call_b(monkeypatch):
    patch_deadline(monkeypatch, deadline=CALL_B + 1, margin=1)
    patch_reserve(monkeypatch, CALL_RESERVE)


def slow_inputs(monkeypatch, seconds: float) -> None:
    """A run's work before it starts (finding its inputs) takes ``seconds``."""
    found = command_files.inputs

    def inputs(*args, **kwargs):
        time.sleep(seconds)
        return found(*args, **kwargs)

    monkeypatch.setattr(command_files, "inputs", inputs)


def held_inputs(monkeypatch) -> threading.Event:
    """The next run's work before it starts (finding its inputs) waits until
    the event returned is set; the runs after it don't wait."""
    found = command_files.inputs
    release = threading.Event()
    held: list[bool] = []

    def inputs(*args, **kwargs):
        if not held:
            held.append(True)
            release.wait(30)
        return found(*args, **kwargs)

    monkeypatch.setattr(command_files, "inputs", inputs)
    return release


def stop_past_its_reply(monkeypatch) -> None:
    """A caseless run's stop moved past its call's reply: only that reply having
    gone first can keep it from starting."""
    monkeypatch.setattr(server_mod, "run_end", lambda answer_by: answer_by + 60)


def make_case(tmp_path: Path, name: str) -> Path:
    d = tmp_path / "cases" / name
    d.mkdir(parents=True)
    (d / "CASE.yaml").write_text(f"case_id: {name}\nstatus: open\n")
    return d


def point(home: Path, case: Path | None) -> None:
    pointer = home / ".vhir" / "active_case"
    if case is None:
        pointer.unlink(missing_ok=True)
    else:
        pointer.write_text(str(case))


def entries(case: Path) -> list[dict]:
    f = case / "audit" / "sift-mcp.jsonl"
    if not f.exists():
        return []
    return [json.loads(line) for line in f.read_text().splitlines() if line.strip()]


def audit_files(case: Path) -> dict:
    return {p.name: p.read_bytes() for p in sorted((case / "audit").iterdir())}


def tool(tmp_path: Path, code: str) -> list[str]:
    path = tmp_path / f"tool{len(list(tmp_path.glob('tool*.py')))}.py"
    path.write_text(code)
    return [sys.executable, str(path)]


def marker_tool(tmp_path: Path, marker: Path) -> list[str]:
    return tool(tmp_path, f"open({str(marker)!r}, 'w').close()\n")


async def call(server, name: str, **args) -> dict:
    """The tool's reply; an error result as {"_error": its text}."""
    r = await server.call_tool(name, args)
    if hasattr(r, "isError"):
        assert r.isError
        return {"_error": " ".join(getattr(c, "text", "") for c in r.content)}
    r = r[0] if isinstance(r, tuple) else r
    return json.loads(r[0].text)


async def run(server, command: list[str], **args) -> dict:
    return await call(server, "run_command", command=command, purpose="test", **args)


async def collect(server, run_id: str, within: float = 30.0) -> dict:
    end = time.monotonic() + within
    while time.monotonic() < end:
        reply = await call(server, "get_sift_run", run_id=run_id, wait=10)
        if reply.get("state") not in ("queued", "running"):
            return reply
    raise AssertionError(f"run {run_id} never ended")


def exit_code(reply: dict) -> int | str:
    """The run's own exit code: a reply carries it under metadata. "<absent>"
    when it doesn't, so a reply without one fails the row's assert."""
    return reply.get("metadata", {}).get("exit_code", "<absent>")


@pytest.mark.parametrize(
    "reply",
    [{"state": "finished"}, {"state": "finished", "metadata": {}}],
    ids=["no-metadata", "no-exit-code"],
)
def test_a_reply_with_no_exit_code_fails_the_exit_code_assert(reply):
    """A control on exit_code(): a reply that carries no exit code gives
    "<absent>", so a row's assert on its exit code fails; it never passes on a
    missing one."""
    assert exit_code(reply) == "<absent>"
    for code in (0, 3):  # the exit codes the rows here assert
        with pytest.raises(AssertionError):
            assert (reply["state"], exit_code(reply)) == ("finished", code)


async def test_the_listed_run_command_says_a_long_run_is_collected_with_get_sift_run():
    # what a client is shown: the description list_tools serves, not the docstring
    (listed,) = [
        t for t in await create_server().list_tools() if t.name == "run_command"
    ]
    assert "run_id" in listed.description
    assert "get_sift_run(" in listed.description


async def test_get_sift_run_waits_by_default_as_long_as_its_message_says():
    # the listed default, the wait a running run's message names and the most
    # one poll waits: one number
    (listed,) = [
        t for t in await create_server().list_tools() if t.name == "get_sift_run"
    ]
    default = listed.inputSchema["properties"]["wait"]["default"]
    said = runs.Runs._running(runs.Job("r", "/c"))["message"]
    [named] = re.findall(r"waits up to (\d+) s", said)
    polled = inspect.signature(runs.Runs.poll).parameters["wait"].default
    assert default == int(named) == polled == runs.POLL_CAP, (default, named, polled)


# sift-mcp started with a call time limit that leaves 20 s (DEADLINE - MARGIN,
# read when it starts): what get_sift_run lists, says and waits by default
SHORTER_LIMIT = r"""
import asyncio, inspect, json, re
import sift_common
sift_common.DEADLINE, sift_common.MARGIN = 50, 30
from sift_mcp import runs
from sift_mcp.server import create_server

async def main():
    tools = await create_server().list_tools()
    (listed,) = [t for t in tools if t.name == "get_sift_run"]
    said = runs.Runs._running(runs.Job("r", "/c"))["message"]
    print(json.dumps({
        "default": listed.inputSchema["properties"]["wait"]["default"],
        "named": re.findall(r"waits up to (\d+) s", said),
        "polled": inspect.signature(runs.Runs.poll).parameters["wait"].default,
        "cap": runs.POLL_CAP,
        "description": listed.description,
    }))

asyncio.run(main())
"""


def test_a_shorter_call_limit_shortens_get_sift_run_s_wait_and_its_text_says_so(
    tmp_path, home
):
    """Under 60 s left by the call time limit, get_sift_run waits that long by
    default and at most, and its description names no number it would break."""
    out = subprocess.run(
        [sys.executable, "-c", SHORTER_LIMIT],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=tmp_path,
    )
    assert out.returncode == 0, out.stderr
    got = json.loads(out.stdout.splitlines()[-1])
    assert got["named"] == ["20"], got
    assert got["default"] == got["polled"] == got["cap"] == 20, got
    said = " ".join(got["description"].split())  # its words, wherever its lines wrap
    assert "less when the server's call time limit is shorter" in said, said
    assert "by default and at most 60" not in said, said


# --- long runs, collected ---


async def test_a_run_past_b_answers_running_one_behind_it_queued_and_both_are_collected(
    tmp_path, home, short_b
):
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    slow = tool(tmp_path, "import sys, time; time.sleep(4); sys.exit(3)\n")
    t0 = time.monotonic()
    first = await run(server, slow)
    second = await run(server, tool(tmp_path, "print('quick')\n"))
    assert time.monotonic() - t0 < sift_common.DEADLINE  # both within the deadline
    assert set(first) == set(second) == {"state", "run_id", "op_folder", "message"}
    assert (first["state"], second["state"]) == ("running", "queued")
    for r in (first, second):
        assert r["op_folder"] == f"extractions/{r['run_id']}"
        assert "get_sift_run" in r["message"]
        assert "Do not send the command again" in r["message"]

    done = await collect(server, first["run_id"])
    assert (done["state"], exit_code(done)) == ("finished", 3)  # its own exit code
    later = await collect(server, second["run_id"])
    assert (later["state"], exit_code(later)) == ("finished", 0)
    assert later["success"] is True
    # one end entry each, with the run's id; nothing else
    assert [e["audit_id"] for e in entries(case)] == [first["run_id"], second["run_id"]]
    assert (done["audit_id"], later["audit_id"]) == (first["run_id"], second["run_id"])
    assert (case / first["op_folder"]).is_dir()

    before = audit_files(case)
    for _ in range(3):
        again = await call(server, "get_sift_run", run_id=first["run_id"], wait=0)
        assert again == done
    assert audit_files(case) == before  # a poll writes nothing


async def test_a_run_within_b_answers_inline_with_the_reply_a_poll_gives(
    tmp_path, home, monkeypatch
):
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    delay = tmp_path / "delay"
    delay.write_text("0")
    wait = "import sys, time\ntime.sleep(float(open(sys.argv[1]).read()))\n"
    command = [*tool(tmp_path, wait + "print('same')\n"), str(delay)]
    inline = await run(server, command)
    patch_deadline(monkeypatch, deadline=sift_common.MARGIN + B)
    delay.write_text("2.5")
    late = await run(server, command)
    assert late["state"] == "running"
    polled = await collect(server, late["run_id"])

    assert "state" not in inline and polled["state"] == "finished"
    assert set(inline) == set(polled) - {"state"}
    assert (inline["success"], exit_code(inline)) == (True, 0)
    assert (polled["success"], exit_code(polled)) == (True, 0)
    ids = [inline["audit_id"], late["run_id"]]
    assert [e["audit_id"] for e in entries(case)] == ids
    # the run_id is the collected result's audit_id: a finding can cite it
    assert polled["audit_id"] == late["run_id"]


async def test_a_run_that_raises_before_its_command_starts_ends_failed_with_one_entry(
    tmp_path, home, monkeypatch
):
    def broken(*args, **kwargs):
        raise RuntimeError("synthetic pre-run failure")

    monkeypatch.setattr(command_files, "inputs", broken)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    marker = tmp_path / "ran"
    error = "RuntimeError: synthetic pre-run failure"
    assert await run(server, marker_tool(tmp_path, marker)) == {
        "success": False,
        "error": error,
    }
    [entry] = entries(case)
    assert entry["result_summary"] == {"error": error}
    assert not marker.exists()
    polled = await call(server, "get_sift_run", run_id=entry["audit_id"], wait=0)
    assert polled == {
        "success": False,
        "state": "failed",
        "run_id": entry["audit_id"],
        "error": error,
    }


def codex_controls_missing(home: Path, monkeypatch) -> None:
    """The box is set up for Codex, and Codex's controls aren't installed."""
    (home / ".vhir" / "manifest.json").write_text(json.dumps({"clients": ["codex"]}))
    monkeypatch.setattr(response, "CODEX_REQUIREMENTS", home / "absent.toml")
    monkeypatch.setattr(response, "_controls_seen", None)


def raises_at_its_start(monkeypatch, raised: Exception) -> None:
    """A run's command raises ``raised`` where it would start: nothing runs."""
    from sift_mcp.tools import generic

    def start(*args, **kwargs):
        raise raised

    monkeypatch.setattr(generic, "run_command", start)


async def test_a_run_that_fails_is_collected_with_the_reply_its_call_gave(
    tmp_path, home, monkeypatch
):
    codex_controls_missing(home, monkeypatch)
    raises_at_its_start(monkeypatch, ValueError("synthetic failure at its start"))
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    marker = tmp_path / "ran"
    reply = await run(server, marker_tool(tmp_path, marker))
    assert not marker.exists()
    [entry] = entries(case)
    assert reply["success"] is False and reply["audit_id"] == entry["audit_id"]
    assert reply["controls_warning"] == response.CONTROLS_WARNING
    polled = await call(server, "get_sift_run", run_id=entry["audit_id"], wait=0)
    assert polled == {**reply, "state": "failed", "run_id": entry["audit_id"]}


async def test_a_queued_run_that_fails_is_collected_with_its_warnings_and_id(
    tmp_path, home, short_b, monkeypatch
):
    from sift_common.audit import AuditOutcome, AuditWriter
    from sift_mcp import tool_version
    from sift_mcp.exceptions import NotStartedError

    append = AuditWriter._append
    error = "synthetic: it didn't start"
    version = {"installed_version": "9.9.9", "resolved_path": "/opt/stand-in/psort"}

    def fails(self, entry, *args, **kwargs):  # its end entry isn't written
        if entry.get("result_summary", {}).get("error") == error:
            return OSError("synthetic audit failure")
        return append(self, entry, *args, **kwargs)

    codex_controls_missing(home, monkeypatch)
    raises_at_its_start(monkeypatch, NotStartedError(error))
    release = held_inputs(monkeypatch)
    monkeypatch.setattr(AuditWriter, "_append", fails)
    monkeypatch.setattr(tool_version, "probe", lambda *a, **k: dict(version))
    point(home, make_case(tmp_path, "case-a"))
    server = create_server()
    started = await run(server, ["psort", "--help"])
    assert started.get("state") in ("queued", "running"), started
    release.set()
    done = await collect(server, started["run_id"], within=10)
    assert (done["success"], done["state"]) == (False, "failed")
    # the version of the tool it would have run, and where it is
    assert (done["tool_version"], done["resolved_path"]) == (
        "9.9.9",
        "/opt/stand-in/psort",
    )
    assert done["run_id"] == started["run_id"]
    assert done["error"] == error
    # its entry wasn't written: the reply cites none and says so
    unsaved = AuditOutcome("write_failed", detail="synthetic audit failure")
    said = unsaved.note({}, ran=False)["warning"]
    assert done["audit_id"] is None and done["warning"].endswith(said)
    assert done["controls_warning"] == response.CONTROLS_WARNING


def exits_3_after(tmp_path: Path, marker: Path) -> list[str]:
    """A run past B (1 s here) that writes ``marker`` and exits 3."""
    return tool(
        tmp_path,
        f"import sys, time; open({str(marker)!r}, 'w').close(); time.sleep(1.5); "
        "sys.exit(3)\n",
    )


async def a_next_run_finishes(server, tmp_path: Path) -> None:
    """The lock is free: a run sent now ends, not queued behind a held lock."""
    reply = await run(server, tool(tmp_path, "print('next')\n"))
    if reply.get("state") in ("queued", "running"):
        reply = await collect(server, reply["run_id"], within=10)
    assert exit_code(reply) == 0, reply


async def test_a_run_whose_outputs_cant_be_listed_after_it_ran_keeps_its_exit_code(
    tmp_path, home, short_b, monkeypatch
):
    from sift_common import file_place

    def fail(*args, **kwargs):
        raise RuntimeError("synthetic listing failure")

    monkeypatch.setattr(file_place, "output_records", fail)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    marker = tmp_path / "ran"
    started = await run(server, exits_3_after(tmp_path, marker))
    done = await collect(server, started["run_id"], within=10)
    assert marker.exists()
    # it ran: finished, with its exit code, and what failed afterwards named
    said = "it ran (exit 3); its outputs couldn't be listed: synthetic listing failure"
    assert (done["state"], exit_code(done)) == ("finished", 3)
    assert done["outputs_error"] == said
    [entry] = entries(case)
    assert entry["audit_id"] == started["run_id"] == done["audit_id"]
    assert entry["result_summary"]["exit_code"] == 3
    assert entry["result_summary"]["outputs_error"] == said


async def test_a_run_whose_audit_write_raises_after_it_ran_ends_finished(
    tmp_path, home, short_b, monkeypatch
):
    from sift_common.audit import AuditOutcome, AuditWriter

    def record(self, tool, *args, **kwargs):
        raise RuntimeError("synthetic audit failure")

    monkeypatch.setattr(AuditWriter, "record", record)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    marker = tmp_path / "ran"
    started = await run(server, exits_3_after(tmp_path, marker))
    done = await collect(server, started["run_id"], within=10)
    assert marker.exists()
    assert (done["state"], exit_code(done)) == ("finished", 3)
    # its entry may or may not be in the file: the reply cites none and says so
    # in the one text a failed audit write has
    unsure = AuditOutcome("write_failed", detail="RuntimeError").note({})
    assert done["audit_id"] is None and done["warning"].endswith(unsure["warning"])
    assert "synthetic audit failure" not in json.dumps(done)
    await a_next_run_finishes(server, tmp_path)


def fails_after_its_run(monkeypatch, raised: type = RuntimeError) -> None:
    """The work after a run's command (sharing its folder) raises ``raised``."""

    def share(folder):
        raise raised("synthetic failure after the run")

    monkeypatch.setattr(server_mod, "_share_readable", share)


async def test_a_run_that_raises_after_it_ran_is_collected_finished_with_a_warning(
    tmp_path, home, monkeypatch
):
    fails_after_its_run(monkeypatch)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    marker = tmp_path / "ran"
    await run(server, marker_tool(tmp_path, marker))
    assert marker.exists()
    [entry] = entries(case)
    polled = await call(server, "get_sift_run", run_id=entry["audit_id"], wait=0)
    # it ran: finished, with its exit code and its id, and what failed a warning
    assert polled["state"] == "finished", polled
    assert exit_code(polled) == 0
    assert polled["audit_id"] == entry["audit_id"]
    assert polled["warning"].startswith(
        "it ran (exit 0); then an unexpected RuntimeError"
    )
    assert "error" not in polled
    assert entry["result_summary"]["exit_code"] == 0
    await a_next_run_finishes(server, tmp_path)


async def test_a_run_that_timed_out_then_raised_is_collected_stopped(
    tmp_path, home, monkeypatch
):
    fails_after_its_run(monkeypatch)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    await run(server, tool(tmp_path, "import time; time.sleep(30)\n"), timeout=1)
    [entry] = entries(case)
    polled = await call(server, "get_sift_run", run_id=entry["audit_id"], wait=0)
    assert polled["state"] == "stopped", polled
    assert (polled["stopped"], polled["timed_out"]) == ("timeout", True)
    assert "exit_code" in polled["metadata"]
    assert polled["warning"].startswith("it ran (exit ")
    assert entry["result_summary"]["stopped"] == "timeout"
    # the timeout's kill ended it: its entry keeps the kill's exit code
    assert entry["result_summary"]["exit_code"] == exit_code(polled) == -signal.SIGKILL
    await a_next_run_finishes(server, tmp_path)


# each handler after a run: ValueError and OSError beside RuntimeError, and
# LookupError, which only the catch-all takes
@pytest.mark.parametrize("raised", [ValueError, OSError, LookupError])
async def test_any_exception_after_a_run_keeps_it_finished_with_a_warning(
    tmp_path, home, monkeypatch, raised
):
    fails_after_its_run(monkeypatch, raised)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    marker = tmp_path / "ran"
    await run(server, marker_tool(tmp_path, marker))
    assert marker.exists()
    [entry] = entries(case)
    polled = await call(server, "get_sift_run", run_id=entry["audit_id"], wait=0)
    said = f"it ran (exit 0); then an unexpected {raised.__name__}"
    assert (polled["state"], exit_code(polled)) == ("finished", 0), polled
    assert polled["warning"].startswith(said)
    assert "error" not in polled
    assert entry["result_summary"]["exit_code"] == 0
    assert entry["result_summary"]["warning"].startswith(said)
    await a_next_run_finishes(server, tmp_path)


async def test_a_run_stopped_at_its_saved_limit_then_raised_is_collected_stopped(
    tmp_path, home, monkeypatch
):
    """A run in a case stopped at the saved limit, then raising after it ran, is
    collected stopped. In a case its stdout is kept whole in its file, past the
    in-memory output limit, so the saved limit is what stops an endless writer
    there, with its file at that limit's bytes."""
    monkeypatch.setenv("SIFT_MAX_SAVED", "200000")
    fails_after_its_run(monkeypatch)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    endless = "import sys\nwhile True:\n    sys.stdout.write('x' * 65536)\n"
    await run(server, tool(tmp_path, endless))
    [entry] = entries(case)
    polled = await call(server, "get_sift_run", run_id=entry["audit_id"], wait=0)
    assert polled["state"] == "stopped", polled
    assert polled["stopped"] == "saved limit"
    assert "timed_out" not in polled and "error" not in polled
    assert polled["warning"].startswith("it ran (exit ")
    assert entry["result_summary"]["stopped"] == "saved limit"
    # stopped at the limit means the kill ended it: its exit code is the kill's
    assert exit_code(polled) == -signal.SIGKILL, polled
    assert entry["result_summary"]["exit_code"] == -signal.SIGKILL
    await a_next_run_finishes(server, tmp_path)


SHAPE_BUDGET = 100  # the byte budget the shaping rows set
UNSHAPED = "the output couldn't be shaped: RecursionError"


def deep_json(tmp_path: Path, then: str) -> list[str]:
    """A tool that prints one JSON array nested past any parser's depth,
    then runs ``then``. Its output is over SHAPE_BUDGET, and shaping it
    fails (shaped_as_json)."""
    return tool(
        tmp_path,
        f"import sys, time\nprint('[' * 100000 + ']' * 100000, flush=True)\n{then}\n",
    )


def shaped_as_json(monkeypatch) -> None:
    """Every tool's output is shaped as JSON, and shaping it raises."""
    from sift_common.parsers import json_parser
    from sift_mcp.catalog import ToolDefinition
    from sift_mcp.tools import generic

    td = ToolDefinition(
        name="jsontool", binary="jsontool", category="test", output_format="json"
    )

    def too_deep(text, **kwargs):
        raise RecursionError("nested too deep")

    monkeypatch.setattr(generic, "get_tool_def", lambda binary: td)
    monkeypatch.setattr(json_parser, "parse_jsonl", too_deep)
    monkeypatch.setenv("SIFT_RESPONSE_BUDGET", str(SHAPE_BUDGET))


async def test_a_run_whose_output_cant_be_shaped_keeps_its_exit_code(
    tmp_path, home, monkeypatch
):
    shaped_as_json(monkeypatch)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    reply = await run(server, deep_json(tmp_path, "sys.exit(3)"))
    if reply.get("state") in ("queued", "running"):
        reply = await collect(server, reply["run_id"], within=10)
    # it ran: finished with its exit code, the shaping failure a warning, and
    # its raw output kept within the budget
    assert reply.get("success") is True, reply
    assert exit_code(reply) == 3
    assert reply["warning"] == f"it ran (exit 3); {UNSHAPED}"
    assert reply["data"]["stdout"] == "[" * SHAPE_BUDGET
    assert "error" not in reply
    [entry] = entries(case)
    assert entry["audit_id"] == reply["audit_id"]
    assert entry["result_summary"]["exit_code"] == 3
    assert entry["result_summary"]["warning"] == f"it ran (exit 3); {UNSHAPED}"
    await a_next_run_finishes(server, tmp_path)


async def test_a_timed_out_run_whose_output_cant_be_shaped_keeps_its_timeout(
    tmp_path, home, monkeypatch
):
    shaped_as_json(monkeypatch)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    reply = await run(server, deep_json(tmp_path, "time.sleep(30)"), timeout=1)
    if reply.get("state") in ("queued", "running"):
        reply = await collect(server, reply["run_id"], within=10)
    # stopped at its timeout, which stays the reason; the shaping failure is
    # the warning beside it
    assert (reply.get("stopped"), reply.get("timed_out")) == ("timeout", True), reply
    assert reply["error"].startswith("Command timed out after 1s")
    assert "exit_code" in reply["metadata"]
    assert reply["warning"] == f"it ran (exit {exit_code(reply)}); {UNSHAPED}"
    [entry] = entries(case)
    assert entry["result_summary"]["stopped"] == "timeout"
    assert entry["result_summary"]["error"] == reply["error"]
    assert entry["result_summary"]["warning"] == reply["warning"]


# --- what a run that ran read and saved, however it ended ---


def read_by_the_run(tmp_path: Path) -> Path:
    """A file the command names: one of its inputs."""
    evidence = tmp_path / "disk.raw"
    evidence.write_bytes(b"EVIDENCE")
    return evidence


async def ended(server, command: list[str]) -> dict:
    reply = await run(server, command, save_output=True)
    if reply.get("state") in ("queued", "running"):
        reply = await collect(server, reply["run_id"], within=10)
    return reply


def records_what_it_read_and_saved(entry: dict, reply: dict, evidence: Path) -> None:
    """Its entry names its input and its saved output with that file's hash,
    and its reply where that output is, with the same hash."""
    summary = entry["result_summary"]
    saved = summary.get("output_file")
    assert saved and Path(saved).is_file(), summary
    sha = hashlib.sha256(Path(saved).read_bytes()).hexdigest()
    assert summary.get("output_sha256") == sha, summary
    read = str(evidence.resolve())
    assert read in (entry.get("input_files") or []), entry
    assert read in [i["realpath"] for i in entry.get("inputs") or []], entry
    where = (reply.get("full_output_path"), reply.get("full_output_sha256"))
    assert where == (saved, sha), reply


async def test_a_run_whose_output_cant_be_shaped_records_what_it_read_and_saved(
    tmp_path, home, monkeypatch
):
    shaped_as_json(monkeypatch)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    evidence = read_by_the_run(tmp_path)
    reply = await ended(server, [*deep_json(tmp_path, "sys.exit(3)"), str(evidence)])
    assert reply.get("warning") == f"it ran (exit 3); {UNSHAPED}", reply
    [entry] = entries(case)
    records_what_it_read_and_saved(entry, reply, evidence)


async def test_a_run_that_raised_after_it_ran_records_what_it_read_and_saved(
    tmp_path, home, monkeypatch
):
    fails_after_its_run(monkeypatch)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    evidence = read_by_the_run(tmp_path)
    reply = await ended(server, [*tool(tmp_path, "print('read')\n"), str(evidence)])
    said = "it ran (exit 0); then an unexpected RuntimeError"
    assert reply.get("warning", "").startswith(said), reply
    [entry] = entries(case)
    records_what_it_read_and_saved(entry, reply, evidence)


async def test_anchor_a_run_that_ended_normally_records_what_it_read_and_saved(
    tmp_path, home
):
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    evidence = read_by_the_run(tmp_path)
    reply = await ended(server, [*tool(tmp_path, "print('read')\n"), str(evidence)])
    assert reply.get("success") is True and "warning" not in reply, reply
    [entry] = entries(case)
    records_what_it_read_and_saved(entry, reply, evidence)


@pytest.mark.parametrize("then_raises", [False, True])
async def test_a_saved_output_gone_by_the_end_is_named_never_given_a_hash(
    tmp_path, home, monkeypatch, then_raises
):
    gone: list[Path] = []

    def share(folder):  # the saved output removed after the run
        for p in Path(folder).glob("*_stdout.txt"):
            p.unlink()
            gone.append(p)
        if then_raises:
            raise RuntimeError("synthetic failure after the run")

    monkeypatch.setattr(server_mod, "_share_readable", share)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    evidence = read_by_the_run(tmp_path)
    reply = await ended(server, [*tool(tmp_path, "print('read')\n"), str(evidence)])
    assert ("warning" in reply) is then_raises, reply
    [entry] = entries(case)
    summary = entry["result_summary"]
    assert len(gone) == 1, gone
    said = summary.get("output_file_error", "")
    assert said.startswith(f"its saved output {gone[0]} can't be read: "), summary
    assert not summary.get("output_file"), summary
    assert reply.get("output_file_error") == said, reply
    assert "full_output_path" not in reply and "full_output_sha256" not in reply
    # named nowhere as its output: not in its data, not at the top
    assert "output_file" not in (reply.get("data") or {}), reply
    assert "output_files" not in reply, reply
    assert str(evidence.resolve()) in (entry.get("input_files") or []), entry


async def test_a_saved_output_unverified_then_gone_says_both_and_claims_no_hash(
    tmp_path, home, monkeypatch
):
    # its fsync failed (unverified on disk), then it was removed after the
    # run: the reply names both, and no sha256 of the file is claimed
    gone: list[Path] = []
    real_fsync = os.fsync

    def fsync(fd):
        if os.readlink(f"/proc/self/fd/{fd}").endswith("_stdout.txt"):
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        real_fsync(fd)

    def share(folder):  # the saved output removed after the run
        for p in Path(folder).glob("*_stdout.txt"):
            p.unlink()
            gone.append(p)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(server_mod, "_share_readable", share)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    reply = await ended(server, tool(tmp_path, "print('read')\n"))
    [entry] = entries(case)
    summary = entry["result_summary"]
    assert len(gone) == 1, gone
    said = summary.get("output_file_error", "")
    assert said.startswith(f"its saved output {gone[0]} can't be read: "), summary
    assert reply.get("output_file_error") == said, reply
    assert reply.get("file_unverified") is True, reply
    assert summary.get("file_unverified") is True, summary
    assert "full_output_sha256" not in reply, reply
    assert "full_output_path" not in reply, reply


async def test_a_saved_output_unverified_then_unshaped_says_so_and_claims_no_hash(
    tmp_path, home, monkeypatch
):
    # its fsync failed (unverified on disk), then its output couldn't be
    # shaped: the reply of a run that raised after it ran names its saved file
    # as unverified, in its entry too, and claims no sha256 of that file
    real_fsync = os.fsync

    def fsync(fd):
        if os.readlink(f"/proc/self/fd/{fd}").endswith("_stdout.txt"):
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    shaped_as_json(monkeypatch)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    reply = await ended(server, deep_json(tmp_path, "sys.exit(3)"))
    [entry] = entries(case)
    summary = entry["result_summary"]
    assert reply.get("warning") == f"it ran (exit 3); {UNSHAPED}", reply
    assert summary.get("warning") == reply["warning"], summary
    assert reply.get("full_output_path") == summary.get("output_file"), reply
    assert summary.get("output_file"), summary
    assert reply.get("file_unverified") is True, reply
    assert summary.get("file_unverified") is True, summary
    assert "full_output_sha256" not in reply, reply


@pytest.mark.parametrize("kind", ["fifo", "folder"])
async def test_a_saved_output_no_longer_a_regular_file_is_named_never_its_output(
    tmp_path, home, monkeypatch, kind
):
    bound = 5.0  # (s) far past a run of this tool; a wait on the FIFO is not
    swapped: list[Path] = []
    rescued, stop = threading.Event(), threading.Event()

    def share(folder):  # the saved output made a FIFO, or a folder, after the run
        for p in Path(folder).glob("*_stdout.txt"):
            p.unlink()
            if kind == "fifo":
                os.mkfifo(p)
            else:
                p.mkdir()
            swapped.append(p)

    def writer():  # past the bound, a writer for a reader waiting on it
        if stop.wait(bound):
            return
        while not stop.is_set():
            for p in list(swapped):
                try:
                    fd = os.open(p, os.O_WRONLY | os.O_NONBLOCK)
                except OSError:  # no reader waits on it (or it is a folder)
                    continue
                os.close(fd)
                rescued.set()
            stop.wait(0.05)

    monkeypatch.setattr(server_mod, "_share_readable", share)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    watch = threading.Thread(target=writer, daemon=True)
    watch.start()
    began = time.monotonic()
    try:
        reply = await ended(server, tool(tmp_path, "print('read')\n"))
    finally:
        took = time.monotonic() - began
        stop.set()
        watch.join(5)
    assert len(swapped) == 1, swapped
    assert not rescued.is_set() and took < bound, took  # never waited on it
    [entry] = entries(case)
    summary = entry["result_summary"]
    said = summary.get("output_file_error", "")
    assert said.startswith(f"its saved output {swapped[0]} can't be read: "), summary
    assert not summary.get("output_file"), summary
    assert reply.get("output_file_error") == said, reply
    assert "full_output_path" not in reply and "full_output_sha256" not in reply
    assert "output_file" not in (reply.get("data") or {}), reply
    assert "output_files" not in reply, reply


async def test_a_saved_output_made_a_fifo_after_its_check_never_blocks_its_run(
    tmp_path, home, monkeypatch
):
    # its path made a FIFO with no writer after any look at it, before its
    # open: that open never waits, and it is named, never given as its output
    bound = 5.0  # (s) far past a run of this tool; a wait on the FIFO is not
    real_os, real_share = os, server_mod._share_readable
    swapped: list[str] = []
    shared, rescued, stop = threading.Event(), threading.Event(), threading.Event()

    def swap(path) -> None:
        p = str(path)
        if shared.is_set() and not swapped and p.endswith("_stdout.txt"):
            real_os.unlink(p)
            real_os.mkfifo(p)
            swapped.append(p)

    class Racing:  # the server's os: the swap lands at its look and its open
        def __getattr__(self, name):
            return getattr(real_os, name)

        def stat(self, path, *args, **kwargs):
            seen = real_os.stat(path, *args, **kwargs)
            swap(path)
            return seen

        def open(self, path, *args, **kwargs):
            swap(path)
            return real_os.open(path, *args, **kwargs)

    def share(folder):  # its own sharing, as it is; the swap is armed after it
        real_share(folder)
        shared.set()

    def rescue():  # past the bound, a writer for a reader waiting on it
        if stop.wait(bound):
            return
        while not stop.is_set():
            for p in list(swapped):
                try:
                    fd = real_os.open(p, os.O_WRONLY | os.O_NONBLOCK)
                except OSError:  # no reader waits on it
                    continue
                real_os.close(fd)
                rescued.set()
            stop.wait(0.05)

    monkeypatch.setattr(server_mod, "os", Racing())
    monkeypatch.setattr(server_mod, "_share_readable", share)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    watch = threading.Thread(target=rescue, daemon=True)
    watch.start()
    began = time.monotonic()
    try:
        reply = await ended(server, tool(tmp_path, "print('read')\n"))
    finally:
        took = time.monotonic() - began
        stop.set()
        watch.join(5)
    assert len(swapped) == 1, swapped
    assert not rescued.is_set() and took < bound, took  # never waited on it
    [entry] = entries(case)
    summary = entry["result_summary"]
    said = summary.get("output_file_error", "")
    assert said.startswith(f"its saved output {swapped[0]} can't be read: "), summary
    assert not summary.get("output_file"), summary
    assert reply.get("output_file_error") == said, reply
    assert "full_output_path" not in reply and "full_output_sha256" not in reply
    assert "output_file" not in (reply.get("data") or {}), reply


async def test_a_saved_output_made_a_link_is_named_never_followed(
    tmp_path, home, monkeypatch
):
    # its path made a link to a regular file of the same bytes after the run:
    # the link is never followed, so the file it points at is never its output
    linked: list[Path] = []
    there = tmp_path / "elsewhere.txt"

    def share(folder):  # the saved output made a link after the run
        for p in Path(folder).glob("*_stdout.txt"):
            there.write_bytes(p.read_bytes())
            p.unlink()
            p.symlink_to(there)
            linked.append(p)

    monkeypatch.setattr(server_mod, "_share_readable", share)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    reply = await ended(server, tool(tmp_path, "print('read')\n"))
    assert len(linked) == 1 and linked[0].is_symlink(), linked
    assert there.read_bytes() == b"read\n"  # what a followed link would give
    [entry] = entries(case)
    summary = entry["result_summary"]
    said = summary.get("output_file_error", "")
    named = f"its saved output {linked[0]} can't be read: "
    assert said == named + os.strerror(errno.ELOOP), summary
    assert not summary.get("output_file"), summary
    assert reply.get("output_file_error") == said, reply
    assert "full_output_path" not in reply and "full_output_sha256" not in reply
    assert "output_file" not in (reply.get("data") or {}), reply
    assert "output_files" not in reply, reply


async def test_a_saved_output_whose_check_fails_is_named_and_its_fd_closed(
    tmp_path, home, monkeypatch
):
    # its saved output opened, then its fstat fails: the fd is closed, and
    # the file is named as unreadable, never given as its output
    real_os, real_share = os, server_mod._share_readable
    opened: list[int] = []
    closed: list[int] = []
    shared = threading.Event()

    class Failing:  # the server's os: a saved output's fstat fails
        def __getattr__(self, name):
            return getattr(real_os, name)

        def open(self, path, *args, **kwargs):
            fd = real_os.open(path, *args, **kwargs)
            if shared.is_set() and str(path).endswith("_stdout.txt"):
                opened.append(fd)
            return fd

        def fstat(self, fd):
            if fd in opened:
                raise OSError(errno.EIO, os.strerror(errno.EIO))
            return real_os.fstat(fd)

        def close(self, fd):
            if fd in opened:
                closed.append(fd)
            return real_os.close(fd)

    def share(folder):  # its own sharing, as it is; the failure is armed after it
        real_share(folder)
        shared.set()

    monkeypatch.setattr(server_mod, "os", Failing())
    monkeypatch.setattr(server_mod, "_share_readable", share)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    reply = await ended(server, tool(tmp_path, "print('read')\n"))
    assert len(opened) == 1 and closed == opened, (opened, closed)  # the fd closed
    [entry] = entries(case)
    summary = entry["result_summary"]
    said = summary.get("output_file_error", "")
    assert said.endswith(" can't be read: " + os.strerror(errno.EIO)), summary
    assert not summary.get("output_file"), summary
    assert reply.get("output_file_error") == said, reply
    assert "full_output_path" not in reply and "full_output_sha256" not in reply
    assert "output_file" not in (reply.get("data") or {}), reply


async def test_a_run_that_ended_normally_lists_what_it_wrote_beside_its_saved_output(
    tmp_path, home
):
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    evidence = read_by_the_run(tmp_path)
    writes = "open('report.csv', 'w').write('a,b\\n')\nprint('read')\n"
    reply = await ended(server, [*tool(tmp_path, writes), str(evidence)])
    assert (reply.get("success"), exit_code(reply)) == (True, 0), reply
    assert "warning" not in reply and "error" not in reply, reply
    [entry] = entries(case)
    records_what_it_read_and_saved(entry, reply, evidence)
    # its outputs: the file it wrote in its folder, never its saved stdout
    # (that is its output_file)
    outputs = entry.get("outputs") or []
    assert "report.csv" in [Path(o["path"]).name for o in outputs], entry
    saved = os.path.realpath(entry["result_summary"]["output_file"])
    assert saved not in [os.path.realpath(o["path"]) for o in outputs], entry


async def test_a_normal_end_given_no_hash_or_size_says_none_never_one_made_up(
    tmp_path, home, monkeypatch
):
    from sift_mcp import tool_version
    from sift_mcp.tools import generic

    case = make_case(tmp_path, "case-a")
    point(home, case)
    stdout = tmp_path / "psort_stdout.txt"
    stdout.write_text("out\n")

    def execute(command, **kwargs):  # it saved its output and said no more
        return {
            "exit_code": 0,
            "stdout": "out\n",
            "stderr": "",
            "elapsed_seconds": 0,
            "command": command,
            "output_file": str(stdout),
        }

    monkeypatch.setattr(generic, "find_binary", lambda name: f"/opt/stand-in/{name}")
    monkeypatch.setattr(generic, "execute", execute)
    monkeypatch.setattr(tool_version, "probe", lambda *a, **k: {})
    server = create_server()
    reply = await run(server, ["psort", "--help"], save_output=True)
    if reply.get("state") in ("queued", "running"):
        reply = await collect(server, reply["run_id"], within=10)
    assert (reply.get("success"), exit_code(reply)) == (True, 0), reply
    # the values a normal end has always given here: no hash or size invented
    given = {
        "output_sha256": "",
        "output_sha256_scope": "",
        "full_output_path": str(stdout),
        "full_output_sha256": None,
        "full_output_bytes": None,
    }
    assert {k: reply.get(k, "absent") for k in given} == given, reply
    [entry] = entries(case)
    summary = entry["result_summary"]
    keys = ("output_file", "output_sha256", "output_sha256_scope", "stdout_bytes")
    assert [summary.get(k) for k in keys] == [str(stdout), "", "", 0], summary


async def test_a_run_whose_reply_after_its_run_raises_keeps_its_one_end_entry(
    tmp_path, home, monkeypatch
):
    fails_after_its_run(monkeypatch)
    real = server_mod.build_response
    raised: list[bool] = []

    def build_response(**kwargs):  # its first reply, the one after its run
        if not raised:
            raised.append(True)
            raise RuntimeError("synthetic reply failure")
        return real(**kwargs)

    monkeypatch.setattr(server_mod, "build_response", build_response)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    evidence = read_by_the_run(tmp_path)
    reply = await ended(server, [*tool(tmp_path, "print('read')\n"), str(evidence)])
    assert raised
    # it ran: finished with its exit code and its one end entry, never a
    # second entry that says only its error
    assert (reply.get("success"), exit_code(reply)) == (True, 0), reply
    said = "it ran (exit 0); then an unexpected RuntimeError"
    assert reply.get("warning", "").startswith(said), reply
    [entry] = entries(case)
    assert entry["audit_id"] == reply["audit_id"]
    assert entry["result_summary"]["exit_code"] == 0
    records_what_it_read_and_saved(entry, reply, evidence)
    polled = await call(server, "get_sift_run", run_id=entry["audit_id"], wait=0)
    assert (polled["state"], exit_code(polled)) == ("finished", 0), polled
    await a_next_run_finishes(server, tmp_path)


def its_first_reply_raises(monkeypatch) -> list[bool]:
    """The reply after a run raises once; the next one is built as before."""
    real = server_mod.build_response
    raised: list[bool] = []

    def build_response(**kwargs):
        if not raised:
            raised.append(True)
            raise RuntimeError("synthetic reply failure")
        return real(**kwargs)

    monkeypatch.setattr(server_mod, "build_response", build_response)
    return raised


@pytest.mark.parametrize(
    "where,budget",
    [("caseless", None), ("caseless", SHAPE_BUDGET), ("saved in a case", None)],
    ids=["caseless", "caseless, cut", "saved in a case"],
)
async def test_a_run_whose_first_reply_raises_still_gives_what_it_printed(
    tmp_path, home, monkeypatch, where, budget
):
    # the reply built after the one that raised: what it printed is its data
    # unless it names a saved file to read; cut to the byte budget, it says so
    raised = its_first_reply_raises(monkeypatch)
    if budget:
        monkeypatch.setenv("SIFT_RESPONSE_BUDGET", str(budget))
    point(home, make_case(tmp_path, "case-a") if where == "saved in a case" else None)
    printed = "a" + "é" * 120 + "\n"  # 242 bytes, cut inside a character
    code = f"import sys\nsys.stdout.buffer.write({printed.encode()!r})\n"
    server = create_server()
    reply = await run(server, tool(tmp_path, code))
    if reply.get("state") in ("queued", "running"):
        reply = await collect(server, reply["run_id"], within=10)
    assert raised
    assert (reply.get("success"), exit_code(reply)) == (True, 0), reply
    said = "it ran (exit 0); then an unexpected RuntimeError"
    assert reply.get("warning", "").startswith(said), reply
    if where == "saved in a case":
        assert reply.get("data") is None, reply
        assert reply.get("full_output_path"), reply
    elif budget:
        cut = "a" + "é" * 49  # its first 99 bytes: never half a character
        assert reply.get("data") == {
            "stdout": cut,
            "truncated": True,
            "stdout_total_bytes": len(printed.encode()),
        }, reply
    else:
        assert reply.get("data") == {"stdout": printed}, reply


@pytest.mark.parametrize("where", ["caseless", "saved in a case"])
async def test_a_run_whose_output_cant_be_shaped_says_its_stdout_was_cut(
    tmp_path, home, monkeypatch, where
):
    # its raw output, cut to the byte budget, says so, with the bytes it wrote
    shaped_as_json(monkeypatch)
    point(home, make_case(tmp_path, "case-a") if where == "saved in a case" else None)
    server = create_server()
    reply = await run(server, deep_json(tmp_path, "pass"))
    if reply.get("state") in ("queued", "running"):
        reply = await collect(server, reply["run_id"], within=10)
    assert exit_code(reply) == 0, reply
    assert reply["warning"] == f"it ran (exit 0); {UNSHAPED}"
    assert reply.get("data") == {
        "stdout": "[" * SHAPE_BUDGET,
        "truncated": True,
        "stdout_total_bytes": 200_001,  # '[' and ']' 100,000 times each, '\n'
    }, reply
    if where == "saved in a case":
        assert reply.get("full_output_path"), reply


def every_reply_raises(monkeypatch) -> None:
    """Every reply after a run raises, its late one too."""

    def build_response(**kwargs):
        raise RuntimeError("synthetic reply failure")

    monkeypatch.setattr(server_mod, "build_response", build_response)


GONE = "case gone during the run"


def its_case_moved_away(case: Path | None) -> str:
    """Code that moves its case away (renames its CASE.yaml) as the tool runs,
    before it prints: in a case, the one way what it printed is kept nowhere
    (its stdout's file is made on its first byte)."""
    if case is None:
        return ""
    yaml = str(case / "CASE.yaml")
    return f"import os\nos.rename({yaml!r}, {yaml + '.moved'!r})\n"


def its_saved_output_removed(monkeypatch) -> None:
    """Its saved output is removed after the run, before its end entry."""

    def share(folder):
        for p in Path(folder).glob("*_stdout.txt"):
            p.unlink()

    monkeypatch.setattr(server_mod, "_share_readable", share)


def no_end_entry(case: Path) -> bool:
    """Its end entry was refused: its case was gone."""
    return not [e for e in entries(case) if e.get("tool") == "run_command"]


@pytest.mark.parametrize(
    "where", ["caseless", GONE, "saved in a case", "saved, then gone"]
)
async def test_a_run_whose_every_reply_raises_still_gives_what_it_printed(
    tmp_path, home, monkeypatch, where
):
    # what it printed is its data unless its reply names a saved file to read
    every_reply_raises(monkeypatch)
    case = None if where == "caseless" else make_case(tmp_path, "case-a")
    point(home, case)
    moved = its_case_moved_away(case) if where == GONE else ""
    if where == "saved, then gone":
        its_saved_output_removed(monkeypatch)
    server = create_server()
    reply = await run(server, tool(tmp_path, moved + "print('read')\n"))
    if reply.get("state") in ("queued", "running"):
        reply = await collect(server, reply["run_id"], within=10)
    assert exit_code(reply) == 0, reply
    said = "it ran (exit 0); then an unexpected RuntimeError"
    assert reply.get("warning", "").startswith(said), reply
    if where == "saved in a case":
        assert reply.get("data") is None, reply
        assert reply.get("full_output_path"), reply
    else:
        assert reply.get("data") == {"stdout": "read\n"}, reply
    if where == "saved, then gone":
        assert "full_output_path" not in reply, reply
        assert "can't be read" in reply.get("output_file_error", ""), reply
    if where == GONE:
        assert "full_output_path" not in reply, reply
        assert no_end_entry(case), entries(case)


@pytest.mark.parametrize("where", ["caseless", GONE])
async def test_a_run_whose_every_reply_raises_says_what_it_printed_was_cut(
    tmp_path, home, monkeypatch, where
):
    # what it printed, cut to the byte budget, is said to be cut, with its size
    every_reply_raises(monkeypatch)
    monkeypatch.setenv("SIFT_RESPONSE_BUDGET", str(SHAPE_BUDGET))
    case = None if where == "caseless" else make_case(tmp_path, "case-a")
    point(home, case)
    printed = "a" + "\u00e9" * 120 + "\n"  # 242 bytes, cut inside a character
    code = its_case_moved_away(case)
    code += f"import sys\nsys.stdout.buffer.write({printed.encode()!r})\n"
    server = create_server()
    reply = await run(server, tool(tmp_path, code))
    if reply.get("state") in ("queued", "running"):
        reply = await collect(server, reply["run_id"], within=10)
    assert exit_code(reply) == 0, reply
    said = "it ran (exit 0); then an unexpected RuntimeError"
    assert reply.get("warning", "").startswith(said), reply
    cut = "a" + "\u00e9" * 49  # its first 99 bytes: never half a character
    assert len(cut.encode()) == SHAPE_BUDGET - 1
    assert reply.get("data") == {
        "stdout": cut,
        "truncated": True,
        "stdout_total_bytes": len(printed.encode()),
    }, reply
    if where == GONE:
        assert no_end_entry(case), entries(case)


@pytest.mark.parametrize("where", ["caseless", GONE])
async def test_a_late_reply_at_the_default_budget_says_its_stdout_was_cut(
    tmp_path, home, monkeypatch, where
):
    # 20,001 bytes printed, no budget set: cut to the default, said to be cut
    every_reply_raises(monkeypatch)
    monkeypatch.delenv("SIFT_RESPONSE_BUDGET", raising=False)
    budget = SiftConfig().response_byte_budget
    case = None if where == "caseless" else make_case(tmp_path, "case-a")
    point(home, case)
    printed = "x" * 20_000 + "\n"  # 20,001 bytes
    assert budget < len(printed.encode())
    server = create_server()
    code = its_case_moved_away(case) + "print('x' * 20_000)\n"
    reply = await run(server, tool(tmp_path, code))
    if reply.get("state") in ("queued", "running"):
        reply = await collect(server, reply["run_id"], within=10)
    assert exit_code(reply) == 0, reply
    said = "it ran (exit 0); then an unexpected RuntimeError"
    assert reply.get("warning", "").startswith(said), reply
    assert reply.get("data") == {
        "stdout": printed[:budget],
        "truncated": True,
        "stdout_total_bytes": 20_001,
    }, reply
    if where == GONE:
        assert no_end_entry(case), entries(case)


async def test_a_late_reply_of_bytes_not_utf8_gives_the_count_its_entry_records(
    tmp_path, home, monkeypatch
):
    # 120 bytes 0xff, each shown as the text \udcff (720 bytes as text), its
    # saved output gone: its reply counts the bytes the tool wrote, the count
    # its end entry records
    every_reply_raises(monkeypatch)
    monkeypatch.setenv("SIFT_RESPONSE_BUDGET", str(SHAPE_BUDGET))
    case = make_case(tmp_path, "case-a")
    point(home, case)
    its_saved_output_removed(monkeypatch)
    code = "import sys\nsys.stdout.buffer.write(b'\\xff' * 120)\n"
    server = create_server()
    reply = await run(server, tool(tmp_path, code))
    if reply.get("state") in ("queued", "running"):
        reply = await collect(server, reply["run_id"], within=10)
    assert exit_code(reply) == 0, reply
    [entry] = [e for e in entries(case) if e.get("tool") == "run_command"]
    recorded = entry["result_summary"].get("stdout_bytes")
    assert recorded == 120, entry
    shown = "\\udcff" * 16 + "\\udc"  # its first 100 bytes as shown
    assert len(shown.encode()) == SHAPE_BUDGET
    assert reply.get("data") == {
        "stdout": shown,
        "truncated": True,
        "stdout_total_bytes": recorded,
    }, reply


async def test_a_late_reply_names_its_saved_output_as_its_end_entry_records_it(
    tmp_path, home, monkeypatch
):
    # its saved output is checked once, for its end entry: removed after that
    # check, the late reply still names it as the entry does, never checks again
    gone: list[str] = []

    def build_response(**kwargs):
        for p in kwargs.get("output_files") or []:  # after its entry is written
            Path(p).unlink()
            gone.append(p)
        raise RuntimeError("synthetic reply failure")

    monkeypatch.setattr(server_mod, "build_response", build_response)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    reply = await run(server, tool(tmp_path, "print('read')\n"))
    if reply.get("state") in ("queued", "running"):
        reply = await collect(server, reply["run_id"], within=10)
    assert exit_code(reply) == 0, reply
    said = "it ran (exit 0); then an unexpected RuntimeError"
    assert reply.get("warning", "").startswith(said), reply
    [entry] = [e for e in entries(case) if e.get("tool") == "run_command"]
    summary = entry["result_summary"]
    assert len(gone) == 1 and summary.get("output_file") == gone[0], (gone, summary)
    assert "output_file_error" not in summary, summary
    assert reply.get("full_output_path") == gone[0], reply  # as its entry records
    assert "output_file_error" not in reply, reply
    assert reply.get("data") is None, reply


async def test_a_run_whose_end_entry_raises_is_recorded_late_with_its_one_check(
    tmp_path, home, monkeypatch
):
    # its end entry itself raises after the one check of its saved output: the
    # late reply writes that entry with the same check, and names it as it does
    from sift_common.audit import AuditWriter

    real_record, real_logger = AuditWriter.record, server_mod.logger
    gone: list[str] = []
    raised: list[str] = []

    def record(self, tool, *args, **kwargs):
        summary = kwargs.get("result_summary") or {}
        if tool == "run_command" and summary.get("output_file") and not gone:
            Path(summary["output_file"]).unlink()  # after its one check
            gone.append(summary["output_file"])
            raise RuntimeError("synthetic audit failure")
        return real_record(self, tool, *args, **kwargs)

    class Logger:  # the failed write's log line raises once: end_entry raises
        def __getattr__(self, name):
            return getattr(real_logger, name)

        def error(self, msg, *args, **kwargs):
            if msg.startswith("run_command end entry") and not raised:
                raised.append(msg)
                raise RuntimeError("synthetic end entry failure")
            return real_logger.error(msg, *args, **kwargs)

    monkeypatch.setattr(AuditWriter, "record", record)
    monkeypatch.setattr(server_mod, "logger", Logger())
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    reply = await run(server, tool(tmp_path, "print('read')\n"))
    if reply.get("state") in ("queued", "running"):
        reply = await collect(server, reply["run_id"], within=10)
    assert exit_code(reply) == 0, reply
    said = "it ran (exit 0); then an unexpected RuntimeError"
    assert reply.get("warning", "").startswith(said), reply
    assert len(raised) == 1 and len(gone) == 1, (raised, gone)  # end_entry raised
    [entry] = [e for e in entries(case) if e.get("tool") == "run_command"]
    summary = entry["result_summary"]
    assert summary.get("warning", "").startswith(said), summary  # written late
    assert summary.get("output_file") == gone[0], (gone, summary)
    assert "output_file_error" not in summary, summary
    assert reply.get("full_output_path") == gone[0], reply  # as its entry records
    assert "output_file_error" not in reply, reply
    assert reply.get("data") is None, reply


@pytest.mark.parametrize("where", ["at its call", "in its thread"])
async def test_a_run_whose_thread_cant_be_started_ends_failed_and_frees_the_lock(
    tmp_path, home, short_b, monkeypatch, where
):
    real = asyncio.to_thread
    calls = []

    # the first dispatch fails, as a thread start fails in a full process
    def to_thread(func, *args, **kwargs):
        calls.append(func)
        if len(calls) > 1:
            return real(func, *args, **kwargs)
        if where == "at its call":
            raise RuntimeError("can't start new thread")

        async def fails():
            raise RuntimeError("can't start new thread")

        return fails()

    monkeypatch.setattr(asyncio, "to_thread", to_thread)
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    marker = tmp_path / "ran"
    error = "it didn't start (RuntimeError: can't start new thread)"
    assert await run(server, marker_tool(tmp_path, marker)) == {
        "success": False,
        "error": error,
    }
    [entry] = entries(case)
    assert entry["result_summary"] == {"error": error}
    assert not marker.exists()
    polled = await call(server, "get_sift_run", run_id=entry["audit_id"], wait=0)
    assert polled == {
        "success": False,
        "state": "failed",
        "run_id": entry["audit_id"],
        "error": error,
    }
    await a_next_run_finishes(server, tmp_path)


class StartFails(ThreadPoolExecutor):
    """One worker thread. Once armed, the next call's thread start raises, as
    in a full process: as the stdlib pool does, it has queued the call first,
    so the busy worker takes it when it's free. ``before``: run just before
    that start raises."""

    armed = False
    before = staticmethod(lambda: None)

    def __init__(self):
        super().__init__(max_workers=1)

    def _adjust_thread_count(self):
        if not self.armed:
            return super()._adjust_thread_count()
        self.armed = False
        self.before()
        raise RuntimeError("can't start new thread")


def busy_pool() -> tuple[StartFails, threading.Event]:
    """The running loop's to_thread pool made a StartFails whose one worker
    is busy until the event returned is set."""
    pool = StartFails()
    free = threading.Event()
    pool.submit(free.wait, 30)
    asyncio.get_running_loop().set_default_executor(pool)
    return pool, free


async def test_a_run_whose_thread_start_failed_never_runs_when_a_worker_frees(
    tmp_path, home, short_b
):
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    pool, free = busy_pool()
    pool.armed = True
    marker = tmp_path / "ran"
    try:
        error = "it didn't start (RuntimeError: can't start new thread)"
        assert await run(server, marker_tool(tmp_path, marker)) == {
            "success": False,
            "error": error,
        }
        [entry] = entries(case)
        assert entry["result_summary"] == {"error": error}
        # the lock is free: the next run takes it (running, not queued behind
        # it) while its call waits on the busy worker, after the failed one's
        after = await run(server, tool(tmp_path, "print('next')\n"))
        assert after["state"] == "running", after
    finally:
        free.set()
    done = await collect(server, after["run_id"], within=10)
    assert exit_code(done) == 0
    # the failed run's call came off the queue first, and didn't run
    assert not marker.exists()
    ids = [entry["audit_id"], done["audit_id"]]
    assert [e["audit_id"] for e in entries(case)] == ids
    polled = await call(server, "get_sift_run", run_id=entry["audit_id"], wait=0)
    assert polled == {
        "success": False,
        "state": "failed",
        "run_id": entry["audit_id"],
        "error": error,
    }


async def test_a_run_a_worker_took_before_its_thread_start_failed_ends_as_it_ran(
    tmp_path, home, short_b
):
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    pool, free = busy_pool()
    marker = tmp_path / "ran"

    def taken():  # the worker frees, takes the run and runs its command first
        free.set()
        end = time.monotonic() + 10
        while not marker.exists() and time.monotonic() < end:
            time.sleep(0.01)

    pool.before = taken
    pool.armed = True
    try:
        reply = await run(server, marker_tool(tmp_path, marker))
    finally:
        free.set()
    if reply.get("state") in ("queued", "running"):
        reply = await collect(server, reply["run_id"], within=10)
    assert marker.exists()
    # it ran: finished with its exit code and its one end entry, never "didn't start"
    assert reply.get("success") is True, reply
    assert exit_code(reply) == 0
    [entry] = entries(case)
    assert entry["audit_id"] == reply["audit_id"]
    assert entry["result_summary"]["exit_code"] == 0
    await a_next_run_finishes(server, tmp_path)


async def test_a_run_running_on_after_its_thread_start_failed_holds_the_lock(
    tmp_path, home, short_b
):
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    pool, free = busy_pool()
    marker, go = tmp_path / "ran", tmp_path / "go"
    # its command has begun, and ends only once ``go`` exists: the start's
    # raise always finds it running
    waits = tool(
        tmp_path,
        "import os, time\n"
        f"open({str(marker)!r}, 'w').close()\n"
        "end = time.monotonic() + 30\n"
        f"while not os.path.exists({str(go)!r}) and time.monotonic() < end:\n"
        "    time.sleep(0.01)\n",
    )

    def taken():  # the worker frees, takes the run and begins its command
        free.set()
        end = time.monotonic() + 10
        while not marker.exists() and time.monotonic() < end:
            time.sleep(0.01)

    pool.before = taken
    pool.armed = True
    try:
        first = await run(server, waits)
        assert marker.exists() and first.get("state") == "running", first
        # the lock is still its: the next run waits behind it
        after = await run(server, tool(tmp_path, "print('next')\n"))
        assert after.get("state") == "queued", after
        assert not go.exists()
    finally:
        go.touch()
        free.set()
    done = await collect(server, first["run_id"], within=10)
    assert (done["state"], exit_code(done)) == ("finished", 0), done
    nxt = await collect(server, after["run_id"], within=10)
    assert (nxt["state"], exit_code(nxt)) == ("finished", 0), nxt
    ids = [first["run_id"], after["run_id"]]
    assert [e["audit_id"] for e in entries(case)] == ids


async def test_a_denied_command_queued_behind_a_run_fails(tmp_path, home, short_b):
    assert security.is_denied("kill")
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    first = await run(server, tool(tmp_path, "import time; time.sleep(3)\n"))
    denied = await run(server, ["kill", "-0", str(os.getpid())])
    assert (first["state"], denied["state"]) == ("running", "queued")
    assert (await collect(server, first["run_id"]))["state"] == "finished"
    polled = await collect(server, denied["run_id"])
    assert (polled["state"], polled["success"]) == ("failed", False)
    assert polled["error"]
    # all its reply says, its entry's id too
    assert polled["run_id"] == polled["audit_id"] == denied["run_id"]
    assert denied["run_id"] in [e["audit_id"] for e in entries(case)]


@pytest.mark.parametrize("audit_dir", [False, True], ids=["in the case", "elsewhere"])
async def test_a_run_queued_behind_a_case_that_stops_being_one_fails_with_its_entry(
    tmp_path, home, short_b, monkeypatch, audit_dir
):
    # its end entry is written where entries go, or its reply says it wasn't
    if audit_dir:
        monkeypatch.setenv("VHIR_AUDIT_DIR", str(tmp_path / "audit"))
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    go, marker = tmp_path / "go", tmp_path / "second-ran"
    waits = f"import os, time\nwhile not os.path.exists({str(go)!r}):\n"
    first = await run(server, tool(tmp_path, waits + "    time.sleep(0.05)\n"))
    second = await run(server, marker_tool(tmp_path, marker))
    assert (first["state"], second["state"]) == ("running", "queued")
    real, gone = runs.is_case, []

    def is_case(path):  # what the queued run is told when it gets the lock
        it_is = real(path)
        if not it_is:
            gone.append(path)
        return it_is

    monkeypatch.setattr(runs, "is_case", is_case)
    aside = case / "CASE.yaml.aside"
    (case / "CASE.yaml").rename(aside)
    try:
        go.touch()
        end = time.monotonic() + 20
        while not gone and time.monotonic() < end:
            await asyncio.sleep(0.05)
        await asyncio.sleep(0)
    finally:
        aside.rename(case / "CASE.yaml")
    assert gone, "the queued run never took the lock"
    polled = await collect(server, second["run_id"])
    assert (polled["state"], polled["success"]) == ("failed", False), polled
    assert not marker.exists()
    error = "case case-a is no longer a case; nothing ran"
    if audit_dir:
        assert polled["error"] == error, polled
        [entry] = [e for e in entries(tmp_path) if e["audit_id"] == second["run_id"]]
        assert entry["result_summary"] == {"error": error}, entry
    else:
        assert polled["error"] == f"{error}; its audit entry was not saved", polled
    # nothing written into the folder that had stopped being a case
    assert second["run_id"] not in [e.get("audit_id") for e in entries(case)]


async def test_a_run_waiting_past_the_queue_limit_is_refused_with_a_queue_full_line(
    tmp_path, home, short_b
):
    from sift_mcp.runs import QUEUE_LIMIT

    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    first = await run(server, tool(tmp_path, "import time; time.sleep(5)\n"))
    quick = tool(tmp_path, "print('queued')\n")
    queued = await asyncio.gather(*(run(server, quick) for _ in range(QUEUE_LIMIT)))
    assert [q["state"] for q in [first, *queued]] == ["running"] + [
        "queued"
    ] * QUEUE_LIMIT

    marker = tmp_path / "one-too-many-ran"
    full = await run(server, marker_tool(tmp_path, marker))
    assert (full["success"], full["state"]) == (False, "failed")
    assert "run_id" not in full and "queue full" in full["error"]
    [line] = [e for e in entries(case) if e["result_summary"].get("not_started")]
    assert line["result_summary"]["reason"] == "queue full"
    assert line["audit_id"] == full["audit_id"]

    for r in [first, *queued]:
        assert (await collect(server, r["run_id"]))["state"] == "finished"
    assert not marker.exists()


async def test_a_finished_run_past_the_keep_limit_is_named_unknown(tmp_path, home):
    from sift_mcp.runs import KEEP

    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    quick = tool(tmp_path, "print('kept')\n")
    ids = [(await run(server, quick))["audit_id"] for _ in range(KEEP + 1)]

    evicted = await call(server, "get_sift_run", run_id=ids[0], wait=0)
    assert (evicted["success"], evicted["state"]) == (False, "unknown")
    assert evicted["run_id"] == ids[0]
    assert "sift-mcp has no record of this run" in evicted["error"]
    kept = await call(server, "get_sift_run", run_id=ids[1], wait=0)
    assert (kept["state"], kept["audit_id"]) == ("finished", ids[1])
    last = await call(server, "get_sift_run", run_id=ids[-1], wait=0)
    assert (last["state"], last["audit_id"]) == ("finished", ids[-1])


async def test_a_run_queued_in_one_case_stays_there_when_another_becomes_active(
    tmp_path, home, short_b
):
    a, b = make_case(tmp_path, "case-a"), make_case(tmp_path, "case-b")
    point(home, a)
    server = create_server()
    first = await run(server, tool(tmp_path, "import time; time.sleep(3)\n"))
    second = await run(server, tool(tmp_path, "print('pinned')\n"))
    assert (first["state"], second["state"]) == ("running", "queued")

    point(home, b)
    refused = await call(server, "get_sift_run", run_id=second["run_id"], wait=0)
    assert "is not in the active case" in refused["_error"]
    end = time.monotonic() + 30
    while len(entries(a)) < 2 and time.monotonic() < end:
        await asyncio.sleep(0.1)
    assert [e["audit_id"] for e in entries(a)] == [first["run_id"], second["run_id"]]
    assert sorted(p.name for p in b.iterdir()) == ["CASE.yaml"]  # B got nothing

    point(home, a)
    # the run's end entry is written in its thread before the server records its
    # end, so a poll that doesn't wait can still see "running": wait for its end
    done = await collect(server, second["run_id"])
    assert (done["state"], exit_code(done)) == ("finished", 0)
    assert (a / second["op_folder"]).is_dir()


async def test_a_new_server_has_no_record_of_an_earlier_servers_run(tmp_path, home):
    case = make_case(tmp_path, "case-a")
    point(home, case)
    ran = await run(create_server(), tool(tmp_path, "print('once')\n"))
    restarted = create_server()
    unknown = await call(restarted, "get_sift_run", run_id=ran["audit_id"], wait=0)
    assert (unknown["success"], unknown["state"]) == (False, "unknown")
    assert unknown["run_id"] == ran["audit_id"]
    assert "sift-mcp has no record of this run" in unknown["error"]


async def test_an_unknown_run_is_told_to_the_examiner_and_never_run_again(
    tmp_path, home
):
    case = make_case(tmp_path, "case-a")
    point(home, case)
    ran = await run(create_server(), tool(tmp_path, "print('once')\n"))
    restarted = create_server()
    unknown = await call(restarted, "get_sift_run", run_id=ran["audit_id"], wait=0)
    error = unknown["error"]
    assert "its result is unknown" in error
    assert "Tell the examiner; don't run it again." in error
    assert "re-run" not in error


async def test_a_run_in_a_case_with_a_timeout_above_the_deadline_is_collected(
    tmp_path, home, short_b
):
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    slow = tool(tmp_path, "import time; time.sleep(2.5)\n")
    started = await run(server, slow, timeout=sift_common.DEADLINE + 1)
    assert started["state"] == "running"
    done = await collect(server, started["run_id"])
    assert (done["state"], exit_code(done)) == ("finished", 0)


# --- caseless runs: every answer within B ---


@pytest.mark.parametrize("timeout, refused", [(B + 1, True), (B, False), (0, False)])
async def test_a_caseless_run_with_a_timeout_above_b_is_refused_before_it_starts(
    tmp_path, home, short_b, timeout, refused
):
    point(home, None)
    marker = tmp_path / "ran"
    reply = await run(create_server(), marker_tool(tmp_path, marker), timeout=timeout)
    if refused:
        assert reply["_error"].startswith(
            f"sift-mcp did not run this: timeout {timeout} s is above {B} s"
        )
        assert "get_sift_run" in reply["_error"]
        assert not marker.exists()
        assert not list(tmp_path.rglob("sift-mcp.jsonl"))
    else:
        assert (reply["success"], exit_code(reply)) == (True, 0)
        assert marker.exists()


@pytest.mark.parametrize("where", ["caseless", "in a case"])
async def test_a_timeout_below_zero_never_starts_the_command(
    tmp_path, home, short_b, where
):
    # a time limit below zero leaves no time to run: never the default limit
    case = make_case(tmp_path, "case-a") if where == "in a case" else None
    point(home, case)
    server = create_server()
    marker = tmp_path / "ran"
    reply = await run(server, marker_tool(tmp_path, marker), timeout=-1)
    if reply.get("state") in ("queued", "running"):
        reply = await collect(server, reply["run_id"])
    assert reply["success"] is False, reply
    said = reply.get("error", "")
    assert "did not start" in said and "Nothing ran" in said, reply
    assert not marker.exists()
    if case is not None:  # its one entry says so
        [entry] = entries(case)
        assert "did not start" in entry["result_summary"]["error"], entry


async def test_a_caseless_run_with_no_timeout_is_stopped_at_b_and_returns_its_output(
    tmp_path, home, short_b
):
    point(home, None)
    slow = tool(tmp_path, "import time; print('early', flush=True); time.sleep(10)\n")
    t0 = time.monotonic()
    reply = await run(create_server(), slow)
    assert time.monotonic() - t0 < sift_common.DEADLINE
    assert "_error" not in reply
    assert (reply["timed_out"], reply["stopped"]) == (True, "timeout")
    assert "early" in reply["data"]["stdout"]


async def test_a_caseless_run_that_cant_start_within_b_says_nothing_ran(
    tmp_path, home, short_b
):
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    first = await run(server, tool(tmp_path, "import time; time.sleep(4)\n"))
    assert first["state"] == "running"

    point(home, None)
    marker = tmp_path / "caseless-ran"
    t0 = time.monotonic()
    reply = await run(server, marker_tool(tmp_path, marker))
    assert time.monotonic() - t0 < sift_common.DEADLINE
    assert "did not start" in reply["_error"] and "Nothing ran" in reply["_error"]

    point(home, case)
    assert (await collect(server, first["run_id"]))["state"] == "finished"
    assert not marker.exists()


async def test_a_caseless_run_with_slow_inputs_still_answers_within_b(
    tmp_path, home, call_b, monkeypatch
):
    point(home, None)
    slow_inputs(monkeypatch, 1)
    slow = tool(tmp_path, "import time; print('early', flush=True); time.sleep(10)\n")
    t0 = time.monotonic()
    reply = await run(create_server(), slow)
    assert time.monotonic() - t0 < CALL_B
    assert "_error" not in reply
    assert (reply["timed_out"], reply["stopped"]) == (True, "timeout")
    assert "early" in reply["data"]["stdout"]


async def test_a_caseless_run_whose_time_is_used_before_it_starts_runs_nothing(
    tmp_path, home, call_b, monkeypatch
):
    point(home, None)
    slow_inputs(monkeypatch, CALL_B - CALL_RESERVE + 0.5)
    marker = tmp_path / "ran"
    t0 = time.monotonic()
    reply = await run(create_server(), marker_tool(tmp_path, marker))
    assert time.monotonic() - t0 < CALL_B
    said = reply.get("_error", "")
    assert "did not start" in said and "Nothing ran" in said
    assert "the call's time limit was used up before it could run" in said
    assert "timed out" not in said
    assert not marker.exists()


async def test_a_caseless_run_whose_reply_isnt_ready_by_b_says_so_within_b(
    tmp_path, home, call_b, monkeypatch
):
    from sift_common import file_place

    point(home, None)
    ended = threading.Event()
    listed = file_place.output_records

    def output_records(*args, **kwargs):  # the work after the run: slow
        try:
            time.sleep(CALL_B + 2)
            return listed(*args, **kwargs)
        finally:
            ended.set()

    monkeypatch.setattr(file_place, "output_records", output_records)
    marker = tmp_path / "ran"
    t0 = time.monotonic()
    reply = await run(create_server(), marker_tool(tmp_path, marker))
    elapsed = time.monotonic() - t0
    assert await asyncio.to_thread(ended.wait, 10)  # the run ends after its call
    # answered at B, before the gateway's deadline: nothing lost to its timeout
    assert elapsed < sift_common.DEADLINE
    said = reply.get("_error", "")
    assert "wasn't ready within" in said and "Nothing ran" not in said
    assert marker.exists()


async def an_entry_in(folder: Path, within: float = 10) -> dict:
    """The one entry in ``folder``/audit, once the run still going writes it."""
    end = time.monotonic() + within
    while time.monotonic() < end:
        if found := entries(folder):
            [entry] = found
            return entry
        await asyncio.sleep(0.1)
    raise AssertionError(f"no entry in {folder}")


async def test_a_late_caseless_reply_names_the_id_its_run_is_recorded_under(
    tmp_path, home, call_b, monkeypatch
):
    from sift_common import file_place

    point(home, None)
    monkeypatch.setenv("VHIR_AUDIT_DIR", str(tmp_path / "audit"))
    listed = file_place.output_records

    def output_records(*args, **kwargs):  # the work after the run: slow
        time.sleep(CALL_B + 1)
        return listed(*args, **kwargs)

    monkeypatch.setattr(file_place, "output_records", output_records)
    marker = tmp_path / "ran"
    reply = await run(create_server(), marker_tool(tmp_path, marker))
    said = reply.get("_error", "")
    entry = await an_entry_in(tmp_path)
    assert marker.exists() and entry["result_summary"]["exit_code"] == 0
    # its command ran, and the examiner can find its outcome by its id
    assert "wasn't ready within" in said and "Its command had started" in said
    assert f"its outcome will be in the audit under {entry['audit_id']}" in said
    assert "hadn't started" not in said and "Nothing ran" not in said


@pytest.mark.parametrize("stop", ["its own", "past its reply"])
async def test_a_caseless_run_still_preparing_at_b_says_so_and_never_starts(
    tmp_path, home, call_b, monkeypatch, stop
):
    point(home, None)
    monkeypatch.setenv("VHIR_AUDIT_DIR", str(tmp_path / "audit"))
    if stop == "past its reply":  # time left: only its reply going first stops it
        stop_past_its_reply(monkeypatch)
    release = held_inputs(monkeypatch)
    marker = tmp_path / "ran"
    t0 = time.monotonic()
    try:
        reply = await run(create_server(), marker_tool(tmp_path, marker))
    finally:
        release.set()  # its inputs end only once its call has answered
    assert time.monotonic() - t0 < sift_common.DEADLINE
    said = reply.get("_error", "")
    entry = await an_entry_in(tmp_path)
    assert not marker.exists()
    assert "wasn't ready within" in said
    assert "It hadn't started its command yet when this reply was due" in said
    assert f"its outcome will be in the audit under {entry['audit_id']}" in said
    assert "Its command had started" not in said
    # its one line: it didn't start, and no other run held the lock
    summary = entry["result_summary"]
    assert (summary["not_started"], summary["reason"]) == (True, runs.PREPARING)
    assert "holder" not in summary


def slow_snapshot(monkeypatch, seconds: float | None = None) -> threading.Event:
    """The next run's last work before its command (the look at where it says
    it writes) takes ``seconds``, or with none waits until the event returned
    is set; the looks after it don't wait."""
    found = command_files.files_at
    release = threading.Event()
    held: list[bool] = []

    def files_at(*args, **kwargs):
        if not held:
            held.append(True)
            if seconds is None:
                release.wait(30)
            else:
                time.sleep(seconds)
        return found(*args, **kwargs)

    monkeypatch.setattr(command_files, "files_at", files_at)
    return release


@pytest.mark.parametrize("late", ["past its stop", "past its reply", "reply first"])
async def test_a_caseless_run_whose_last_preparation_runs_late_never_launches(
    tmp_path, home, call_b, monkeypatch, late
):
    point(home, None)
    monkeypatch.setenv("VHIR_AUDIT_DIR", str(tmp_path / "audit"))
    if late == "past its stop":  # its stop passes, its reply is still to come
        release = slow_snapshot(monkeypatch, CALL_B - CALL_RESERVE + 0.5)
    else:
        if late == "reply first":  # time left: only its reply going first stops it
            stop_past_its_reply(monkeypatch)
        release = slow_snapshot(monkeypatch)
    marker = tmp_path / "ran"
    t0 = time.monotonic()
    try:
        reply = await run(create_server(), marker_tool(tmp_path, marker))
    finally:
        release.set()  # a held look ends only once its call has answered
    assert time.monotonic() - t0 < sift_common.DEADLINE
    said = reply.get("_error", "")
    entry = await an_entry_in(tmp_path)
    assert not marker.exists()
    if late == "past its stop":
        assert "did not start" in said and runs.LIMIT_USED in said, said
    else:
        assert "It hadn't started its command yet when this reply was due" in said
    assert "Its command had started" not in said and "Nothing ran" in said
    summary = entry["result_summary"]
    assert (summary["not_started"], summary["reason"]) == (True, runs.PREPARING)


async def test_a_caseless_run_with_time_left_after_preparing_runs_for_what_is_left(
    tmp_path, home, call_b, monkeypatch
):
    from sift_mcp import tool_version
    from sift_mcp.tools import generic

    point(home, None)
    launched: list[tuple[float, float]] = []

    def execute(command, **kwargs):
        launched.append((time.monotonic(), kwargs["timeout"]))
        return {
            "exit_code": 0,
            "stdout": "",
            "stderr": "",
            "elapsed_seconds": 0,
            "command": command,
            "stdout_total_bytes": 0,
            "output_sha256": "",
            "output_sha256_scope": "full",
        }

    monkeypatch.setattr(generic, "find_binary", lambda name: f"/opt/stand-in/{name}")
    monkeypatch.setattr(generic, "execute", execute)
    monkeypatch.setattr(tool_version, "probe", lambda *a, **k: {})
    slow_snapshot(monkeypatch, 1)
    server = create_server()
    t0 = time.monotonic()
    reply = await run(server, ["psort", "--help"])
    assert (reply["success"], exit_code(reply)) == (True, 0), reply
    [(at, limit)] = launched
    # its limit is what was left of its call when its command launched
    left = (t0 + CALL_B - CALL_RESERVE) - at
    assert left > 0 and abs(limit - left) < 0.3, (limit, left)


async def test_a_caseless_run_left_too_little_time_to_run_never_launches(
    tmp_path, home, call_b, monkeypatch
):
    # a fraction of a second left of its call: not a run's time, so it never
    # launches, and its reply says nothing ran
    from sift_mcp import tool_version
    from sift_mcp.tools import generic

    point(home, None)
    launched: list[float] = []

    def execute(command, **kwargs):
        launched.append(kwargs["timeout"])
        return {
            "exit_code": 0,
            "stdout": "",
            "stderr": "",
            "elapsed_seconds": 0,
            "command": command,
            "stdout_total_bytes": 0,
            "output_sha256": "",
            "output_sha256_scope": "full",
        }

    monkeypatch.setattr(generic, "find_binary", lambda name: f"/opt/stand-in/{name}")
    monkeypatch.setattr(generic, "execute", execute)
    monkeypatch.setattr(tool_version, "probe", lambda *a, **k: {})
    # its last look before its command ends once less than MIN_RUN is left
    # before the stop the run itself was given: bound to that stop, never to
    # how long its preparation took
    stops: list[float] = []
    left_at_look: list[float] = []
    stop_of = server_mod.run_end
    found = command_files.files_at

    def run_end(answer_by):
        stops.append(stop_of(answer_by))
        return stops[-1]

    def files_at(*args, **kwargs):
        if stops and not left_at_look:
            while (left := stops[0] - time.monotonic()) > server_mod.MIN_RUN - 0.05:
                time.sleep(0.01)
            left_at_look.append(left)
        return found(*args, **kwargs)

    monkeypatch.setattr(server_mod, "run_end", run_end)
    monkeypatch.setattr(command_files, "files_at", files_at)
    reply = await run(create_server(), ["psort", "--help"])
    assert launched == [], launched
    # time was left, less than a run's: not a run already past its stop
    [left] = left_at_look
    assert 0 < left < server_mod.MIN_RUN, left
    said = reply.get("_error", "")
    assert "did not start" in said and "Nothing ran" in said, reply


async def test_a_call_sent_again_after_its_late_reply_runs_as_any_other(
    tmp_path, home, call_b, monkeypatch
):
    point(home, None)
    monkeypatch.setenv("VHIR_AUDIT_DIR", str(tmp_path / "audit"))
    stop_past_its_reply(monkeypatch)
    release = held_inputs(monkeypatch)
    server = create_server()
    marker = tmp_path / "ran"
    command = marker_tool(tmp_path, marker)
    try:
        late = (await run(server, command)).get("_error", "")
    finally:
        release.set()
    assert "It hadn't started its command yet" in late and "Send it again" in late
    gone = await an_entry_in(tmp_path)  # its one line: it never started
    assert gone["result_summary"]["not_started"] is True and not marker.exists()
    # sent again: a run of its own, which nothing of the first one stops
    again = await run(server, command)
    assert (again["success"], exit_code(again)) == (True, 0), again
    first, second = entries(tmp_path)
    assert first == gone and second["audit_id"] != gone["audit_id"]
    assert second["result_summary"]["exit_code"] == 0 and marker.exists()


async def test_a_wait_then_slow_inputs_run_nothing_and_name_the_run_waited_on(
    tmp_path, home, call_b, monkeypatch
):
    case = make_case(tmp_path, "case-a")
    point(home, case)
    monkeypatch.setenv("VHIR_AUDIT_DIR", str(tmp_path / "audit"))
    server = create_server()
    holding = tool(tmp_path, "import time; time.sleep(1)\n")
    first = asyncio.ensure_future(run(server, holding))
    await asyncio.sleep(0.2)  # it holds the lock, past its inputs
    point(home, None)
    slow_inputs(monkeypatch, 1.4)  # the wait and these use up the call's time
    marker = tmp_path / "ran"
    said = (await run(server, marker_tool(tmp_path, marker))).get("_error", "")
    done = await first
    assert "did not start" in said and runs.LIMIT_USED in said
    assert "Nothing ran" in said and not marker.exists()
    [line] = [e for e in entries(tmp_path) if e["result_summary"].get("not_started")]
    assert line["result_summary"]["reason"] == runs.PREPARING
    assert line["result_summary"]["holder"] == done["audit_id"]  # never its own id


async def test_check_tools_that_cant_start_within_b_says_its_time_limit_was_used(
    tmp_path, home, short_b
):
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    first = await run(server, tool(tmp_path, "import time; time.sleep(3)\n"))
    assert first["state"] == "running"
    said = (await call(server, "check_tools", tool_names=["fls"])).get("_error", "")
    assert "did not start" in said and runs.LIMIT_USED in said
    assert first["run_id"] in said  # the run it waited for
    assert (await collect(server, first["run_id"]))["state"] == "finished"


async def test_a_short_caseless_run_answers_in_its_call_with_its_output(
    tmp_path, home, call_b
):
    point(home, None)
    t0 = time.monotonic()
    reply = await run(create_server(), tool(tmp_path, "print('anchor')\n"))
    assert time.monotonic() - t0 < CALL_B
    assert (reply["success"], exit_code(reply)) == (True, 0)
    assert "anchor" in reply["data"]["stdout"]


# --- the catalog's timeout ---


async def test_a_catalogued_tool_with_no_timeout_runs_under_the_limit_its_help_shows(
    tmp_path, home, monkeypatch
):
    from sift_mcp import tool_version
    from sift_mcp.config import get_config
    from sift_mcp.tools import generic

    case = make_case(tmp_path, "case-a")
    point(home, case)
    applied: list = []

    def execute(command, **kwargs):
        applied.append(kwargs["timeout"] or get_config().default_timeout)
        return {
            "exit_code": 0,
            "stdout": "",
            "stderr": "",
            "elapsed_seconds": 0,
            "command": command,
            "stdout_total_bytes": 0,
            "output_sha256": "",
            "output_sha256_scope": "full",
        }

    monkeypatch.setattr(generic, "find_binary", lambda name: f"/opt/stand-in/{name}")
    monkeypatch.setattr(generic, "execute", execute)
    monkeypatch.setattr(tool_version, "probe", lambda *a, **k: {})
    server = create_server()
    shown = (await call(server, "get_tool_help", tool_name="psort"))["timeout_seconds"]
    reply = await run(server, ["psort", "--help"])
    assert "_error" not in reply and reply.get("state") is None, reply
    assert shown == 3600
    assert applied == [shown]


# --- a run past its own timeout keeps what it produced ---


async def test_a_run_past_its_own_timeout_returns_its_partial_output_and_files(
    tmp_path, home
):
    case = make_case(tmp_path, "case-a")
    point(home, case)
    server = create_server()
    slow = tool(
        tmp_path,
        "import time\n"
        "print('early', flush=True)\n"
        "open('partial.raw', 'w').write('part')\n"
        "time.sleep(30)\n",
    )
    reply = await run(server, slow, timeout=1, save_output=True)
    assert "_error" not in reply and reply.get("state") is None, reply
    assert (reply["success"], reply["timed_out"], reply["stopped"]) == (
        False,
        True,
        "timeout",
    )
    assert "early" in reply["data"]["stdout"]
    assert "early" in Path(reply["full_output_path"]).read_text()
    written = {Path(o["path"]).name for o in reply["outputs"]}
    assert "partial.raw" in written
    [entry] = entries(case)
    assert entry["audit_id"] == reply["audit_id"]
    assert {Path(o["path"]).name for o in entry["outputs"]} == written
