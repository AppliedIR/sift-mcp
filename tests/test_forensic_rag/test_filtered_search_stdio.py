"""Filtered searches against the server as the gateway runs it: a separate
process over stdio, on a knowledge base built in scratch, with a refresh
written by yet another process while the server stays up."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from . import filtered_world as fw
from .test_filtered_search import BACKSTOP, EMPTY_MATCH, FALLBACK

SHIPPED, Q, KER = fw.SHIPPED, fw.Q, fw.KER
NO_SOURCES = (
    "No sources match filter 'nosuchsource'. "
    "Use list_knowledge_sources tool to see available sources."
)
GTFO_TITLE = "GTFOBins sudo shell escape binary amber"
SIGMA_TITLE = f"{fw.C3_QUERY} amber"


@pytest.fixture
def data(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    for var in ("VHIR_CASE_DIR", "VHIR_AUDIT_DIR", "VHIR_ACTIVE_CASE"):
        monkeypatch.delenv(var, raising=False)
    data = tmp_path / "kb"
    fw.build(data)
    return data


@asynccontextmanager
async def serving(data: Path):
    env = {**os.environ, "RAG_INDEX_DIR": str(data), "ANONYMIZED_TELEMETRY": "False"}
    params = StdioServerParameters(
        command=sys.executable, args=[fw.__file__, "serve"], env=env
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            async def search(**args) -> dict:
                reply = await session.call_tool("search_knowledge", args)
                return json.loads(reply.content[0].text)

            yield search


def run(scenario):
    """The scenario's own failure, not the task groups the client wraps it in."""
    try:
        asyncio.run(asyncio.wait_for(scenario(), timeout=300))
    except Exception as exc:
        while len(getattr(exc, "exceptions", ())) == 1:
            exc = exc.exceptions[0]
        raise exc from None


def titles(reply: dict) -> list[str]:
    return [r["title"] for r in reply.get("results", [])]


def sources(reply: dict) -> set[str]:
    return {r["source"] for r in reply.get("results", [])}


def add(data: Path, donor: str, new: str, **meta) -> None:
    fw.writer(data, [["add", SHIPPED, donor, new, meta, True]])


def touch(data: Path) -> None:
    fw.writer(data, [["touch", SHIPPED]])


# --- calls that match nothing ---------------------------------------------------


@pytest.mark.parametrize(
    "args, shown",
    [
        (
            {"source_ids": ["sigma", "elastic"], "platform": "windows"},
            "source_ids=['sigma', 'elastic'], platform='windows'",
        ),
        ({"source_ids": ["nosuchsource"]}, "source_ids=['nosuchsource']"),
        ({"source": "nosuchsource", "source_ids": ["nosuch"]}, "source_ids=['nosuch']"),
        (
            {"source": "sigma", "source_ids": ["nosuch"], "platform": "windows"},
            "source_ids=['nosuch'], platform='windows'",
        ),
    ],
    ids=[
        "sources-and-platform",
        "unknown-source_ids",
        "source_ids-win",
        "source-left-out",
    ],
)
def test_a_call_matching_nothing_names_the_filters_it_was_given(data, args, shown):
    async def scenario():
        async with serving(data) as search:
            reply = await search(query=Q, **args)
            assert reply["results"] == []
            assert reply["warning"] == EMPTY_MATCH.format(shown)

    run(scenario)


def test_an_unknown_source_keeps_the_servers_own_text_and_other_calls_are_as_before(
    data,
):
    async def scenario():
        async with serving(data) as search:
            reply = await search(query=Q, source="nosuchsource")
            assert reply["results"] == [] and reply["warning"] == NO_SOURCES
            assert titles(await search(query=Q)) == [
                "Sigma remote share shortcut s1",
                "Hayabusa remote share shortcut y1",
                "Sigma remote share shortcut s0",
                "Hayabusa remote share shortcut y0",
                "Shortcut filler 108",
            ]
            assert titles(await search(query=KER)) == [
                f"Ticket filler {i}" for i in (289, 190, 3, 49, 124)
            ]
            for args, source in (
                ({"query": fw.C3_QUERY, "source": "sigma"}, "sigma"),
                ({"query": "Hayabusa event detection lateral", "source": "hayabusa"}, "hayabusa"),
                ({"query": "Atomic scheduled task schtasks creation test", "source": "atomic"}, "atomic"),
            ):  # fmt: skip
                reply = await search(**args)
                assert len(reply["results"]) == 5 and sources(reply) == {source}, reply
                assert "warning" not in reply, reply["warning"]

    run(scenario)


# --- source_ids are exact; source resolves through the listed sources ----------------


def test_source_ids_match_a_source_exactly(data):
    async def scenario():
        async with serving(data) as search:
            control = await search(query=Q, source_ids=["sigma"])
            assert len(control["results"]) == 5 and sources(control) == {"sigma"}
            assert "warning" not in control, control["warning"]
            for wrong in ("SIGMA", "Sigma"):
                reply = await search(query=Q, source_ids=[wrong])
                assert reply["results"] == []
                assert reply["warning"] == EMPTY_MATCH.format(f"source_ids=[{wrong!r}]")

    run(scenario)


def test_a_record_whose_source_isnt_listed_is_reached_only_by_name(data):
    add(data, "sigma_0", "unlisted", source="sigma_extra", mitre_techniques="T9873")
    add(data, "sigma_0", "nameless", source="", mitre_techniques="T9873")
    touch(data)
    added = {"probe unlisted", "probe nameless"}

    async def scenario():
        async with serving(data) as search:
            for source in ("hayabusa", "sigma"):
                reply = await search(query=SIGMA_TITLE, source=source)
                assert len(reply["results"]) == 5 and sources(reply) == {source}, reply
                assert not added & set(titles(reply))
            reply = await search(query=SIGMA_TITLE, source_ids=["sigma_extra"])
            assert titles(reply) == ["probe unlisted"]
            reply = await search(query=SIGMA_TITLE, technique="T9873")
            assert set(titles(reply)) == added

    run(scenario)


# --- a refresh finished by another process ------------------------------------------


def test_a_record_a_refresh_adds_is_found_by_a_filter_already_used(data):
    async def scenario():
        async with serving(data) as search:
            assert (await search(query=Q, technique="T1003"))["results"]
            add(data, "gtfobins_0", "reloaded", mitre_techniques="T9875")
            touch(data)
            reply = await search(query=KER, technique="T9875")
            assert titles(reply) == ["probe reloaded"], reply

    run(scenario)


def test_a_value_whose_last_record_a_refresh_deletes_matches_nothing(data):
    add(data, "gtfobins_0", "gone", mitre_techniques="T9877")
    touch(data)

    async def scenario():
        async with serving(data) as search:
            near = {"query": GTFO_TITLE, "technique": "T9877"}
            assert titles(await search(**near)) == ["probe gone"]
            fw.writer(data, [["del", SHIPPED, "gone"], ["touch", SHIPPED]])
            for args in (near, {"query": KER, "technique": "T9877"}):
                reply = await search(**args)
                assert "error" not in reply, reply
                assert reply["results"] == []
                assert reply["warning"] == EMPTY_MATCH.format("technique='T9877'")

    run(scenario)


# --- a refresh still being written ---------------------------------------------------


@pytest.mark.parametrize("before", ["filtered", "unfiltered"])
def test_a_record_added_mid_update_is_never_reported_absent(data, before):
    async def scenario():
        async with serving(data) as search:
            warm = {"technique": "T1003"} if before == "filtered" else {}
            await search(query=Q, **warm)
            add(data, "gtfobins_0", "stale", mitre_techniques="T9875")
            near = {"query": GTFO_TITLE, "technique": "T9875"}
            far = {"query": KER, "technique": "T9875"}
            for args in (near, far, near):
                reply = await search(**args)
                assert "error" not in reply, reply
                found = titles(reply) == ["probe stale"]
                assert found or reply.get("warning") == FALLBACK, reply
                assert BACKSTOP not in reply.get("warning", ""), reply
            reply = await search(query=Q, technique="T9999")
            assert reply["warning"] == EMPTY_MATCH.format("technique='T9999'")
            touch(data)
            for args in (near, far):
                reply = await search(**args)
                assert titles(reply) == ["probe stale"] and "warning" not in reply, (
                    reply
                )

    run(scenario)
