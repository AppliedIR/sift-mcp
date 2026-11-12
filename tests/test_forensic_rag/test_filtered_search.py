"""A filtered search ranks inside the records the filter matches, and its
warning says so when it can't: no record matches, the filter couldn't be
applied, or fewer records came back than match.

Each test runs the real index and server on a small knowledge base built in
scratch (filtered_world.py), with a spy on chromadb's collection calls that
can fail them or shorten their replies the way a concurrent update does."""

from __future__ import annotations

import asyncio
import json
import shutil
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pytest
from chromadb.api.models.Collection import Collection
from chromadb.errors import InternalError, NotFoundError
from mcp import types
from rag_mcp import index as index_mod
from rag_mcp.index import RAGIndex
from rag_mcp.server import RAGServer
from sift_common import audit as audit_mod
from sift_common.audit import AuditWriter

from . import filtered_world as fw

SHIPPED, USER, Q, KER = fw.SHIPPED, fw.USER, fw.Q, fw.KER

EMPTY_MATCH = (
    "No record in the knowledge base matches all of these filters together: {}. "
    "Remove a filter or change its value to widen the search; "
    "list_knowledge_sources lists the sources to filter on."
)
FALLBACK = (
    "These filtered results may be incomplete: the knowledge base could not apply the"
    " filters, which happens while an update is being written to it. Use what is "
    "returned and search again once the update finishes; get_knowledge_stats shows "
    "whether its record count is still changing. If this warning stays after that, "
    "the update did not complete: tell the examiner once that filtered knowledge "
    'search may be incomplete. The "Knowledge index" section of the Valhuntir '
    "updating guide (docs/updating.md) gives the examiner the steps."
)
BACKSTOP = (
    "Fewer records came back than match these filters, so these results are "
    "incomplete: some matching records could not be read or returned. Use what is "
    "returned and search again; get_knowledge_stats shows how many records it holds. "
    "If the shortfall repeats, tell the examiner once that filtered knowledge search "
    'is incomplete. The "Knowledge index" section of the Valhuntir updating guide '
    "(docs/updating.md) gives the examiner the steps."
)
USER_MISSING = (
    "The examiner's knowledge-folder documents could not be searched ({}), so their "
    "matching records are missing from these results. Use what is returned and search "
    "again. If this warning repeats, their store in {} may be damaged: tell the "
    'examiner once that their documents are missing from search. The "Knowledge '
    'index" section of the Valhuntir updating guide (docs/updating.md) gives the '
    "examiner the steps."
)
SHIPPED_MISSING = (
    "The shipped forensic sources could not be searched ({}), so their matching "
    "records are missing from these results. Use what is returned and search again. "
    "If this warning repeats, the index in {} may be damaged: tell the examiner once "
    'that knowledge search lacks its forensic sources. The "Knowledge index" section '
    "of the Valhuntir updating guide (docs/updating.md) gives the examiner the steps."
)
STORE_TEXT = (
    "The examiner's knowledge-folder documents are missing from knowledge search: "
    "their store was embedded with a different model or distance setting than the "
    "shipped sources. Use the results it returns, and tell the examiner once that "
    'their documents are missing from search. The "Knowledge index" section of the '
    "Valhuntir updating guide (docs/updating.md) gives the examiner the steps."
)
GARBAGED = (
    "Database error: error returned from database: (code: 26) file is not a database"
)

C3 = {"query": fw.C3_QUERY, "source": "sigma"}
F1 = {"query": Q, "source": "sigma"}
F4 = {"query": Q, "source": "hayabusa"}
F6 = {"query": Q, "source_ids": ["sigma", "elastic"], "platform": "windows"}
F6_TEXT = EMPTY_MATCH.format("the sources sigma, elastic; the platform windows")

# What the search before this change returns for these calls in this knowledge base
# (measured).
BASE = {
    "C3": [
        f"{fw.C3_QUERY} {w}" for w in ("ember", "basalt", "amber", "delta", "cobalt")
    ],
    "F1": ["Sigma remote share shortcut s1", "Sigma remote share shortcut s0"],
    "F4": ["Hayabusa remote share shortcut y1", "Hayabusa remote share shortcut y0"],
    "added": [
        f"Hayabusa event detection lateral {w}"
        for w in ("cobalt", "indigo", "delta", "jasper", "amber")
    ],
    "added_examiner": [
        "Hayabusa event detection lateral harbor",
        "probe note",
        "Hayabusa event detection lateral amber",
        "Hayabusa event detection lateral cobalt",
        "Hayabusa event detection lateral delta",
    ],
}
# The fallback ranks an unrestricted pool of top_k * 50 nearest records, and
# chromadb's nearest are approximate: a record near the pool's edge is missed
# in some builds. This query puts the ten lateral records at exact ranks 1-11
# of the shipped store, far inside the pool of 250.
ADDED_NOTE_Q = "probe user_note_1 courier van dock Hayabusa harbor"
# A note that newly matches technique T1003.
CRED = {"mitre_techniques": "T1003.001, T1059.001"}

QUERIES = [
    Q, KER, fw.C3_QUERY, fw.ON_P, fw.ON_T, fw.NOTE,
    "Hayabusa event detection lateral", "Atomic scheduled task schtasks creation test",
    "Elastic endpoint rule process injection", "GTFOBins sudo shell escape binary",
    "remote share", "shortcut target", "golden ticket", "scheduled task",
    "process injection", "sudo shell", "lateral movement wmiexec", "krbtgt",
    "admin share redirection", "LNK file", "event detection", "credential test",
    fw.RANK_Q,
]  # fmt: skip
MATRIX = [
    {"source": "sigma"},
    {"source": "hayabusa"},
    {"source": "atomic"},
    {"source_ids": ["elastic", "gtfobins"]},
    {"technique": "T1003"},
    {"technique": "T1021"},
    {"platform": "linux"},
    {"technique": "T1053", "platform": "windows"},
]
BROAD = [
    {"source": "a"},
    {"source": "e"},
    {"source": "s"},
    {"source": "sans"},
    {"platform": "win"},
    {"technique": "T1"},
    {"technique": "T1", "platform": "win"},
]
SMALL = [
    {"source": "hayabusa"},
    {"technique": "T1047"},
    {"technique": "T1003"},
    {"technique": "T1053"},
    {"technique": "T1547"},
    {"source": "sigma", "platform": "linux"},
    {"technique": "T1021", "platform": "linux"},
    {"source_ids": ["elastic", "gtfobins"]},
    {"source": "atomic", "technique": "T1003"},
]


# --- the rig -----------------------------------------------------------------


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    for var in ("VHIR_CASE_DIR", "VHIR_AUDIT_DIR", "VHIR_ACTIVE_CASE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(
        AuditWriter,
        "record",
        lambda self, tool, *a, **k: audit_mod.AuditOutcome(audit_id=f"{tool}-stub-001"),
    )
    monkeypatch.setattr(index_mod, "SentenceTransformer", fw.FakeModel)
    return home


@pytest.fixture(scope="session")
def templates(tmp_path_factory):
    built = {}

    def get(variant, model):
        if (variant, model) not in built:
            data = tmp_path_factory.mktemp("kb")
            built[variant, model] = (data, fw.build(data, variant, model))
        return built[variant, model]

    return get


class Spy:
    """Every collection query, get and count; can fail one or shorten its reply."""

    def __init__(self, monkeypatch):
        self.calls: list[dict] = []
        self._fail: list[list] = []
        self._trim: list[tuple] = []
        self.real = {m: getattr(Collection, m) for m in ("query", "get", "count")}
        for method in self.real:
            monkeypatch.setattr(Collection, method, self._wrap(method))

    def _wrap(self, method):
        real = self.real[method]

        def wrapped(col, *args, **kwargs):
            call = {"store": col.name, "method": method, "col": col, **kwargs}
            self.calls.append(call)
            for rule in self._fail:
                when, exc, left = rule
                if left != 0 and when(call):
                    rule[2] = left - 1 if left else left
                    raise exc
            reply = real(col, *args, **kwargs)
            for when, keep in self._trim:
                if when(call):
                    for key in ("ids", "documents", "metadatas", "distances"):
                        if reply.get(key) is not None:
                            reply[key] = [keep(reply[key][0])]
            return reply

        return wrapped

    def fail(self, when, exc, times=None):
        self._fail.append([when, exc, times])

    def trim(self, when, keep):
        self._trim.append((when, keep))

    def reset(self):
        self.calls.clear()

    def of(self, store=None, method=None):
        return [
            c
            for c in self.calls
            if (store is None or c["store"] == store)
            and (method is None or c["method"] == method)
        ]


def restricted(store=None):
    """A store query limited by the filter (where= or ids=)."""

    def when(call):
        limited = call.get("where") is not None or call.get("ids") is not None
        return call["method"] == "query" and limited and store in (None, call["store"])

    return when


def snapshot(store=None):
    """A whole-store read: get with no ids and no where."""

    def when(call):
        whole = call.get("where") is None and call.get("ids") is None
        return call["method"] == "get" and whole and store in (None, call["store"])

    return when


@dataclass
class World:
    data: Path
    stores: dict
    index: RAGIndex
    server: RAGServer

    @property
    def records(self) -> list[dict]:
        return self.stores[SHIPPED] + self.stores[USER]

    def available(self) -> set[str]:
        found = set(json.loads((self.data / "metadata.json").read_text())["sources"])
        user = self.data / "user" / "metadata.json"
        if user.exists():
            found |= set(json.loads(user.read_text())["sources"])
        return found

    def write(self, ops: list) -> None:
        """Another process writes; the records as stored after it replace ours."""
        names = [SHIPPED] + ([USER] if self.stores[USER] else [])
        now = fw.writer(self.data, ops + [["dump", n] for n in names])
        self.stores = {SHIPPED: now[SHIPPED], USER: now.get(USER, [])}


@pytest.fixture
def spy(monkeypatch):
    return Spy(monkeypatch)


@pytest.fixture
def kb(templates, tmp_path, spy):
    opened = []

    def make(variant=None, model=fw.MODEL) -> World:
        src, stores = templates(variant, model)
        data = tmp_path / f"kb{len(opened)}"
        shutil.copytree(src, data)
        index = RAGIndex(index_dir=data)
        index.load()
        server = RAGServer()
        server.index = index
        opened.append(index)
        spy.reset()
        return World(data, dict(stores), index, server)

    yield make
    for index in opened:
        index._close_stores()


def call(world: World, **args) -> dict:
    handler = world.server.server.request_handlers[types.CallToolRequest]
    request = types.CallToolRequest(
        method="tools/call",
        params=types.CallToolRequestParams(name="search_knowledge", arguments=args),
    )
    return json.loads(asyncio.run(handler(request)).root.content[0].text)


def filters_of(args: dict) -> dict:
    return {k: v for k, v in args.items() if k not in ("query", "top_k")}


def matcher(f: dict, available: set[str]):
    """Whether a record's metadata matches the filter, as the tool documents it."""
    if f.get("source_ids"):
        sources = set(f["source_ids"])
    elif f.get("source"):
        s = f["source"].lower()
        sources = {a for a in available if s in a.lower() or a.lower() in s}
    else:
        sources = None
    tech, plat = f.get("technique"), f.get("platform")

    def ok(meta) -> bool:
        if not meta:
            return False

        def text(key):
            value = meta.get(key)
            return value if isinstance(value, str) else None

        if sources is not None and text("source") not in sources:
            return False
        if tech and tech.upper() not in (text("mitre_techniques") or "\0").upper():
            return False
        if plat and plat.lower() not in (text("platform") or "\0").lower():
            return False
        return True

    return ok


def matching(world: World, f: dict, store: str | None = None) -> list[dict]:
    ok = matcher(f, world.available())
    recs = world.stores[store] if store else world.records
    return [r for r in recs if ok(r["meta"])]


def titles(reply: dict) -> list[str]:
    return [r["title"] for r in reply.get("results", [])]


def assert_real(world: World, reply: dict, f: dict) -> None:
    """Each result is a stored record the filter matches, shown as stored."""
    ok = matcher(f, world.available())
    stored = {r["meta"]["title"]: r for r in world.records}
    for item in reply["results"]:
        rec = stored[item["title"]]
        meta = rec["meta"]
        assert ok(meta), (item["title"], meta, f)
        assert item["source"] == meta["source"]
        assert item["mitre_techniques"] == meta.get("mitre_techniques", "")
        assert item["platform"] == meta.get("platform", "")
        assert item["text"] == rec["doc"][:1500]


def assert_full(world: World, reply: dict, args: dict) -> None:
    """min(top_k, matching) real matching records, and no warning."""
    f = filters_of(args)
    assert "error" not in reply, reply
    assert "warning" not in reply, reply["warning"]
    want = min(args.get("top_k", 5), len(matching(world, f)))
    assert len(reply["results"]) == want, (titles(reply), want)
    assert_real(world, reply, f)


def assert_fallback_full(world: World, reply: dict, args: dict) -> None:
    """The unrestricted fallback: min(top_k, matching) real matching records."""
    f = filters_of(args)
    assert "error" not in reply, reply
    assert reply.get("warning") == FALLBACK, reply
    want = min(args.get("top_k", 5), len(matching(world, f)))
    assert len(reply["results"]) == want, (titles(reply), want)
    assert_real(world, reply, f)


# --- filtered results fill top_k from the matching records ---------------------


@pytest.mark.parametrize(
    "args, want",
    [
        ({"query": Q, "source": "sigma"}, 5),
        ({"query": Q, "source_ids": ["sigma"]}, 5),
        ({"query": Q, "technique": "T1053"}, 5),
        ({"query": Q, "source": "hayabusa"}, 5),
        ({"query": Q, "source": "sigma", "top_k": 10}, 10),
    ],
    ids=["source", "source_ids", "technique", "source-hayabusa", "top_k-10"],
)
def test_a_filter_whose_records_rank_outside_the_unfiltered_pool_still_fills_top_k(
    kb, args, want
):
    world = kb()
    reply = call(world, **args)
    assert len(reply["results"]) == want, titles(reply)
    assert_full(world, reply, args)
    if "technique" in args:
        assert all("T1053" in r["mitre_techniques"] for r in reply["results"])


@pytest.mark.parametrize("f", MATRIX, ids=[json.dumps(f) for f in MATRIX])
def test_every_query_gets_min_top_k_matching_records(kb, f):
    world = kb()
    for query in QUERIES:
        args = {"query": query, **f}
        assert_full(world, call(world, **args), args)


@pytest.mark.parametrize("top_k", [5, 10])
@pytest.mark.parametrize("f", BROAD, ids=[json.dumps(f) for f in BROAD])
def test_broad_filters_fill_top_k(kb, f, top_k):
    world = kb()
    for query in QUERIES:
        reply = world.index.search(query, top_k=top_k, **f)
        assert "warning" not in reply, (query, reply["warning"])
        assert len(reply["results"]) == min(top_k, len(matching(world, f)))
        assert_real(world, reply, f)


@pytest.mark.parametrize(
    "f",
    [
        {"technique": "t1003"},
        {"platform": "windows"},
        {"technique": "t1003", "platform": "windows"},
    ],
    ids=["technique", "platform", "both"],
)
def test_a_filter_matches_a_stored_value_in_another_case(kb, f):
    world = kb("mixedcase")
    args = {"query": fw.NOTE, **f}
    reply = call(world, **args)
    assert "probe mixed case" in titles(reply)
    assert_full(world, reply, args)


def _oracle(world: World, f: dict):
    """An exact nearest pool over the matching records, for the product's own scoring."""
    recs = matching(world, f)
    vecs = np.array(
        [fw.vector(r.get("embed") or r["doc"]) for r in recs], dtype=np.float32
    )

    def nearest(embedding, k, rules=None):
        q = np.asarray(embedding, dtype=np.float32)
        dist = 1 - (vecs @ q) / (np.linalg.norm(vecs, axis=1) * np.linalg.norm(q))
        order = np.argsort(dist, kind="stable")[:k]
        return [
            (recs[i]["doc"], dict(recs[i]["meta"]), float(dist[i]), "shipped")
            for i in order
        ]

    return nearest


def _same_ranking(got: list[dict], want: list[dict], full: list[dict]) -> None:
    """Titles, order and scores, allowing for equal scores and float rounding."""
    tol = 0.0011
    assert [round(r["score"], 3) for r in got] == pytest.approx(
        [round(r["score"], 3) for r in want], abs=tol
    )
    assert len({r["title"] for r in got}) == len(got)
    for item in got:
        near = {r["title"] for r in full if abs(r["score"] - item["score"]) <= tol}
        assert item["title"] in near, (item, near)


@pytest.mark.parametrize("top_k", [5, 50])
@pytest.mark.parametrize("f", SMALL, ids=[json.dumps(f) for f in SMALL])
def test_results_equal_an_exact_search_over_the_matching_records(
    kb, f, top_k, monkeypatch
):
    world = kb()
    every = len(matching(world, f))
    assert every <= 50
    for query in QUERIES:
        got = call(world, query=query, top_k=top_k, **f)
        assert "warning" not in got, (query, got["warning"])
        # every matching record scored and ranked: nothing left to cut
        with monkeypatch.context() as m:
            m.setattr(world.index, "_nearest", _oracle(world, f))
            full = call(world, query=query, top_k=every, **f)["results"]
        assert len(full) == every
        _same_ranking(got["results"], full[:top_k], full)


# --- no record matches ------------------------------------------------------------


@pytest.mark.parametrize(
    "args, shown",
    [
        (
            {"source": "Sigma", "technique": "t9999", "platform": "windows"},
            "a source whose name contains Sigma or is part of it, ignoring case; the technique t9999; "
            "the platform windows",
        ),
        ({"source": "", "technique": "T9999"}, "the technique T9999"),
        (
            {"source_ids": [], "source": "sigma", "technique": "T9999"},
            "a source whose name contains sigma or is part of it, ignoring case; the technique T9999",
        ),
    ],
    ids=["values-as-passed", "empty-source-left-out", "empty-source_ids-left-out"],
)
def test_no_matching_record_says_which_filters_together_matched_nothing(
    kb, args, shown
):
    reply = call(kb(), query=Q, **args)
    assert reply["results"] == []
    assert reply["warning"] == EMPTY_MATCH.format(shown)


# --- the examiner store ---------------------------------------------------------


@pytest.mark.parametrize(
    "f",
    [{"source": "note"}, {"source_ids": ["user_note"]}],
    ids=["source", "source_ids"],
)
def test_an_examiner_note_far_from_the_query_is_found_by_its_source(kb, f):
    world = kb("seed1")
    reply = call(world, query=Q, **f)
    assert titles(reply) == ["probe note"] and "warning" not in reply, reply
    assert_real(world, reply, f)


def test_a_note_refreshed_in_after_the_first_is_removed_is_found(kb):
    world = kb("seed1")
    assert titles(call(world, query=Q, source="note")) == ["probe note"]
    world.write(
        [
            [
                "add",
                USER,
                "user_note_0",
                "user_notelate",
                {"source": "user_notelate"},
                True,
            ],
            ["del", USER, "user_note_0"],
            ["touch", USER, "user_notelate"],
        ]
    )
    reply = call(world, query=Q, source="user_note")
    assert titles(reply) == ["probe user_notelate"] and "warning" not in reply, reply
    assert_real(world, reply, {"source": "user_note"})


@pytest.mark.parametrize(
    "f",
    [{"source": "user_note"}, {"source_ids": ["user_note"]}, {"source": "note"}],
    ids=["source", "source_ids", "part-of-source"],
)
def test_a_note_is_found_when_the_examiner_store_outnumbers_the_pool(kb, f):
    world = kb("bulk")
    assert len(world.stores[USER]) > 50  # top_k 1 pools 50 records
    reply = call(world, query=Q, top_k=1, **f)
    assert titles(reply) == ["probe note"] and "warning" not in reply, reply


# --- another process changes a store ------------------------------------------------


def test_a_note_added_by_a_refresh_in_another_process_is_found(kb):
    world = kb("seed1")
    call(world, query=fw.NOTE, source="note")
    world.write(
        [
            ["add", USER, "user_note_0", "user_late_0", {"source": "user_late"}, True],
            ["touch", USER, "user_late"],
        ]
    )
    reply = call(world, query=Q, source="user_late")
    assert titles(reply) == ["probe user_late_0"] and "warning" not in reply, reply
    assert_real(world, reply, {"source": "user_late"})


def test_a_record_deleted_by_a_refresh_is_gone_and_the_rest_fill_top_k(kb):
    world = kb()
    call(world, **F4)
    world.write([["del", SHIPPED, "hayabusa_0"], ["touch", SHIPPED]])
    args = {"query": Q, "source": "hayabusa"}
    reply = call(world, **args)
    assert "Hayabusa event detection lateral amber" not in titles(reply)
    assert_full(world, reply, args)


def test_a_record_added_mid_update_gives_the_unrestricted_results_and_says_so(kb):
    world = kb()
    world.write([["add", SHIPPED, "hayabusa_0", "hayabusa_new", {}, True]])
    reply = call(world, query="probe hayabusa_new", source="hayabusa")
    assert reply["warning"] == FALLBACK
    assert titles(reply) == BASE["added"]
    untouched = call(world, **C3)
    assert titles(untouched) == BASE["C3"] and "warning" not in untouched, untouched


@pytest.mark.parametrize("warm", [False, True], ids=["cold", "warm"])
def test_a_record_deleted_and_another_added_mid_update_says_so(kb, warm):
    world = kb()
    if warm:
        call(world, **F4)
    gone = "Hayabusa event detection lateral amber"
    world.write(
        [
            ["del", SHIPPED, "hayabusa_0"],
            ["add", SHIPPED, "hayabusa_1", "hayabusa_x", {}, True],
        ]
    )
    reply = call(world, query=gone, source="hayabusa")
    assert "error" not in reply, reply
    assert reply["warning"] == FALLBACK
    assert gone not in titles(reply)
    assert_real(world, reply, {"source": "hayabusa"})


@pytest.mark.parametrize("warm", [False, True], ids=["cold", "warm"])
def test_a_deleted_record_and_an_added_record_of_another_source_stay_out(kb, warm):
    world = kb()
    if warm:
        call(world, **F4)
    gone = "Hayabusa event detection lateral amber"
    world.write(
        [
            ["add", SHIPPED, "hayabusa_1", "hayabusa_sigma", {"source": "sigma"}, True],
            ["del", SHIPPED, "hayabusa_0"],
        ]
    )
    reply = call(world, query=gone, source="hayabusa")
    assert "error" not in reply, reply
    got = titles(reply)
    assert len(got) == 5 and gone not in got and "probe hayabusa_sigma" not in got
    assert_real(world, reply, {"source": "hayabusa"})


def test_a_note_added_mid_update_warns_once_across_both_stores(kb):
    world = kb("seed1")
    call(world, query=Q)
    world.write([["add", USER, "user_note_0", "user_note_1", {}, True]])
    reply = call(world, query=ADDED_NOTE_Q, source_ids=["hayabusa", "user_note"])
    assert reply["warning"] == FALLBACK
    assert titles(reply) == BASE["added_examiner"]


@pytest.mark.parametrize("query", ["Hayabusa event detection lateral amber", Q])
def test_a_record_deleted_mid_update_is_left_out_without_a_warning(kb, query):
    world = kb()
    call(world, **F4)
    world.write([["del", SHIPPED, "hayabusa_0"]])
    args = {"query": query, "source": "hayabusa"}
    reply = call(world, **args)
    assert "Hayabusa event detection lateral amber" not in titles(reply)
    assert_full(world, reply, args)


def test_a_record_moved_to_another_source_mid_update_is_left_out_and_the_rest_come_back(
    kb,
):
    world = kb()
    call(world, **F4)
    world.write([["readd", SHIPPED, "hayabusa_0", {"source": "hayabusa_moved"}]])
    args = {"query": Q, "source": "hayabusa", "top_k": 12}
    reply = call(world, **args)
    assert "Hayabusa event detection lateral amber" not in titles(reply)
    assert len(matching(world, filters_of(args))) == 11
    assert_full(world, reply, args)


def test_a_new_match_written_by_an_unfinished_refresh_is_never_left_out_silently(kb):
    world = kb("seed1")
    args = {"query": fw.NOTE, "technique": "T1003"}
    call(world, **args)
    world.write([["add", USER, "user_note_0", "user_cred", CRED, True]])
    assert_fallback_full(world, call(world, **args), args)
    world.write([["touch", USER]])
    reply = call(world, **args)
    assert "probe user_cred" in titles(reply), reply
    assert_full(world, reply, args)


def test_a_new_match_written_to_the_examiner_store_alone_is_never_left_out_silently(
    kb,
):
    world = kb("seed1")
    args = {"query": fw.NOTE, "technique": "T1003"}
    call(world, **args)
    add = ["add", USER, "user_note_0", "user_cred", CRED, True]
    world.stores[USER] = fw.writer(world.data, [add, ["dump", USER]])[USER]
    assert_fallback_full(world, call(world, **args), args)
    fw.writer(world.data, [["touch", USER]])
    reply = call(world, **args)
    assert "probe user_cred" in titles(reply), reply
    assert_full(world, reply, args)


def test_only_the_store_whose_filtered_query_fails_falls_back_to_its_matches(kb, spy):
    world = kb("seed1")
    args = {"query": fw.NOTE, "technique": "T1003"}
    world.write(
        [["add", USER, "user_note_0", "user_cred", CRED, True], ["touch", USER]]
    )
    spy.fail(restricted(USER), InternalError("injected"))
    reply = call(world, **args)
    assert_fallback_full(world, reply, args)
    assert "probe user_cred" in titles(reply), reply
    shipped = spy.of(SHIPPED, "query")
    assert shipped and all(c.get("where") is not None for c in shipped), shipped


def test_a_failed_shipped_query_falls_back_and_the_examiner_store_keeps_its_matches(
    kb, spy
):
    world = kb("seed1")
    args = {"query": fw.NOTE, "technique": "T1003"}
    world.write([["add", USER, "user_note_0", "user_cred", CRED, True]])
    spy.fail(restricted(SHIPPED), InternalError("injected"))
    reply = call(world, **args)
    assert "error" not in reply and reply.get("warning") == FALLBACK, reply
    assert_real(world, reply, filters_of(args))
    assert "probe user_cred" in titles(reply), reply
    user = spy.of(USER, "query")
    assert user and all(c.get("where") is not None for c in user), user


def test_a_store_whose_fallback_fails_too_is_named_and_the_other_store_answers(kb, spy):
    world = kb("seed1")
    args = {"query": KER, "technique": "T1003", "top_k": 8}
    spy.fail(
        lambda c: c["store"] == USER and c["method"] == "count", InternalError("x")
    )
    reply = call(world, **args)
    assert "error" not in reply, reply
    assert (
        reply.get("warning")
        == f"{FALLBACK} | {USER_MISSING.format('x', world.data / 'user')}"
    ), reply
    f = filters_of(args)
    want = min(args["top_k"], len(matching(world, f, SHIPPED)))
    assert want and len(reply["results"]) == want, (titles(reply), want)
    assert_real(world, reply, f)
    assert {r["origin"] for r in reply["results"]} == {"shipped"}, reply
    shipped = spy.of(SHIPPED, "query")
    assert shipped and all(c.get("where") is not None for c in shipped), shipped


def test_a_shipped_index_whose_fallback_fails_too_is_named_and_yours_answers(kb, spy):
    world = kb("seed1")
    args = {"query": fw.NOTE, "source_ids": ["user_note", "sigma"], "top_k": 8}
    spy.fail(
        lambda c: c["store"] == SHIPPED and c["method"] == "query", InternalError("x")
    )
    reply = call(world, **args)
    assert "error" not in reply, reply
    assert (
        reply.get("warning")
        == f"{FALLBACK} | {SHIPPED_MISSING.format('x', world.data / 'chroma')}"
    ), reply
    f = filters_of(args)
    want = min(args["top_k"], len(matching(world, f, USER)))
    assert want and len(reply["results"]) == want, (titles(reply), want)
    assert_real(world, reply, f)
    assert {r["origin"] for r in reply["results"]} == {"user"}, reply


def test_both_stores_whose_fallbacks_fail_are_each_named(kb, spy):
    world = kb("seed1")
    spy.fail(lambda c: c["method"] == "query", InternalError("x"))
    reply = call(world, query=fw.NOTE, source_ids=["user_note", "sigma"], top_k=8)
    assert "error" not in reply and reply["results"] == [], reply
    assert reply.get("warning") == " | ".join(
        [
            FALLBACK,
            SHIPPED_MISSING.format("x", world.data / "chroma"),
            USER_MISSING.format("x", world.data / "user"),
        ]
    ), reply


def test_a_store_named_as_failed_is_not_named_again_when_its_fallback_answers(kb, spy):
    world = kb("seed1")
    args = {"query": fw.NOTE, "source_ids": ["user_note", "sigma"], "top_k": 8}
    broken = [True]
    spy.fail(
        lambda c: broken[0] and c["store"] == USER and c["method"] == "count",
        InternalError("x"),
    )
    assert USER_MISSING.format("x", world.data / "user") in call(world, **args).get(
        "warning", ""
    )
    broken[0] = False
    spy.fail(restricted(USER), InternalError("y"))
    reply = call(world, **args)
    assert reply.get("warning") == FALLBACK, reply
    assert "probe note" in titles(reply), reply


def test_a_record_rewritten_with_a_new_match_at_the_same_count_is_found(kb):
    world = kb()
    args = {"query": KER, "technique": "T1003", "top_k": 8}
    call(world, **args)
    world.write(
        [["readd", SHIPPED, "atomic_c0", {"mitre_techniques": "T1003.001, T1558.001"}]]
    )
    reply = call(world, **args)
    assert "Atomic ticket test a0" in titles(reply), reply
    assert_full(world, reply, args)


# --- the filter can't be applied --------------------------------------------------


@pytest.mark.parametrize(
    "exc",
    [InternalError("injected"), NotFoundError("injected")],
    ids=["internal", "not-found"],
)
@pytest.mark.parametrize("name, args", [("C3", C3), ("F4", F4), ("F1", F1)])
def test_a_failed_filtered_query_gives_the_unrestricted_results_and_says_so(
    kb, spy, exc, name, args
):
    world = kb()
    spy.fail(restricted(), exc)
    reply = call(world, **args)
    assert reply["warning"] == FALLBACK
    assert titles(reply) == BASE[name]


@pytest.mark.parametrize("name, args", [("C3", C3), ("F4", F4)])
def test_a_failed_store_read_gives_the_unrestricted_results_and_says_so(
    kb, spy, name, args
):
    world = kb()
    spy.fail(snapshot(), InternalError("injected"))
    reply = call(world, **args)
    assert reply["warning"] == FALLBACK
    assert titles(reply) == BASE[name]


@pytest.mark.parametrize(
    "at", [snapshot(), restricted()], ids=["store-read", "filtered-query"]
)
def test_an_error_that_is_not_the_stores_is_reported_as_an_error(kb, spy, at):
    world = kb()
    spy.fail(at, RuntimeError("not a store error"))
    reply = call(world, **C3)
    assert reply["error"] == "internal_error"
    assert reply["message"] == "not a store error"
    assert "warning" not in reply and "results" not in reply


@pytest.mark.parametrize("warm", [False, True], ids=["cold", "warm"])
def test_a_failed_examiner_count_gives_the_unrestricted_results_and_says_so(
    kb, spy, warm
):
    world = kb("seed1")
    if warm:
        call(world, **C3)
    spy.fail(
        lambda c: c["store"] == USER and c["method"] == "count", InternalError("x"), 1
    )
    reply = call(world, **C3)
    assert reply["warning"] == FALLBACK
    assert titles(reply) == BASE["C3"]


def test_a_failed_examiner_count_with_nothing_matching_says_only_that_it_failed(
    kb, spy
):
    world = kb("seed1")
    call(world, **C3)
    spy.fail(
        lambda c: c["store"] == USER and c["method"] == "count", InternalError("x"), 1
    )
    reply = call(world, query=Q, technique="T9999")
    assert reply["warning"] == FALLBACK
    assert reply["results"] == []


def test_the_unrestricted_results_leave_out_a_record_with_no_document(kb, spy):
    world = kb()
    world.write(
        [
            [
                "add",
                SHIPPED,
                "sigma_0",
                "fb_nodoc",
                {"mitre_techniques": "T9873"},
                False,
            ],
            ["add", SHIPPED, "sigma_0", "fb_doc", {"mitre_techniques": "T9873"}, True],
            ["touch", SHIPPED],
        ]
    )
    spy.fail(restricted(), InternalError("injected"))
    reply = call(world, query=f"{fw.C3_QUERY} amber", technique="T9873")
    assert reply["warning"] == FALLBACK
    assert titles(reply) == ["probe fb_doc"]


# --- fewer records came back than match ----------------------------------------------


def test_a_short_filtered_reply_says_the_results_are_incomplete(kb, spy):
    world = kb()
    spy.trim(restricted(SHIPPED), lambda got: got[:3])
    reply = call(world, **F4)
    assert reply["warning"] == BACKSTOP
    assert len(reply["results"]) == 3


def test_short_replies_from_both_stores_warn_once(kb, spy):
    world = kb("seed1")
    spy.trim(restricted(), lambda got: got[:1])
    reply = call(world, query=KER, source_ids=["hayabusa", "user_note"])
    assert reply["warning"] == BACKSTOP
    assert len(reply["results"]) == 2


def test_a_reply_one_short_that_still_fills_top_k_says_nothing(kb, spy):
    world = kb()
    spy.trim(restricted(SHIPPED), lambda got: got[:-1])
    reply = call(world, **F4)
    assert len(reply["results"]) == 5 and "warning" not in reply, reply


COPIED = {
    "query": f"{KER} atomic credential test a0",
    "technique": "T1003",
    "top_k": 10,
}


def test_a_record_in_both_stores_is_one_match(kb):
    world = kb("copied")
    reply = call(world, **COPIED)
    assert titles(reply)[0] == "Atomic ticket test a0"
    assert len(reply["results"]) == 8 and "warning" not in reply, reply


def test_a_record_missing_beside_one_in_both_stores_still_says_so(kb, spy):
    world = kb("copied")
    spy.trim(restricted(SHIPPED), lambda got: got[:-1])
    reply = call(world, **COPIED)
    assert reply["warning"] == BACKSTOP
    assert len(reply["results"]) == 7


# --- how the stores are read -------------------------------------------------------


@pytest.mark.parametrize(
    "variant, stores",
    [(None, [SHIPPED]), ("seed1", [SHIPPED, USER])],
    ids=["shipped", "two-stores"],
)
def test_each_store_is_read_whole_once_and_only_for_filtered_searches(
    kb, spy, variant, stores, monkeypatch
):
    with monkeypatch.context() as held:
        held.setattr(spy, "reset", lambda: None)
        world = kb(variant)
        call(world, query=Q)
    assert [c["store"] for c in spy.calls if snapshot()(c)] == []
    spy.reset()
    call(world, **C3)
    call(world, **F4)
    assert sorted(c["store"] for c in spy.calls if snapshot()(c)) == stores
    spy.reset()
    for query in (Q, KER, fw.NOTE):
        call(world, query=query)
    assert spy.of(method="get") == []


@pytest.mark.parametrize("warm", [False, True], ids=["cold", "warm"])
def test_a_garbaged_examiner_store_is_named_and_the_shipped_matches_return(kb, warm):
    world = kb("seed1")
    call(world, query=Q)
    if warm:
        call(world, **F1)
    (world.data / "user" / "chroma" / "chroma.sqlite3").write_bytes(
        b"not a database" * 100
    )
    reply = call(world, **F1)
    assert "error" not in reply, reply
    assert (
        reply.get("warning")
        == f"{FALLBACK} | {USER_MISSING.format(GARBAGED, world.data / 'user')}"
    )
    f = filters_of(F1)
    want = min(5, len(matching(world, f, SHIPPED)))
    assert want and len(reply["results"]) == want, (titles(reply), want)
    assert_real(world, reply, f)


def test_a_store_with_no_matching_record_is_not_queried_but_still_counted(kb, spy):
    world = kb("seed1")
    reply = call(world, query=KER, source="note")
    assert titles(reply) == ["probe note"]
    assert spy.of(SHIPPED, "query") == []
    assert spy.of(USER, "count")
    queries = spy.of(USER, "query")
    assert [(c["n_results"], c.get("where") is not None) for c in queries] == [
        (1, True)
    ]


@pytest.mark.parametrize("warm", [False, True], ids=["cold", "warm"])
def test_the_examiner_store_is_counted_then_read_then_queried(kb, spy, warm):
    world = kb("seed1")
    call(world, query=Q)
    if warm:
        call(world, **C3)
    spy.reset()
    call(world, query=KER, source_ids=["hayabusa", "user_note"])
    seen = [
        c["method"] + ("-where" if c.get("where") is not None else "")
        for c in spy.of(USER)
    ]
    assert seen == (
        ["count", "query-where"] if warm else ["count", "get", "query-where"]
    )


def _assert_queries_select_the_matching_set(world, spy, args):
    retrieve_k = min(500, args.get("top_k", 5) * 50)
    f = filters_of(args)
    for c in spy.of(method="query"):
        assert c.get("where") is not None, c
        got = spy.real["get"](c["col"], where=c["where"], include=[])["ids"]
        want = [r["id"] for r in matching(world, f, c["store"])]
        assert sorted(got) == sorted(want), (c["store"], c["where"])
        if c["store"] == SHIPPED:
            assert c["n_results"] == retrieve_k
        else:
            assert c["n_results"] == min(retrieve_k, len(world.stores[USER]))


@pytest.mark.parametrize("f", MATRIX, ids=[json.dumps(f) for f in MATRIX])
def test_each_store_query_selects_exactly_the_matching_records(kb, spy, f):
    world = kb()
    for query in (Q, KER):
        spy.reset()
        call(world, query=query, **f)
        assert spy.of(method="query")
        _assert_queries_select_the_matching_set(world, spy, {"query": query, **f})
    spy.reset()
    call(world, query=Q)
    assert [c.get("where") for c in spy.of(method="query")] == [None]


@pytest.mark.parametrize(
    "f",
    [
        {"source_ids": ["hayabusa", "user_note"]},
        {"source": "note"},
        {"technique": "T1003"},
    ],
    ids=["two-sources", "examiner-only", "shipped-only"],
)
def test_each_store_query_selects_exactly_the_matching_records_in_two_stores(
    kb, spy, f
):
    world = kb("seed1")
    call(world, query=KER, **f)
    assert spy.of(method="query")
    _assert_queries_select_the_matching_set(world, spy, {"query": KER, **f})
    if matching(world, f, USER):
        assert [c["n_results"] for c in spy.of(USER, "query")] == [1]
    else:
        assert spy.of(USER, "query") == []


# --- the examiner store and the model it was built with -----------------------------


def test_nothing_matching_with_a_left_out_examiner_store_gives_both_warnings(kb):
    world = kb("seed1", fw.OTHER_MODEL)
    reply = call(world, **F6)
    assert reply["warning"] == f"{F6_TEXT} | {STORE_TEXT}"


def test_a_failed_query_with_a_left_out_examiner_store_gives_both_warnings(kb, spy):
    world = kb("seed1", fw.OTHER_MODEL)
    spy.fail(restricted(), InternalError("injected"))
    reply = call(world, **C3)
    assert reply["warning"] == f"{FALLBACK} | {STORE_TEXT}"


# --- metadata that isn't text ---------------------------------------------------------


TYPED = ["typed platform note", "typed technique note"]
TYPED_FILTERS = [{"platform": "windows"}, {"technique": "T1003"}, {"technique": "1003"}]


@pytest.mark.parametrize(
    "query", [KER, fw.ON_P, fw.ON_T], ids=["off-topic", "on-p", "on-t"]
)
@pytest.mark.parametrize(
    "f", TYPED_FILTERS, ids=["platform", "technique", "technique-digits"]
)
def test_records_with_typed_metadata_never_match_and_never_break_a_search(kb, f, query):
    world = kb("typed")
    args = {"query": query, **f}
    reply = call(world, **args)
    assert not set(TYPED) & set(titles(reply))
    assert_full(world, reply, args)


@pytest.mark.parametrize("query", [KER, "T1003"])
def test_matching_records_that_cant_be_read_leave_an_empty_list_that_says_so(kb, query):
    reply = call(kb("typed"), query=query, source="user_typed")
    assert "error" not in reply, reply
    assert reply["results"] == []
    assert reply["warning"] == BACKSTOP


@pytest.mark.parametrize(
    "args",
    [{"query": q, **f} for q in (fw.ON_P, fw.ON_T) for f in TYPED_FILTERS]
    + [{"query": "T1003", "source": "user_typed"}],
)
def test_the_unrestricted_results_leave_out_typed_records(kb, spy, args):
    world = kb("typed")
    spy.fail(restricted(), InternalError("injected"))
    reply = call(world, **args)
    assert "error" not in reply, reply
    assert reply["warning"] == FALLBACK
    assert not set(TYPED) & set(titles(reply))


def test_a_typed_value_never_matches_its_text_form(kb):
    reply = call(kb("typed"), query=fw.ON_T, source="user_typed", technique="1003")
    assert reply["results"] == []
    assert reply["warning"] == EMPTY_MATCH.format(
        "a source whose name contains user_typed or is part of it, ignoring case; the technique 1003"
    )


def test_chroma_compares_filter_values_by_type(templates, tmp_path):
    src, _ = templates("typed", fw.MODEL)
    shutil.copytree(src, tmp_path / "kb")
    client = fw._client(tmp_path / "kb" / "user" / "chroma")
    try:
        col = client.get_collection(USER)

        def n(where):
            return len(col.get(where=where, include=[])["ids"])

        assert n({"mitre_techniques": {"$in": ["1003"]}}) == 0
        assert n({"mitre_techniques": 1003}) == 1
        assert n({"platform": {"$in": ["True"]}}) == 0
        assert n({"platform": True}) == 1
    finally:
        client.close()


@pytest.mark.parametrize("failing", [False, True], ids=["where", "failing-queries"])
@pytest.mark.parametrize(
    "f",
    [{"source": "user_typed"}, {"source_ids": ["user_typed"]}],
    ids=["source", "source_ids"],
)
def test_a_typed_value_matches_nothing_and_no_store_is_queried(kb, spy, f, failing):
    world = kb("typed")
    if failing:
        spy.fail(restricted(), InternalError("injected"))
    reply = call(world, query=fw.ON_T, technique="1003", **f)
    assert "error" not in reply, reply
    assert reply["results"] == []
    shown = {
        "source": "a source whose name contains user_typed or is part of it, ignoring case",
        "source_ids": "the source user_typed",
    }[next(iter(f))]
    assert reply["warning"] == EMPTY_MATCH.format(f"{shown}; the technique 1003")
    assert [c for c in spy.calls if restricted(USER)(c)] == []


@pytest.mark.parametrize("failing", [False, True], ids=["where", "failing-queries"])
def test_a_missing_field_never_matches_the_text_none(kb, spy, failing):
    world = kb("nonekey")
    if failing:
        spy.fail(restricted(), InternalError("injected"))
    reply = call(world, query=fw.NOTE, technique="None")
    assert reply["results"] == []
    assert reply["warning"] == EMPTY_MATCH.format("the technique None")
    assert [c for c in spy.calls if restricted()(c)] == []


@pytest.mark.parametrize("failing", [False, True], ids=["where", "failing-queries"])
def test_the_text_none_matches_a_record_that_stores_it(kb, spy, failing):
    world = kb("nonestr")
    if failing:
        spy.fail(restricted(), InternalError("injected"))
    reply = call(world, query=fw.NOTE, technique="None")
    assert titles(reply) == ["probe nonestr"]
    if failing:
        assert reply["warning"] == FALLBACK
    else:
        assert "warning" not in reply, reply["warning"]


@pytest.mark.parametrize("query", [KER, "probe nodoc"])
def test_a_matching_record_with_no_document_leaves_a_list_that_says_so(kb, query):
    reply = call(kb("nodoc"), query=query, technique="T9876")
    assert "error" not in reply, reply
    assert reply["results"] == []
    assert reply["warning"] == BACKSTOP
