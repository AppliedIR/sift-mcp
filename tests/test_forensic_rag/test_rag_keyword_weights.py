"""The keyword boost weighs a query's terms by how few of the nearest records
hold them: a term few of them hold lifts a record more than a term most of them
hold, a record holding every term gets the full boost, and so does the one
record holding the one term of a one-term query.

The search is given its nearest records directly (no index, no model), so each
score is the record's raw score times its boost."""

from __future__ import annotations

import pytest
from rag_mcp.index import DEFAULT_KEYWORD_BOOST, RAGIndex

RARE = "zephyrine"  # held by one of the nearest records
COMMON = "quorvane"  # held by most of them
RAW = 0.5  # every record's raw score, unless a row says otherwise


class _Vector(list):
    def tolist(self):
        return list(self)


class _Model:
    def encode(self, text):
        return _Vector([0.0])


def _record(name: str, text: str, distance: float = 1 - RAW):
    return (text, {"source": "test", "title": name}, distance, "shipped")


def _search(tmp_path, query: str, nearest: list) -> tuple[dict[str, float], list[str]]:
    index = RAGIndex(index_dir=tmp_path)
    index.model = _Model()
    index._nearest = lambda embedding, k, rules=None: list(nearest)
    results = index._search(query, 10, None, None, None, None)["results"]
    return {r["title"]: r["score"] for r in results}, [r["title"] for r in results]


def _fillers(n: int, text: str) -> list:
    # further away than the records a row compares, so they never outrank them
    return [_record(f"filler {i}", text, distance=0.8) for i in range(n)]


@pytest.fixture
def scored(tmp_path):
    return lambda query, nearest: _search(tmp_path, query, nearest)


def test_a_record_holding_the_rarer_term_ranks_above_one_holding_the_common_term(
    scored,
):
    nearest = [
        _record("common", f"a note on {COMMON}"),
        _record("rare", f"a note on {RARE}"),
        *_fillers(8, f"more on {COMMON}"),
    ]
    score, order = scored(f"{RARE} {COMMON}", nearest)
    assert score["rare"] > score["common"]
    assert order.index("rare") < order.index("common")


def test_the_record_holding_a_one_term_query_s_term_gets_the_full_boost(scored):
    nearest = [_record("match", f"a note on {RARE}"), _record("other", "a note")]
    score, _ = scored(RARE, nearest)
    assert score["match"] == round(RAW * DEFAULT_KEYWORD_BOOST, 3)
    assert score["other"] == RAW


def test_a_record_holding_both_terms_gets_the_full_boost_above_either_single_term(
    scored,
):
    nearest = [
        _record("common", f"a note on {COMMON}"),
        _record("rare", f"a note on {RARE}"),
        _record("both", f"a note on {RARE} and {COMMON}"),
        *_fillers(7, f"more on {COMMON}"),
    ]
    score, order = scored(f"{RARE} {COMMON}", nearest)
    assert score["both"] == round(RAW * DEFAULT_KEYWORD_BOOST, 3)
    assert score["both"] > score["rare"] and score["both"] > score["common"]
    assert order[0] == "both"
