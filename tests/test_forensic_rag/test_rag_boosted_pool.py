"""A search ranks by the boosted score over the same nearest records whatever
top_k is asked for: the source and keyword boosts lift a record by up to a
fifth over its raw score, so a record just outside the raw top_k can belong in
the boosted top_k. A smaller top_k is then the start of a larger one."""

from __future__ import annotations

import pytest

QUERIES = [
    "detect dns tunneling",
    "how to detect mimikatz",
    "detect cobalt strike",
    "scheduled task persistence",
    "emotet investigation guide",
    "nist incident response framework",
]


def _ranked(rag_index, query: str, top_k: int) -> list[tuple[str, str, float]]:
    results = rag_index.search(query, top_k=top_k)["results"]
    return [(r["source"], r["title"], r["score"]) for r in results]


@pytest.mark.parametrize("query", QUERIES)
def test_a_smaller_top_k_is_the_start_of_a_larger_one(rag_index, query):
    assert _ranked(rag_index, query, 5) == _ranked(rag_index, query, 20)[:5]
