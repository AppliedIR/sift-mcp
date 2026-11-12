"""Each text the knowledge index gives the AI or the examiner, as stated here:
what it means, what to do next, and the one sentence that says where the
steps are. The commands themselves live in the updating guide."""

from __future__ import annotations

import pytest

pytest.importorskip("chromadb")

from rag_mcp import index, stores  # noqa: E402

from . import knowledge_world as kw  # noqa: E402


def test_the_location_sentence_names_the_guide_section():
    assert index.KNOWLEDGE_INDEX_DOC == kw.GUIDE


def test_an_index_that_is_missing_or_can_t_be_opened():
    assert index.NOT_INSTALLED == kw.NOT_INSTALLED


def test_an_index_without_its_shipped_sources():
    assert index.NO_SHIPPED == kw.NO_SHIPPED


@pytest.mark.parametrize(
    "cause, may, text",
    [
        ("the last update of their store didn't finish", True, kw.UNFINISHED),
        (
            "their store was embedded with a different model or distance setting "
            "than the shipped sources",
            False,
            kw.EMBEDDED_UNLIKE,
        ),
        ("their store can't be opened", False, kw.CANT_OPEN),
    ],
)
def test_the_examiner_s_documents_left_out_of_search(cause, may, text):
    assert index._left_out(cause, may=may) == text


def _commit(data, committed: bool) -> None:
    (data / "user").mkdir()
    if committed:
        (data / "user" / "metadata.json").write_text("{}")


@pytest.mark.parametrize(
    "committed, text",
    [(True, kw.NOT_UPDATED), (False, kw.MAY_BE_INCOMPLETE)],
)
def test_a_failed_update_says_what_it_left(tmp_path, committed, text):
    _commit(tmp_path, committed)
    error = OSError(28, "No space left on device")
    assert stores.sync_failure_text(tmp_path, error) == text.format(error)
