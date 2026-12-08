"""fit_reply at its edges: no entries to page, a reply of exactly REPLY_BYTES,
only the empty page fitting, and the empty page over. page(n) stands for a
reply of n entries; its size is set, not measured."""

from __future__ import annotations

import pytest
from sift_common import REPLY_BYTES, fit_reply


def _sized(base: int, step: int):
    """page(n) and a size of base + step * n bytes for it."""
    return (lambda n: {"n": n}), (lambda r: base + step * r["n"])


@pytest.mark.parametrize("base", [10, REPLY_BYTES], ids=["small", "exact"])
def test_no_entries_to_page_and_fitting_is_not_cut(base):
    page, size = _sized(base, 100)
    assert fit_reply(page, 0, size) == ({"n": 0}, None)


def test_no_entries_to_page_and_over_is_zero_with_the_page_as_it_is():
    page, size = _sized(REPLY_BYTES + 1, 100)
    assert fit_reply(page, 0, size) == ({"n": 0}, 0)


def test_every_entry_at_exactly_the_limit_is_not_cut():
    page, size = _sized(REPLY_BYTES - 500, 100)
    assert fit_reply(page, 5, size) == ({"n": 5}, None)


def test_the_most_entries_at_exactly_the_limit_are_kept():
    page, size = _sized(REPLY_BYTES - 500, 100)
    assert fit_reply(page, 9, size) == ({"n": 5}, 5)


def test_only_the_empty_page_fitting_is_zero_and_fits():
    page, size = _sized(REPLY_BYTES - 50, 100)
    out, n = fit_reply(page, 9, size)
    assert (out, n) == ({"n": 0}, 0) and size(out) <= REPLY_BYTES


def test_the_empty_page_over_is_zero_and_over():  # the caller measures what came back
    page, size = _sized(REPLY_BYTES + 1, 100)
    out, n = fit_reply(page, 9, size)
    assert (out, n) == ({"n": 0}, 0) and size(out) > REPLY_BYTES
