"""_sentence_end recounted "(" and
")" over the whole value for each ")" it stripped, so a path followed by many
")" took quadratic time (100k: 5.8 s CPU, ~12 s per body read). Rows: the
time to read a body and a source naming such a path is bounded, and the
result is the same as before over every path the report-mcp tests name, every
short shape of marks, and generated runs of 1k, 10k and 100k. The old
function lives only here, as the oracle. All values are synthetic."""

from __future__ import annotations

import ast
import itertools
import re
import time
from pathlib import Path

import pytest
import report_mcp.server as rs

PATH = "C:\\x\\a.exe"
# 100k ")" took ~12 s CPU per read before; a linear read is far under this
BOUND = 0.5


def _old_sentence_end(value: str) -> str:
    """_sentence_end before the one-pass rewrite (the oracle)."""
    while value:
        if value.endswith("**"):
            value = value[:-2]
        elif value[-1] in ".,;:\"'`" or (
            value[-1] == ")" and value.count(")") > value.count("(")
        ):
            value = value[:-1]
        else:
            break
    return value


def _cpu(fn, *args):
    t = time.process_time()
    fn(*args)
    return time.process_time() - t


@pytest.mark.parametrize("read", ["body", "source"])
def test_t2_a_path_followed_by_100k_parens_is_read_in_bounded_time(read):
    body = f"F-tester-001: {PATH}{')' * 100_000} ran.\n"
    if read == "body":
        took = _cpu(rs._body_iocs, body)
    else:
        took = _cpu(rs._source_iocs, body, False)
    print(f"t2[{read}]: {took:.3f} s CPU, bound {BOUND} s")
    assert took <= BOUND, took


def _test_paths() -> list[str]:
    """Every File-pattern match in a string the report-mcp tests hold."""
    pattern = re.compile(dict(rs._IOC_PATTERNS)["File"])
    found = set()
    for f in sorted(Path(__file__).parent.glob("*.py")):
        for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                found.update(pattern.findall(node.value))
    return sorted(found)


def _shapes() -> list[str]:
    """PATH followed by every string of up to 6 marks."""
    marks = "().*`\"';"
    return [
        PATH + "".join(t) for n in range(7) for t in itertools.product(marks, repeat=n)
    ]


def _runs() -> list[str]:
    """Every shape at 1k and 10k; at 100k the plain run and a balanced one
    (the oracle takes ~6 s CPU on the plain run alone)."""
    out = []
    for n in (1_000, 10_000):
        out += [
            PATH + ")" * n,
            PATH + ")" * n + ".",
            PATH + ")" * n + "**",
            PATH + ".)" * (n // 2),
            "C:\\x\\(a" + ")" * n,
            "C:\\x\\" + "(" * (n // 2) + "a" + ")" * n,
            "C:\\x\\" + "(" * n + "a" + ")" * n,
        ]
    n = 100_000
    return out + [PATH + ")" * n, "C:\\x\\" + "(" * n + "a" + ")" * n]


def test_p1_the_result_is_the_same_on_every_path_the_tests_name():
    values = _test_paths()
    # 39 when written; the floor only proves the walk found the tests' paths
    assert len(values) >= 30, len(values)
    bad = [v for v in values if rs._sentence_end(v) != _old_sentence_end(v)]
    assert not bad, bad[:5]


def test_p2_the_result_is_the_same_on_every_short_shape_of_marks():
    values = _shapes() + ["", ")", "**", "*", "(((", "a)**)", "**.,;:"]
    bad = [v for v in values if rs._sentence_end(v) != _old_sentence_end(v)]
    assert not bad, bad[:5]


def test_p3_the_result_is_the_same_on_long_runs():
    for v in _runs():
        assert rs._sentence_end(v) == _old_sentence_end(v), (len(v), v[:20])
