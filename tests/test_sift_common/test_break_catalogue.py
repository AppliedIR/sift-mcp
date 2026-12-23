"""Every break kind provenance.py makes, and the advice each one gives the AI.

A break's fix is shown to the AI in record_finding's reply, so it must lead
only to recorded steps, never to registering what the AI or a tool made,
editing the audit trail or re-recording a finding to change its grade; and an
integrity break sends the AI to the examiner. Each fix is fixed text: what
names a file or a record goes in the detail.
"""

import ast
from pathlib import Path

import pytest
from sift_common import provenance as pv

SOURCE = Path(pv.__file__).read_text()

# every kind a trace can break with, and whose fix the reply carries
KINDS = {
    "audit-unreadable",
    "cited-unverified",
    "cycle",
    "hash-failed",
    "hash-mismatch",
    "hash-pending",
    "ingests-unrecorded",
    "mount-mismatch",
    "no-entry",
    "no-inputs",
    "no-recorded-origin",
    "no-results-recorded",
    "recorded-before-0.6.4",
    "reference",
    "reference-not-recorded",
    "stamp-mismatch",
    "unnamed-input",
    # made by the search fixes on other branches
    "nothing-searched",
    "reply-cut",
    "search-incomplete",
    "saved-reply-changed",
}
# integrity breaks: the AI can't repair these, and mustn't try
EXAMINER = {"audit-unreadable", "cycle", "no-entry", "stamp-mismatch"}
# a kind whose advice at some places is still open on another branch
OPEN = {"no-results-recorded"}


def _texts(node, local: dict[str, list]) -> list[str] | None:
    """Every text a fix can come out as: string literals, the folded parts of
    them, either side of a conditional, a module constant, a name the
    enclosing function assigns, or .format of these. None if any part can't
    be read as text."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _texts(node.left, local), _texts(node.right, local)
        if left is None or right is None:
            return None
        return [a + b for a in left for b in right]
    if isinstance(node, ast.IfExp):
        body, orelse = _texts(node.body, local), _texts(node.orelse, local)
        return None if body is None or orelse is None else body + orelse
    if isinstance(node, ast.Name):
        if node.id in local:
            got = [_texts(v, {}) for v in local[node.id]]
            return None if None in got else [t for g in got for t in g]
        if isinstance(getattr(pv, node.id, None), str):
            return [getattr(pv, node.id)]
        return None
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and not node.keywords
    ):
        base = _texts(node.func.value, local)
        args = [_texts(a, local) for a in node.args]
        if base is None or None in args or any(len(a) != 1 for a in args):
            return None
        return [b.format(*(a[0] for a in args)) for b in base]
    return None


def _locals(func) -> dict[str, list]:
    """The values a function assigns to each plain name in it."""
    out: dict[str, list] = {}
    for n in ast.walk(func):
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    out.setdefault(t.id, []).append(n.value)
    return out


def _sites() -> list[tuple[int, str, list[str] | None, bool]]:
    """(line, kind, the fix's texts or None if unreadable, whether a fix was
    given at all) for each break provenance.py makes."""
    tree = ast.parse(SOURCE)
    scope = {}  # node id -> the innermost function's locals
    for f in ast.walk(tree):
        if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names = _locals(f)
            for n in ast.walk(f):
                scope[id(n)] = names
    sites = []
    for node in ast.walk(tree):
        local = scope.get(id(node), {})
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "_broken"
        ):
            kinds = [node.args[0]]
            if isinstance(node.args[0], ast.IfExp):
                kinds = [node.args[0].body, node.args[0].orelse]
            fix = node.args[2] if len(node.args) > 2 else None
            fix = next((k.value for k in node.keywords if k.arg == "fix"), fix)
            texts = None if fix is None else _texts(fix, local)
            sites += [(node.lineno, k.value, texts, fix is not None) for k in kinds]
        if isinstance(node, ast.Dict):
            keys = [k.value for k in node.keys if isinstance(k, ast.Constant)]
            if keys[:3] == ["kind", "detail", "fix"] and isinstance(
                node.values[0], ast.Constant
            ):
                texts = _texts(node.values[2], local)
                sites.append((node.lineno, node.values[0].value, texts, True))
    return sites


SITES = _sites()
CONSTANTS = [
    (0, name, getattr(pv, name)) for name in dir(pv) if name.startswith("_FIX_")
]
# (line, kind, text) for every text a fix can come out as, and each _FIX_ constant
FIXES = [(line, k, t) for line, k, ts, _g in SITES for t in ts or ()] + CONSTANTS


def test_the_scan_finds_the_breaks():
    assert len(SITES) >= 26 and len(CONSTANTS) >= 7


def test_every_kind_is_known():
    assert {k for _l, k, _t, _g in SITES} <= KINDS


def test_every_fix_reads_as_fixed_text():
    """A fix the scan can't read isn't checked, and one built from an f-string
    names a case value: what names a file, a record or an id goes in the
    detail."""
    unread = [(line, k) for line, k, ts, given in SITES if given and ts is None]
    assert not unread


def test_every_break_gives_a_fix():
    bare = [(line, k) for line, k, ts, given in SITES if k not in OPEN
            and (not given or not ts or not all(t.strip() for t in ts))]  # fmt: skip
    assert not bare


@pytest.mark.parametrize(("line", "kind", "fix"), FIXES)
def test_no_fix_sends_the_ai_round_a_loop(line, kind, fix):
    low = fix.lower()
    assert "trace again" not in low and "record the finding again" not in low
    assert "vhir " not in low or "examiner" in low  # vhir is the examiner's tool
    assert "evidence_register" not in low


@pytest.mark.parametrize(("line", "kind", "fix"), FIXES)
def test_registering_is_only_for_what_the_examiner_supplied(line, kind, fix):
    low = fix.lower()
    for i in (i for i in range(len(low)) if low.startswith("register ", i)):
        assert any(
            w in low[max(0, i - 30) : i] for w in ("never ", "don't ")
        ) or low.startswith(
            "register it as evidence only if the examiner supplied it", i
        ), (line, fix)


@pytest.mark.parametrize(
    ("line", "kind", "fix"), [f for f in FIXES if f[1] in EXAMINER]
)
def test_an_integrity_break_goes_to_the_examiner(line, kind, fix):
    assert fix.startswith("Tell the examiner") and "Don't retry" in fix
