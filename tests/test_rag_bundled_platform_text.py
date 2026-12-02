"""Every bundled knowledge file AppliedIR writes gives its platform as text.

A refresh stores the bundled files as they are; only an examiner note has a
platform that isn't text taken off. So a bundled record whose platform isn't
text must fail here, before it ships, rather than be stored quietly. The files
are read as JSON lines and nothing from rag_mcp is imported, so this runs where
forensic-rag isn't installed.

knowledge/SANS/ is skipped: AppliedIR doesn't write those files, and this test
doesn't open them, so their platforms are not checked here.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

KNOWLEDGE = Path(__file__).resolve().parents[1] / "packages/forensic-rag/knowledge"
NOT_OURS = {
    "SANS": "knowledge/SANS/ isn't written by AppliedIR; its files aren't opened here",
}


def _bundled_dirs() -> list[str]:
    """The knowledge dirs that carry the .bundled marker."""
    return sorted(p.name for p in KNOWLEDGE.iterdir() if (p / ".bundled").is_file())


def _files(name: str) -> list[Path]:
    return sorted(
        p for p in (KNOWLEDGE / name).iterdir() if p.is_file() and p.name[0] != "."
    )


def _platforms(path: Path):
    """(line number, platform) for each record of a JSON-lines file that has one."""
    with path.open(encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            meta = json.loads(line).get("metadata")
            if isinstance(meta, dict) and "platform" in meta:
                yield n, meta["platform"]


def test_the_appliedir_files_are_found_and_carry_platforms():
    assert "AppliedIR" in _bundled_dirs(), _bundled_dirs()
    tagged = [p for f in _files("AppliedIR") for _, p in _platforms(f)]
    assert tagged, "no AppliedIR record carries a platform"


@pytest.mark.parametrize("name", _bundled_dirs())
def test_every_bundled_record_gives_its_platform_as_text(name):
    if name in NOT_OURS:
        pytest.skip(NOT_OURS[name])
    files = _files(name)
    assert files, name
    other = [f.name for f in files if f.suffix != ".jsonl"]
    assert not other, f"read only as JSON lines here; extend this test for {other}"
    bad = [
        f"{f.name}: line {n} platform {p!r}"
        for f in files
        for n, p in _platforms(f)
        if not isinstance(p, str)
    ]
    assert not bad, bad
