"""After the examiner store commits, a failure the refresh can't fix is a
warning, and the refresh goes on; an entry the cleanup can't place is held.

A cleanup that fails after the commit says the examiner store was updated
(any error, not only an OSError). A bundled check that can't read its state
checks nothing and says so: a removal it would have made waits. A legacy
entry whose .bundled folder can't be told (a stat that raises) is kept, with
its records, as unknown, while the cleanup finishes.

The rig and records are test_rag_two_stores.py's; the records are synthetic.
"""

from __future__ import annotations

import json

import pytest
from test_rag_two_stores import (  # noqa: F401 (rig: a fixture)
    MODEL,
    REF,
    FakeModel,
    _client,
    _legacy_install,
    _phases_ran,
    _refresh,
    _shipped,
    rig,
)


def test_a_cleanup_that_fails_after_the_commit_is_a_warning_and_the_phases_run(
    rig, monkeypatch
):
    _legacy_install(rig)

    def fails(*args, **kwargs):
        raise RuntimeError("cleanup broke")

    monkeypatch.setattr(rig.refresh, "cleanup_shipped", fails)
    result = _refresh(rig)
    _phases_ran(rig, result)
    said = [w for w in result.warnings if "failed: RuntimeError: cleanup broke" in w]
    assert said and said[0].startswith("Examiner store updated ("), result.warnings
    assert rig.stores.is_committed(rig.data)
    assert not [e for e in result.errors if "Examiner store" in e], result.errors


@pytest.mark.parametrize(
    "error", [OSError("state unreadable"), ValueError("not JSON")], ids=["os", "value"]
)
def test_a_bundled_check_that_cant_read_its_state_is_a_warning_and_the_phases_run(
    rig, monkeypatch, error
):
    _legacy_install(rig)
    (rig.know / "AppliedIR" / "ref.md").unlink()  # a removal the check would make

    def fails(*args, **kwargs):
        raise error

    monkeypatch.setattr(rig.refresh, "check_for_changes", fails)
    result = _refresh(rig)
    _phases_ran(rig, result)
    line = f"Bundled documents not checked: {type(error).__name__}: {error}"
    assert line in result.warnings, result.warnings
    assert result.documents_deleted == 0, result.documents_deleted
    assert _shipped(rig).get("user_ref_0") == REF  # unknown, not deleted


@pytest.mark.parametrize("held", [True, False], ids=["can't be told", "told"])
def test_a_legacy_entry_the_cleanup_cant_place_is_held(rig, monkeypatch, held):
    """The examiner store is committed; the cleanup then asks whether the
    note's entry is in a .bundled folder. Where that stat raises, the entry
    and its record stay, and the cleanup finishes; told, they go."""
    _legacy_install(rig)
    model = FakeModel(MODEL)
    sync = rig.stores.sync_examiner_store(
        rig.data, rig.know, MODEL, lambda texts: model.encode(texts).tolist()
    )
    assert rig.stores.is_committed(rig.data)
    real = rig.stores._is_in_bundled_dir

    def placed(path, root):
        if held and "notes" in path.relative_to(root).parts:
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, root)

    monkeypatch.setattr(rig.stores, "_is_in_bundled_dir", placed)
    client = _client(rig.data / "chroma")
    try:
        col = client.get_collection("ir_knowledge")
        removed = rig.stores.cleanup_shipped(
            rig.data, rig.know, col, lambda _line: None, sync
        )
        ids = col.get(include=[])["ids"]
    finally:
        client.close()
    state = json.loads((rig.data / "user_state.json").read_text())
    assert ("notes/probe-note.md" in state["files"]) is held, state["files"]
    assert ("user_probe-note_0" in ids) is held, ids
    assert removed == (0 if held else 1), removed
    assert "user_ref_0" in ids  # bundled: kept either way
