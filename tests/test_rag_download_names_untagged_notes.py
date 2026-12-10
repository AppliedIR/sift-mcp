"""A download names each examiner note whose platform isn't text.

The download commits the examiner store before it swaps the index in. A note
whose platform isn't text is stored with no platform and the sync names the
file; the download prints that line after the files it added, updated and
removed. The examiner store is stubbed. The module is loaded from its file,
because CI doesn't install forensic-rag.
"""

from __future__ import annotations

import importlib.util
import sys
import types
from pathlib import Path

MODULE = (
    Path(__file__).resolve().parents[1]
    / "packages/forensic-rag/src/rag_mcp/scripts/download_index.py"
)
PKG = "_rag_download_untagged_under_test"
LINE = "mine.json: platform isn't text in record 1 (True); stored with no platform"


def test_a_download_names_a_note_whose_platform_isnt_text(
    tmp_path, monkeypatch, capsys
):
    calls = []

    def sync_examiner_store(dest, knowledge_dir, model_name, encode):
        calls.append(dest)
        return types.SimpleNamespace(
            new=[], modified=["mine.json"], deleted=[], untagged=[LINE], record_count=3
        )

    stores = types.ModuleType(f"{PKG}.stores")
    stores.guard_model = lambda dest: "a-model"
    stores.sync_examiner_store = sync_examiner_store
    stores.unread_lines = lambda sync: []  # this sync names no unread file
    monkeypatch.setitem(sys.modules, PKG, types.ModuleType(PKG))
    monkeypatch.setitem(sys.modules, f"{PKG}.stores", stores)
    spec = importlib.util.spec_from_file_location(f"{PKG}.scripts.dl", MODULE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "_knowledge_dir", lambda: tmp_path / "knowledge")

    assert mod._sync_examiner_store(tmp_path / "data") == 3
    assert calls == [tmp_path / "data"]
    out = capsys.readouterr().out.splitlines()
    assert out == ["  Updated: mine.json", f"  {LINE}"], out
