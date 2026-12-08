"""Tests work on a private copy of the RAG index (rag_private_index).

The root conftest copies the shared data dir before any test module is
imported, points RAG_INDEX_DIR at the copy and fails the session if a shared
data dir changed. The last two tests run a pytest session with that conftest:
one whose test writes the shared dir must fail, one whose test writes the copy
must pass.
"""

from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
import rag_private_index as rpi

TESTS = Path(__file__).resolve().parent


def _shared(root: Path) -> Path:
    (root / "chroma").mkdir(parents=True)
    (root / "chroma" / "chroma.sqlite3").write_bytes(b"index")
    (root / "metadata.json").write_text("{}", encoding="utf-8")
    (root / "meta-link").symlink_to("metadata.json")
    (root / "empty").mkdir()
    return root


@pytest.fixture
def no_package_dir(monkeypatch):
    """Only the dir RAG_INDEX_DIR names is shared."""
    monkeypatch.setattr(rpi, "package_data_dir", lambda: None)


def test_isolate_copies_the_shared_dir_and_points_the_env_at_the_copy(
    tmp_path, monkeypatch, no_package_dir
):
    shared = _shared(tmp_path / "shared")
    monkeypatch.setenv(rpi.ENV, str(shared))
    guard = rpi.isolate(tmp_path / "private")
    copy = tmp_path / "private" / "rag-index"
    assert os.environ[rpi.ENV] == str(copy)
    assert [root for root, _ in guard] == [shared.resolve()]
    assert rpi.manifest(copy) == rpi.manifest(shared)
    assert (copy / "meta-link").is_symlink()
    assert rpi.changed(guard) == []


def _edit(shared: Path) -> str:
    (shared / "chroma" / "chroma.sqlite3").write_bytes(b"index+")
    return "chroma/chroma.sqlite3"


def _add(shared: Path) -> str:
    (shared / "chroma" / "new.bin").write_bytes(b"")
    return "chroma/new.bin"


def _remove(shared: Path) -> str:
    (shared / "metadata.json").unlink()
    return "metadata.json"


def _relink(shared: Path) -> str:
    (shared / "meta-link").unlink()
    (shared / "meta-link").symlink_to("chroma")
    return "meta-link"


def _mkdir(shared: Path) -> str:
    (shared / "chroma" / "new-dir").mkdir()
    return "chroma/new-dir"


def _rmdir(shared: Path) -> str:
    (shared / "empty").rmdir()
    return "empty"


@pytest.mark.parametrize("change", [_edit, _add, _remove, _relink, _mkdir, _rmdir])
def test_changed_names_each_changed_shared_file(
    tmp_path, monkeypatch, no_package_dir, change
):
    shared = _shared(tmp_path / "shared")
    monkeypatch.setenv(rpi.ENV, str(shared))
    guard = rpi.isolate(tmp_path / "private")
    rel = change(shared)
    assert rpi.changed(guard) == [str(shared.resolve() / rel)]


def test_a_test_that_writes_the_copy_changes_nothing_shared(
    tmp_path, monkeypatch, no_package_dir
):
    shared = _shared(tmp_path / "shared")
    monkeypatch.setenv(rpi.ENV, str(shared))
    guard = rpi.isolate(tmp_path / "private")
    _edit(Path(os.environ[rpi.ENV]))
    _add(Path(os.environ[rpi.ENV]))
    assert rpi.changed(guard) == []


def test_a_read_only_shared_dir_gives_a_writable_copy(
    tmp_path, monkeypatch, no_package_dir
):
    shared = _shared(tmp_path / "shared")
    for path in [*sorted(shared.rglob("*"), reverse=True), shared]:
        if not path.is_symlink():
            path.chmod(0o555 if path.is_dir() else 0o444)
    modes = {p: p.lstat().st_mode for p in [shared, *shared.rglob("*")]}
    monkeypatch.setenv(rpi.ENV, str(shared))
    guard = rpi.isolate(tmp_path / "private")
    copy = Path(os.environ[rpi.ENV])
    _edit(copy)
    _add(copy)
    (copy / "metadata.json").write_text('{"x": 1}', encoding="utf-8")
    assert (copy / "meta-link").is_symlink()
    assert {p: p.lstat().st_mode for p in modes} == modes
    assert rpi.changed(guard) == []


def test_a_shared_dir_made_during_the_session_counts_as_changed(
    tmp_path, monkeypatch, no_package_dir
):
    shared = tmp_path / "shared"
    monkeypatch.setenv(rpi.ENV, str(shared))
    guard = rpi.isolate(tmp_path / "private")
    assert not (tmp_path / "private" / "rag-index").exists()
    (shared / "chroma").mkdir(parents=True)
    (shared / "chroma" / "chroma.sqlite3").write_bytes(b"")
    root = shared.resolve()
    assert rpi.changed(guard) == [
        str(root),
        str(root / "chroma"),
        str(root / "chroma/chroma.sqlite3"),
    ]


def test_a_shared_root_made_empty_during_the_session_counts_as_changed(
    tmp_path, monkeypatch, no_package_dir
):
    shared = tmp_path / "shared"
    monkeypatch.setenv(rpi.ENV, str(shared))
    guard = rpi.isolate(tmp_path / "private")
    shared.mkdir()
    assert rpi.changed(guard) == [str(shared.resolve())]


@pytest.mark.parametrize("target", ["absolute", "relative"])
def test_a_link_out_of_the_shared_dir_is_refused(
    tmp_path, monkeypatch, no_package_dir, target
):
    shared = _shared(tmp_path / "shared")
    outside = tmp_path / "outside-chroma"
    outside.mkdir()
    link = shared / "chroma-elsewhere"
    link.symlink_to(outside if target == "absolute" else Path("..", outside.name))
    monkeypatch.setenv(rpi.ENV, str(shared))
    with pytest.raises(RuntimeError, match="is a link out of the shared RAG data dir"):
        rpi.isolate(tmp_path / "private")
    assert os.environ[rpi.ENV] == str(shared)
    assert not (tmp_path / "private" / "rag-index").exists()


def _refused_as_absolute(tmp_path: Path, shared: Path, name: str) -> None:
    """isolate() refuses, naming the absolute link; nothing is copied and the
    shared metadata.json is as it was."""
    with pytest.raises(
        RuntimeError, match=re.escape(f"{shared.resolve() / name} is an absolute link")
    ):
        rpi.isolate(tmp_path / "private")
    assert os.environ[rpi.ENV] == str(shared)
    assert not (tmp_path / "private" / "rag-index").exists()
    assert (shared / "metadata.json").read_bytes() == b"{}"


def test_an_absolute_link_inside_the_shared_dir_is_refused(
    tmp_path, monkeypatch, no_package_dir
):
    # the copy would keep it absolute, so a write through the copy's link
    # would write the shared metadata.json
    shared = _shared(tmp_path / "shared")
    (shared / "abs-link").symlink_to(shared.resolve() / "metadata.json")
    monkeypatch.setenv(rpi.ENV, str(shared))
    _refused_as_absolute(tmp_path, shared, "abs-link")


def test_a_relative_link_to_an_absolute_link_is_refused(
    tmp_path, monkeypatch, no_package_dir
):
    shared = _shared(tmp_path / "shared")
    (shared / "abs-link").symlink_to(shared.resolve() / "metadata.json")
    (shared / "via-link").symlink_to("abs-link")
    monkeypatch.setenv(rpi.ENV, str(shared))
    _refused_as_absolute(tmp_path, shared, "abs-link")


def test_a_write_through_a_relative_link_in_the_copy_leaves_the_shared_file(
    tmp_path, monkeypatch, no_package_dir
):
    shared = _shared(tmp_path / "shared")
    before = (shared / "metadata.json").read_bytes()
    monkeypatch.setenv(rpi.ENV, str(shared))
    guard = rpi.isolate(tmp_path / "private")
    copy = Path(os.environ[rpi.ENV])
    (copy / "meta-link").write_text('{"written": "via copy"}', encoding="utf-8")
    assert (copy / "metadata.json").read_text(encoding="utf-8") == (
        '{"written": "via copy"}'
    )
    assert (shared / "metadata.json").read_bytes() == before
    assert rpi.changed(guard) == []


def test_a_relative_link_that_climbs_out_and_back_in_is_refused(
    tmp_path, monkeypatch, no_package_dir
):
    # enough ".." to reach / from anywhere under tmp_path, then the shared
    # file's whole path: from the shared dir it leads inside it, but from the
    # copy it leads to the shared file too
    shared = _shared(tmp_path / "shared")
    meta = shared.resolve() / "metadata.json"
    climb = Path(*[".."] * (len(tmp_path.resolve().parts) + 4))
    (shared / "climb-link").symlink_to(climb / meta.relative_to(meta.anchor))
    monkeypatch.setenv(rpi.ENV, str(shared))
    with pytest.raises(
        RuntimeError,
        match=re.escape(
            f"{shared.resolve() / 'climb-link'} leads out of the test's copy"
        ),
    ):
        rpi.isolate(tmp_path / "private")
    assert os.environ[rpi.ENV] == str(shared)
    assert not (tmp_path / "private" / "rag-index").exists()
    assert (shared / "metadata.json").read_bytes() == b"{}"


def test_a_relative_link_up_to_a_file_inside_the_dir_is_copied(
    tmp_path, monkeypatch, no_package_dir
):
    shared = _shared(tmp_path / "shared")
    (shared / "chroma" / "up-link").symlink_to(Path("..", "metadata.json"))
    monkeypatch.setenv(rpi.ENV, str(shared))
    guard = rpi.isolate(tmp_path / "private")
    copy = Path(os.environ[rpi.ENV])
    (copy / "chroma" / "up-link").write_text("{1}", encoding="utf-8")
    assert (copy / "metadata.json").read_text(encoding="utf-8") == "{1}"
    assert (shared / "metadata.json").read_bytes() == b"{}"
    assert rpi.changed(guard) == []


@pytest.mark.parametrize(
    ("link", "target"),
    [("chroma-link", "chroma"), ("empty/chroma-link", "../chroma")],
    ids=["sibling", "up"],
)
def test_a_relative_link_to_a_dir_inside_is_copied(
    tmp_path, monkeypatch, no_package_dir, link, target
):
    # the index's chroma dir reached through a link: a write through the
    # copy's link lands in the copy's chroma dir
    shared = _shared(tmp_path / "shared")
    (shared / link).symlink_to(target)
    monkeypatch.setenv(rpi.ENV, str(shared))
    guard = rpi.isolate(tmp_path / "private")
    copy = Path(os.environ[rpi.ENV])
    assert (copy / link).is_symlink()
    (copy / link / "chroma.sqlite3").write_bytes(b"written via the copy's link")
    assert (copy / "chroma" / "chroma.sqlite3").read_bytes() == (
        b"written via the copy's link"
    )
    assert (shared / "chroma" / "chroma.sqlite3").read_bytes() == b"index"
    assert rpi.changed(guard) == []


@pytest.mark.parametrize("kind", ["absolute", "climb"])
def test_a_link_to_a_dir_inside_that_the_copy_would_share_is_refused(
    tmp_path, monkeypatch, no_package_dir, kind
):
    # from the shared dir both lead to its chroma dir, but the copy's link
    # would lead to the shared chroma dir too
    shared = _shared(tmp_path / "shared")
    chroma = shared.resolve() / "chroma"
    if kind == "absolute":
        target = chroma
        refusal = f"{shared.resolve() / 'chroma-link'} is an absolute link"
    else:
        climb = Path(*[".."] * (len(tmp_path.resolve().parts) + 4))
        target = climb / chroma.relative_to(chroma.anchor)
        refusal = f"{shared.resolve() / 'chroma-link'} leads out of the test's copy"
    (shared / "chroma-link").symlink_to(target)
    monkeypatch.setenv(rpi.ENV, str(shared))
    with pytest.raises(RuntimeError, match=re.escape(refusal)):
        rpi.isolate(tmp_path / "private")
    assert os.environ[rpi.ENV] == str(shared)
    assert not (tmp_path / "private" / "rag-index").exists()
    assert (shared / "chroma" / "chroma.sqlite3").read_bytes() == b"index"


def test_a_relative_link_through_the_shared_dirs_own_name_is_refused(
    tmp_path, monkeypatch, no_package_dir
):
    # "../shared/metadata.json" leads to the shared file from the shared dir,
    # but from the copy to a dir beside it, which the copy doesn't hold
    shared = _shared(tmp_path / "shared")
    (shared / "named-link").symlink_to(Path("..", shared.name, "metadata.json"))
    monkeypatch.setenv(rpi.ENV, str(shared))
    with pytest.raises(
        RuntimeError,
        match=re.escape(
            f"{shared.resolve() / 'named-link'} leads out of the test's copy"
        ),
    ):
        rpi.isolate(tmp_path / "private")
    assert os.environ[rpi.ENV] == str(shared)
    assert not (tmp_path / "private" / "rag-index").exists()
    assert (shared / "metadata.json").read_bytes() == b"{}"


@pytest.mark.timeout(60)
def test_a_dangling_link_is_copied_as_a_link(tmp_path, monkeypatch, no_package_dir):
    # it reaches no file, so it can't carry a write to the shared dir:
    # isolate() copies it as the link it is, with no error and no hang
    shared = _shared(tmp_path / "shared")
    (shared / "dangling-link").symlink_to("no-such-file")
    monkeypatch.setenv(rpi.ENV, str(shared))
    guard = rpi.isolate(tmp_path / "private")
    copy = Path(os.environ[rpi.ENV])
    assert copy == tmp_path / "private" / "rag-index"
    assert os.readlink(copy / "dangling-link") == "no-such-file"
    assert rpi.manifest(copy) == rpi.manifest(shared)
    assert rpi.changed(guard) == []


@pytest.mark.timeout(60)
def test_a_looping_link_is_refused_by_name(tmp_path, monkeypatch, no_package_dir):
    # it reaches no file either, but where it leads can't be checked: isolate()
    # refuses it, naming the link, before anything is copied
    shared = _shared(tmp_path / "shared")
    (shared / "loop-a").symlink_to("loop-b")
    (shared / "loop-b").symlink_to("loop-a")
    monkeypatch.setenv(rpi.ENV, str(shared))
    with pytest.raises(
        RuntimeError,
        match=re.escape(str(shared.resolve())) + r"/loop-[ab] is a link that loops",
    ):
        rpi.isolate(tmp_path / "private")
    assert os.environ[rpi.ENV] == str(shared)
    assert not (tmp_path / "private" / "rag-index").exists()
    assert (shared / "metadata.json").read_bytes() == b"{}"


@pytest.mark.timeout(60)
def test_a_looping_link_is_refused_before_copytree_is_called(
    tmp_path, monkeypatch, no_package_dir
):
    # the copy's own check refuses a loop by the same text and removes the
    # copy, so only copytree's calls show which check refused it
    shared = _shared(tmp_path / "shared")
    (shared / "loop-a").symlink_to("loop-b")
    (shared / "loop-b").symlink_to("loop-a")
    monkeypatch.setenv(rpi.ENV, str(shared))
    calls = []
    copytree = rpi.shutil.copytree

    def spy(*args, **kwargs):
        calls.append(args)
        return copytree(*args, **kwargs)

    monkeypatch.setattr(rpi.shutil, "copytree", spy)
    with pytest.raises(
        RuntimeError,
        match=re.escape(str(shared.resolve())) + r"/loop-[ab] is a link that loops",
    ):
        rpi.isolate(tmp_path / "private")
    assert calls == []
    assert not (tmp_path / "private").exists()
    assert os.environ[rpi.ENV] == str(shared)


@pytest.mark.timeout(60)
def test_a_link_that_loops_only_in_the_copy_is_refused_and_the_copy_removed(
    tmp_path, monkeypatch, no_package_dir
):
    # a rag-index beside the shared dir leads into it, so shared/x leads to a
    # file inside it; the copy is named rag-index too, so the copy's x leads to
    # itself: only the check of the copy can refuse it
    shared = tmp_path / "shared"
    (shared / "sub").mkdir(parents=True)
    (shared / "sub" / "x").write_bytes(b"index")
    (tmp_path / "rag-index").symlink_to(Path("shared", "sub"))
    (shared / "x").symlink_to(Path("..", "rag-index", "x"))
    monkeypatch.setenv(rpi.ENV, str(shared))
    copy = tmp_path / "private" / "rag-index"
    calls = []
    resolved = rpi._resolved

    def spy(link, named):
        calls.append((link, named))
        return resolved(link, named)

    monkeypatch.setattr(rpi, "_resolved", spy)
    link = shared.resolve() / "x"
    refusal = f"{link} would loop in the test's copy: it leads back into the shared"
    with pytest.raises(RuntimeError, match=re.escape(refusal)):
        rpi.isolate(tmp_path / "private")
    assert calls == [(link, link), (copy / "x", link)]  # the shared dir's, the copy's
    assert not copy.exists()
    assert os.environ[rpi.ENV] == str(shared)


def test_a_leading_tilde_is_the_real_home(tmp_path, monkeypatch, no_package_dir):
    real = tmp_path / "real-home"
    shared = _shared(real / "rag-data")
    monkeypatch.setenv("HOME", str(tmp_path / "test-home"))
    monkeypatch.setenv(rpi.ENV, "~/rag-data")
    guard = rpi.isolate(tmp_path / "private", home=str(real))
    assert [root for root, _ in guard] == [shared.resolve()]
    assert rpi.manifest(Path(os.environ[rpi.ENV])) == rpi.manifest(shared)


def test_the_package_data_dir_is_guarded_too(tmp_path, monkeypatch):
    shared = _shared(tmp_path / "shared")
    package = _shared(tmp_path / "pkg" / "data")
    monkeypatch.setenv(rpi.ENV, str(shared))
    monkeypatch.setattr(rpi, "package_data_dir", lambda: package.resolve())
    guard = rpi.isolate(tmp_path / "private")
    assert [root for root, _ in guard] == [shared.resolve(), package.resolve()]
    _remove(package)
    assert rpi.changed(guard) == [str(package.resolve() / "metadata.json")]


def test_with_no_rag_index_dir_the_package_data_dir_is_copied(tmp_path, monkeypatch):
    package = _shared(tmp_path / "pkg" / "data")
    monkeypatch.delenv(rpi.ENV, raising=False)
    monkeypatch.setattr(rpi, "package_data_dir", lambda: package.resolve())
    guard = rpi.isolate(tmp_path / "private")
    assert [root for root, _ in guard] == [package.resolve()]
    copy = Path(os.environ[rpi.ENV])
    assert rpi.manifest(copy) == rpi.manifest(package)


def test_package_data_dir_is_the_one_rag_mcp_uses():
    utils = pytest.importorskip("rag_mcp.utils")
    assert rpi.package_data_dir() == utils.PACKAGE_DATA_DIR.resolve()


@pytest.mark.skipif(
    importlib.util.find_spec("rag_mcp") is None, reason="forensic-rag not installed"
)
def test_this_session_reads_a_copy_under_its_own_home():
    index_dir = Path(os.environ[rpi.ENV])
    assert index_dir.name == "rag-index"
    assert index_dir.parent == Path(os.environ["HOME"])


PLANT = """
import os
from pathlib import Path


def test_it_writes_the_index():
    target = Path(os.environ[os.environ["PLANT_TARGET"]])
    with open(target / "chroma" / "chroma.sqlite3", "ab") as fh:
        fh.write(b"written by a test")
"""


def _session(
    tmp_path: Path, target: str, tilde: bool = False
) -> tuple[subprocess.CompletedProcess, Path]:
    """A pytest session under this suite's root conftest, with a planted test
    that writes the dir the env var `target` names. tilde: the shared dir is
    ~/rag-data in the session's own HOME, and RAG_INDEX_DIR says so."""
    home = tmp_path / "home"
    shared = _shared(home / "rag-data" if tilde else tmp_path / "shared")
    run = tmp_path / "run"
    run.mkdir()
    (run / "test_plant.py").write_text(textwrap.dedent(PLANT), encoding="utf-8")
    (run / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    env = {
        **os.environ,
        rpi.ENV: "~/rag-data" if tilde else str(shared),
        **({"HOME": str(home)} if tilde else {}),
        "PLANT_SHARED": str(shared),
        "PLANT_TARGET": target,
        "PYTHONPATH": str(TESTS),
    }
    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "-p",
        "no:cacheprovider",
        "-p",
        "conftest",
        "-q",
        str(run / "test_plant.py"),
    ]
    proc = subprocess.run(
        cmd,
        cwd=run,
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
    )
    return proc, shared


def test_a_session_whose_test_writes_the_shared_index_fails(tmp_path):
    proc, shared = _session(tmp_path, "PLANT_SHARED")
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out[-3000:]
    assert "the shared RAG index changed during the tests" in out, out[-3000:]
    assert str(shared.resolve() / "chroma" / "chroma.sqlite3") in out, out[-3000:]


def test_a_session_with_a_tilde_index_dir_guards_the_real_one(tmp_path):
    proc, shared = _session(tmp_path, "PLANT_SHARED", tilde=True)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out[-3000:]
    assert str(shared.resolve() / "chroma" / "chroma.sqlite3") in out, out[-3000:]


def test_a_session_whose_test_writes_its_copy_passes(tmp_path):
    proc, shared = _session(tmp_path, rpi.ENV)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out[-3000:]
    assert (shared / "chroma" / "chroma.sqlite3").read_bytes() == b"index"
