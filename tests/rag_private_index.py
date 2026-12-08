"""Every test session works on a private copy of the RAG index.

Two data dirs are shared: the one the RAG package uses (RAG_INDEX_DIR if it is
set and not empty, else the package's own data dir) and the package's own
data dir itself, which in an editable install is the source tree's, the one
the installed server reads. Opening an index with chromadb can write to it, so
a test that opened a shared one could change what the server and every later
run read. The root conftest calls isolate() when it is imported, before any
test module: the data dir is copied to a private one, RAG_INDEX_DIR points
there, and both shared dirs are recorded. At the end of the session changed()
says which of their files, links and dirs are not as they were (a file byte for
byte), and the session fails if any are. isolate() refuses a link in the data
dir that leads out of it, any absolute link, a link that loops, and a link that
leads out of the copy.
"""

from __future__ import annotations

import errno
import hashlib
import importlib.util
import os
import shutil
import stat
from pathlib import Path

ENV = "RAG_INDEX_DIR"

Guard = list[tuple[Path, dict[str, str]]]


def package_data_dir() -> Path | None:
    """rag_mcp.utils.PACKAGE_DATA_DIR, found without importing rag_mcp
    (importing it loads chromadb and the model code into every session)."""
    try:
        spec = importlib.util.find_spec("rag_mcp")
    except (ImportError, ValueError):
        return None
    if spec is None or not spec.origin:
        return None
    return (Path(spec.origin).parent.parent.parent / "data").resolve()


def shared_dir(home: str | None = None) -> Path | None:
    """The data dir rag_mcp.utils.resolve_data_dir() gives with no argument. A
    leading ~ is home's (the conftest passes the HOME it replaced), so the dir
    is the one the user meant, not one under the tests' temp HOME."""
    value = str(os.environ.get(ENV) or package_data_dir() or "")
    if not value:
        return None
    if home and (value == "~" or value.startswith("~/")):
        value = home + value[1:]
    return Path(value).expanduser().resolve()


def manifest(root: Path) -> dict[str, str]:
    """Each file, link and dir under root, by relative path: a file's sha256, a
    link's target, "dir"; and root itself as ".", "dir" or "absent", so an empty
    dir made or removed, the root's too, counts as a change."""
    if not root.is_dir():
        return {".": "absent" if not os.path.lexists(root) else "not a dir"}
    out: dict[str, str] = {".": "dir"}
    for top, dirs, files in os.walk(root):
        for name in dirs + files:
            path = Path(top, name)
            rel = str(path.relative_to(root))
            if path.is_symlink():
                out[rel] = "link " + os.readlink(path)
            elif path.is_dir():
                out[rel] = "dir"
            elif path.is_file():
                digest = hashlib.sha256()
                with open(path, "rb") as fh:
                    while block := fh.read(1 << 20):
                        digest.update(block)
                out[rel] = digest.hexdigest()
    return out


def isolate(private_root: Path, home: str | None = None) -> Guard:
    """Hash the shared dirs, copy the data dir to private_root/rag-index (made
    writable by its owner) and point RAG_INDEX_DIR at the copy. Returns each shared dir with its hashes;
    empty when there is no rag_mcp to find. When the data dir does not exist
    the copy does not either, so the session sees no index, as it would have.
    Raises, naming the link, when a link in the data dir leads out of it or is
    absolute (even one that leads inside it), or when its copy leads out of the
    copy (a relative link with enough ".." to climb out and back in): the copy
    would keep the link, and a test would write the shared file it points at.
    The copy is removed first. A link that loops is refused the same way. A
    relative link that stays inside the dir is copied. home: see shared_dir()."""
    shared = shared_dir(home)
    if shared is None:
        return []
    dirs = [shared]
    package = package_data_dir()
    if package is not None and package != shared:
        dirs.append(package)
    guard = [(d, manifest(d)) for d in dirs]
    for rel, entry in guard[0][1].items():
        if not entry.startswith("link "):
            continue
        link = shared / rel
        target = _resolved(link, link)
        if not target.is_relative_to(shared):
            raise RuntimeError(
                f"{link} is a link out of the shared RAG data dir, to "
                f"{target}: a test's copy would write there. "
                "Replace the link with the files, or point RAG_INDEX_DIR at the real dir."
            )
        if os.path.isabs(os.readlink(link)):
            raise RuntimeError(
                f"{link} is an absolute link, to {os.readlink(link)}: the copy "
                "would keep it, and a test would write the shared file. "
                "Make the link relative, or replace it with the files."
            )
    private = private_root / "rag-index"
    if shared.is_dir():
        shutil.copytree(shared, private, symlinks=True)
        _owner_writable(private)
        _refuse_links_out_of(private, shared)
    os.environ[ENV] = str(private)
    return guard


def _refuse_links_out_of(private: Path, shared: Path) -> None:
    """Removes the copy and raises, naming the shared link, when a link in the
    copy leads out of it or loops there (one that leaves the shared dir and comes
    back in through another link can lead to itself in the copy). rmtree removes
    a link without following it."""
    top = private.resolve()
    for rel, entry in manifest(private).items():
        if not entry.startswith("link "):
            continue
        try:
            target = _resolved(private / rel, shared / rel)
        except RuntimeError:
            shutil.rmtree(private)
            raise RuntimeError(
                f"{shared / rel} would loop in the test's copy: it leads back "
                "into the shared RAG data dir through another link, and from the "
                "copy that path comes back to the link. Make the link lead "
                "inside the dir without leaving it, or replace it with the files."
            ) from None
        if not target.is_relative_to(top):
            shutil.rmtree(private)
            raise RuntimeError(
                f"{shared / rel} leads out of the test's copy, to {target}: a "
                "test would write there. Make the link lead inside the dir "
                "without leaving it, or replace it with the files."
            )


def _resolved(link: Path, named: Path) -> Path:
    """Where link leads, as resolve() gives it; a dangling link, where it would.
    Raises, naming it as named, when it loops: where it leads can't be checked.
    A loop is a RuntimeError from resolve() before Python 3.13 and ELOOP from
    3.13, where only a strict resolve() reports it."""
    try:
        return link.resolve(strict=True)
    except (RuntimeError, OSError) as e:
        if isinstance(e, OSError) and e.errno != errno.ELOOP:
            return link.resolve()  # not a loop: as before
        raise RuntimeError(
            f"{named} is a link that loops: where a test's copy of it would "
            "lead can't be checked. Remove the loop, or replace the link with "
            "the files."
        ) from None


def _owner_writable(root: Path) -> None:
    """chmod u+w on root and every dir and file under it, so a copy of a
    read-only index (a packaged install, a CI cache) can be written. Links are
    left alone: chmod would follow one out of the copy."""
    root.chmod(root.stat().st_mode | stat.S_IWUSR)
    for top, dirs, files in os.walk(root):
        for name in dirs + files:
            path = Path(top, name)
            if not path.is_symlink():
                path.chmod(path.stat().st_mode | stat.S_IWUSR)


def changed(guard: Guard) -> list[str]:
    """Each file, link or dir added, removed or changed under a shared dir
    since isolate() (the dir itself when it was made or removed)."""
    out = []
    for root, before in guard:
        after = manifest(root)
        for rel in sorted(before.keys() | after.keys()):
            if before.get(rel) != after.get(rel):
                out.append(str(root / rel))
    return out
