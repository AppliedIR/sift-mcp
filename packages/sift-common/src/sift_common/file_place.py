"""Where a file a tool call reads or writes is, and its record in the call's
audit entry.

The records follow the field contract the audit's readers share:
- ``inputs[]``: each read as ``{path, realpath, st_dev, mnt_id}``, with its
  ``sha256`` when it isn't registered evidence (``pending:<job_id>`` while a
  large file is hashed in the background; none for a folder, which a
  run_command records with its ``folder: {files, bytes, sha256}`` digest when
  it's eligible, see ``folder_record``);
- an input that is an image layer (``image_layer``: the raw stream a FUSE
  image tool such as ewfmount or bdemount exposes, larger than the inline
  limit) is never read: it records ``image_layer: {mount_point, size}`` in
  place of a hash. Its bytes are defined by what it was mounted from, which
  the run that mounted it records (``mount: {image, points}``, joined by
  ``mnt_id``); hashing it would read the whole disk through FUSE;
- ``input_registered[]``: a registered evidence file, by its registered path
  and the registry's SHA-256, never read again;
- ``outputs[]``: each written file as ``{path, realpath, st_dev, mnt_id,
  sha256, size, st_ino, mtime_ns}``.
``input_files``/``input_sha256s`` stay for today's readers (``listed``).
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path

from sift_common import file_identity as fi

MOUNTINFO = "/proc/self/mountinfo"


def _unescape(field: str) -> str:
    return (
        field.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
    )


def mounts() -> list[tuple[int, str, str]]:
    """This process's mounts, in order: (mount id, mount point, source)."""
    return [(mid, point, source) for mid, point, _, source in mount_table()]


def mount_table() -> list[tuple[int, str, str, str]]:
    """This process's mounts, in order: (mount id, mount point, filesystem
    type, source)."""
    try:
        lines = Path(MOUNTINFO).read_text().splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        parts = line.split()
        if len(parts) < 5 or "-" not in parts:
            continue
        rest = parts[parts.index("-") + 1 :]
        try:
            out.append(
                (
                    int(parts[0]),
                    _unescape(parts[4]),
                    rest[0] if rest else "",
                    _unescape(rest[1]) if len(rest) > 1 else "",
                )
            )
        except ValueError:
            continue
    return out


def _image_tool_mount(fstype: str, source: str) -> bool:
    """A FUSE mount of an image tool (ewfmount, bdemount, vshadowmount, ...):
    one that names no file or device as its source. A FUSE filesystem driver
    mounted on an image (ntfs-3g on bde1) names that image as its source, and
    its files are ordinary files; fuseblk is a driver on a block device."""
    if fstype != "fuse" and not fstype.startswith("fuse."):
        return False
    return source == "/dev/fuse" or not source.startswith("/")


def image_layer(realpath: str) -> dict | None:
    """``{mount_point, size}`` when ``realpath`` is an image layer: a regular
    file at the top of an image tool's FUSE mount (ewf1, bde1, vss1, ...)
    that is larger than the inline limit. Else None.

    Such a file is a whole disk or volume decoded on every read (decompressed
    from an E01, decrypted from BitLocker), so it is never hashed: the run
    that mounted it records what it came from."""
    best = None
    for _mid, point, fstype, source in mount_table():
        inside = realpath.startswith(point.rstrip("/") + "/")
        if inside and (best is None or len(point) >= len(best[0])):
            best = (point, fstype, source)
    if best is None or not _image_tool_mount(best[1], best[2]):
        return None
    if os.path.dirname(realpath) != best[0].rstrip("/"):
        return None  # image tools expose their streams at the top
    try:
        st = os.stat(realpath)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size <= fi.INLINE_LIMIT:
        return None
    return {"mount_point": best[0], "size": st.st_size}


def mnt_id(realpath: str) -> int | None:
    """The mount id of the mount holding ``realpath`` (the last one mounted
    at the longest matching point)."""
    best, best_len = None, -1
    for mid, point, _ in mounts():
        inside = realpath == point or realpath.startswith(point.rstrip("/") + "/")
        if inside and len(point) >= best_len:
            best, best_len = mid, len(point)
    return best


SYS_BLOCK = "/sys/class/block"
PROC = "/proc"
# Filesystems that are storage of their own (a share, a virtual machine's shared
# folder, memory): a file on one is that file, not a decoded image. Never one
# that shows another folder (overlay, mergerfs, bindfs): that can be an image's
_STORAGE = frozenset({"nfs", "nfs4", "cifs", "smb3", "9p", "virtiofs", "fuse.sshfs",
                      "fuse.rclone", "fuse.vmhgfs-fuse", "vmhgfs", "vboxsf", "prl_fs",
                      "tmpfs", "ramfs"})  # fmt: skip
# FUSE image tools: each serves a stream decoded from the image its command
# line names. Mounted as fuse.<tool>, or (libfuse 2) as fuse from /dev/fuse
_IMAGE_TOOLS = frozenset({"ewfmount", "bdemount", "vshadowmount", "fvdemount",
                          "luksdemount", "qcowmount", "vhdimount", "vmdkmount",
                          "affuse", "xmount"})  # fmt: skip
# Options that take no value (any other option's next word is its value)
_FLAGS = {"qemu-nbd": {"-r", "--read-only", "-s", "--snapshot", "-n", "--nocache",
                       "-t", "--persistent", "--fork", "-v", "--verbose"}}  # fmt: skip
_NO_VALUE = {"-h", "-v", "-V"}


def source_files(mid: int) -> list[str] | None:
    """The real paths of the files at the bottom of mount ``mid``: the last of
    each of its ``source_chains``; [] and None as there."""
    chains = source_chains(mid)
    return None if chains is None else list(dict.fromkeys(c[-1] for c in chains))


def source_chains(mid: int, _above: tuple = ()) -> list[list[str]] | None:
    """The files mount ``mid`` stands on, as real paths: for each file at the
    bottom, the chain of files down to it, nearest first (an E01, then the
    container file its folder is mounted from). Followed through loop devices
    (their backing file), nbd devices and FUSE image tools (the image their
    serving process names), device-mapper (its slaves) and files inside other
    such mounts; a stream an image tool decodes (ewf1, bde1) isn't a file of
    the chain. [] when the mount stands on storage of its own (a disk, a share,
    memory); None when a layer can't be followed (an unknown FUSE type, a
    process or file that can't be read)."""
    row = next(((p, t, s) for m, p, t, s in mount_table() if m == mid), None)
    if row is None or len(_above) > 8:
        return None
    above = (*_above, mid)
    point, fstype, source = row
    if fstype in _STORAGE or (fstype == "zfs" and _pool(source) == _root_pool()):
        return []
    if source == "/dev/fuse" or not source.startswith("/"):  # names no source
        named = fstype[5:] if fstype.startswith("fuse.") else ""
        tools = (
            {named} & _IMAGE_TOOLS
            if named
            else _IMAGE_TOOLS
            if fstype == "fuse"
            else set()
        )
        for pid in (p for p in _listdir(PROC) if p.isdigit()):
            if (found := _served(pid, tools, point, above)) != "other":
                return found
        return None
    if source.startswith("/dev/"):
        return _device(os.path.basename(os.path.realpath(source)), above)
    # a FUSE driver on an image file (ntfs-3g on bde1)
    return _file(source, above) if os.path.isfile(source) else None


def _pool(dataset: str) -> str:
    return dataset.split("/")[0]


def _root_pool() -> str | None:
    """The ZFS pool the system runs from. Another pool can be one imported
    from an image, and its mounts don't say."""
    root = next(((t, s) for _, p, t, s in mount_table() if p == "/"), ("", ""))
    return _pool(root[1]) if root[0] == "zfs" else None


def _listdir(path: str) -> list[str]:
    try:
        return sorted(os.listdir(path))
    except OSError:
        return []


def _read(path: str) -> str | None:
    try:
        return Path(path).read_text()
    except (OSError, UnicodeDecodeError):
        return None


def _device(name: str, above: tuple) -> list[list[str]] | None:
    sysd = os.path.join(SYS_BLOCK, name)
    if os.path.exists(os.path.join(sysd, "partition")):  # its whole device's
        sysd = os.path.dirname(os.path.realpath(sysd))
        name = os.path.basename(sysd)
    backing = _read(os.path.join(sysd, "loop", "backing_file"))
    if backing is not None:
        backing = backing.rstrip("\n")
        return None if backing.endswith(" (deleted)") else _file(backing, above)
    if name.startswith("nbd"):
        pid = (_read(os.path.join(sysd, "pid")) or "").strip()
        found = _served(pid, {"qemu-nbd"}, "/dev/" + name, above) if pid else None
        return None if found == "other" else found
    slaves = _listdir(os.path.join(sysd, "slaves"))
    if slaves:  # device-mapper (LUKS, LVM): every device it is built on
        below = [_device(s, above) for s in slaves]
        return None if None in below else _unique(sum(below, []))
    return [] if os.path.isdir(sysd) else None  # a disk; None: no such device


def _unique(chains: list[list[str]]) -> list[list[str]]:
    return [c for i, c in enumerate(chains) if c not in chains[:i]]


def _file(path: str, above: tuple) -> list[list[str]] | None:
    """A file's chains: itself, then those of the mount holding it. A stream
    an image tool decodes stands for the image it comes from. ``above`` are the
    mounts followed down to here: a file at a path one of them covers is an
    image mounted over its own folder, and what holds it can't be seen."""
    real = os.path.realpath(path)
    held = mnt_id(real)
    if held in above:
        return [[real]]
    below = None if held is None else source_chains(held, above)
    if below is None:
        return None
    if not below:
        return [[real]]
    fstype, source = next((t, s) for m, _p, t, s in mount_table() if m == held)
    return below if _image_tool_mount(fstype, source) else [[real, *c] for c in below]


def _served(pid: str, tools, serves: str, above: tuple):
    """The chains of the files process ``pid`` serves ``serves`` from, when it is one of
    ``tools`` with ``serves`` on its command line; "other" when it isn't."""
    argv = (_read(os.path.join(PROC, pid, "cmdline")) or "").split("\0")[:-1]
    tool = os.path.basename(argv[0]) if argv else ""
    if tool not in tools:
        return "other"
    try:
        cwd = os.readlink(os.path.join(PROC, pid, "cwd"))
    except OSError:
        cwd = None
    args = argv[1:]
    real = [os.path.realpath(os.path.join(cwd or "", a)) if a.startswith("/") or cwd
            else None for a in args]  # fmt: skip
    eq = [
        os.path.realpath(a.split("=", 1)[1]) for a in args if a[:2] == "--" and "=" in a
    ]
    if serves not in real + eq:
        return "other"
    flags = _FLAGS.get(tool, _NO_VALUE)
    out: list[list[str]] | None = None  # None until it names a file or device
    for i, a in enumerate(args):
        prev = args[i - 1] if i else ""
        value = prev.startswith("-") and "=" not in prev and prev not in flags
        if a.startswith("-") or value or real[i] == serves:
            continue
        if real[i] is None:
            return None  # relative, and the process's folder can't be read
        if os.path.isfile(real[i]) or real[i].startswith("/dev/"):
            below = (_device(os.path.basename(real[i]), above)
                     if real[i].startswith("/dev/") else _file(real[i], above))  # fmt: skip
            if below is None:
                return None
            out = (out or []) + below
    return None if out is None else _unique(out)


def place(path) -> dict:
    """The path as given, its realpath, ``st_dev`` and mount id; a path that
    can't be resolved keeps only what could be read."""
    out: dict = {"path": str(path)}
    try:
        real = os.path.realpath(path)
        out["realpath"] = real
        out["st_dev"] = os.stat(real).st_dev
        out["mnt_id"] = mnt_id(real)
    except OSError:
        pass
    return out


def _hash(path: str, case_dir, requested_by: str):
    """The call's hash (``file_identity.hash_for_call``): a HashResult,
    ``pending:<job_id>``, or None (a large file with no case to record its
    job, or one that can't be read)."""
    try:
        r = fi.hash_for_call(
            path,
            case_dir=case_dir or "",
            requested_by=requested_by,
            inline_limit=fi.INLINE_LIMIT,  # read now: the limit in force
        )
    except (OSError, fi.NotRegularFile):
        return None
    return f"pending:{r.job_id}" if isinstance(r, fi.Pending) else r


def _folder_roots(case_dir) -> list[str]:
    """The registered folder roots' realpaths."""
    try:
        registry = json.loads(
            fi.read_regular(Path(case_dir) / "evidence.json").decode()
        )
    except (OSError, ValueError):
        return []
    files = registry.get("files") if isinstance(registry, dict) else registry
    return [os.path.realpath(e["path"]) for e in files if isinstance(e, dict)
            and e.get("kind") == "folder" and isinstance(e.get("path"), str)
            ] if isinstance(files, list) else []  # fmt: skip


def folder_record(case_dir, rec: dict, known=None) -> dict | None:
    """``{files, bytes, sha256}``: each member hashed now for its content (never
    from the registry), and their folder digest. None unless it isn't a folder
    root, is in the case on its mount or in a folder root, crosses no mount,
    holds 1 to FOLDER_FILES files of FOLDER_BYTES or less, and holds no symlink
    (a directory's too: the tool follows it) or special file, with no walk
    error and no member changed while hashed. ``known`` (realpath -> SHA-256:
    files the caller itself wrote and hashed in this run, never the registry)
    gives every member's hash when it holds them all: nothing is hashed, so
    neither the place nor the size bounds apply."""
    real, roots = rec["realpath"], _folder_roots(case_dir)
    case_real = os.path.realpath(case_dir)
    in_case = real.startswith(case_real + os.sep) and rec.get("mnt_id") == mnt_id(
        case_real
    )
    placed = in_case or any(real.startswith(r + os.sep) for r in roots)
    if real in roots or not (placed or known):
        return None
    members, size, errors, all_known = [], 0, [], bool(known)
    try:
        for top, dirs, names in os.walk(real, onerror=errors.append):
            for d in dirs:
                st = os.lstat(os.path.join(top, d))
                if not stat.S_ISDIR(st.st_mode) or st.st_dev != rec["st_dev"]:
                    return None  # a directory symlink, or another filesystem
            for n in names:
                st = os.lstat(os.path.join(top, n))
                if not stat.S_ISREG(st.st_mode):
                    return None  # a symlink or a special file
                members.append(os.path.join(top, n))
                size += st.st_size
                if all_known and members[-1] not in known:
                    if not placed:
                        return None  # not known, and not where a walk may hash
                    all_known = False
        if errors or not members:
            return None
        if all_known:
            pairs = [(p[len(real) + 1 :], known[p]) for p in members]
            return {
                "files": len(pairs),
                "bytes": size,
                "sha256": fi.folder_digest(pairs),
            }
        if len(members) > fi.FOLDER_FILES or size > fi.FOLDER_BYTES:
            return None
        hashed = [fi.hash_file(p) for p in members]  # FileChanged is an OSError
    except (OSError, fi.NotRegularFile):
        return None
    pairs = [
        (p[len(real) + 1 :], h.sha256) for p, h in zip(members, hashed, strict=True)
    ]
    return {"files": len(pairs), "bytes": sum(h.size for h in hashed),
            "sha256": fi.folder_digest(pairs)}  # fmt: skip


def input_record(
    case_dir, path, requested_by: str = "", folder: bool = False, known=None
) -> tuple[dict, dict | None]:
    """``(input, registered)`` for a file or folder a call reads: registered
    evidence links by its path to the registry's hash and isn't read; a
    folder isn't hashed, but with ``folder`` an eligible one gets its digest
    (``folder_record``, with ``known``); any other file is hashed for the call."""
    rec = place(path)
    real = rec.get("realpath")
    if "st_dev" not in rec:
        return rec, None  # gone, or never there
    reg = fi.registered_hash(case_dir, real) if case_dir else None
    if reg:
        return rec, {"path": real, "sha256": reg}
    if layer := image_layer(real):
        rec["image_layer"] = layer  # never read (see the module's notes)
        return rec, None
    if not os.path.isdir(real):
        h = _hash(real, case_dir, requested_by)
        if h is not None:
            rec["sha256"] = h if isinstance(h, str) else h.sha256
    elif folder and case_dir and (digest := folder_record(case_dir, rec, known)):
        rec["folder"] = digest
    return rec, None


def output_records(case_dir, paths, requested_by: str = "") -> list[dict]:
    """The files a call wrote, each hashed with its size, inode and mtime:
    in the call while their summed sizes stay within the inline limit, the
    rest in one background job (``pending:<job_id>``)."""
    paths = [str(p) for p in paths]
    batch = fi.hash_files_for_call(
        [p for p in paths if os.path.isfile(p)],  # a missing one: nothing to hash
        case_dir=case_dir or "",
        requested_by=requested_by,
        inline_limit=fi.INLINE_LIMIT,  # read now: the limit in force
    )
    recs = []
    for p in paths:
        rec = place(p)
        h = batch.done.get(p)
        if h is not None:
            rec.update(
                sha256=h.sha256, size=h.size, st_ino=h.st_ino, mtime_ns=h.mtime_ns
            )
        else:
            if batch.job_id and p in batch.pending:
                rec["sha256"] = f"pending:{batch.job_id}"
            try:
                st = os.stat(p)
                rec.update(size=st.st_size, st_ino=st.st_ino, mtime_ns=st.st_mtime_ns)
            except OSError:
                pass
        recs.append(rec)
    return recs


def output_record(case_dir, path, requested_by: str = "") -> dict:
    """One file a call wrote (see ``output_records``)."""
    return output_records(case_dir, [path], requested_by)[0]


def keep_program(path, folder, check) -> dict | None:
    """``{copy, sha256}``: the script a run runs, copied into its folder
    (``.program/``) as read once, with the copy's hash; None when it's over
    PROGRAM_BYTES, can't be read or copied, or the file opened fails `check`."""
    try:
        with fi.open_regular(path) as f:
            check(os.readlink(f"/proc/self/fd/{f.fileno()}"))
            data = f.read(fi.PROGRAM_BYTES + 1)
        if len(data) > fi.PROGRAM_BYTES:
            return None
        copy = os.path.join(folder, ".program", os.path.basename(path))
        os.makedirs(os.path.dirname(copy), exist_ok=True)
        with open(copy, "xb") as out:
            out.write(data)
    except (OSError, ValueError):
        return None
    return {"copy": copy, "sha256": hashlib.sha256(data).hexdigest()}


def folder_files(path, cap: int | None = None) -> tuple[list[str], str]:
    """``(files, why)``: a folder's regular files, sorted, never through a
    symlink (a linked file or folder isn't one of its files); none, with why,
    when it holds more than ``cap`` (FOLDER_FILES, read now); none, with no
    why, when a folder or file in it can't be read (it's recorded as the
    folder). An audit line has no cap: every file is recorded whole."""
    cap = fi.FOLDER_FILES if cap is None else cap
    out: list[str] = []
    unread: list[OSError] = []  # folders it can't list; a link isn't entered
    for top, dirs, names in os.walk(path, onerror=unread.append):
        dirs.sort()
        for n in sorted(names):
            p = os.path.join(top, n)
            try:
                regular = stat.S_ISREG(os.lstat(p).st_mode)
            except OSError:
                return [], ""
            if regular:
                out.append(p)
                if len(out) > cap:
                    return [], f"more than {cap:,} files (the cap)"
    if unread:
        return [], ""
    return sorted(out), ""


def listed(inputs: list[dict], registered: list[dict]) -> tuple[list[str], list[str]]:
    """``input_files`` and ``input_sha256s`` for today's readers: each input's
    resolved path with its hash (the registry's for registered evidence; ""
    for a folder)."""
    reg = {r["path"]: r["sha256"] for r in registered}
    files = [i.get("realpath") or i["path"] for i in inputs]
    shas = [i.get("sha256") or reg.get(i.get("realpath", ""), "") for i in inputs]
    return files, shas
