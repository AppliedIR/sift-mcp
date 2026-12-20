"""The mount and umount records of a run_command call.

A mount tool's run records the image it mounted and every mount point that
appeared while it ran, each as ``/proc/self/mountinfo`` shows it, with the
real path of the file at its bottom, read at mount time (through loop, nbd,
device-mapper and FUSE image layers; null on a disk or share, or when a layer
can't be followed), and every file on the way down to it, nearest first
(``source_chains``: an image kept on a mounted container file is not the bottom):
``mount: {image, points: [{target, realpath, st_dev, mnt_id, source_file,
source_chains}]}``.
Whether one of those files is evidence is for a reader to check when it reads. An umount's
run records the mount it is about to remove, read before it runs:
``umount: {realpath, mnt_id}``. A reader pairs the two by realpath and mount
id. Mount points are never hashed.
"""

from __future__ import annotations

import os

from sift_common import file_place

from sift_mcp import command_files
from sift_mcp.security import unwrap

MOUNT_TOOLS = frozenset(
    {
        "ewfmount",
        "mount",
        "qemu-nbd",
        "xmount",
        "losetup",
        # libyal's FUSE image tools: each exposes a decoded stream (bde1, vss1, ...)
        "bdemount",
        "vshadowmount",
        "fvdemount",
        "luksdemount",
        "qcowmount",
        "vhdimount",
        "vmdkmount",
        "affuse",
        # FUSE filesystem drivers mounted on an image file
        "ntfs-3g",
        "mount.ntfs",
        "mount.ntfs-3g",
        # E01 -> BitLocker -> NTFS in one run: its mounts are under its target
        "vhir-mount-image",
    }
)
# Tools whose mount points are folders inside the target they're given
_NESTED = frozenset({"vhir-mount-image"})
_FUSERMOUNT = frozenset({"fusermount", "fusermount3"})


def tool_of(command: list[str]) -> tuple[str, list[str]]:
    """The tool a command runs, past any wrapper (sudo, timeout, ...), and
    its arguments."""
    cmd = unwrap(command)
    if not cmd:
        return "", []
    return os.path.basename(cmd[0]), cmd[1:]


def is_mount(command: list[str]) -> bool:
    return tool_of(command)[0] in MOUNT_TOOLS


def _is_umount(name: str, args: list[str]) -> bool:
    if name == "umount":
        return True
    if name in _NESTED:
        return "--unmount" in args
    return name in _FUSERMOUNT and any(
        a.startswith("-") and not a.startswith("--") and "u" in a[1:] for a in args
    )


def _positionals(args: list[str]) -> list[str]:
    return [a for a in args if a and not a.startswith("-")]


def mounted() -> dict[int, str]:
    """The mounts there are now: mount id -> mount point."""
    return {mid: point for mid, point, _ in file_place.mounts()}


def mount_record(command, before: dict[int, str], inputs, registered, base=None):
    """``{image, points}`` for a mount tool's successful run, or None when it
    named no image and nothing was mounted. ``before`` is :func:`mounted`
    taken just before the run."""
    name, args = tool_of(command)
    if name not in MOUNT_TOOLS:
        return None
    reg = {r["path"] for r in registered}
    image = next(
        (
            i.get("realpath")
            for i in inputs
            if i.get("found") != "declared"
            and (i.get("realpath") in reg or os.path.isfile(i.get("realpath") or ""))
        ),
        None,
    )
    # mount's --target=X too (--target X leaves X as a positional)
    targets = _positionals(args)
    targets += [a.split("=", 1)[1] for a in args if a.startswith("--target=")]
    named = {os.path.realpath(command_files.absolute(a, base)): a for a in targets}
    nested = name in _NESTED
    points = []
    for mid, point, _ in file_place.mounts():
        real = os.path.realpath(point)
        # only this command's own targets: another run may mount at the same
        # time. A nested tool's are the folders inside the target it was given
        target = named.get(real)
        if target is None and nested:
            target = next(
                (a for n, a in named.items() if real.startswith(n.rstrip("/") + "/")),
                None,
            )
        if mid in before or target is None:
            continue
        p: dict = {"target": target, "realpath": real}
        try:
            p["st_dev"] = os.stat(real).st_dev
        except OSError:
            p["st_dev"] = None
        p["mnt_id"] = mid
        chains = file_place.source_chains(mid) or []
        p["source_file"] = chains[0][-1] if chains else None
        p["source_chains"] = chains
        points.append(p)
    if image is None and not points:
        return None
    return {"image": image, "points": points}


def umount_record(command, base=None):
    """``{realpath, mnt_id}`` of the mount an umount (or ``fusermount -u``) is
    about to remove, read before it runs; None for any other command. A
    target that is a device names the mount whose source it is."""
    name, args = tool_of(command)
    if not _is_umount(name, args):
        return None
    targets = _positionals(args)
    if not targets:
        return None
    real = os.path.realpath(command_files.absolute(targets[-1], base))
    if name in _NESTED:  # it removes every mount inside the folder it's given
        inside = [
            {"realpath": os.path.realpath(point), "mnt_id": mid}
            for mid, point, _ in file_place.mounts()
            if os.path.realpath(point).startswith(real.rstrip("/") + "/")
        ]
        return {"realpath": real, "mnt_id": None, "points": inside}
    found = None
    for mid, point, source in file_place.mounts():  # the last one mounted wins
        if os.path.realpath(point) == real or (
            source.startswith("/") and os.path.realpath(source) == real
        ):
            found = (os.path.realpath(point), mid)
    if found is None:
        return {"realpath": real, "mnt_id": None}
    return {"realpath": found[0], "mnt_id": found[1]}


def umount_done(record, ok: bool = True):
    """What an umount's run did take down, read after it ran, whatever its
    exit code: the record with only the points no longer mounted (a nested
    tool's), the record when its mount is gone (any other), or None when
    nothing came down."""
    if not record:
        return None
    now = {mid for mid, _, _ in file_place.mounts()}
    if "points" in record:
        gone = [p for p in record["points"] if p.get("mnt_id") not in now]
        return {**record, "points": gone} if gone else None
    mid = record.get("mnt_id")
    if mid is None:  # nothing was mounted there when it ran: as before, on success
        return record if ok else None
    return record if mid not in now else None
