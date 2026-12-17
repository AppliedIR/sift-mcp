"""vhir-mount-image: mount a disk image read-only, in one step, and take it
down again.

    vhir-mount-image IMAGE MOUNT_DIR [--recovery-key-file FILE ...]
    vhir-mount-image --unmount MOUNT_DIR [--lazy]

IMAGE is an E01 (and its segments) or a raw image. Every filesystem it can
read is mounted under MOUNT_DIR, read-only, in the order a person would:

1. an E01 is exposed as a raw disk by ewfmount at MOUNT_DIR/ewf (ewf1);
2. the partition table is read with sfdisk;
3. a BitLocker partition is unlocked by bdemount at MOUNT_DIR/pN.bde (bde1),
   with the recovery key from a key file (the 48-digit recovery password; a
   key file may hold several, each is tried), then its NTFS volume is mounted
   by ntfs-3g at MOUNT_DIR/pN;
4. a plain NTFS partition is mounted at MOUNT_DIR/pN by a read-only loop
   mount (sudo), as the evidence ingest does.

Both FUSE image layers are mounted with allow_other, so ntfs-3g and root's
loop mounts can read them. ntfs-3g runs as the user where it is setuid root
(our workstation), and with sudo where it is not (SIFT). What was mounted is kept in
MOUNT_DIR/.vhir-mounts.json, which --unmount reads to take the layers down in
reverse order. A mount that is busy is reported with the processes holding it,
and left mounted unless --lazy is given.

The recovery key is passed to bdemount only: it is never printed or written.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

MANIFEST = ".vhir-mounts.json"
E01_SUFFIXES = (".e01", ".ex01", ".s01", ".l01", ".lx01")
NTFS_OPTIONS = "ro,show_sys_files,streams_interface=windows,allow_other"
# A BitLocker recovery password: eight groups of six digits
RECOVERY_KEY = re.compile(r"(?<!\d)\d{6}(?:-\d{6}){7}(?!\d)")
SIG_BITLOCKER = b"-FVE-FS-"
SIG_NTFS = b"NTFS    "


class Failed(Exception):
    """A step that stops the run: its message says why."""


def _run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True)


def _say(line: str) -> None:
    print(line, flush=True)


def recovery_keys(paths: list[str]) -> list[str]:
    """The recovery passwords in the key files, in order, without repeats.
    A key file saved by Windows is UTF-16; any other is read as UTF-8."""
    keys: list[str] = []
    for p in paths:
        data = Path(p).read_bytes()
        if data.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" in data[:200]:
            text = data.decode("utf-16", errors="ignore")
        else:
            text = data.decode("utf-8", errors="ignore")
        for k in RECOVERY_KEY.findall(text):
            if k not in keys:
                keys.append(k)
    return keys


def partitions(raw: str) -> list[dict]:
    """``[{n, offset, size}]`` from the image's partition table (sfdisk); a
    volume image with no table is one volume at offset 0."""
    r = _run(["sfdisk", "-J", raw])
    try:
        table = json.loads(r.stdout)["partitiontable"]
    except (ValueError, KeyError, TypeError):
        return [{"n": 0, "offset": 0, "size": os.path.getsize(raw)}]
    sector = int(table.get("sectorsize", 512))
    out = []
    for i, p in enumerate(table.get("partitions", []), start=1):
        # sfdisk names a file's partitions FILEpN when FILE ends in a digit (ewf1p3)
        m = re.search(r"\D(\d+)$", str(p.get("node", "")))
        out.append(
            {
                "n": int(m.group(1)) if m else i,
                "offset": int(p["start"]) * sector,
                "size": int(p["size"]) * sector,
            }
        )
    return out


def kind_at(raw: str, offset: int) -> str:
    """What the volume at ``offset`` is, from its boot sector: bitlocker,
    ntfs, or other."""
    with open(raw, "rb") as f:
        f.seek(offset)
        head = f.read(16)
    if head[3:11] == SIG_BITLOCKER:
        return "bitlocker"
    if head[3:11] == SIG_NTFS:
        return "ntfs"
    return "other"


def _manifest(mount_dir: Path) -> Path:
    return mount_dir / MANIFEST


def _save(mount_dir: Path, layers: list[dict]) -> None:
    _manifest(mount_dir).write_text(json.dumps({"layers": layers}, indent=1) + "\n")


def _fuse(layers: list[dict], mount_dir: Path, argv: list[str], point: Path,
          kind: str, stream: str) -> str:  # fmt: skip
    """Mount one FUSE image layer; the path of its stream file."""
    point.mkdir(exist_ok=True)
    r = _run(argv)
    if r.returncode != 0 or not (point / stream).exists():
        try:
            point.rmdir()
        except OSError:
            pass
        raise Failed((r.stderr or r.stdout).strip() or f"{argv[0]} failed")
    layers.append({"kind": kind, "point": str(point), "by": "fuse"})
    _save(mount_dir, layers)
    return str(point / stream)


def mount(image: str, mount_dir: Path, key_files: list[str]) -> int:
    image = os.path.realpath(image)
    if not os.path.isfile(image):
        raise Failed(f"{image}: no such image file")
    mount_dir.mkdir(parents=True, exist_ok=True)
    if _manifest(mount_dir).exists():
        raise Failed(f"{mount_dir} already holds mounts: unmount it first "
                     f"(vhir-mount-image --unmount {mount_dir})")  # fmt: skip
    keys = recovery_keys(key_files)
    layers: list[dict] = []
    if image.lower().endswith(E01_SUFFIXES):
        raw = _fuse(layers, mount_dir,
                    ["ewfmount", "-X", "allow_other", image, str(mount_dir / "ewf")],
                    mount_dir / "ewf", "ewf", "ewf1")  # fmt: skip
        _say(f"E01 exposed as a raw disk: {raw}")
    else:
        raw = image
    mounted = 0
    for part in partitions(raw):
        n, off, size = part["n"], part["offset"], part["size"]
        name = f"p{n}" if n else "vol"
        where = f"partition {n}" if n else "the volume"
        try:
            kind = kind_at(raw, off)
        except OSError as e:
            _say(f"{where}: unreadable at offset {off}: {e}")
            continue
        point = mount_dir / name
        if kind == "bitlocker":
            if not keys:
                _say(f"{where} (offset {off}): BitLocker, locked. Give its recovery "
                     "key with --recovery-key-file")  # fmt: skip
                continue
            bde = None
            for key in keys:
                try:
                    bde = _fuse(layers, mount_dir,
                                ["bdemount", "-X", "allow_other", "-o", str(off),
                                 "-r", key, raw, str(mount_dir / f"{name}.bde")],
                                mount_dir / f"{name}.bde", "bitlocker", "bde1")  # fmt: skip
                    break
                except Failed:
                    continue
            if bde is None:
                _say(f"{where} (offset {off}): BitLocker; no recovery key given "
                     "unlocks it")  # fmt: skip
                continue
            point.mkdir(exist_ok=True)
            argv = ["ntfs-3g", "-o", NTFS_OPTIONS, bde, str(point)]
            r, by = _run(argv), "fuse"
            if r.returncode != 0:
                # Ubuntu installs ntfs-3g without setuid root (SIFT does), so
                # a user's mount is refused; root's works, as the loop mount
                # of a plain NTFS partition below does
                first = (r.stderr or r.stdout).strip()
                r, by = _run(["sudo", "-n", *argv]), "sudo"
                if r.returncode != 0:
                    _say(f"{where}: unlocked at {bde}, but its NTFS volume "
                         f"didn't mount: {first}; with sudo: "
                         f"{(r.stderr or r.stdout).strip()}")  # fmt: skip
                    continue
            layers.append({"kind": "ntfs", "point": str(point), "by": by})
            _save(mount_dir, layers)
            _say(f"{where} (offset {off}): BitLocker unlocked, NTFS mounted "
                 f"read-only at {point}")  # fmt: skip
            mounted += 1
        elif kind == "ntfs":
            point.mkdir(exist_ok=True)
            opts = f"ro,loop,noexec,offset={off}" + (f",sizelimit={size}" if n else "")
            r = _run(["sudo", "-n", "mount", "-o", opts, raw, str(point)])
            if r.returncode != 0:
                _say(f"{where} (offset {off}): NTFS, not mounted: "
                     f"{(r.stderr or r.stdout).strip()}")  # fmt: skip
                continue
            layers.append({"kind": "ntfs", "point": str(point), "by": "sudo"})
            _save(mount_dir, layers)
            _say(f"{where} (offset {off}): NTFS mounted read-only at {point}")
            mounted += 1
        else:
            _say(f"{where} (offset {off}): not BitLocker or NTFS, not mounted; "
                 f"read it with the Sleuth Kit at offset {off}")  # fmt: skip
    if not layers:
        try:
            _manifest(mount_dir).unlink()
        except OSError:
            pass
    _say(f"Unmount with: vhir-mount-image --unmount {mount_dir}")
    return 0 if mounted else 1


def holders(point: str) -> list[str]:
    """``PID name`` of each process with a file, folder or map open under
    ``point`` (fuser isn't always installed)."""
    prefix = point.rstrip("/") + "/"
    out = []
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return out
    for pid in pids:
        base = f"/proc/{pid}"
        links = []
        try:
            links = [os.readlink(f"{base}/fd/{fd}") for fd in os.listdir(f"{base}/fd")]
        except OSError:
            pass
        for extra in ("cwd", "root"):
            try:
                links.append(os.readlink(f"{base}/{extra}"))
            except OSError:
                pass
        if any(x == point or x.startswith(prefix) for x in links):
            try:
                name = Path(f"{base}/comm").read_text().strip()
            except OSError:
                name = "?"
            out.append(f"{pid} {name}")
    return out


def unmount(mount_dir: Path, lazy: bool) -> int:
    try:
        layers = json.loads(_manifest(mount_dir).read_text())["layers"]
    except (OSError, ValueError, KeyError):
        raise Failed(f"{mount_dir}: no {MANIFEST}, so nothing this tool "
                     "mounted is there") from None  # fmt: skip
    left: list[dict] = []
    for layer in reversed(layers):
        point = layer["point"]
        if layer["by"] == "sudo":
            argv = ["sudo", "-n", "umount", *(["-l"] if lazy else []), point]
        else:
            argv = ["fusermount", "-uz" if lazy else "-u", point]
        r = _run(argv)
        if r.returncode != 0:
            msg = (r.stderr or r.stdout).strip()
            who = holders(point)
            _say(f"{point}: not unmounted: {msg}"
                 + (f"; held by {', '.join(who)}" if who else ""))  # fmt: skip
            left.append(layer)
            continue
        try:
            Path(point).rmdir()
        except OSError:
            pass
        _say(f"{point}: unmounted")
    if left:
        _save(mount_dir, list(reversed(left)))
        _say("Some layers are still mounted (above). Run again once they're "
             "free, or with --lazy to detach them now")  # fmt: skip
        return 1
    _manifest(mount_dir).unlink()
    return 0


def _version() -> str:
    from importlib.metadata import PackageNotFoundError, version

    try:
        return version("sift-mcp")
    except PackageNotFoundError:
        return "unknown"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="vhir-mount-image",
        description="Mount a disk image (E01 or raw; BitLocker and NTFS) "
        "read-only under one folder, or unmount it.",
    )
    ap.add_argument("image", nargs="?", help="the E01 or raw image")
    ap.add_argument("mount_dir", help="the folder to mount it under")
    ap.add_argument("--recovery-key-file", action="append", default=[],
                    metavar="FILE", help="a file holding a BitLocker recovery key "
                    "(48 digits); may be given more than once")  # fmt: skip
    ap.add_argument("--unmount", action="store_true",
                    help="unmount what this tool mounted under MOUNT_DIR")  # fmt: skip
    ap.add_argument("--lazy", action="store_true",
                    help="with --unmount: detach busy mounts now (umount -l)")  # fmt: skip
    ap.add_argument("--version", action="version", version=f"%(prog)s {_version()}")
    a = ap.parse_args(argv)
    try:
        if a.unmount:
            if a.image:
                ap.error("--unmount takes only MOUNT_DIR")
            return unmount(Path(a.mount_dir), a.lazy)
        if not a.image:
            ap.error("give the IMAGE and the MOUNT_DIR")
        return mount(a.image, Path(a.mount_dir).absolute(), a.recovery_key_file)
    except Failed as e:
        print(f"vhir-mount-image: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
