"""vhir-mount-image: mount a disk image read-only, in one step, and take it
down again.

    vhir-mount-image IMAGE MOUNT_DIR [--recovery-key-file FILE ...]
    vhir-mount-image --unmount MOUNT_DIR [--lazy]

IMAGE is an E01 (and its segments), a VHDX or VHD (as KAPE writes its
triage collections), or a raw image. Every filesystem it can read is mounted
under MOUNT_DIR, read-only, in the order a person would:

1. an E01 is exposed as a raw disk by ewfmount at MOUNT_DIR/ewf (ewf1), a
   VHDX or VHD by vhdimount at MOUNT_DIR/vhdi (vhdi1);
2. the partition table is read with sfdisk;
3. a BitLocker partition is unlocked by bdemount at MOUNT_DIR/pN.bde (bde1),
   with the recovery key from a key file (the 48-digit recovery password; a
   key file may hold several, each is tried), then the volume inside it is
   mounted at MOUNT_DIR/pN: NTFS by ntfs-3g, any other by a loop mount;
4. every other partition is mounted at MOUNT_DIR/pN by a read-only loop
   mount (sudo), whatever its filesystem (NTFS, ext4, FAT, exFAT, HFS+ ...),
   as the evidence ingest does; one with no filesystem to mount (swap, LVM,
   LUKS, an extended container, a reserved partition) is named and skipped.
   An image with no partition table is one volume, at MOUNT_DIR/vol.

Every mount is read-only, nosuid, nodev and noexec: nothing on the evidence
runs or acts as a device here. Both FUSE image layers are mounted with
allow_other, so ntfs-3g and root's loop mounts can read them. ntfs-3g runs as
the user where it is setuid root, and with sudo where it is not (Ubuntu's,
as on SIFT). A mount point is never a symbolic link or a folder holding
files. What was mounted is kept in MOUNT_DIR/.vhir-mounts.json, which
--unmount reads to take the layers down in reverse order; it takes down only
points directly inside MOUNT_DIR that are mounted. A mount that is busy is
reported with the processes holding it, and left mounted unless --lazy is
given.

The recovery key is passed to bdemount only: this tool never prints or
writes it. bdemount keeps it on its command line while mounted, so a process
listing could show it; run_command hides it in every output it records.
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
# Container formats exposed as a raw disk by a libyal FUSE tool, by file suffix:
# (suffixes, tool, folder under MOUNT_DIR, its stream file, what to call it).
# A KAPE VHDX's NTFS boot sector lacks its jump bytes and 0x55AA signature: the
# Sleuth Kit and 7-Zip can't read it, ntfs-3g mounts it.
CONTAINERS = (
    (E01_SUFFIXES, "ewfmount", "ewf", "ewf1", "E01"),
    ((".vhdx", ".vhd"), "vhdimount", "vhdi", "vhdi1", "VHD"),
)
# Where a missing tool comes from. Ubuntu's own builds don't work here: its
# ewfmount aborts on -X, its vhdimount has no FUSE ("No sub system to mount")
PACKAGES = {
    "ewfmount": "libyal's libewf built with FUSE; on SIFT, GIFT's libewf-tools",
    "vhdimount": "libyal's libvhdi built with FUSE; on SIFT, GIFT's libvhdi-tools",
}
# nosuid,nodev,noexec: a program or device file on the evidence is never live
# on this machine (a mount made with sudo gets none of them by default)
NTFS_OPTIONS = (
    "ro,nosuid,nodev,noexec,show_sys_files,streams_interface=windows,allow_other"
)
LOOP_OPTIONS = "ro,loop,noexec,nosuid,nodev"
# a filesystem whose journal a read-only mount would otherwise replay
FS_OPTIONS = {"ext3": "noload", "ext4": "noload", "xfs": "norecovery"}
# partitions that hold no filesystem to mount, by sfdisk's type: MBR ids for
# extended containers, swap and LVM; GPT type GUIDs for Microsoft reserved,
# BIOS boot, Linux swap and Linux LVM. LVM is never loop-mounted: the analysis
# host's udev and lvm2 could activate the evidence's volume group
SKIP_TYPES = {
    "5", "f", "85", "82", "8e",
    "e3c9e316-0b5c-4db8-817d-f92df00215ae",
    "21686148-6449-6e6f-744e-656564454649",
    "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f",
    "e6d6d379-f507-44c2-a23c-238f2a3df928",
}  # fmt: skip
# A BitLocker recovery password: eight groups of six digits
RECOVERY_KEY = re.compile(r"(?<!\d)\d{6}(?:-\d{6}){7}(?!\d)")
SIG_BITLOCKER = b"-FVE-FS-"
SIG_NTFS = b"NTFS    "


class Failed(Exception):
    """A step that stops the run: its message says why."""


def _run(argv: list[str]) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, capture_output=True, text=True)
    except FileNotFoundError:
        tool = argv[2] if argv[:2] == ["sudo", "-n"] else argv[0]
        pkg = PACKAGES.get(tool)
        raise Failed(f"{tool} isn't installed"
                     + (f": it comes with {pkg}" if pkg else "")) from None  # fmt: skip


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
    if not table.get("partitions"):  # a table with nothing in it: one volume
        return [{"n": 0, "offset": 0, "size": os.path.getsize(raw), "type": ""}]
    for i, p in enumerate(table.get("partitions", []), start=1):
        # sfdisk names a file's partitions FILEpN when FILE ends in a digit (ewf1p3)
        m = re.search(r"\D(\d+)$", str(p.get("node", "")))
        out.append(
            {
                "n": int(m.group(1)) if m else i,
                "offset": int(p["start"]) * sector,
                "size": int(p["size"]) * sector,
                "type": str(p.get("type", "")).lower(),
            }
        )
    return out


def kind_at(raw: str, offset: int) -> str:
    """What the volume at ``offset`` is, from its first sectors: bitlocker,
    ntfs, lvm, luks, swap, or other."""
    with open(raw, "rb") as f:
        f.seek(offset)
        head = f.read(4096)
    if head[3:11] == SIG_BITLOCKER:
        return "bitlocker"
    if head[3:11] == SIG_NTFS:
        return "ntfs"
    if head[512:520] == b"LABELONE":
        return "lvm"
    if head[:6] == b"LUKS\xba\xbe":
        return "luks"
    if head[4086:4096] in (b"SWAPSPACE2", b"SWAP-SPACE"):
        return "swap"
    return "other"


def fs_type(raw: str, offset: int, size: int | None) -> str | None:
    """The filesystem blkid finds at ``offset``: "" when it finds none, None
    when there is no blkid to ask."""
    argv = ["blkid", "-p", "-o", "value", "-s", "TYPE", "-O", str(offset)]
    try:
        r = _run(argv + (["-S", str(size)] if size else []) + [raw])
    except OSError:
        return None
    return r.stdout.strip() if r.returncode == 0 else ""


def _fresh_point(point: Path) -> None:
    """Make ``point`` to mount on: never a symbolic link (the mount would land
    where it leads), never a folder that holds files (the mount would hide
    them)."""
    if point.is_symlink():
        raise Failed(f"{point} is a symbolic link: not mounted on")
    if point.exists():
        if not point.is_dir() or any(point.iterdir()):
            raise Failed(f"{point} already holds files: not mounted on")
        return
    point.mkdir()


def _manifest(mount_dir: Path) -> Path:
    return mount_dir / MANIFEST


def _save(mount_dir: Path, layers: list[dict]) -> None:
    _manifest(mount_dir).write_text(json.dumps({"layers": layers}, indent=1) + "\n")


def _fuse(layers: list[dict], mount_dir: Path, argv: list[str], point: Path,
          kind: str, stream: str) -> str:  # fmt: skip
    """Mount one FUSE image layer; the path of its stream file."""
    _fresh_point(point)
    try:
        r = _run(argv)
        if r.returncode != 0 or not (point / stream).exists():
            raise Failed((r.stderr or r.stdout).strip() or f"{argv[0]} failed")
    except Failed:
        try:
            point.rmdir()
        except OSError:
            pass
        raise
    layers.append({"kind": kind, "point": str(point), "by": "fuse"})
    _save(mount_dir, layers)
    return str(point / stream)


def _ntfs3g(layers: list[dict], mount_dir: Path, volume: str, point: Path) -> None:
    """Mount an NTFS volume (an unlocked BitLocker stream) with ntfs-3g."""
    _fresh_point(point)
    argv = ["ntfs-3g", "-o", NTFS_OPTIONS, volume, str(point)]
    r, by = _run(argv), "fuse"
    if r.returncode != 0:
        # Ubuntu installs ntfs-3g without setuid root (SIFT does), so a user's
        # mount is refused; root's works, as the loop mounts do
        first = (r.stderr or r.stdout).strip()
        r, by = _run(["sudo", "-n", *argv]), "sudo"
        if r.returncode != 0:
            _drop_point(point)
            raise Failed(
                f"ntfs-3g: {first}; with sudo: {(r.stderr or r.stdout).strip()}"
            )
    layers.append({"kind": "ntfs", "point": str(point), "by": by})
    _save(mount_dir, layers)


def _loop(layers: list[dict], mount_dir: Path, src: str, off: int,
          size: int | None, point: Path) -> str:  # fmt: skip
    """Mount the filesystem at ``off`` in ``src`` read-only through a loop
    device (sudo), whatever its type; the type mounted."""
    found = fs_type(src, off, size)
    if found == "":
        raise Failed("blkid finds no filesystem")
    fs = found or ""
    opts = ",".join(
        x for x in (LOOP_OPTIONS, f"offset={off}" if off else "",
                    f"sizelimit={size}" if size else "", FS_OPTIONS.get(fs, ""))
        if x
    )  # fmt: skip
    _fresh_point(point)
    r = _run(["sudo", "-n", "mount", "-o", opts, "--", src, str(point)])
    if r.returncode != 0:
        _drop_point(point)
        raise Failed(f"{fs or 'no filesystem found'}: {(r.stderr or r.stdout).strip()}")
    layers.append({"kind": fs or "volume", "point": str(point), "by": "sudo"})
    _save(mount_dir, layers)
    return fs.upper() if fs == "ntfs" else (fs or "a filesystem")


def _drop_point(point: Path) -> None:
    try:
        point.rmdir()
    except OSError:
        pass


# A known limit (bdemount takes the key only on its command line): said
# whenever a BitLocker volume is left unlocked
KEY_IN_PS = (
    "WARNING: while a BitLocker volume stays unlocked, its recovery key is on "
    "bdemount's command line: any user or program on this machine can read it "
    "from the process list, and a host that records process command lines "
    "(EDR, auditd, Sysmon for Linux) logs it. Valhuntir hides it in what its "
    "own runs output. Unmount as soon as you are done."
)

FUSE_CONF = "/etc/fuse.conf"
NEEDS_ALLOW_OTHER = (
    "FUSE lets a user mount with allow_other only when /etc/fuse.conf has the "
    "line user_allow_other (stock SIFT doesn't). The examiner adds it once, as "
    "root: echo user_allow_other | sudo tee -a /etc/fuse.conf"
)


def allow_other_ok() -> bool:
    """Whether this user may mount FUSE with allow_other: root, or
    user_allow_other set in /etc/fuse.conf."""
    if os.geteuid() == 0:
        return True
    try:
        lines = Path(FUSE_CONF).read_text().splitlines()
    except OSError:
        return False
    return any(ln.strip() == "user_allow_other" for ln in lines)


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
    # allow_other lets root's loop mounts and ntfs-3g read a FUSE layer. Without
    # user_allow_other, ewfmount and vhdimount run with sudo, as the ingest's
    # ewfmount does; bdemount never does (sudo logs its command line, recovery
    # key and all)
    allow_other = allow_other_ok()
    raw = image
    for suffixes, tool, folder, stream, what in CONTAINERS:
        if not image.lower().endswith(suffixes):
            continue
        argv = [tool, "-X", "allow_other", image, str(mount_dir / folder)]
        raw = _fuse(layers, mount_dir, argv if allow_other else ["sudo", "-n", *argv],
                    mount_dir / folder, folder, stream)  # fmt: skip
        if not allow_other:
            layers[-1]["by"] = "sudo"
            _save(mount_dir, layers)
        _say(f"{what} exposed as a raw disk: {raw}")
        break
    mounted = 0
    for part in partitions(raw):
        n, off, size = part["n"], part["offset"], part["size"]
        name = f"p{n}" if n else "vol"
        where = f"partition {n}" if n else "the volume"
        sectors = f"Sleuth Kit offset -o {off // 512}"
        try:
            kind = kind_at(raw, off)
        except OSError as e:
            _say(f"{where}: unreadable at offset {off}: {e}")
            continue
        if part.get("type") in SKIP_TYPES or kind in ("lvm", "luks", "swap"):
            what = kind if kind in ("lvm", "luks", "swap") else f"type {part['type']}"
            _say(f"{where} (offset {off}): {what}, no filesystem to mount; "
                 f"read it from the image ({sectors})")  # fmt: skip
            continue
        point = mount_dir / name
        try:
            if kind == "bitlocker":
                if not keys:
                    _say(f"{where} (offset {off}): BitLocker, locked. Give its "
                         "recovery key with --recovery-key-file")  # fmt: skip
                    continue
                if not allow_other:
                    _say(f"{where} (offset {off}): BitLocker, not unlocked: "
                         f"{NEEDS_ALLOW_OTHER}")  # fmt: skip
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
                    _say(f"{where} (offset {off}): BitLocker; no recovery key "
                         "given unlocks it")  # fmt: skip
                    continue
                if kind_at(bde, 0) == "ntfs":
                    _ntfs3g(layers, mount_dir, bde, point)
                    what = "NTFS"
                else:
                    what = _loop(layers, mount_dir, bde, 0, None, point)
                _say(f"{where} (offset {off}): BitLocker unlocked, {what} "
                     f"mounted read-only at {point}")  # fmt: skip
            else:
                what = _loop(layers, mount_dir, raw, off, size if n else None, point)
                _say(f"{where} (offset {off}): {what} mounted read-only at {point}")
            mounted += 1
        except Failed as e:
            _say(f"{where} (offset {off}): not mounted: {e} ({sectors})")
            continue
    if not layers:
        try:
            _manifest(mount_dir).unlink()
        except OSError:
            pass
    if any(layer.get("kind") == "bitlocker" for layer in layers):
        _say(KEY_IN_PS)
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


def _live_points() -> set[str]:
    """The realpaths of the mount points there are now."""
    from sift_common import file_place

    return {os.path.realpath(point) for _, point, _ in file_place.mounts()}


def unmount(mount_dir: Path, lazy: bool) -> int:
    try:
        layers = json.loads(_manifest(mount_dir).read_text())["layers"]
    except (OSError, ValueError, KeyError):
        raise Failed(f"{mount_dir}: no {MANIFEST}, so nothing this tool "
                     "mounted is there") from None  # fmt: skip
    # The manifest is a plain file in the case folder: a layer is taken down
    # only if its point is directly inside MOUNT_DIR and mounted now
    inside = os.path.realpath(mount_dir)
    live = _live_points()
    left: list[dict] = []
    for layer in reversed(layers):
        point = str(layer.get("point", "")) if isinstance(layer, dict) else ""
        real = os.path.realpath(point) if point else ""
        if not real or os.path.dirname(real) != inside:
            _say(f"{point or '(no point)'}: not inside {mount_dir}; left alone")
            continue
        if real not in live:
            _drop_point(Path(real))
            _say(f"{point}: not mounted")
            continue
        if layer.get("by") == "sudo":
            argv = ["sudo", "-n", "umount", *(["-l"] if lazy else []), "--", real]
        else:
            argv = ["fusermount", "-uz" if lazy else "-u", "--", real]
        r = _run(argv)
        if r.returncode != 0:
            msg = (r.stderr or r.stdout).strip()
            who = holders(point)
            _say(f"{point}: not unmounted: {msg}"
                 + (f"; held by {', '.join(who)}" if who else ""))  # fmt: skip
            left.append(layer)
            continue
        _drop_point(Path(real))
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
        description="Mount a disk image (E01, VHDX, VHD or raw; BitLocker and NTFS) "
        "read-only under one folder, or unmount it.",
    )
    ap.add_argument("image", nargs="?", help="the E01, VHDX, VHD or raw image")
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
