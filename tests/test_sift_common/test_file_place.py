"""Where a file is: its mount, read from /proc/self/mountinfo."""

import pytest
from sift_common import file_place

MOUNTINFO = (
    "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
    "40 22 0:35 / /mnt/case\\040one rw - fuse.ewfmount ewfmount rw\n"
    "41 40 7:0 / /mnt/case\\040one/fs ro - ntfs3 /dev/loop0 ro\n"
    "42 22 7:1 / /mnt/case ro - ntfs3 /dev/loop1 ro\n"
)


def _info(tmp_path, monkeypatch, text=MOUNTINFO):
    f = tmp_path / "mountinfo"
    f.write_text(text)
    monkeypatch.setattr(file_place, "MOUNTINFO", str(f))


def test_mounts_are_read_with_their_points_unescaped(tmp_path, monkeypatch):
    _info(tmp_path, monkeypatch)
    assert file_place.mounts()[1] == (40, "/mnt/case one", "ewfmount")
    assert file_place.mounts()[2] == (41, "/mnt/case one/fs", "/dev/loop0")


def test_a_path_is_on_the_longest_mount_point_holding_it(tmp_path, monkeypatch):
    _info(tmp_path, monkeypatch)
    assert file_place.mnt_id("/mnt/case one/fs/Windows/a.evtx") == 41
    assert file_place.mnt_id("/mnt/case one/ewf1") == 40
    assert file_place.mnt_id("/mnt/case/x") == 42
    assert file_place.mnt_id("/mnt/caseX/x") == 22  # a prefix that isn't a folder


def test_the_last_mount_on_a_point_holds_it(tmp_path, monkeypatch):
    _info(
        tmp_path,
        monkeypatch,
        MOUNTINFO + "43 42 7:2 / /mnt/case ro - ext4 /dev/loop2 ro\n",
    )
    assert file_place.mnt_id("/mnt/case/x") == 43


def test_no_mountinfo_gives_no_mount_id(tmp_path, monkeypatch):
    monkeypatch.setattr(file_place, "MOUNTINFO", str(tmp_path / "none"))
    assert file_place.mnt_id("/x") is None and file_place.mounts() == []


# The files at the bottom of a mount, read from a stand-in /sys and /proc
ROOT = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"


def _layers(tmp_path, monkeypatch, rows, devices=(), procs=()):
    """A mount table, block devices {name: {file: text}} (a "parent" entry
    makes the name a partition of that device) and processes (pid, argv, cwd)."""
    sysb, dev = tmp_path / "sys" / "class" / "block", tmp_path / "sys" / "devices"
    sysb.mkdir(parents=True)
    for name, files in {"sda": {}, "sda1": {"parent": "sda"}, **dict(devices)}.items():
        files = dict(files)
        parent = files.pop("parent", None)
        d = dev / parent / name if parent else dev / name
        d.mkdir(parents=True, exist_ok=True)
        if parent:
            (d / "partition").write_text("1\n")
        for rel, text in files.items():
            (d / rel).parent.mkdir(parents=True, exist_ok=True)
            (d / rel).write_text(text)
        (sysb / name).symlink_to(d)
    proc = tmp_path / "proc"
    proc.mkdir()
    for pid, argv, cwd in procs:
        (proc / pid).mkdir()
        (proc / pid / "cmdline").write_text("\0".join(argv) + "\0")
        if cwd:
            (proc / pid / "cwd").symlink_to(cwd)
    _info(tmp_path, monkeypatch, ROOT + "".join(rows))
    monkeypatch.setattr(file_place, "SYS_BLOCK", str(sysb))
    monkeypatch.setattr(file_place, "PROC", str(proc))


def _files(tmp_path, *names):
    out = []
    for n in names:
        p = tmp_path / "case" / n
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"x")
        out.append(str(p))
    return out


def test_a_loop_partition_leads_to_its_backing_file(tmp_path, monkeypatch):
    (img,) = _files(tmp_path, "work/disk.raw")
    _layers(
        tmp_path,
        monkeypatch,
        [f"50 22 7:1 / {tmp_path}/m ro - ext4 /dev/loop0p1 ro\n"],
        {"loop0": {"loop/backing_file": img + "\n"}, "loop0p1": {"parent": "loop0"}},
    )
    assert file_place.source_files(50) == [img]


def test_a_loop_on_an_e01_stream_leads_through_ewfmount_to_the_e01(
    tmp_path, monkeypatch
):
    (e01,) = _files(tmp_path, "evidence/H.E01")
    ewf = tmp_path / "case" / "mnt" / "ewf"
    ewf.mkdir(parents=True)
    (ewf / "ewf1").write_bytes(b"raw")
    rows = [
        f"50 22 0:50 / {ewf} ro - fuse.ewfmount ewfmount ro\n",
        f"51 22 7:1 / {tmp_path}/case/evidence/p1 ro - ntfs3 /dev/loop1 ro\n",
    ]
    _layers(
        tmp_path,
        monkeypatch,
        rows,
        {"loop1": {"loop/backing_file": f"{ewf}/ewf1\n"}},
        [("700", ["ewfmount", "-X", "allow_other", e01, str(ewf)], None)],
    )
    assert file_place.source_files(51) == [e01]
    assert file_place.source_files(50) == [e01]


def test_luks_through_device_mapper_and_loop_leads_to_the_file(tmp_path, monkeypatch):
    (img,) = _files(tmp_path, "evidence/luks.img")
    _layers(
        tmp_path,
        monkeypatch,
        [f"50 22 253:0 / {tmp_path}/x ro - ext4 /dev/dm-0 ro\n"],
        {"loop2": {"loop/backing_file": img}, "dm-0": {"slaves/loop2": ""}},
    )
    assert file_place.source_files(50) == [img]


def test_an_nbd_device_leads_to_the_image_its_process_serves(tmp_path, monkeypatch):
    (vmdk,) = _files(tmp_path, "evidence/d.vmdk")
    _layers(
        tmp_path,
        monkeypatch,
        [f"50 22 43:1 / {tmp_path}/x ro - ntfs3 /dev/nbd0p1 ro\n"],
        {"nbd0": {"pid": "800\n"}, "nbd0p1": {"parent": "nbd0"}},
        [
            (
                "800",
                ["qemu-nbd", "-r", "-c", "/dev/nbd0", "d.vmdk"],
                f"{tmp_path}/case/evidence",
            )
        ],
    )
    assert file_place.source_files(50) == [vmdk]


# How a FUSE image tool's mount looks: with its own type (libfuse 3), or as
# plain fuse from /dev/fuse (libfuse 2, as the Workstation's libyal tools)
TYPES = {"own type": ("fuse.ewfmount ewfmount", "fuse.bdemount bdemount"),
         "plain fuse": ("fuse /dev/fuse", "fuse /dev/fuse")}  # fmt: skip


@pytest.mark.parametrize("types", list(TYPES))
def test_the_mount_image_chain_leads_from_ntfs_3g_to_the_e01(
    tmp_path, monkeypatch, types
):
    ewf_type, bde_type = TYPES[types]
    (e01, key) = _files(tmp_path, "evidence/H.E01", "keys/k.bek")
    m = tmp_path / "case" / "mnt"
    for d in ("ewf", "p2.bde", "p2"):
        (m / d).mkdir(parents=True)
    (m / "ewf" / "ewf1").write_bytes(b"raw")
    (m / "p2.bde" / "bde1").write_bytes(b"vol")
    rows = [
        f"50 22 0:50 / {m}/ewf ro - {ewf_type} ro\n",
        f"51 22 0:51 / {m}/p2.bde ro - {bde_type} ro\n",
        f"52 22 0:52 / {m}/p2 ro - fuse {m}/p2.bde/bde1 ro\n",
    ]
    procs = [
        ("700", ["ewfmount", "-X", "allow_other", e01, f"{m}/ewf"], None),
        (
            "701",
            [
                "bdemount",
                "-s",
                key,
                "-o",
                "1048576",
                "-r",
                "1-2-3",
                f"{m}/ewf/ewf1",
                f"{m}/p2.bde",
            ],
            None,
        ),
    ]
    _layers(tmp_path, monkeypatch, rows, procs=procs)
    assert file_place.source_files(52) == [e01]  # the key file is an option's value
    assert file_place.source_files(51) == [e01]


def test_a_loop_mount_by_ntfs_3g_on_an_e01_stream_leads_to_the_e01(
    tmp_path, monkeypatch
):
    """As the Workstation shows a hand mount of ewf1: fuseblk on a loop device
    backed by the stream, the stream on a plain fuse mount ewfmount serves."""
    (e01,) = _files(tmp_path, "evidence/H.E01")
    ewf = tmp_path / "case" / "work" / "handewf"
    ewf.mkdir(parents=True)
    (ewf / "ewf1").write_bytes(b"raw")
    rows = [f"60 22 0:57 / {ewf} rw - fuse /dev/fuse rw\n",
            f"61 22 7:1 / {tmp_path}/case/work/handvol ro - fuseblk /dev/loop1 ro\n"]  # fmt: skip
    _layers(tmp_path, monkeypatch, rows, {"loop1": {"loop/backing_file": f"{ewf}/ewf1\n"}},
            [("50", ["bindfs", "/srv/x", f"{tmp_path}/other"], None),
             ("700", ["/usr/local/bin/ewfmount", "-X", "allow_other", e01, str(ewf)], None)])  # fmt: skip
    assert file_place.source_files(61) == [e01]


def test_a_disk_a_share_and_memory_stand_on_their_own(tmp_path, monkeypatch):
    rows = [
        f"50 22 8:17 / {tmp_path}/a rw - ext4 /dev/sdb1 rw\n",
        f"51 22 0:51 / {tmp_path}/b rw - nfs4 host:/export rw\n",
        f"52 22 0:52 / {tmp_path}/c rw - fuse.sshfs u@h:/d rw\n",
        f"53 22 0:53 / {tmp_path}/d rw - tmpfs tmpfs rw\n",
    ]
    _layers(tmp_path, monkeypatch, rows, {"sdb": {}, "sdb1": {"parent": "sdb"}})
    assert [file_place.source_files(m) for m in (50, 51, 52, 53, 22)] == [[]] * 5


def test_a_layer_that_cant_be_followed_gives_none(tmp_path, monkeypatch):
    ewf = tmp_path / "e"
    rows = [
        f"50 22 0:50 / {tmp_path}/a ro - fuse.archivemount archivemount ro\n",
        f"51 22 0:51 / {ewf} ro - fuse.ewfmount ewfmount ro\n",  # its process names a relative path
        f"52 22 7:3 / {tmp_path}/c ro - ext4 /dev/loop3 ro\n",
        f"53 22 0:53 / {tmp_path}/d ro - overlay overlay ro\n",
        f"54 22 43:0 / {tmp_path}/f ro - ext4 /dev/nbd1 ro\n",
        f"55 22 0:55 / {tmp_path}/g ro - fuse /dev/fuse ro\n",  # bindfs: not an image tool
        f"56 22 0:56 / {tmp_path}/h ro - fuse /srv/k3bind ro\n",  # a folder as its source
    ]
    devices = {"loop3": {"loop/backing_file": "/gone.raw (deleted)\n"}, "nbd1": {}}
    _layers(
        tmp_path,
        monkeypatch,
        rows,
        devices,
        [("900", ["ewfmount", "rel.E01", str(ewf)], None),  # relative, no cwd
         ("901", ["bindfs", "/srv/k3bind", f"{tmp_path}/g"], None)],
    )  # fmt: skip
    got = [file_place.source_files(m) for m in (50, 51, 52, 53, 54, 55, 56, 99)]
    assert got == [None] * 8


def test_an_image_on_a_mounted_container_file_is_in_the_chain(tmp_path, monkeypatch):
    """The container is the bottom, but the image is a source of the mount too,
    also when its stream is what the mount was made from."""
    (vault, e01) = _files(tmp_path, "vault.img", "evidence/H.E01")
    ewf = tmp_path / "case" / "mnt" / "ewf"
    ewf.mkdir(parents=True)
    (ewf / "ewf1").write_bytes(b"raw")
    rows = [
        f"50 22 7:1 / {tmp_path}/case/evidence rw - ext4 /dev/loop1 rw\n",
        f"51 22 0:51 / {ewf} ro - fuse /dev/fuse ro\n",
        f"52 22 0:52 / {tmp_path}/case/mnt/p1 ro - fuse {ewf}/ewf1 ro\n",
    ]
    _layers(
        tmp_path,
        monkeypatch,
        rows,
        {"loop1": {"loop/backing_file": vault + "\n"}},
        [("700", ["ewfmount", e01, str(ewf)], None)],
    )
    assert file_place.source_chains(50) == [[vault]]
    assert file_place.source_chains(51) == [[e01, vault]]
    assert file_place.source_chains(52) == [[e01, vault]]
    assert file_place.source_files(52) == [vault]


def test_two_devices_under_one_volume_keep_a_chain_each(tmp_path, monkeypatch):
    (a, b) = _files(tmp_path, "evidence/a.img", "work/b.img")
    _layers(
        tmp_path,
        monkeypatch,
        [f"50 22 253:0 / {tmp_path}/x ro - ext4 /dev/dm-0 ro\n"],
        {
            "loop1": {"loop/backing_file": a},
            "loop2": {"loop/backing_file": b},
            "dm-0": {"slaves/loop1": "", "slaves/loop2": ""},
        },
    )
    assert file_place.source_chains(50) == [[a], [b]]


@pytest.mark.parametrize(
    "row",
    ["fuse.vmhgfs-fuse vmhgfs-fuse", "vboxsf cases", "prl_fs cases", "fuse.rclone r:x"],
)
def test_a_shared_folder_stands_on_its_own(tmp_path, monkeypatch, row):
    _layers(tmp_path, monkeypatch, [f"50 22 0:50 / {tmp_path}/a rw - {row} rw\n"])
    assert file_place.source_chains(50) == []


@pytest.mark.parametrize(
    "row", ["fuse.mergerfs a:b", "overlay overlay", "fuse.bindfs /"]
)
def test_a_filesystem_that_shows_another_folder_cant_be_traced(
    tmp_path, monkeypatch, row
):
    _layers(tmp_path, monkeypatch, [f"50 22 0:50 / {tmp_path}/a rw - {row} rw\n"])
    assert file_place.source_chains(50) is None


def test_only_the_zfs_pool_the_system_runs_from_is_storage(tmp_path, monkeypatch):
    """Another pool can be one imported from an image."""
    rows = [
        f"50 22 0:50 / {tmp_path}/a rw - zfs rpool/cases rw\n",
        f"51 22 0:51 / {tmp_path}/b rw - zfs seized/data rw\n",
    ]
    _layers(tmp_path, monkeypatch, rows)
    assert file_place.source_chains(50) is None
    _info(
        tmp_path, monkeypatch, "22 1 0:22 / / rw - zfs rpool/ROOT rw\n" + "".join(rows)
    )
    assert file_place.source_chains(50) == []
    assert file_place.source_chains(51) is None


def test_an_image_mounted_over_its_own_folder_is_its_source(tmp_path, monkeypatch):
    (img,) = _files(tmp_path, "evidence/disk.raw")
    _layers(
        tmp_path,
        monkeypatch,
        [f"50 22 7:1 / {tmp_path}/case/evidence ro - ext4 /dev/loop1 ro\n"],
        {"loop1": {"loop/backing_file": img}},
    )
    assert file_place.source_chains(50) == [[img]]
