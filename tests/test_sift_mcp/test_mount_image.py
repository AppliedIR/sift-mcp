"""vhir-mount-image mounts an image's layers in order and unmounts them in
reverse, with the FUSE options each layer needs.

The tools it runs are stand-ins that log their arguments; nothing is mounted.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from sift_mcp import mount_image

GOOD = "123456-234567-345678-456789-567890-678901-789012-890123"
BAD = "111111-111111-111111-111111-111111-111111-111111-111111"
LOG = 'echo "$(basename "$0") $*" >> "$CALLS"\n'
TOOLS = {
    # the E01's raw stream is the image itself
    "ewfmount": LOG + 'for a; do prev=$last; last=$a; done\ncp "$prev" "$last/ewf1"\n',
    # a VHDX's raw stream is the image itself too
    "vhdimount": LOG
    + 'for a; do prev=$last; last=$a; done\ncp "$prev" "$last/vhdi1"\n',
    "sfdisk": LOG + 'cat "$SFDISK_JSON" 2>/dev/null\n',
    "bdemount": LOG
    + 'key=; p=\nfor a; do [ "$p" = -r ] && key=$a; p=$a; last=$a; done\n'
    + '[ "$key" = "$GOOD_KEY" ] || exit 1\ncp "$NTFS_BOOT" "$last/bde1"\n',
    "ntfs-3g": LOG + 'exit "${NTFS3G_RC:-0}"\n',
    # sudo runs ntfs-3g, ewfmount and vhdimount as root, where root's mount
    # works; anything else it only logs
    "sudo": LOG
    + 'case "$2" in ntfs-3g|ewfmount|vhdimount) shift; NTFS3G_RC=0 exec "$@";; esac\n',
    "fusermount": LOG + 'exit "${FUSERMOUNT_RC:-0}"\n',
    # the filesystem at -O OFFSET is $FS_<OFFSET>; none (exit 2) when unset
    "blkid": 'o=; p=\nfor a; do [ "$p" = -O ] && o=$a; p=$a; done\n'
    + 'eval t=\\${FS_$o:-}\n[ -n "$t" ] || exit 2\necho "$t"\n',
}


def _boot(sig: bytes) -> bytes:
    return b"\xeb\x52\x90" + sig + b"\x00" * 501


@pytest.fixture
def env(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in TOOLS.items():
        (bin_dir / name).write_text("#!/bin/sh\n" + body)
        (bin_dir / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    monkeypatch.setenv("CALLS", str(tmp_path / "calls"))
    monkeypatch.setenv("GOOD_KEY", GOOD)
    boot = tmp_path / "ntfs-boot"
    boot.write_bytes(_boot(b"NTFS    "))
    monkeypatch.setenv("NTFS_BOOT", str(boot))
    # a disk: p1 at sector 2 (nothing known), p2 at 4 (NTFS), p3 at 6 (BitLocker)
    disk = bytearray(512 * 8)
    disk[1024:1536] = b"\x00" * 512
    disk[2048:2560] = _boot(b"NTFS    ")
    disk[3072:3584] = _boot(b"-FVE-FS-")
    img = tmp_path / "evidence" / "HOST.E01"
    img.parent.mkdir()
    img.write_bytes(bytes(disk))
    table = {"partitiontable": {"sectorsize": 512, "partitions": [
        {"node": f"/x/ewf1p{n}", "start": 2 * n, "size": 2} for n in (1, 2, 3)]}}  # fmt: skip
    (tmp_path / "table.json").write_text(json.dumps(table))
    monkeypatch.setenv("SFDISK_JSON", str(tmp_path / "table.json"))
    monkeypatch.setenv("FS_2048", "ntfs")  # p2; p1 holds no filesystem
    monkeypatch.setenv(
        "FS_0", "ntfs"
    )  # inside the unlocked BitLocker, and a bare volume
    # what is mounted now, for --unmount: every point the manifest lists
    monkeypatch.setattr(mount_image, "_live_points", lambda: _manifest_points(tmp_path))
    monkeypatch.setattr(mount_image, "allow_other_ok", lambda: True)
    keys = tmp_path / "evidence" / "HOST BitLocker Key.txt"
    keys.write_bytes(f"Recovery keys:\r\n{BAD}\r\n{GOOD}\r\n".encode("utf-16"))
    return {"img": img, "keys": keys, "mnt": tmp_path / "case" / "mnt",
            "calls": tmp_path / "calls"}  # fmt: skip


def _manifest_points(tmp_path) -> set[str]:
    f = tmp_path / "case" / "mnt" / mount_image.MANIFEST
    if not f.exists():
        return set()
    return {os.path.realpath(x["point"]) for x in json.loads(f.read_text())["layers"]}


LOOP = mount_image.LOOP_OPTIONS


def _calls(env) -> list[str]:
    return env["calls"].read_text().splitlines() if env["calls"].exists() else []


def test_an_e01_with_bitlocker_and_ntfs_is_mounted_in_order(env, capsys):
    mnt = env["mnt"]
    rc = mount_image.main([str(env["img"]), str(mnt),
                           "--recovery-key-file", str(env["keys"])])  # fmt: skip
    out = capsys.readouterr().out
    assert rc == 0, out
    raw = str(mnt / "ewf" / "ewf1")
    calls = _calls(env)
    assert calls[0] == f"ewfmount -X allow_other {env['img']} {mnt / 'ewf'}"
    assert calls[1] == f"sfdisk -J {raw}"
    assert (
        f"sudo -n mount -o {LOOP},offset=2048,sizelimit=1024 -- {raw} {mnt / 'p2'}"
        in calls
    )
    bde = [c for c in calls if c.startswith("bdemount")]
    assert bde == [  # the wrong key first, then the right one
        f"bdemount -X allow_other -o 3072 -r {k} {raw} {mnt / 'p3.bde'}"
        for k in (BAD, GOOD)
    ]
    assert calls[-1] == (f"ntfs-3g -o {mount_image.NTFS_OPTIONS} "
                         f"{mnt / 'p3.bde' / 'bde1'} {mnt / 'p3'}")  # fmt: skip
    assert "partition 1 (offset 1024): not mounted: blkid finds no filesystem" in out
    assert not (mnt / "p1").exists()
    assert f"partition 2 (offset 2048): NTFS mounted read-only at {mnt / 'p2'}" in out
    assert (
        f"partition 3 (offset 3072): BitLocker unlocked, NTFS mounted read-only at {mnt / 'p3'}"
        in out
    )
    assert GOOD not in out and BAD not in out  # the key is never printed
    layers = json.loads((mnt / mount_image.MANIFEST).read_text())["layers"]
    assert [(x["kind"], Path(x["point"]).name, x["by"]) for x in layers] == [
        ("ewf", "ewf", "fuse"),
        ("ntfs", "p2", "sudo"),
        ("bitlocker", "p3.bde", "fuse"),
        ("ntfs", "p3", "fuse"),
    ]


def test_unmount_takes_the_layers_down_in_reverse(env, capsys):
    mnt = env["mnt"]
    mount_image.main(
        [str(env["img"]), str(mnt), "--recovery-key-file", str(env["keys"])]
    )
    env["calls"].unlink()
    assert mount_image.main(["--unmount", str(mnt)]) == 0
    assert _calls(env) == [
        f"fusermount -u -- {mnt / 'p3'}",
        f"fusermount -u -- {mnt / 'p3.bde'}",
        f"sudo -n umount -- {mnt / 'p2'}",
        f"fusermount -u -- {mnt / 'ewf'}",
    ]
    assert not (mnt / mount_image.MANIFEST).exists()


def test_a_busy_layer_is_reported_and_kept(env, capsys, monkeypatch):
    mnt = env["mnt"]
    mount_image.main(
        [str(env["img"]), str(mnt), "--recovery-key-file", str(env["keys"])]
    )
    capsys.readouterr()
    monkeypatch.setenv("FUSERMOUNT_RC", "1")
    assert mount_image.main(["--unmount", str(mnt)]) == 1
    assert "not unmounted" in capsys.readouterr().out
    left = json.loads((mnt / mount_image.MANIFEST).read_text())["layers"]
    assert [Path(x["point"]).name for x in left] == ["ewf", "p3.bde", "p3"]
    env["calls"].unlink()
    monkeypatch.setenv("FUSERMOUNT_RC", "0")
    assert mount_image.main(["--unmount", "--lazy", str(mnt)]) == 0
    assert _calls(env)[0] == f"fusermount -uz -- {mnt / 'p3'}"


def test_without_a_key_bitlocker_is_reported_locked(env, capsys):
    rc = mount_image.main([str(env["img"]), str(env["mnt"])])
    out = capsys.readouterr().out
    assert rc == 0  # partition 2 still mounted
    assert "partition 3 (offset 3072): BitLocker, locked" in out
    assert not any(c.startswith("bdemount") for c in _calls(env))


def test_a_raw_volume_with_no_table_is_one_volume(env, tmp_path, capsys, monkeypatch):
    vol = tmp_path / "evidence" / "vol.dd"
    vol.write_bytes(_boot(b"NTFS    ") + b"\x00" * 512)
    monkeypatch.setenv("SFDISK_JSON", str(tmp_path / "none"))
    assert mount_image.main([str(vol), str(env["mnt"])]) == 0
    assert _calls(env)[-1] == f"sudo -n mount -o {LOOP} -- {vol} {env['mnt'] / 'vol'}"


def test_a_folder_that_already_holds_mounts_is_refused(env, capsys):
    mnt = env["mnt"]
    mount_image.main(
        [str(env["img"]), str(mnt), "--recovery-key-file", str(env["keys"])]
    )
    assert mount_image.main([str(env["img"]), str(mnt)]) == 2
    assert "already holds mounts" in capsys.readouterr().err


def test_keys_are_read_from_utf8_too(tmp_path):
    f = tmp_path / "k.txt"
    f.write_text(f"ID: 48637073\nKey: {GOOD}\n{GOOD}\n")
    assert mount_image.recovery_keys([str(f)]) == [GOOD]


def test_only_the_helper_is_found_next_to_the_venv_python(tmp_path, monkeypatch):
    import sys

    from sift_mcp import environment

    venv_bin = tmp_path / "venv" / "bin"
    venv_bin.mkdir(parents=True)
    for name in ("python", "vhir-mount-image", "vhir"):
        (venv_bin / name).write_text("#!/bin/sh\n")
        (venv_bin / name).chmod(0o755)
    monkeypatch.setattr(sys, "executable", str(venv_bin / "python"))
    monkeypatch.setenv("PATH", "/nonexistent")
    assert environment.find_binary("vhir-mount-image") == str(
        venv_bin / "vhir-mount-image"
    )
    assert environment.find_binary("vhir") is None


def test_ntfs_3g_without_setuid_mounts_the_bitlocker_volume_with_sudo(env, monkeypatch):
    # SIFT's ntfs-3g is not setuid root, so the user's mount is refused
    monkeypatch.setenv("NTFS3G_RC", "1")
    mnt = env["mnt"]
    assert mount_image.main([str(env["img"]), str(mnt),
                             "--recovery-key-file", str(env["keys"])]) == 0  # fmt: skip
    calls = _calls(env)
    opts = mount_image.NTFS_OPTIONS
    want = f"ntfs-3g -o {opts} {mnt / 'p3.bde' / 'bde1'} {mnt / 'p3'}"
    assert calls[-3:] == [want, f"sudo -n {want}", want]
    layers = json.loads((mnt / mount_image.MANIFEST).read_text())["layers"]
    assert (layers[-1]["kind"], Path(layers[-1]["point"]).name, layers[-1]["by"]) == (
        "ntfs", "p3", "sudo")  # fmt: skip
    env["calls"].unlink()
    assert mount_image.main(["--unmount", str(mnt)]) == 0
    assert _calls(env)[0] == f"sudo -n umount -- {mnt / 'p3'}"


def test_every_mount_is_nosuid_nodev_and_noexec():
    for opts in (mount_image.NTFS_OPTIONS, mount_image.LOOP_OPTIONS):
        assert {"ro", "nosuid", "nodev", "noexec"} <= set(opts.split(","))


def test_any_filesystem_is_mounted_and_a_journal_is_never_replayed(
    env, capsys, monkeypatch
):
    monkeypatch.setenv("FS_2048", "ext4")
    mnt = env["mnt"]
    assert mount_image.main([str(env["img"]), str(mnt)]) == 0
    raw = mnt / "ewf" / "ewf1"
    assert (f"sudo -n mount -o {LOOP},offset=2048,sizelimit=1024,noload -- {raw} {mnt / 'p2'}"
            in _calls(env))  # fmt: skip
    assert f"partition 2 (offset 2048): ext4 mounted read-only at {mnt / 'p2'}" in (
        capsys.readouterr().out
    )


def test_a_bitlocker_volume_holding_fat_is_loop_mounted(env, capsys, monkeypatch):
    monkeypatch.setenv("FS_0", "vfat")
    fat = env["img"].parent / "fat-boot"
    fat.write_bytes(_boot(b"MSDOS5.0"))
    monkeypatch.setenv("NTFS_BOOT", str(fat))
    mnt = env["mnt"]
    assert mount_image.main([str(env["img"]), str(mnt),
                             "--recovery-key-file", str(env["keys"])]) == 0  # fmt: skip
    bde = mnt / "p3.bde" / "bde1"
    assert _calls(env)[-1] == f"sudo -n mount -o {LOOP} -- {bde} {mnt / 'p3'}"
    assert "BitLocker unlocked, vfat mounted read-only" in capsys.readouterr().out


def test_swap_lvm_and_reserved_partitions_are_named_and_skipped(
    env, tmp_path, capsys, monkeypatch
):
    table = {"partitiontable": {"sectorsize": 512, "partitions": [
        {"node": "/x/ewf1p1", "start": 2, "size": 2, "type": "82"},
        {"node": "/x/ewf1p2", "start": 4, "size": 2,
         "type": "E3C9E316-0B5C-4DB8-817D-F92DF00215AE"}]}}  # fmt: skip
    (tmp_path / "table.json").write_text(json.dumps(table))
    assert mount_image.main([str(env["img"]), str(env["mnt"])]) == 1
    out = capsys.readouterr().out
    assert "partition 1 (offset 1024): type 82, no filesystem to mount" in out
    assert "partition 2 (offset 2048): type e3c9e316" in out
    assert not any(c.startswith("sudo -n mount") for c in _calls(env))


def test_an_empty_partition_table_is_one_volume(env, tmp_path, capsys):
    (tmp_path / "table.json").write_text(
        json.dumps({"partitiontable": {"partitions": []}})
    )
    vol = tmp_path / "evidence" / "vol.dd"
    vol.write_bytes(_boot(b"NTFS    ") + b"\x00" * 512)
    assert mount_image.main([str(vol), str(env["mnt"])]) == 0
    assert _calls(env)[-1] == f"sudo -n mount -o {LOOP} -- {vol} {env['mnt'] / 'vol'}"


def test_a_symlink_or_a_folder_holding_files_is_never_mounted_on(env, tmp_path, capsys):
    mnt = env["mnt"]
    mnt.mkdir(parents=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (mnt / "p2").symlink_to(elsewhere)
    (mnt / "p3").mkdir()
    (mnt / "p3" / "keep.txt").write_text("x")
    assert mount_image.main([str(env["img"]), str(mnt),
                             "--recovery-key-file", str(env["keys"])]) == 1  # fmt: skip
    out = capsys.readouterr().out
    assert f"{mnt / 'p2'} is a symbolic link: not mounted on" in out
    assert f"{mnt / 'p3'} already holds files: not mounted on" in out
    assert not any(str(elsewhere) in c or f"-- {mnt / 'p2'}" in c for c in _calls(env))


def test_unmount_leaves_alone_a_point_the_manifest_puts_outside(
    env, tmp_path, capsys, monkeypatch
):
    mnt = env["mnt"]
    mnt.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    layers = [{"kind": "ntfs", "point": "-a", "by": "sudo"},
              {"kind": "ntfs", "point": str(outside), "by": "sudo"},
              {"kind": "ntfs", "point": str(mnt / "p2"), "by": "sudo"}]  # fmt: skip
    (mnt / mount_image.MANIFEST).write_text(json.dumps({"layers": layers}))
    (mnt / "p2").mkdir()
    monkeypatch.setattr(mount_image, "_live_points",
                        lambda: {str(outside), os.path.realpath(mnt / "p2")})  # fmt: skip
    assert mount_image.main(["--unmount", str(mnt)]) == 0
    assert _calls(env) == [f"sudo -n umount -- {mnt / 'p2'}"]
    out = capsys.readouterr().out
    assert f"{outside}: not inside {mnt}; left alone" in out


def test_unmount_skips_a_point_that_is_not_mounted(env, capsys, monkeypatch):
    mnt = env["mnt"]
    mount_image.main(
        [str(env["img"]), str(mnt), "--recovery-key-file", str(env["keys"])]
    )
    env["calls"].unlink()
    monkeypatch.setattr(mount_image, "_live_points", lambda: set())
    assert mount_image.main(["--unmount", str(mnt)]) == 0
    assert _calls(env) == []


def test_without_user_allow_other_ewfmount_uses_sudo_and_bitlocker_says_why(
    env, capsys, monkeypatch
):
    monkeypatch.setattr(mount_image, "allow_other_ok", lambda: False)
    mnt = env["mnt"]
    assert mount_image.main([str(env["img"]), str(mnt),
                             "--recovery-key-file", str(env["keys"])]) == 0  # fmt: skip
    calls = _calls(env)
    assert calls[0] == f"sudo -n ewfmount -X allow_other {env['img']} {mnt / 'ewf'}"
    assert not any(c.startswith(("bdemount", "sudo -n bdemount")) for c in calls)
    out = capsys.readouterr().out
    assert "partition 3 (offset 3072): BitLocker, not unlocked" in out
    assert "user_allow_other" in out
    layers = json.loads((mnt / mount_image.MANIFEST).read_text())["layers"]
    assert (layers[0]["kind"], layers[0]["by"]) == ("ewf", "sudo")
    env["calls"].unlink()
    assert mount_image.main(["--unmount", str(mnt)]) == 0
    assert _calls(env)[-1] == f"sudo -n umount -- {mnt / 'ewf'}"


def test_allow_other_is_read_from_fuse_conf(tmp_path, monkeypatch):
    conf = tmp_path / "fuse.conf"
    monkeypatch.setattr(mount_image, "FUSE_CONF", str(conf))
    monkeypatch.setattr(mount_image.os, "geteuid", lambda: 1000)
    conf.write_text("# mount_max = 1000\n#user_allow_other\n")
    assert not mount_image.allow_other_ok()
    conf.write_text("user_allow_other\n")
    assert mount_image.allow_other_ok()


def test_an_unlocked_bitlocker_volume_warns_that_its_key_is_in_the_process_list(
    env, capsys
):
    assert mount_image.main([str(env["img"]), str(env["mnt"]),
                             "--recovery-key-file", str(env["keys"])]) == 0  # fmt: skip
    out = capsys.readouterr().out
    assert mount_image.KEY_IN_PS in out
    assert out.index(mount_image.KEY_IN_PS) < out.index("Unmount with:")


def test_no_key_warning_when_nothing_was_unlocked(env, capsys):
    assert mount_image.main([str(env["img"]), str(env["mnt"])]) in (0, 1)
    assert "WARNING" not in capsys.readouterr().out


def _as_vhdx(env, kape: bool = False) -> Path:
    """The fixture's disk as a .vhdx; with kape, its NTFS partition's boot
    sector as KAPE writes it: no jump bytes, no 0x55AA signature."""
    disk = bytearray(env["img"].read_bytes())
    if kape:
        disk[2048:2051] = b"\x00\x00\x00"
        disk[2048 + 510 : 2048 + 512] = b"\x00\x00"
    vhdx = env["img"].with_name("HOST-triage.vhdx")
    vhdx.write_bytes(bytes(disk))
    return vhdx


@pytest.mark.parametrize("kape", [False, True])
def test_a_vhdx_is_exposed_by_vhdimount_and_its_partitions_mounted(env, capsys, kape):
    """KAPE's triage VHDX: the Sleuth Kit can't read its NTFS volume, so it
    is read through this mount; the volume is found by its OEM id alone."""
    vhdx, mnt = _as_vhdx(env, kape), env["mnt"]
    assert mount_image.main([str(vhdx), str(mnt)]) == 0
    out = capsys.readouterr().out
    calls = _calls(env)
    assert calls[0] == f"vhdimount -X allow_other {vhdx} {mnt / 'vhdi'}"
    assert "VHD exposed as a raw disk: " + str(mnt / "vhdi" / "vhdi1") in out
    raw = str(mnt / "vhdi" / "vhdi1")
    loop = f"sudo -n mount -o {LOOP},offset=2048,sizelimit=1024 -- {raw} {mnt / 'p2'}"
    assert loop in calls, calls
    assert f"partition 2 (offset 2048): NTFS mounted read-only at {mnt / 'p2'}" in out
    layers = json.loads((mnt / mount_image.MANIFEST).read_text())["layers"]
    assert (layers[0]["kind"], layers[0]["by"]) == ("vhdi", "fuse")
    env["calls"].unlink()
    assert mount_image.main(["--unmount", str(mnt)]) == 0
    assert _calls(env)[-1] == f"fusermount -u -- {mnt / 'vhdi'}"


def test_a_vhd_is_mounted_like_a_vhdx(env, capsys):
    vhd = env["img"].with_name("HOST.VHD")
    vhd.write_bytes(env["img"].read_bytes())
    assert mount_image.main([str(vhd), str(env["mnt"])]) == 0
    assert _calls(env)[0].startswith("vhdimount -X allow_other")


def test_without_user_allow_other_vhdimount_uses_sudo(env, monkeypatch):
    monkeypatch.setattr(mount_image, "allow_other_ok", lambda: False)
    vhdx, mnt = _as_vhdx(env), env["mnt"]
    assert mount_image.main([str(vhdx), str(mnt)]) == 0
    assert _calls(env)[0] == f"sudo -n vhdimount -X allow_other {vhdx} {mnt / 'vhdi'}"
    layers = json.loads((mnt / mount_image.MANIFEST).read_text())["layers"]
    assert (layers[0]["kind"], layers[0]["by"]) == ("vhdi", "sudo")


def test_without_vhdimount_the_package_is_named_and_nothing_is_left(
    env, capsys, monkeypatch, tmp_path
):
    (tmp_path / "bin" / "vhdimount").unlink()
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    vhdx, mnt = _as_vhdx(env), env["mnt"]
    assert mount_image.main([str(vhdx), str(mnt)]) == 2
    err = capsys.readouterr().err
    assert (
        "vhdimount isn't installed: it comes with libyal's libvhdi built with FUSE"
        in err
    )
    assert "GIFT's libvhdi-tools" in err
    assert not (mnt / "vhdi").exists()
    assert not (mnt / mount_image.MANIFEST).exists()
