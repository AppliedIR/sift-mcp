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
    "sfdisk": LOG + 'cat "$SFDISK_JSON" 2>/dev/null\n',
    "bdemount": LOG
    + 'key=; p=\nfor a; do [ "$p" = -r ] && key=$a; p=$a; last=$a; done\n'
    + '[ "$key" = "$GOOD_KEY" ] || exit 1\ncp "$NTFS_BOOT" "$last/bde1"\n',
    "ntfs-3g": LOG + 'exit "${NTFS3G_RC:-0}"\n',
    # sudo runs ntfs-3g as root, where root's mount works; anything else it only logs
    "sudo": LOG + 'if [ "$2" = ntfs-3g ]; then shift; NTFS3G_RC=0 exec "$@"; fi\n',
    "fusermount": LOG + 'exit "${FUSERMOUNT_RC:-0}"\n',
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
    keys = tmp_path / "evidence" / "HOST BitLocker Key.txt"
    keys.write_bytes(f"Recovery keys:\r\n{BAD}\r\n{GOOD}\r\n".encode("utf-16"))
    return {"img": img, "keys": keys, "mnt": tmp_path / "case" / "mnt",
            "calls": tmp_path / "calls"}  # fmt: skip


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
        f"sudo -n mount -o ro,loop,noexec,offset=2048,sizelimit=1024 {raw} {mnt / 'p2'}"
        in calls
    )
    bde = [c for c in calls if c.startswith("bdemount")]
    assert bde == [  # the wrong key first, then the right one
        f"bdemount -X allow_other -o 3072 -r {k} {raw} {mnt / 'p3.bde'}"
        for k in (BAD, GOOD)
    ]
    assert calls[-1] == (f"ntfs-3g -o {mount_image.NTFS_OPTIONS} "
                         f"{mnt / 'p3.bde' / 'bde1'} {mnt / 'p3'}")  # fmt: skip
    assert "partition 1 (offset 1024): not BitLocker or NTFS" in out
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
        f"fusermount -u {mnt / 'p3'}",
        f"fusermount -u {mnt / 'p3.bde'}",
        f"sudo -n umount {mnt / 'p2'}",
        f"fusermount -u {mnt / 'ewf'}",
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
    assert _calls(env)[0] == f"fusermount -uz {mnt / 'p3'}"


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
    assert _calls(env)[-1] == (f"sudo -n mount -o ro,loop,noexec,offset=0 "
                               f"{vol} {env['mnt'] / 'vol'}")  # fmt: skip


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
    assert _calls(env)[0] == f"sudo -n umount {mnt / 'p3'}"
