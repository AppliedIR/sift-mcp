"""A BitLocker recovery password, or bdemount's key options, on a run_command
command line is refused: the command lands in the case audit. The refusal
names vhir-mount-image, which reads the key from the registered key file."""

from __future__ import annotations

import pytest
from sift_mcp.security import validate_no_secret_on_command_line as check

KEY = "111111-222222-333333-444444-555555-666666-777777-888888"


@pytest.mark.parametrize(
    "command",
    [
        ["bdemount", "-r", KEY, "/c/mnt/ewf/ewf1", "/c/mnt/bde"],
        ["bdemount", f"-r{KEY}", "/c/mnt/ewf/ewf1", "/c/mnt/bde"],
        [
            "sudo",
            "bdemount",
            "-X",
            "allow_other",
            "-o",
            "1048576",
            "-p",
            "pw",
            "i",
            "m",
        ],
        ["bdemount", "-Xallow_other", "-k", "0011aabb", "i", "m"],
        ["bdemount", "-uk", "0011aabb", "i", "m"],
        ["dislocker", f"--recovery-password={KEY}", "i", "m"],
        ["echo", KEY],
        ["fvdemount", "-p", "pw", "i", "m"],
    ],
    ids=[
        "r-spaced",
        "r-attached",
        "p-behind-sudo",
        "k-after-X",
        "k-clustered",
        "key-in-any-tool",
        "key-anywhere",
        "fvdemount-p",
    ],  # fmt: skip
)
def test_a_secret_on_the_command_line_is_refused(command):
    with pytest.raises(ValueError) as e:
        check(command)
    assert "vhir-mount-image" in str(e.value) and "--recovery-key-file" in str(e.value)


@pytest.mark.parametrize(
    "command",
    [
        ["bdemount", "-X", "allow_other", "-o", "1048576", "-s", "/c/x.BEK", "i", "m"],
        ["bdemount", "-Xallow_other", "-o", "1048576", "-s", "/c/x.BEK", "i", "m"],
        ["bdemount", "-o", "-r", "i", "m"],  # -r is -o's value here
        [
            "vhir-mount-image",
            "/c/e/H.E01",
            "/c/mnt",
            "--recovery-key-file",
            "/c/e/k.txt",
        ],
        ["grep", "-r", "111111-222222", "/c/x"],
        ["bdeinfo", "/c/mnt/ewf/ewf1"],
    ],
    ids=[
        "startup-key-file",
        "X-attached",
        "r-as-a-value",
        "vhir-mount-image",
        "part-of-a-key",
        "bdeinfo",
    ],  # fmt: skip
)
def test_other_commands_pass(command):
    check(command)


def test_run_command_refuses_it(monkeypatch):
    from unittest.mock import patch

    from sift_mcp.tools.generic import run_command

    with patch("sift_mcp.tools.generic.find_binary", return_value="/usr/bin/true"), \
            patch("sift_mcp.tools.generic.execute", side_effect=AssertionError("ran")):  # fmt: skip
        with pytest.raises(ValueError, match="vhir-mount-image"):
            run_command(["bdemount", "-r", KEY, "i", "m"])
