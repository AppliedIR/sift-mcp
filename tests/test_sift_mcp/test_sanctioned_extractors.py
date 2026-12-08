"""The case start's unpacking runs through run_command: 7z (x, with an attached
-o<folder>) and plain unzip (-d <folder>) are allowed, each into a folder of
the case; tar's extraction and unzip's overwrite switches stay refused."""

from pathlib import Path
from unittest.mock import patch

import pytest
from sift_mcp.catalog import clear_catalog_cache, load_security_policy

_YAML = (
    Path(__file__).resolve().parents[2] / "packages/sift-mcp/data/catalog/security.yaml"
)


@pytest.fixture
def case(tmp_path, monkeypatch):
    case_dir = tmp_path / "INC-2026-0001"
    (case_dir / "evidence").mkdir(parents=True)
    monkeypatch.setattr("sift_mcp.security.resolve_case_dir", lambda: str(case_dir))
    clear_catalog_cache()
    yield case_dir
    clear_catalog_cache()


def _run(argv):
    from sift_mcp.tools.generic import run_command

    ran = []

    def fake(cmd, **kw):
        ran.append(cmd)
        return {"exit_code": 0, "stdout": "", "stderr": "", "stdout_total_bytes": 0}

    with (
        patch(
            "sift_mcp.tools.generic.find_binary",
            side_effect=lambda b: "/usr/bin/" + b,
        ),
        patch("sift_mcp.tools.generic.execute", side_effect=fake),
    ):
        try:
            run_command(argv)
        except ValueError as e:
            assert not ran
            return str(e)
    assert ran
    return "allowed"


@pytest.mark.parametrize(
    "argv",
    [
        ["7z", "l", "{c}/evidence/a.7z"],
        ["7z", "x", "{c}/evidence/a.7z", "-o{c}/extracted/a"],
        ["unzip", "{c}/evidence/a.zip", "-d", "{c}/extracted/b"],
    ],
)
def test_the_sanctioned_extractors_run_into_the_case(case, argv):
    assert _run([a.replace("{c}", str(case)) for a in argv]) == "allowed"


def test_7z_extracting_outside_the_case_is_refused(case):
    got = _run(["7z", "x", f"{case}/evidence/a.7z", "-o/opt/elsewhere"])
    assert "outside the case directory" in got


def test_unzip_into_a_folder_outside_the_case_is_refused(case):
    got = _run(["unzip", f"{case}/evidence/a.zip", "-d", "/opt/elsewhere"])
    assert "outside the case directory" in got


@pytest.mark.parametrize(
    "argv",
    [
        ["tar", "-x", "-f", "{c}/evidence/a.tar"],
        ["tar", "--extract", "--file={c}/evidence/a.tar"],
        ["unzip", "-o", "{c}/evidence/a.zip"],
        ["unzip", "-n", "{c}/evidence/a.zip"],
    ],
)
def test_tar_extraction_and_unzip_overwrite_stay_refused(case, argv):
    assert _run([a.replace("{c}", str(case)) for a in argv]) != "allowed"


def test_7z_is_neither_denied_nor_given_blocked_flags():
    clear_catalog_cache()
    policy = load_security_policy()
    assert "7z" not in policy["denied_binaries"]
    assert "7z" not in policy["tool_blocked_flags"]
    assert "-d" in policy["tool_output_flags"]["unzip"]
    clear_catalog_cache()


def test_the_policy_names_the_sanctioned_extractors():
    text = _YAML.read_text()
    assert "sanctioned run_command extractors" in text
    note = text.split("sanctioned run_command extractors", 1)[1].split("unzip:")[0]
    assert "7z" in note and "unzip" in note and "tar" in note
