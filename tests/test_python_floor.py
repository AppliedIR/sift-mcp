"""The Python floor is one number wherever it is stated: the workspace root and
every package need 3.11 or later with no upper bound, ruff targets 3.11, and CI
tests on 3.11 as its oldest Python."""

from __future__ import annotations

import tomllib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
FLOOR = "3.11"


def _toml(path: Path) -> dict:
    return tomllib.loads(path.read_text(encoding="utf-8"))


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def test_the_root_and_every_package_need_the_floor_with_no_upper_bound():
    packages = sorted(ROOT.glob("packages/*/pyproject.toml"))
    assert packages
    needs = {
        str(p.relative_to(ROOT)): _toml(p)["project"].get("requires-python")
        for p in [ROOT / "pyproject.toml", *packages]
    }
    assert {p: n for p, n in needs.items() if n != f">={FLOOR}"} == {}


def test_ruff_targets_the_floor():
    ruff = _toml(ROOT / "pyproject.toml")["tool"]["ruff"]
    assert ruff["target-version"] == "py" + FLOOR.replace(".", "")


def test_ci_tests_on_the_floor_as_its_oldest_python():
    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    versions = ci["jobs"]["test"]["strategy"]["matrix"]["python-version"]
    assert min(versions, key=_version) == FLOOR, versions
