"""The versions `vhir update` offers on the Valhuntir Workstation (pins.yaml in
the catalog folder), read by load_pins."""

import pytest
from sift_mcp import catalog
from sift_mcp.catalog import clear_catalog_cache, load_catalog

SHA = "2e8b61c3ec33bb28648c8449a312a8cf83883052be8994cec6e811a65f12680f"


@pytest.fixture(autouse=True)
def clear_cache():
    clear_catalog_cache()
    yield
    clear_catalog_cache()


def test_the_shipped_file_loads_the_three_tools_the_build_check_keeps():
    assert (catalog._find_catalog_dir() / "pins.yaml").is_file()  # main has none
    pins = catalog.load_pins()
    assert [(p["name"], p["version"]) for p in pins] == [
        ("hayabusa", "4.5.2"),
        ("chainsaw", "2.18.1"),
        ("capa", "10.0.0"),
    ]
    assert pins[0]["artifacts"]["amd64"] == {
        "url": "https://github.com/Yamato-Security/hayabusa/releases/download/v4.5.2/hayabusa-4.5.2-lin-x64-gnu.zip",
        "sha256": SHA,
    }
    assert "pins" not in {td.category for td in load_catalog().values()}


@pytest.mark.parametrize(
    "text,expected",
    [
        ("pins: [unclosed", []),
        ("pins: not a list", []),
        (
            "pins:\n  - name: a\n    version: '1.0'\n  - name: b\n  - version: '2'\n"
            "  - just text\n",
            [{"name": "a", "version": "1.0"}],
        ),
        (None, []),  # no pins.yaml
    ],
    ids=["not YAML", "no list", "entries without a name or a version", "no file"],
)
def test_a_broken_file_or_entry_gives_no_pin_for_it(
    tmp_path, monkeypatch, text, expected
):
    if text is not None:
        (tmp_path / "pins.yaml").write_text(text)
    monkeypatch.setenv("SIFT_CATALOG_DIR", str(tmp_path))
    assert catalog.load_pins() == expected
