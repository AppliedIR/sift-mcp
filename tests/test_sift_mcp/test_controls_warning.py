"""A sift-mcp reply says Codex's controls aren't installed while the box is set
up for Codex and /etc/codex/requirements.toml is missing or not Valhuntir's.
The line names Codex, refuses nothing, and the file is read at most every 30 s."""

from __future__ import annotations

import json

import pytest
from sift_mcp import response
from sift_mcp.response import build_response
from sift_mcp.tools.discovery import suggest_tools

OURS = "# managed-by: valhuntir\n# do not edit\n[features]\n"
ADMIN = "# the site's own requirements\n[features]\n"


@pytest.fixture
def box(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setattr(response.Path, "home", staticmethod(lambda: home))
    req = tmp_path / "etc-codex" / "requirements.toml"
    req.parent.mkdir()
    monkeypatch.setattr(response, "CODEX_REQUIREMENTS", req)
    monkeypatch.setattr(response, "_controls_seen", None)
    # Claude Code's line has its own rows (test_claude_code_hooks_warning.py)
    monkeypatch.setattr(response, "_claude_code_warning", lambda: None, raising=False)
    clock = [1000.0]
    monkeypatch.setattr(response.time, "monotonic", lambda: clock[0])

    def set_up(manifest=None, requirements=None):
        if manifest is not None:
            (home / ".vhir" / "manifest.json").write_text(json.dumps(manifest))
        if requirements is not None:
            req.write_text(requirements)

    set_up.req, set_up.clock = req, clock
    return set_up


def _reply():
    return build_response(
        tool_name="run_command", success=True, data={"output": "x"}, audit_id="a-1"
    )


@pytest.mark.parametrize(
    "manifest, requirements, warned",
    [({"clients": ["claude-code", "codex"]}, None, True),
     ({"clients": ["codex"]}, ADMIN, True),
     ({"clients": ["codex"]}, "\n\n\n# managed-by: valhuntir\n", True),
     ({"client": "codex"}, None, True),
     ({"clients": ["codex"]}, OURS, False),
     ({"clients": ["claude-code"]}, None, False),
     (None, None, False)],
    ids=["absent", "admin-file", "marker-too-late", "old-manifest", "ours",
         "not-set-up-for-codex", "no-manifest"],
)  # fmt: skip
def test_the_warning_is_there_only_while_codex_controls_are_missing(
    box, manifest, requirements, warned
):
    box(manifest, requirements)
    reply = _reply()
    assert ("controls_warning" in reply) is warned
    assert reply["success"] is True and "discipline_reminder" in reply
    if warned:
        said = reply["controls_warning"]
        assert said.startswith("Codex's audit controls aren't installed")
        assert "vhir setup client --client=codex" in said
        assert "aren't running within Valhuntir's design" in said


def test_suggest_tools_carries_the_warning_too(box):
    box({"clients": ["codex"]})
    assert suggest_tools("amcache")["controls_warning"] == response.CONTROLS_WARNING


def test_the_file_is_read_again_only_after_30_seconds(box):
    box({"clients": ["codex"]})
    assert "controls_warning" in _reply()
    box(requirements=OURS)
    box.clock[0] += 29.9
    assert "controls_warning" in _reply()
    box.clock[0] += 0.2
    assert "controls_warning" not in _reply()
    box.req.unlink()
    box.clock[0] += 30
    assert "controls_warning" in _reply()


def test_an_unreadable_file_warns(box, monkeypatch):
    box({"clients": ["codex"]})

    class Unreadable:
        def open(self, *a, **kw):
            raise PermissionError("denied")

    monkeypatch.setattr(response, "CODEX_REQUIREMENTS", Unreadable())
    assert "controls_warning" in _reply()


def test_only_run_command_and_suggest_tools_carry_it(box):
    """The line's scope: the discovery replies other than
    suggest_tools carry no line while the warning is on."""
    from sift_mcp.tools.discovery import (
        check_tools,
        get_tool_help,
        list_available_tools,
    )

    box({"clients": ["codex"]})  # controls missing: the warning is on
    assert "controls_warning" in _reply()
    for result in (
        list_available_tools(),
        get_tool_help("nonexistent_tool"),
        check_tools(["nonexistent_tool"]),
    ):
        assert "controls_warning" not in json.dumps(result, default=str)
