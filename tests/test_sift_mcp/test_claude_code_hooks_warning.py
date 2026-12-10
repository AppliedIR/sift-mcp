"""A sift-mcp reply says Claude Code's audit hooks are off or missing while the
box is set up for Claude Code and the settings it reads for this case don't
have them on: the user's settings, and the active case folder's own. The line
names the file, refuses nothing, and sits beside Codex's line when both apply."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

import pytest
from sift_mcp import response
from sift_mcp.response import build_response
from sift_mcp.tools.discovery import suggest_tools

TEMPLATE = Path(__file__).parents[2] / "claude-code" / "full" / "settings.json"
OFF = {"disableAllHooks": True}
SAID = "Claude Code's audit hooks are switched off or missing ("
TAIL = "): tool calls aren't being recorded by the client."


def _hooked(home: Path) -> dict:
    """The user's settings as setup writes them on SIFT: the template's hooks,
    run from ~/.vhir/hooks."""
    hooks = json.loads(TEMPLATE.read_text())["hooks"]
    for entries in hooks.values():
        for entry in entries:
            for h in entry["hooks"]:
                name = h["command"].rsplit("/", 1)[-1]
                if name.endswith(".sh"):
                    h["command"] = f'"{home}/.vhir/hooks/{name}"'
    return {"hooks": hooks}


@pytest.fixture
def box(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    (home / ".claude").mkdir()
    monkeypatch.setattr(response.Path, "home", staticmethod(lambda: home))
    monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
    req = tmp_path / "etc-codex" / "requirements.toml"
    req.parent.mkdir()
    req.write_text("# managed-by: valhuntir\n")
    monkeypatch.setattr(response, "CODEX_REQUIREMENTS", req)
    monkeypatch.setattr(response, "_controls_seen", None)
    monkeypatch.setattr(response, "_cc_seen", None, raising=False)
    case = tmp_path / "cases" / "c1"
    (case / ".claude").mkdir(parents=True)
    (case / "CASE.yaml").write_text("case_id: c1\n")
    (home / ".vhir" / "active_case").write_text(str(case))
    user = home / ".claude" / "settings.json"

    def write(path: Path, data) -> None:
        before = path.stat().st_mtime_ns if path.exists() else 0
        path.write_text(data if isinstance(data, str) else json.dumps(data))
        os.utime(path, ns=(before + 10**9, before + 10**9))  # a new mtime

    def set_up(clients=("claude-code",), settings=None):
        manifest = home / ".vhir" / "manifest.json"
        if clients is not None:
            write(manifest, {"clients": list(clients)})
        write(user, _hooked(home) if settings is None else settings)

    set_up.home, set_up.case, set_up.user, set_up.req = home, case, user, req
    set_up.write = write
    return set_up


def _reply():
    return build_response(
        tool_name="run_command", success=True, data={"output": "x"}, audit_id="a-1"
    )


def _warned_for(*files) -> str:
    return f"{SAID}{', '.join(str(f) for f in files)}{TAIL}"


def test_a_box_with_its_hooks_on_has_no_line(box):
    box()
    reply = _reply()
    assert "controls_warning" not in reply, reply.get("controls_warning")
    assert reply["success"] is True


@pytest.mark.parametrize("name", ["settings.json", "settings.local.json"])
def test_hooks_switched_off_in_the_case_folder_names_that_file(box, name):
    box()
    off = box.case / ".claude" / name
    box.write(off, OFF)
    reply = _reply()
    assert reply["controls_warning"] == _warned_for(off)
    assert reply["success"] is True and "discipline_reminder" in reply


def test_hooks_switched_off_in_the_user_settings_names_that_file(box):
    box(settings={**_hooked(Path.home()), **OFF})
    assert _reply()["controls_warning"] == _warned_for(box.user)


def test_hooks_switched_on_again_say_nothing(box):
    box(settings={**_hooked(Path.home()), "disableAllHooks": False})
    assert "controls_warning" not in _reply()


@pytest.mark.parametrize(
    "drop",
    ["all", "PostToolUse", "PermissionRequest", "file", "not-json"],
)
def test_the_user_settings_without_the_audit_hooks_warn(box, drop):
    settings = _hooked(Path.home())
    if drop == "all":
        settings = {}
    elif drop in settings["hooks"]:
        del settings["hooks"][drop]
    box(settings=settings)
    if drop == "file":
        box.user.unlink()
    elif drop == "not-json":
        box.write(box.user, "{")
    assert _reply()["controls_warning"] == _warned_for(box.user)


def test_another_script_in_their_place_warns(box):
    settings = _hooked(Path.home())
    for entry in settings["hooks"]["PostToolUse"]:
        for h in entry["hooks"]:
            h["command"] = '"/home/x/my-audit.sh"'
    box(settings=settings)
    assert _reply()["controls_warning"] == _warned_for(box.user)


def test_both_files_are_named_when_both_are_off(box):
    box(settings={})
    off = box.case / ".claude" / "settings.local.json"
    box.write(off, OFF)
    assert _reply()["controls_warning"] == _warned_for(box.user, off)


NOT_CC = {"codex": ["codex"], "none": [], "no-manifest": None}


@pytest.mark.parametrize("clients", list(NOT_CC.values()), ids=list(NOT_CC))
def test_a_box_not_set_up_for_claude_code_has_no_line(box, clients):
    box(clients=clients, settings={})
    box.write(box.case / ".claude" / "settings.json", OFF)
    assert "controls_warning" not in _reply()


def test_codex_and_claude_code_lines_both_show(box):
    box(clients=("claude-code", "codex"), settings={})
    box.req.unlink()
    said = _reply()["controls_warning"]
    assert response.CONTROLS_WARNING in said
    assert _warned_for(box.user) in said


def test_with_no_active_case_only_the_user_settings_count(box):
    box()
    box.write(box.case / ".claude" / "settings.json", OFF)
    (box.home / ".vhir" / "active_case").unlink()
    assert "controls_warning" not in _reply()


def test_suggest_tools_carries_the_line_too(box):
    box(settings={})
    assert suggest_tools("amcache")["controls_warning"] == _warned_for(box.user)


def test_a_changed_file_is_seen_on_the_next_reply(box):
    box()
    assert "controls_warning" not in _reply()
    off = box.case / ".claude" / "settings.json"
    box.write(off, OFF)
    assert _reply()["controls_warning"] == _warned_for(off)
    box.write(off, {})
    assert "controls_warning" not in _reply()


def test_unchanged_files_are_not_read_again(box, monkeypatch):
    box()
    assert "controls_warning" not in _reply()
    reads = []
    real = os.open

    def counted(path, *a, **kw):
        reads.append(Path(path))
        return real(path, *a, **kw)

    monkeypatch.setattr(os, "open", counted)
    for _ in range(3):
        _reply()
    assert not [p for p in reads if p.name.startswith("settings")], reads


def _within(seconds: float) -> dict:
    """The reply, which must come back within `seconds`."""
    got: list[dict] = []
    t = threading.Thread(target=lambda: got.append(_reply()), daemon=True)
    t.start()
    t.join(seconds)
    assert got, f"no reply within {seconds} s"
    return got[0]


@pytest.fixture
def fifo_at():
    made: list[Path] = []

    def make(path: Path) -> Path:
        if path.exists():
            path.unlink()
        os.mkfifo(path)
        made.append(path)
        return path

    yield make
    for path in made:  # lets any reader still waiting on it go
        try:
            os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))
        except OSError:
            pass


@pytest.mark.parametrize("where", ["case", "user"])
def test_a_settings_file_that_is_not_a_plain_file_is_named(box, fifo_at, where):
    box()
    path = box.case / ".claude" / "settings.json" if where == "case" else box.user
    fifo_at(path)
    reply = _within(5)
    assert reply["controls_warning"] == _warned_for(path)
    assert reply["success"] is True


@pytest.mark.parametrize("where", ["case", "user"])
def test_a_settings_file_over_1_mib_is_named(box, where):
    box()
    path = box.case / ".claude" / "settings.json" if where == "case" else box.user
    big = {**_hooked(Path.home()), "pad": "x" * (1 << 20)}
    box.write(path, big)
    assert _within(5)["controls_warning"] == _warned_for(path)


def test_a_settings_file_of_1_mib_is_read(box):
    box()
    path = box.case / ".claude" / "settings.json"
    pad = "x" * ((1 << 20) - len(json.dumps({"pad": ""})))
    box.write(path, {"pad": pad})
    assert path.stat().st_size == 1 << 20
    assert "controls_warning" not in _within(5)


def test_the_events_checked_are_the_ones_setup_writes():
    hooks = json.loads(TEMPLATE.read_text())["hooks"]
    audited = {
        event
        for event, entries in hooks.items()
        for entry in entries
        for h in entry["hooks"]
        if h["command"].endswith("/forensic-audit.sh")
    }
    assert set(response.CC_AUDIT_EVENTS) == audited
