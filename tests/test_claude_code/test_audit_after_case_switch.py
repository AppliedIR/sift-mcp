"""REGRESSION GUARD: a session keeps being audited after the examiner switches
the active case. Each call is recorded in the case that is active when it
runs, never in the case the session started in; a Codex session still working
in the old case's folder is marked outside the case. Codex's hooks run as
codex/requirements.toml lists them; values are synthetic."""

from .test_codex_audit import _call, _case, _lines, _run
from .test_codex_requested_line import _env, _of, _post, _pre


def _switch(tmp_path):
    """A second case, made active the way case_activate leaves it."""
    b = tmp_path / "cases" / "INC-2"
    (b / "audit").mkdir(parents=True)
    (tmp_path / ".vhir" / "active_case").write_text(str(b))
    return b


def test_a_codex_call_after_a_switch_is_recorded_in_the_new_case(tmp_path):
    a = _case(tmp_path)
    env = _env(tmp_path)
    _pre(a, "call_A", env)
    _post(a, "call_A", env, "ls", "ok")
    b = _switch(tmp_path)
    _pre(a, "call_B", env)  # the session's folder is still the first case's
    _post(a, "call_B", env, "ls", "ok")
    assert [e["event"] for e in _of(_lines(a), "call_A")] == ["requested", "shell"]
    assert _of(_lines(a), "call_B") == []
    after = _of(_lines(b), "call_B")
    assert [e["event"] for e in after] == ["requested", "shell"], after
    assert all(e["outside_case"] is True and e["cwd"] == str(a) for e in after)
    assert "audit_id" in after[1]


def test_a_claude_code_call_after_a_switch_is_recorded_in_the_new_case(tmp_path):
    a = _case(tmp_path)
    _run("forensic-audit.sh", _call(a, command="ls a"), tmp_path)
    b = _switch(tmp_path)
    _run("forensic-audit.sh", _call(a, command="ls b"), tmp_path)
    assert [e["command"] for e in _lines(a)] == ["ls a"]
    assert [e["command"] for e in _lines(b)] == ["ls b"]
