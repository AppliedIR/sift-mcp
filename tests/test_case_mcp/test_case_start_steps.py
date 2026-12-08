"""case_init and case_activate send the examiner's case start to the
vhir-start-case procedure, not to an evidence survey of their own."""

import importlib.util
from datetime import datetime, timezone

import pytest
import yaml
from case_mcp.server import create_server


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in (
        "VHIR_CASE_DIR",
        "VHIR_CASES_DIR",
        "VHIR_ACTIVE_CASE",
        "VHIR_EXAMINER",
        "VHIR_AUDIT_DIR",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def case_dir(tmp_path, monkeypatch):
    ts = datetime.now(timezone.utc)
    case_id = f"TEST-{ts.strftime('%Y%m%d%H%M%S')}"
    cd = tmp_path / case_id
    cd.mkdir()
    for sub in ("evidence", "extractions", "reports", "audit"):
        (cd / sub).mkdir()
    meta = {
        "case_id": case_id,
        "name": "Unit Test Case",
        "status": "open",
        "examiner": "tester",
        "created": ts.isoformat(),
    }
    (cd / "CASE.yaml").write_text(yaml.dump(meta, default_flow_style=False))
    for name, body in (
        ("findings.json", "[]"),
        ("timeline.json", "[]"),
        ("todos.json", "[]"),
        ("evidence.json", '{"files": []}'),
        ("actions.jsonl", ""),
    ):
        (cd / name).write_text(body)
    monkeypatch.setenv("VHIR_CASES_DIR", str(tmp_path))
    monkeypatch.setenv("VHIR_CASE_DIR", str(cd))
    monkeypatch.setenv("VHIR_ACTIVE_CASE", case_id)
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    monkeypatch.setenv("VHIR_AUDIT_DIR", str(cd / "audit"))
    import case_mcp.server as _cs

    monkeypatch.setattr(_cs, "_ACTIVE_CASE_FILE", tmp_path / "no_active_case")
    return case_id


def _tools():
    return {n: t.fn for n, t in create_server()._tool_manager._tools.items()}


def _with_opensearch(monkeypatch):
    real = importlib.util.find_spec

    def find_spec(name, *a, **kw):
        if name == "opensearch_mcp":
            return object()
        return real(name, *a, **kw)

    monkeypatch.setattr(importlib.util, "find_spec", find_spec)


def test_case_init_points_to_the_case_start_first(case_dir):
    steps = _tools()["case_init"](name="Incident Alpha")["next_steps"]
    assert "vhir-start-case" in steps[0]
    assert "Run idx_case_summary" in steps[1]
    assert not any("ls evidence" in s for s in steps)


def test_case_activate_points_to_the_case_start(case_dir, monkeypatch):
    _with_opensearch(monkeypatch)
    result = _tools()["case_activate"](case_id=case_dir)
    assert "error" not in result
    assert ["vhir-start-case" in s for s in result["next_steps"]] == [True]
    assert not any("ls evidence" in s for s in result["next_steps"])
    hint = result["opensearch_hint"]
    assert "idx_case_summary" in hint
    want = "new evidence goes through the vhir-start-case inventory and checkpoint"
    assert want in hint
