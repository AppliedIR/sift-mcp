"""The Hosts tab lists a run whose hosts passed and that waits for a place
among the running ingests, with Cancel (and no Start now): a cancel ends it
there. Once it starts writing it is no longer listed, and a cancel is
refused."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import case_dashboard.routes as D
import pytest
from sift_common import host_gate as hg
from sift_common import host_identity as hi
from starlette.testclient import TestClient


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".vhir").mkdir()
    d = tmp_path / "C-1"
    (d / "audit").mkdir(parents=True)
    (d / "CASE.yaml").write_text("case_id: C-1\n")
    (d / "findings.json").write_text("[]")
    (d / "timeline.json").write_text("[]")
    hi.ensure_host_files(d)
    monkeypatch.setenv("VHIR_CASE_DIR", str(d))
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    monkeypatch.delenv("VHIR_AUDIT_DIR", raising=False)
    return d


@pytest.fixture
def client():
    return TestClient(D.create_dashboard_v2_app(), raise_server_exceptions=False)


def _waiting_for_a_place(case):
    """run-1 waited for its unit, passed, and found no place free."""
    hg.record_wait(case, "run-1", [hi.unit_key("evidence/WKS01")])
    hi.append_observations(case, [{"kind": "run_passed", "run_id": "run-1"}])
    hg.record_place_wait(case, "run-1")


def _cancel(client, run_id):
    page = client.get("/api/hosts").json()
    return client.post(
        "/api/hosts/decisions",
        json={
            "action": "cancel_run",
            "args": {"run_id": run_id},
            "seen_offset": page["obs_offset"],
        },
    )


def test_a_run_waiting_for_a_place_is_listed_and_cancel_ends_it(case, client):
    _waiting_for_a_place(case)
    (run,) = client.get("/api/hosts/runs").json()["runs"]
    assert (run["run_id"], run["unresolved"], run["place"]) == ("run-1", [], True)
    resp = _cancel(client, "run-1")
    assert resp.status_code == 200, resp.text
    assert client.get("/api/hosts/runs").json()["runs"] == []
    assert "run-1" in hi.load(case).cancelled


def test_a_run_that_started_writing_is_not_listed_and_cancel_is_refused(case, client):
    _waiting_for_a_place(case)
    hg.start_writing(case, "run-1")
    assert client.get("/api/hosts/runs").json()["runs"] == []
    resp = _cancel(client, "run-1")
    assert resp.status_code == 409
    assert "no run 'run-1' is waiting" in resp.json()["error"]
    assert "run-1" not in hi.load(case).cancelled


PORTAL = (Path(D.__file__).parent / "static" / "v2" / "index.html").read_text()
_DOCUMENT = (
    "const document = {createElement: () => ({set textContent(s) {"
    "this.innerHTML = String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;')"
    ".replace(/>/g, '&gt;');}})};\n"
)


def _js_function(name: str) -> str:
    start = PORTAL.index(f"function {name}(")
    return PORTAL[start : PORTAL.index("\n}\n", start) + 3]


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_the_tab_shows_a_place_wait_with_cancel_and_without_start_now():
    runs = [{"run_id": "run-1", "unresolved": [], "place": True}]
    names = ["safeStr", "shownText", "escapeRaw", "escapeHtml", "escapeAttr",
             "hostRunsHtml"]  # fmt: skip
    script = (
        _DOCUMENT
        + "".join(_js_function(n) for n in names)
        + f"process.stdout.write(hostRunsHtml({json.dumps(runs)}));"
    )
    out = subprocess.run(
        ["node", "-e", script], capture_output=True, text=True, check=True
    ).stdout
    assert "waiting for a place" in out
    assert 'data-host-act="cancel_run"' in out
    assert 'data-host-act="start_now"' not in out
