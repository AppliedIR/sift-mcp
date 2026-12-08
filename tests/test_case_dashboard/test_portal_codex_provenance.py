"""An approved finding whose only evidence is in audit/codex.jsonl, a log no
backend writes. The portal's audit route returns that entry with the log's
name, codex, as its backend, and the evidence view shows it. The card, the
chain panel (an artifact with a root and one without) and the approval
dialog show the reason its chain was capped, escaped where it is HTML. The
tier is not shown, by design (test_portal_no_tier.py)."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from .test_portal_provenance_display import (
    DRIVER,
    H7Z,
    HM2,
    PAGE,
    ROOT,
    X,
    art,
    chained,
    link,
)
from .test_portal_sign_block import block

AID = "codex-steve-001"
REASON = "recorded in audit/codex.jsonl, not a backend's audit file"
SHOWN = "recorded in audit/codex.jsonl, not a backend&#39;s audit file"
MARKUP = "recorded in audit/x<b>y.jsonl, not a backend's audit file"
CODEX = {"audit_id": AID, "tool": "shell", "ts": "2026-10-08T09:00:00Z",
         "params": {"command": "vol -f mem2.raw windows.pslist"}}  # fmt: skip
STEP = link("registered-path", AID, ROOT["path"], H7Z, f"{X}/1/mem2.raw", HM2)

# the page's driver, reading the evidence view too
EV_DRIVER = DRIVER.replace(
    "panel: document.getElementById('toolInvocationsList').innerHTML}",
    "panel: document.getElementById('toolInvocationsList').innerHTML,"
    " evidence: document.getElementById('evidenceItems').innerHTML}",
)


def approved(fid, reason=REASON, root=ROOT):
    a = {**art("DECLARED", reason, [STEP], root=root), "audit_id": AID}
    f = chained(fid, "DECLARED", a)
    f.update(status="APPROVED", audit_ids=[AID])
    return f


FINDINGS = [
    approved("F-steve-001"),  # with a root: the panel groups it under it
    approved("F-steve-002", root=None),  # no root: an ungrouped artifact
    approved("F-steve-003", reason=MARKUP),
]


@pytest.fixture(scope="module")
def shown() -> dict:
    assert EV_DRIVER != DRIVER, "the driver's output line moved"
    node = shutil.which("node") or pytest.skip("node isn't installed")
    r = subprocess.run([node, "-e", EV_DRIVER], capture_output=True, text=True,
                       timeout=120, input=json.dumps({"page": str(PAGE),
                       "findings": FINDINGS, "audit": [{**CODEX, "_backend": "codex"}]}))  # fmt: skip
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout)


# --- 017c-4: the backend name --------------------------------------------------


def test_the_audit_route_names_codex_as_the_entry_s_backend(portal):
    audit = portal.dir / "audit"
    audit.mkdir(exist_ok=True)
    (audit / "codex.jsonl").write_text(json.dumps(CODEX) + "\n")
    other = json.dumps({"audit_id": "sift-steve-009"})
    (audit / "sift-mcp.jsonl").write_text(other + "\n")
    portal.write("findings.json", [approved("F-steve-001")])
    r = portal.get("/api/audit/F-steve-001")
    assert r.status_code == 200, r.text
    assert [(e["audit_id"], e.get("_backend")) for e in r.json()] == [(AID, "codex")]


def test_the_evidence_view_shows_the_codex_backend(shown):
    ev = shown["F-steve-001"]["evidence"]
    assert f"<strong>{AID}</strong>" in ev and "(codex)" in ev, ev
    assert "(unknown)" not in ev


# --- 017c-6: the reason text ---------------------------------------------------


def test_the_card_shows_the_reason(shown):
    assert SHOWN in shown["F-steve-001"]["card"]


def test_the_panel_shows_the_reason_beside_an_artifact_under_its_root(shown):
    p = shown["F-steve-001"]["panel"]
    assert ">DECLARED</span> <span" in p and SHOWN in p, p


def test_the_panel_shows_the_reason_beside_an_artifact_with_no_root(shown):
    p = shown["F-steve-002"]["panel"]
    assert ">DECLARED</span> <span" in p and SHOWN in p, p


def test_markup_in_the_reason_is_shown_as_text(shown):
    s = shown["F-steve-003"]
    for where in (s["card"], s["panel"]):
        assert "audit/x&lt;b&gt;y.jsonl" in where and "<b>" not in where


def test_the_approval_dialog_lists_the_reason():
    node = shutil.which("node") or pytest.skip("node isn't installed")
    script = ("var API_BASE = ''; function apiHeaders() { return {}; }\n" + block()
              + "\nconst I = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
              "process.stdout.write(JSON.stringify(VHIR_SIGN._test.provenanceLines(I.item, null)));")  # fmt: skip
    r = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=60,
                       input=json.dumps({"item": approved("F-steve-001")}))  # fmt: skip
    assert r.returncode == 0, r.stderr[-2000:]
    lines = [t for _, t in json.loads(r.stdout)]
    assert "provenance: DECLARED" in lines and f"  DECLARED: {REASON}" in lines, lines
