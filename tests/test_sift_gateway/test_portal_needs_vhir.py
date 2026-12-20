"""A Portal that can't load with the installed Valhuntir says so at /portal and in
the gateway log; a gateway without the Portal installed has no /portal, as before.
The real gateway app runs in-process; nothing binds a port and no backend starts."""

from __future__ import annotations

import logging
import sys

import vhir_cli
from sift_gateway.server import Gateway
from starlette.testclient import TestClient

KEY = "vhir_gw_" + "b" * 24
AUTH = {"Authorization": f"Bearer {KEY}"}


def _client(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    gw = Gateway({"gateway": {"host": "127.0.0.1", "port": 0}, "backends": {},
                  "api_keys": {KEY: {"examiner": "alice", "role": "lead"}}})  # fmt: skip
    return TestClient(gw.create_app())


def _fresh_portal(monkeypatch):
    for name in [m for m in sys.modules if m.startswith("case_dashboard")]:
        monkeypatch.delitem(sys.modules, name)


def test_a_portal_that_needs_a_newer_valhuntir_says_so(tmp_path, monkeypatch, caplog):
    _fresh_portal(monkeypatch)
    monkeypatch.delattr(vhir_cli, "signer", raising=False)
    # a vhir-cli from before the signer
    monkeypatch.setitem(sys.modules, "vhir_cli.signer", None)
    with caplog.at_level(logging.ERROR):
        client = _client(tmp_path, monkeypatch)
    r = client.get("/portal/", headers=AUTH)
    assert r.status_code == 503 and "vhir update" in r.text
    assert "Examiner Portal" in caplog.text and "vhir_cli.signer" in caplog.text


def test_no_portal_installed_means_no_portal_and_no_error(
    tmp_path, monkeypatch, caplog
):
    _fresh_portal(monkeypatch)
    monkeypatch.setitem(sys.modules, "case_dashboard", None)
    with caplog.at_level(logging.ERROR):
        client = _client(tmp_path, monkeypatch)
    assert client.get("/portal/", headers=AUTH).status_code == 404
    assert "Examiner Portal" not in caplog.text
