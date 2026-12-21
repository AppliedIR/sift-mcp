"""A Portal that can't load (a vhir older than sift-mcp) is named in the gateway log.
The real gateway app is built in-process; nothing binds a port and no backend starts."""

from __future__ import annotations

import logging
import sys

import vhir_cli
from sift_gateway.server import Gateway


def test_a_portal_that_can_t_load_is_logged(tmp_path, monkeypatch, caplog):
    for name in [m for m in sys.modules if m.startswith("case_dashboard")]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.delattr(vhir_cli, "signer", raising=False)
    # a vhir-cli from before the signer
    monkeypatch.setitem(sys.modules, "vhir_cli.signer", None)
    monkeypatch.setenv("HOME", str(tmp_path))
    with caplog.at_level(logging.WARNING):
        Gateway({"gateway": {"host": "127.0.0.1", "port": 0}, "backends": {},
                 "api_keys": {}}).create_app()  # fmt: skip
    assert "Portal not loaded" in caplog.text and "vhir_cli.signer" in caplog.text
