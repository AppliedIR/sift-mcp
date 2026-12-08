"""The gateway's REST route, end to end, for a finding naming a file whose
name holds bytes that aren't UTF-8.

forensic-mcp runs as a real stdio backend. Its get_findings reply failed to
serialize, so the REST caller got an error in place of the case's findings.
Now the reply arrives with the name shown as the text \\udcxx and the line
saying what that means.
"""

from __future__ import annotations

import json
import os
import sys

import httpx
import pytest
from shown_replies import holds, noted
from sift_gateway.backends.stdio_backend import StdioMCPBackend
from sift_gateway.server import Gateway

from .test_rest import _make_test_app

BYTE = "a\udcff.db"  # a\xff.db as Python reads it from disk
SHOWN = "a\\udcff.db"


@pytest.fixture
async def gateway(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    cd = tmp_path / "cases" / "case-a"
    (cd / "audit").mkdir(parents=True)
    (cd / "CASE.yaml").write_text("case_id: case-a\nname: case-a\nstatus: open\n")
    (cd / "evidence.json").write_text('{"files": []}')
    (cd / "timeline.json").write_text("[]")
    f = {"id": "F-tester-001", "title": "opened " + BYTE, "status": "DRAFT"}
    (cd / "findings.json").write_text(json.dumps([f]))  # the escape \udcff on disk
    (home / ".vhir" / "active_case").write_text(str(cd))
    for var in [k for k in os.environ if k.startswith("VHIR_")]:
        monkeypatch.delenv(var)
    env = {
        "HOME": str(home),
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": os.pathsep.join(p for p in sys.path if os.path.isdir(p)),
        "VHIR_CASE_DIR": str(cd),
        "VHIR_EXAMINER": "tester",
    }  # the backend imports what this test imports
    code = (
        "from sift_common import isolate_stdio_transport; isolate_stdio_transport()\n"
        "from forensic_mcp.__main__ import main; main()"
    )
    backend = StdioMCPBackend(
        "forensic-mcp",
        {"type": "stdio", "command": sys.executable, "args": ["-c", code], "env": env},
    )
    await backend.start()
    gw = Gateway({"gateway": {}, "api_keys": {}, "backends": {}})
    gw.backends = {"forensic-mcp": backend}
    gw._tool_map = {"get_findings": "forensic-mcp"}
    try:
        yield gw
    finally:
        await backend.stop()


async def test_a_rest_call_gets_the_findings_shown(gateway):
    app = _make_test_app(gateway)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
        r = await client.post("/api/v1/tools/get_findings", json={"arguments": {}})
    assert r.status_code == 200, r.text[:300]
    texts = [c.get("text", "") for c in r.json()["result"]]
    assert not any("Error executing" in t for t in texts), texts
    assert holds(texts, "opened " + SHOWN)
    assert noted(texts) == 1
