"""The Evidence tab lists a file still hashing (recorded with a job id and no
hash yet) as hashing, with its job, never as an empty hash; and verifying it
never compares its hash with an empty one."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from urllib.parse import quote

import pytest

PAGE = (
    Path(__import__("case_dashboard").__file__).parent / "static" / "v2" / "index.html"
)
ENDED = "its hash job ended without a result: register it again"
UNREGISTERED = "hash recorded, not yet in the registry: run vhir evidence verify"


def test_a_file_still_hashing_is_listed_as_hashing_with_its_job(portal):
    f = portal.dir / "evidence" / "disk.E01"
    f.parent.mkdir(parents=True)
    f.write_bytes(b"EVF " * 100)
    done = portal.dir / "evidence" / "mem.raw"
    done.write_bytes(b"memory " * 50)
    portal.write("findings.json", [])
    portal.write(
        "evidence.json",
        {
            "files": [
                {"path": str(f), "job_id": "hash-0001", "registered_by": "steve"},
                {"path": str(done), "sha256": "ab" * 32, "registered_by": "steve"},
            ]
        },
    )
    got = {Path(e["path"]).name: e for e in portal.get("/api/evidence").json()}
    pending = got["disk.E01"]
    assert (pending["hash_status"], pending["job_id"]) == ("PENDING", "hash-0001")
    assert "hash_status" not in got["mem.raw"]


def test_verifying_a_file_still_hashing_says_unregistered_never_failed(portal):
    """No hash in the registry yet: once its hash is known the answer is
    unregistered, and the registry is left as it was."""
    f = portal.dir / "evidence" / "disk.E01"
    f.parent.mkdir(parents=True)
    f.write_bytes(b"EVF " * 100)
    portal.write("findings.json", [])
    portal.write(
        "evidence.json",
        {"files": [{"path": str(f), "job_id": "hash-0001", "registered_by": "steve"}]},
    )
    before = (portal.dir / "evidence.json").read_bytes()
    body = portal.post("/api/evidence/" + quote(str(f)) + "/verify", {}).json()
    assert (body.get("status"), body.get("note")) == ("unregistered", UNREGISTERED)
    assert body["computed_sha256"] == hashlib.sha256(f.read_bytes()).hexdigest()
    assert "stored_sha256" not in body, body
    assert (portal.dir / "evidence.json").read_bytes() == before


def test_the_page_shows_hashing_or_the_error_in_the_hash_column():
    node = shutil.which("node") or pytest.skip("node isn't installed")
    page = PAGE.read_text()

    def fn(name):
        start = page.index(f"function {name}(")
        return page[start : page.index("\n}\n", start) + 3]

    rows = [
        {"path": "/e/a.E01", "job_id": "hash-0001", "hash_status": "PENDING"},
        {
            "path": "/e/b.E01",
            "job_id": "hash-0002",
            "hash_status": "ERROR",
            "error": ENDED,
        },
        {"path": "/e/c.raw", "sha256": "ab" * 32},
    ]
    script = (
        "var body = {innerHTML: ''};"
        "var document = {getElementById: function() { return body; },"
        " querySelectorAll: function() { return []; },"
        " createElement: function() { return {set textContent(s) { this.innerHTML = String(s); }}; }};"
        f"var evidenceData = {json.dumps(rows)};"
        "var evidenceSortCol = 'path'; var evidenceSortAsc = true;\n"
        + fn("safeStr")  # escapeHtml converts through it
        + fn("shownText")  # draws a byte in its shown form
        + fn("escapeRaw")  # and escapes through it
        + fn("escapeHtml")
        + fn("formatTime")
        + fn("evRegistrant")  # the By column says who registered it
        + fn("evRegisteredBy")
        + fn("renderEvidence")
        + "\nrenderEvidence(); process.stdout.write(body.innerHTML);"
    )
    out = subprocess.run(
        [node, "-e", script], capture_output=True, text=True, timeout=60
    )
    assert out.returncode == 0, out.stderr[-500:]
    html = out.stdout
    assert 'title="job hash-0001">hashing</td>' in html
    assert f'title="{ENDED}">ERROR</td>' in html
    assert ">abababababab...</td>" in html
