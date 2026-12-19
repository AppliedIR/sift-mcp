"""Unit tests for sift_common.audit — AuditWriter, resolve_examiner, _sanitize_slug."""

import json
import re

import pytest
from sift_common.audit import AuditWriter, _sanitize_slug, resolve_examiner

# <prefix>-<examiner>-<YYYYMMDD>-<26-char lowercase ULID>
ULID_ID = re.compile(r"^test-tester-[0-9]{8}-[0-9a-hjkmnp-tv-z]{26}\Z")


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
    monkeypatch.delenv("VHIR_AUDIT_DIR", raising=False)
    monkeypatch.delenv("VHIR_EXAMINER", raising=False)
    monkeypatch.delenv("VHIR_ANALYST", raising=False)
    monkeypatch.delenv("VHIR_ACTIVE_CASE", raising=False)


# ---------------------------------------------------------------------------
# _sanitize_slug
# ---------------------------------------------------------------------------


class TestSanitizeSlug:
    def test_lowercase(self):
        assert _sanitize_slug("Alice") == "alice"

    def test_replaces_spaces(self):
        assert _sanitize_slug("John Doe") == "john-doe"

    def test_replaces_special_chars(self):
        assert _sanitize_slug("user@domain.com") == "user-domain-com"

    def test_strips_leading_hyphens(self):
        assert _sanitize_slug("---admin") == "admin"

    def test_truncates_to_40(self):
        result = _sanitize_slug("a" * 50)
        assert len(result) <= 40

    def test_empty_returns_unknown(self):
        assert _sanitize_slug("") == "unknown"

    def test_all_special_returns_unknown(self):
        assert _sanitize_slug("@@@") == "unknown"

    def test_valid_slug_unchanged(self):
        assert _sanitize_slug("alice-smith") == "alice-smith"


# ---------------------------------------------------------------------------
# resolve_examiner
# ---------------------------------------------------------------------------


class TestResolveExaminer:
    def test_vhir_examiner_env(self, monkeypatch):
        monkeypatch.setenv("VHIR_EXAMINER", "alice")
        assert resolve_examiner() == "alice"

    def test_vhir_analyst_fallback(self, monkeypatch):
        monkeypatch.setenv("VHIR_ANALYST", "bob")
        assert resolve_examiner() == "bob"

    def test_examiner_takes_priority(self, monkeypatch):
        monkeypatch.setenv("VHIR_EXAMINER", "alice")
        monkeypatch.setenv("VHIR_ANALYST", "bob")
        assert resolve_examiner() == "alice"

    def test_os_user_fallback(self):
        # With no env vars set, falls back to OS username
        result = resolve_examiner()
        assert len(result) > 0

    def test_sanitizes_result(self, monkeypatch):
        monkeypatch.setenv("VHIR_EXAMINER", "Alice Smith")
        assert resolve_examiner() == "alice-smith"


# ---------------------------------------------------------------------------
# AuditWriter
# ---------------------------------------------------------------------------


class TestAuditWriter:
    def test_creates_audit_file(self, tmp_path, monkeypatch):
        audit_dir = tmp_path / "audit"
        audit_dir.mkdir()
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        writer = AuditWriter("test-mcp", audit_dir=str(audit_dir))
        writer.log(tool="test_tool", params={"key": "value"}, result_summary="ok")
        log_file = audit_dir / "test-mcp.jsonl"
        assert log_file.exists()
        entry = json.loads(log_file.read_text().strip())
        assert entry["mcp"] == "test-mcp"
        assert entry["tool"] == "test_tool"
        assert entry["examiner"] == "tester"

    def test_returns_audit_id(self, tmp_path, monkeypatch):
        audit_dir = tmp_path / "audit"
        audit_dir.mkdir()
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        writer = AuditWriter("test-mcp", audit_dir=str(audit_dir))
        eid = writer.log(tool="t", params={}, result_summary="ok")
        assert ULID_ID.match(eid), eid

    def test_each_audit_id_is_new(self, tmp_path, monkeypatch):
        audit_dir = tmp_path / "audit"
        audit_dir.mkdir()
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        writer = AuditWriter("test-mcp", audit_dir=str(audit_dir))
        ids = [writer.log(tool="t", params={}, result_summary="ok") for _ in range(50)]
        assert len(set(ids)) == 50 and all(ULID_ID.match(i) for i in ids), ids

    def test_explicit_audit_id(self, tmp_path, monkeypatch):
        audit_dir = tmp_path / "audit"
        audit_dir.mkdir()
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        writer = AuditWriter("test-mcp", audit_dir=str(audit_dir))
        eid = writer.log(
            tool="t",
            params={},
            result_summary="ok",
            audit_id="custom-id-001",
        )
        assert eid == "custom-id-001"

    def test_no_case_dir_skips_write(self, tmp_path, monkeypatch):
        """Without VHIR_CASE_DIR, audit entry not written but no error."""
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
        # Isolate from real ~/.vhir/active_case fallback
        monkeypatch.setenv("HOME", str(tmp_path / "nohome"))
        writer = AuditWriter("test-mcp")
        eid = writer.log(tool="t", params={}, result_summary="ok")
        assert eid is None

    def test_elapsed_ms_recorded(self, tmp_path, monkeypatch):
        audit_dir = tmp_path / "audit"
        audit_dir.mkdir()
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        writer = AuditWriter("test-mcp", audit_dir=str(audit_dir))
        writer.log(tool="t", params={}, result_summary="ok", elapsed_ms=42.5)
        entry = json.loads((audit_dir / "test-mcp.jsonl").read_text().strip())
        assert entry["elapsed_ms"] == 42.5

    def test_a_restarted_writer_never_repeats_an_id(self, tmp_path, monkeypatch):
        audit_dir = tmp_path / "audit"
        audit_dir.mkdir()
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        w1 = AuditWriter("test-mcp", audit_dir=str(audit_dir))
        ids = [w1.log(tool="t", params={}, result_summary="ok") for _ in range(3)]
        w2 = AuditWriter("test-mcp", audit_dir=str(audit_dir))  # a restart
        ids.append(w2.log(tool="t", params={}, result_summary="ok"))
        assert len(set(ids)) == 4, ids
        assert sorted(p.name for p in audit_dir.iterdir()) == ["test-mcp.jsonl"]

    def test_get_entries(self, tmp_path, monkeypatch):
        audit_dir = tmp_path / "audit"
        audit_dir.mkdir()
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        writer = AuditWriter("test-mcp", audit_dir=str(audit_dir))
        writer.log(tool="tool_a", params={}, result_summary="ok")
        writer.log(tool="tool_b", params={}, result_summary="ok")
        entries = writer.get_entries()
        assert len(entries) == 2
        assert entries[0]["tool"] == "tool_a"
        assert entries[1]["tool"] == "tool_b"

    def test_get_entries_empty(self, tmp_path, monkeypatch):
        audit_dir = tmp_path / "audit"
        audit_dir.mkdir()
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        writer = AuditWriter("test-mcp", audit_dir=str(audit_dir))
        assert writer.get_entries() == []

    def test_get_entries_no_case_dir(self, monkeypatch, tmp_path):
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
        monkeypatch.delenv("VHIR_AUDIT_DIR", raising=False)
        monkeypatch.setattr("pathlib.Path.home", staticmethod(lambda: tmp_path))
        writer = AuditWriter("test-mcp")
        assert writer.get_entries() == []

    def test_reset_counter_is_kept_and_changes_nothing(self, tmp_path, monkeypatch):
        audit_dir = tmp_path / "audit"
        audit_dir.mkdir()
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        writer = AuditWriter("test-mcp", audit_dir=str(audit_dir))
        first = writer.log(tool="t", params={}, result_summary="ok")
        writer.reset_counter()
        assert writer.log(tool="t", params={}, result_summary="ok") != first

    def test_examiner_property(self, monkeypatch):
        monkeypatch.setenv("VHIR_EXAMINER", "alice")
        writer = AuditWriter("test-mcp")
        assert writer.examiner == "alice"

    def test_corrupt_jsonl_skipped(self, tmp_path, monkeypatch):
        """Corrupt lines in audit JSONL are skipped on read."""
        audit_dir = tmp_path / "audit"
        audit_dir.mkdir()
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        log_file = audit_dir / "test-mcp.jsonl"
        log_file.write_text(
            "not json\n"
            + json.dumps(
                {
                    "ts": "2026-01-01",
                    "tool": "t",
                    "mcp": "test-mcp",
                    "audit_id": "test-001",
                    "examiner": "tester",
                }
            )
            + "\n"
        )
        writer = AuditWriter("test-mcp", audit_dir=str(audit_dir))
        entries = writer.get_entries()
        assert len(entries) == 1

    def test_summarize_dict_passthrough(self, tmp_path, monkeypatch):
        """Dict results pass through to audit entry."""
        audit_dir = tmp_path / "audit"
        audit_dir.mkdir()
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        writer = AuditWriter("test-mcp", audit_dir=str(audit_dir))
        writer.log(tool="t", params={}, result_summary={"key": "val"})
        entry = json.loads((audit_dir / "test-mcp.jsonl").read_text().strip())
        assert entry["result_summary"] == {"key": "val"}

    def test_summarize_list(self, tmp_path, monkeypatch):
        """List results are summarized as count."""
        audit_dir = tmp_path / "audit"
        audit_dir.mkdir()
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        writer = AuditWriter("test-mcp", audit_dir=str(audit_dir))
        writer.log(tool="t", params={}, result_summary=[1, 2, 3])
        entry = json.loads((audit_dir / "test-mcp.jsonl").read_text().strip())
        assert entry["result_summary"] == {"count": 3, "type": "list"}

    def test_audit_dir_from_env(self, tmp_path, monkeypatch):
        """VHIR_AUDIT_DIR env var takes priority over VHIR_CASE_DIR."""
        audit_dir = tmp_path / "custom-audit"
        audit_dir.mkdir()
        monkeypatch.setenv("VHIR_AUDIT_DIR", str(audit_dir))
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        writer = AuditWriter("test-mcp")
        writer.log(tool="t", params={}, result_summary="ok")
        assert (audit_dir / "test-mcp.jsonl").exists()

    def test_audit_dir_from_case_dir(self, tmp_path, monkeypatch):
        """VHIR_CASE_DIR/audit/ used when no explicit dir."""
        case_dir = tmp_path / "case"
        case_dir.mkdir()
        (case_dir / "CASE.yaml").touch()
        monkeypatch.setenv("VHIR_CASE_DIR", str(case_dir))
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        writer = AuditWriter("test-mcp")
        writer.log(tool="t", params={}, result_summary="ok")
        assert (case_dir / "audit" / "test-mcp.jsonl").exists()

    def test_audit_dir_fallthrough_to_active_case(self, tmp_path, monkeypatch):
        """VHIR_CASE_DIR without CASE.yaml falls through to active_case."""
        # Parent dir (no CASE.yaml) — VHIR_CASE_DIR names the folder of all cases
        parent_dir = tmp_path / "cases"
        parent_dir.mkdir()
        monkeypatch.setenv("VHIR_CASE_DIR", str(parent_dir))
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        # Real case dir with CASE.yaml
        real_case = tmp_path / "cases" / "INC-001"
        real_case.mkdir()
        (real_case / "CASE.yaml").touch()
        # Write active_case pointer
        vhir_dir = tmp_path / ".vhir"
        vhir_dir.mkdir()
        (vhir_dir / "active_case").write_text(str(real_case))
        monkeypatch.setattr("pathlib.Path.home", staticmethod(lambda: tmp_path))
        writer = AuditWriter("test-mcp")
        writer.log(tool="t", params={}, result_summary="ok")
        # Audit should land in the real case dir, not the parent
        assert (real_case / "audit" / "test-mcp.jsonl").exists()
        assert not (parent_dir / "audit").exists()

    def test_mcp_name_prefix_generation(self, tmp_path, monkeypatch):
        """Evidence ID prefix strips -mcp and hyphens."""
        audit_dir = tmp_path / "audit"
        audit_dir.mkdir()
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        writer = AuditWriter("case-mcp", audit_dir=str(audit_dir))
        eid = writer.log(tool="t", params={}, result_summary="ok")
        assert eid.startswith("case-tester-")

        writer2 = AuditWriter("forensic-mcp", audit_dir=str(audit_dir))
        eid2 = writer2.log(tool="t", params={}, result_summary="ok")
        assert eid2.startswith("forensic-tester-")

    def test_get_entries_since_filter(self, tmp_path, monkeypatch):
        """since parameter filters entries by timestamp."""
        audit_dir = tmp_path / "audit"
        audit_dir.mkdir()
        monkeypatch.setenv("VHIR_EXAMINER", "tester")
        log_file = audit_dir / "test-mcp.jsonl"
        log_file.write_text(
            json.dumps({"ts": "2026-01-01T00:00:00", "tool": "old"})
            + "\n"
            + json.dumps({"ts": "2026-02-01T00:00:00", "tool": "new"})
            + "\n"
        )
        writer = AuditWriter("test-mcp", audit_dir=str(audit_dir))
        entries = writer.get_entries(since="2026-01-15T00:00:00")
        assert len(entries) == 1
        assert entries[0]["tool"] == "new"
