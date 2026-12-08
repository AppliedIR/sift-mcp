"""Integration tests for known_good.db operations (v2 schema)."""

import json
import sqlite3

import pytest


class TestKnownGoodDB:
    """Tests for KnownGoodDB class (v2 schema with path deduplication)."""

    def test_lookup_by_path(self, known_good_db_instance):
        """Test looking up a file by its full path."""
        db = known_good_db_instance
        db.connect()
        results = db.lookup_by_path("\\windows\\system32\\cmd.exe")
        assert len(results) > 0  # Returns list of matches
        # v2 schema: lookup_by_path returns list of dicts with path_normalized, os_versions
        assert "path_normalized" in results[0]
        assert "os_versions" in results[0]
        db.close()

    def test_lookup_by_path_case_insensitive(self, known_good_db_instance):
        """Test that path lookup is case-insensitive."""
        db = known_good_db_instance
        db.connect()
        results = db.lookup_by_path("\\WINDOWS\\System32\\CMD.EXE")
        assert len(results) > 0
        db.close()

    def test_lookup_by_path_not_found(self, known_good_db_instance):
        """Test looking up a non-existent path."""
        db = known_good_db_instance
        db.connect()
        results = db.lookup_by_path("\\nonexistent\\path\\file.exe")
        assert len(results) == 0  # Empty list when not found
        db.close()

    def test_lookup_by_filename(self, known_good_db_instance):
        """Test looking up files by filename only (returns list of dicts)."""
        db = known_good_db_instance
        db.connect()
        results = db.lookup_by_filename("cmd.exe")
        assert len(results) > 0
        # v2 schema returns file_id, path_normalized, directory, os_versions
        assert "path_normalized" in results[0]
        assert "cmd.exe" in results[0]["path_normalized"]
        db.close()

    def test_lookup_by_filename_case_insensitive(self, known_good_db_instance):
        """Test that filename lookup is case-insensitive."""
        db = known_good_db_instance
        db.connect()
        results = db.lookup_by_filename("CMD.EXE")
        assert len(results) > 0
        db.close()

    def test_lookup_by_filename_not_found(self, known_good_db_instance):
        """Test looking up a non-existent filename."""
        db = known_good_db_instance
        db.connect()
        results = db.lookup_by_filename("malware.exe")
        assert len(results) == 0
        db.close()

    def test_filename_exists(self, known_good_db_instance):
        """Test checking if a filename exists in baseline (returns bool)."""
        db = known_good_db_instance
        db.connect()
        assert db.filename_exists("cmd.exe") is True
        assert db.filename_exists("malware.exe") is False
        db.close()

    def test_path_exists(self, known_good_db_instance):
        """Test checking if a path exists in baseline (returns bool)."""
        db = known_good_db_instance
        db.connect()
        assert db.path_exists("\\windows\\system32\\cmd.exe") is True
        assert db.path_exists("\\nonexistent\\path.exe") is False
        db.close()

    def test_lookup_hash_md5(self, known_good_db_instance):
        """Test looking up by MD5 hash (auto-detected)."""
        db = known_good_db_instance
        db.connect()
        # Full MD5 hash from fixture: 'abc123' + '0' * 26
        results = db.lookup_hash("abc123" + "0" * 26)
        assert len(results) > 0
        assert results[0]["filename"] == "cmd.exe"
        db.close()

    def test_lookup_hash_sha1(self, known_good_db_instance):
        """Test looking up by SHA1 hash (auto-detected)."""
        db = known_good_db_instance
        db.connect()
        # Full SHA1 hash from fixture: 'def456' + '0' * 34
        results = db.lookup_hash("def456" + "0" * 34)
        assert len(results) > 0
        db.close()

    def test_lookup_hash_not_found(self, known_good_db_instance):
        """Test looking up a non-existent hash."""
        db = known_good_db_instance
        db.connect()
        results = db.lookup_hash("deadbeef12345678901234567890123456789012")
        assert len(results) == 0
        db.close()

    def test_get_stats(self, known_good_db_instance):
        """Test getting database statistics."""
        db = known_good_db_instance
        db.connect()
        stats = db.get_stats()
        assert "files" in stats
        assert stats["files"] > 0
        assert "hashes" in stats  # v2 schema has separate hash table
        db.close()


class TestKnownGoodDBWithRealData:
    """Tests that require the real populated database (v2 schema)."""

    @pytest.fixture
    def real_db(self):
        """Use the real known_good.db if it exists."""
        import sqlite3
        from pathlib import Path

        from windows_triage.db.known_good import KnownGoodDB

        db_path = Path(__file__).parent.parent / "data" / "known_good.db"
        if not db_path.exists():
            pytest.skip("Real database not available")

        # Check if v2 schema (has baseline_hashes table)
        conn = sqlite3.connect(db_path)
        cursor = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='baseline_hashes'"
        )
        has_hashes_table = cursor.fetchone() is not None
        conn.close()
        if not has_hashes_table:
            pytest.skip("Database schema outdated (v1 schema) - run init_databases.py")

        db = KnownGoodDB(db_path)
        db.connect()
        return db

    def test_svchost_in_baseline(self, real_db):
        """Test that svchost.exe is in the baseline."""
        # v2: filename_exists returns bool
        assert real_db.filename_exists("svchost.exe") is True

    def test_cmd_in_baseline(self, real_db):
        """Test that cmd.exe is in the baseline."""
        assert real_db.filename_exists("cmd.exe") is True

    def test_explorer_path(self, real_db):
        """Test that explorer.exe path is correct."""
        assert real_db.path_exists("\\windows\\explorer.exe") is True

    def test_notepad_in_system32(self, real_db):
        """Test notepad.exe in system32."""
        # v2: lookup_by_path returns list of matching entries
        results = real_db.lookup_by_path("\\windows\\system32\\notepad.exe")
        assert len(results) > 0


# The batch writer's own commits reach the file: the writer is closed (close() does
# not commit) and a NEW connection reads the db, so it sees only committed rows.
W10 = "W10_21H2_Enterprise_20220101"  # the fixture's OS
NEW, CMD = "\\windows\\system32\\reopen.dll", "\\windows\\system32\\cmd.exe"


def _reopened(db_path, sql, args=()):
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()


def test_a_batch_of_files_without_hashes_is_there_after_a_reopen(temp_known_good_db):
    # no hashes: the commit after the file inserts and updates is the batch's only one
    from windows_triage.db.known_good import KnownGoodDB

    writer = KnownGoodDB(temp_known_good_db, cache_size=0)
    writer.add_os_version("W11_24H2_Test", "Windows 11")
    files = [{"path": "C:\\Windows\\System32\\reopen.dll"}, {"path": CMD}]
    stats = writer.upsert_files_batch(files, "W11_24H2_Test")
    writer.close()
    assert stats == {"inserted": 1, "updated": 1, "hashes_added": 0}
    sql = "SELECT path_normalized, os_versions FROM baseline_files"
    rows = dict(_reopened(temp_known_good_db, sql))
    assert json.loads(rows.get(NEW, "null")) == ["W11_24H2_Test"]
    assert json.loads(rows[CMD]) == [W10, "W11_24H2_Test"]
    reader = KnownGoodDB(temp_known_good_db, cache_size=0)
    try:
        assert reader.path_exists("C:\\Windows\\System32\\reopen.dll") is True
    finally:
        reader.close()


def test_the_hashes_of_a_batch_are_there_after_a_reopen(temp_known_good_db):
    # the hashes go in after the files' commit, and are committed on their own
    from windows_triage.db.known_good import KnownGoodDB

    writer = KnownGoodDB(temp_known_good_db, cache_size=0)
    md5, sha256 = "1f" * 16, "2e" * 32
    files = [{"path": NEW, "md5": md5.upper(), "sha256": sha256, "file_size": 4096}]
    stats = writer.upsert_files_batch(files, W10)
    writer.close()
    assert stats == {"inserted": 1, "updated": 0, "hashes_added": 2}
    sql = (
        "SELECT h.hash_type, h.hash_value, h.file_size, o.short_name"
        " FROM baseline_hashes h JOIN baseline_files f ON f.id = h.file_id"
        " JOIN baseline_os o ON o.id = h.os_id"
        " WHERE f.path_normalized = ? ORDER BY h.hash_type"
    )
    rows = _reopened(temp_known_good_db, sql, (NEW,))
    assert rows == [("md5", md5, 4096, W10), ("sha256", sha256, 4096, W10)]
