"""The opensearch-mcp instructions name Sysmon's Archived and IsExecutable fields.

opensearch-mcp writes Sysmon's Archived (events 23 and 24) as
sysmon.file.archived and IsExecutable (events 23, 26 and 28) as
sysmon.file.is_executable, each a boolean. Sysmon's event schema (sysmon -s,
schema version 4.91) names those data fields for those events. Records ingested
before this version lack both.
"""

from sift_common.instructions import OPENSEARCH


def test_each_sysmon_file_field_is_named_with_its_events():
    assert (
        "sysmon.file.archived (Sysmon 23, 24) is true when Sysmon saved a copy in its "
        "archive directory (Archived), and sysmon.file.is_executable (Sysmon 23, 26, "
        "28) true when the file is an executable (IsExecutable). "
    ) in OPENSEARCH


def test_older_records_lack_the_sysmon_file_fields():
    assert "sysmon.dns.status, sysmon.file.*, powershell.*," in OPENSEARCH
