"""The opensearch-mcp instructions say what opensearch-mcp 0.6.6.2 wrote.

0.6.6.2 writes process.name and process.parent.name as file names, and fills
user.*, group.* and the process paths from per-event field rows. A Security
event with no rows of its own gets user.name from TargetUserName (or User) as it
stands, "-" and DOMAIN\\name included, user.effective.name from SubjectUserName,
and no user.domain, user.id, user.target.* or group.*. In every event but 4688
and 4648, a user.effective.name it wrote is SubjectUserName. The events below have
field rows in later versions and none in 0.6.6.2. Later versions write
user.effective.* only in 4688 and 4648.
"""

from sift_common.instructions import OPENSEARCH

# Security events with no field rows in 0.6.6.2 that have them in later versions
EVENTS_0662 = (
    "4723, 4727, 4729-4731, 4733-4735, 4737, 4744-4755, 4757-4764, 4767 and 4781"
)


def test_0662_records_of_the_listed_events_name_each_field():
    assert (
        f"In opensearch-mcp-0.6.6.2 records of {EVENTS_0662}, user.name is the account or "
        "group acted on (TargetUserName), with no user.domain, user.id, user.target.* or "
        "group.*, and in its records of any event but 4688 and 4648, "
        "a user.effective.name it wrote is the actor (SubjectUserName). "
    ) in OPENSEARCH


def test_0662_actor_sentence_holds_only_where_0662_wrote_the_field():
    # 0.6.6.2's rowed events (4624, 4720, 4728, ...) carry no user.effective.name
    assert "4648, user.effective.name is the actor" not in OPENSEARCH
    assert "a user.effective.name it wrote is the actor (SubjectUserName)" in OPENSEARCH


def test_0662_and_older_records_can_hold_a_dash_user_name():
    assert (
        "In records from any of these versions or 0.6.6.2, user.name can also be "
        'DOMAIN\\name or "-", or name@REALM in 4768-4771, and winlog.logon.type is '
        "LogonType as written (10, not RemoteInteractive). "
    ) in OPENSEARCH


def test_0662_process_names_are_file_names():
    # 0.6.6.2 isn't among the versions whose process.name is a path
    older = OPENSEARCH.split(
        "keep older meanings: process.name and process.parent.name", 1
    )
    assert len(older) == 2
    assert "0.6.6.2" not in older[0].rsplit("pipeline_version is opensearch-mcp-", 1)[1]


def test_events_without_field_rows_have_no_effective_user():
    # user.effective.* is in 4688 and 4648 records only
    assert (
        "In Security events without field rows of their own (e.g. 4662): user.name "
        "TargetUserName or absent, user.domain its DOMAIN\\ part or absent; no user.id "
        "or user.effective.*. "
    ) in OPENSEARCH
    assert "user.effective.name the actor;" not in OPENSEARCH
