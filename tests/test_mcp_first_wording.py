"""The always-on text says MCP first, by advice, never a block.

The AGENTS.md core and forensic-mcp's instructions say it. The instructions
the backends send stay within their size on the integrated release head plus
that one sentence (every byte is in every session's context).
"""

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTRUCTIONS = ROOT / "packages/sift-common/src/sift_common/instructions.py"
# the ten strings' total on the integrated release head, before this sentence
BASE_TOTAL = 20467
SENTENCE = (
    ": self-reported, recorded with shell- IDs, weaker than an audit_id from a tool"
    " run, and a command with an MCP route is marked so in the audit"
)
# the OpenSearch guidance on long evtx values, as approved; added after a space
EVTX_SENTENCE = (
    "An evtx winlog.event_data keyword value longer than its field's limit is kept"
    " in the record but not indexed: 8,191 characters (ScriptBlockText: 32,766), or"
    " 1,024 for fields other than ScriptBlockText in records stored before the"
    " case's index was updated. A search on that field doesn't find it, so 0 hits"
    " there doesn't prove absence."
)
# the OpenSearch guidance on EZ-tool CSV times, as approved; added after a space
EZ_SENTENCE = (
    "EZ-tool CSV indices made by idx_ingest (mft, usn, amcache, shimcache, registry, ...)"
    " carry file and key times, not event times: they aren't in time windows, the default"
    " timeline or the case time range, so query them by their own date field (e.g."
    " Created0x10) with index=."
)
# forensic-mcp's confidence and evidence-standards lines, as approved: judged,
# not counted. They replace 619 characters with 758, so the budget grows by
# the 108 it lacked, and 10 to spare
JUDGMENT_LINES = (
    "CONFIDENCE LEVELS (your judgment; justify it): HIGH — the cited evidence shows"
    " it directly, what you checked agrees, nothing contradicts it (not certainty)."
    ' MEDIUM (intelligence "moderate") — credible support, but not corroborated or'
    " direct enough for HIGH, or another reading is open. LOW — significant"
    " assumptions, fragmented evidence or an unreliable source. SPECULATIVE — no"
    " direct evidence yet; label it.",
    "EVIDENCE STANDARDS: CONFIRMED — an artifact records the claim itself. INDICATED"
    " — an artifact records the claim's subject but stops short of the claim; name"
    " the gap. INFERRED — no artifact records it; reasoned from other facts (state"
    " the chain). UNKNOWN — no evidence either way; do not guess. CONTRADICTED —"
    " evidence disputes it; stop and reassess.",
)
JUDGMENT_GROWTH = 118
# sift-mcp's paragraph on tool syntax, as approved: before a command line,
# the tool's help; exit codes judged from the run (added with its "\n\n")
TOOL_SYNTAX = (
    "TOOL SYNTAX: Before building a tool's command line, call get_tool_help"
    " (get_windows_tool_help on Windows) and use a recipe for the installed version,"
    " or the tool's own help. Exit codes differ by tool and version: judge a run"
    " from its output and the files it wrote."
)
# sift-mcp's paragraph on a long run, as approved: collect its run_id with
# get_sift_run, never start it again (added with its "\n\n")
RUN_ID_SENTENCE = "A long run_command returns a run_id; collect it with get_sift_run, never re-run it."

# the required skeptic (grading Spec A4), as approved; added after a space
SKEPTIC_SENTENCE = (
    "A finding-skeptic challenge (isolated agent) is required; with none, send"
    ' challenged {"outcome": "not_challenged", "reason": why}.'
)
# the OpenSearch key evtx field for the record header SID, as approved; added
# to the key evtx fields after ", "
SID_FIELD = (
    "winlog.user.identifier (the SID in the record header: often the service account"
    " the provider ran as; absent in records from opensearch-mcp-0.6.5.1 or earlier)"
)
# the OpenSearch key evtx fields the ECS mapping adds, after "event.code, " and
# "process.name, "
EVTX_KEYS = ("event.action, event.outcome, ", "process.executable, ")
# the OpenSearch guidance on who acted in Security records, and how to tell a
# record ingested before it; added after the key evtx fields
USER_FIELDS = (
    "In Security records, user.name, user.domain and user.id are the account that acted;"
    " user.target.* is the account acted on, user.effective.* the account a new process"
    " (4688) ran as, or whose credentials an explicit logon attempt (4648) used, and"
    " group.* the group. In Security events without field rows of their own (e.g."
    " 4662): user.name TargetUserName or absent, user.domain its DOMAIN\\ part or"
    " absent; no user.id or user.effective.*. process.name and"
    " process.parent.name are file names (cmd.exe), their paths process.executable and"
    " process.parent.executable. Records whose pipeline_version is opensearch-mcp-"
    " followed by 0.1.0, 0.6.0, 0.6.1, 0.6.2, 0.6.3, 0.6.4, 0.6.5, 0.6.5.1, 0.6.6 or"
    " 0.6.6.1 keep older meanings: process.name and process.parent.name are paths;"
    " user.name can be the account acted on (4688: the new process's account, often"
    ' "-"; 4799: the group) and user.effective.name SubjectUserName, except in 4688 and'
    " 4799 records from opensearch-mcp-0.6.6.1, whose user.* already have the meanings"
    " above. In opensearch-mcp-0.6.6.2 records of 4723, 4727, 4729-4731, 4733-4735,"
    " 4737, 4744-4755, 4757-4764, 4767 and 4781, user.name is the account or group"
    " acted on (TargetUserName), with no user.domain, user.id, user.target.* or"
    " group.*, and in its records of any event but 4688 and 4648,"
    " a user.effective.name it wrote is the actor (SubjectUserName)."
    " In records from any of these versions or 0.6.6.2, user.name can also be"
    ' DOMAIN\\name or "-", or name@REALM in 4768-4771, and winlog.logon.type is'
    " LogonType as written (10, not RemoteInteractive)."
    " Records with any other pipeline_version have the meanings above."
    " pipeline_version is a keyword: never query it with a range;"
    " list its values with a terms aggregation, then filter on exact values. When a case"
    " has both, add pipeline_version to any user.*, process.name, process.parent.name or"
    " winlog.logon.type query. Counts that look doubled: group by vhir.source_file and winlog.record_id (an"
    " event ingested again from another path is stored twice)."
)

# the OpenSearch guidance on the evtx fields the 0.6.6.3 ECS parity adds; added
# after USER_FIELDS
ECS_FIELDS = (
    "In a group member event (4728, 4729, 4732, 4733, 4746, 4747, 4751, 4752, 4756,"
    " 4757, 4761, 4762) user.target.id is the member and user.target.group.* its group."
    " Readable text sits beside a raw code in winlog.event_data:"
    " TicketOptionsDescription (4768-4771), TicketEncryptionTypeDescription (4768-4770)"
    " and StatusDescription (the Kerberos code's name in 4768, 4769 and 4771; the"
    " NTSTATUS name in 4776). NewUACList (4720, 4738) names the UserAccountControl"
    " flags set, and NewSdSacl<n>Description and OldSdSacl<n>Description (4907, n from 0)"
    " describe each SACL access control entry by Microsoft's constant names."
    " In a Security record a field Windows stores as %%N message tokens (for example"
    " ElevatedToken, FailureReason, UserAccountControl) holds their text, from"
    " msobjs.dll (a list for several tokens, and always for UserAccountControl), and"
    " <Field>Raw holds the tokens as stored."
    " In 4625 winlog.logon.failure.reason holds FailureReason's text, and"
    " winlog.logon.failure.status and winlog.logon.failure.sub_status"
    " hold Microsoft's text for the Status and SubStatus codes, which stay in"
    " winlog.event_data; winlog.logon.id keeps the logon ID as written. In 4624, 4625,"
    " 4626, 4627 and 4634 winlog.logon.type is LogonType's name from Microsoft's 4624"
    " table (10: RemoteInteractive), or LogonType as written when the table doesn't name"
    " it; other events have no winlog.logon.type and keep LogonType as written in"
    " winlog.event_data. Records from the older pipeline_versions above and 0.6.6.2 hold"
    " LogonType as written in winlog.logon.type."
    " user.changes.name is an account's new name (4781)."
    " In Security-Auditing, Eventlog, Sysmon and PowerShell records winlog.task is the"
    " provider's"
    " name for the record's task and event.action the same name, except in Sysmon"
    " records, where event.action is the event's title (Sysmon 1: winlog.task Process"
    " Create (rule: ProcessCreate), event.action Process creation)."
    " script_block_text is a PowerShell script block's text (ScriptBlockText), and"
    " sysmon.dns.status (Sysmon 22) the Windows error name of QueryStatus."
    " sysmon.file.archived (Sysmon 23, 24) is true when Sysmon saved a copy in its"
    " archive directory (Archived), and sysmon.file.is_executable (Sysmon 23, 26, 28)"
    " true when the file is an executable (IsExecutable)."
    " In Sysmon 17 and 18 file.name holds the pipe's name as Sysmon writes it"
    " (PipeName); an anonymous pipe (<Anonymous Pipe>) gives no file.name. In Sysmon 3"
    " network.protocol is the destination port's service name in lower case"
    " (DestinationPortName), or the source port's (SourcePortName) when the"
    ' destination\'s is missing, empty or "-", and in Sysmon 22 it is dns. PowerShell'
    " Operational records also hold powershell.file.script_block_id and"
    " powershell.file.script_block_text (ScriptBlockId, and ScriptBlockText with LF"
    " line ends and trimmed; script_block_text keeps it as written), and"
    " powershell.sequence and powershell.total, a long script block's part number and"
    " part count (MessageNumber, MessageTotal). In Windows PowerShell"
    " 400, 403, 600 and 800 process.title is the PowerShell host's name (HostName), and in 600"
    " powershell.provider.name is the provider's name. Their"
    " powershell.engine.new_state and powershell.engine.previous_state (400, 403) or"
    " powershell.provider.new_state (600) are the new and previous states;"
    " powershell.engine.version, powershell.process.executable_version,"
    " powershell.runspace_id and powershell.pipeline_id the engine version, host"
    " version, runspace ID and pipeline ID; process.command_line the host application"
    " (HostApplication, every line of it) and process.entity_id the host's ID (HostId)."
    " PowerShell Operational 4103 holds the same fields from ContextInfo (Host Name, Host"
    " Version, Host ID, Host Application, Engine Version, Runspace ID, Pipeline ID), and"
    " powershell.id, powershell.command.name and powershell.command.type, its Shell ID,"
    " Command Name and Command Type. In Windows PowerShell 800 powershell.command.value"
    " is the pipeline's command (the first event-data item, with LF line ends, its"
    " leading whitespace kept and its trailing whitespace dropped)."
    " powershell.command.invocation_details (4103 Payload, 800's third item) lists the"
    " pipeline's details, one object per line, in order, with LF line ends and those at"
    " the very start or end dropped. A CommandInvocation, ParameterBinding or"
    " TerminatingError line gives type, its kind, related_command, the command in its"
    ' parentheses, and value, its text after ": ", and a ParameterBinding\'s text'
    " (name=...; value=...) gives its name and value. Any other line is an object with"
    " value alone, and a blank line inside is an object with an empty value. Names and"
    " values are as written, quotes and whitespace kept."
    " A Ticket or"
    " Status Description field, winlog.logon.failure.status and sub_status are written"
    " only when the code is in Microsoft's table for it, and sysmon.dns.status only when"
    " the code is in our status table, built from Microsoft's system error code pages."
    " SACL descriptions (NewSdSacl<n>Description / OldSdSacl<n>Description) are written"
    " for every entry, keeping unknown values and SIDs as given."
    " A UserData record's fields are in winlog.event_data.*; when they are one"
    " element's, its non-empty text and number values are also in winlog.user_data.*."
    " winlog.user.name and winlog.user.domain are never"
    " written. Other fields this version adds keep their ECS meanings. Records ingested"
    " before this version lack user.target.group.*, user.changes.name, winlog.logon.id,"
    " winlog.logon.failure.*, sysmon.dns.status, sysmon.file.*, powershell.*,"
    " process.title, NewUACList,"
    " <Field>Raw and the Description fields, and hold the token itself in a %%N field;"
    " Sysmon records also lack process.entity_id, process.pid, process.parent.pid,"
    " process.parent.entity_id, process.hash.*, process.pe.*, process.parent.command_line,"
    " process.working_directory, process.thread.id, file.hash.*, file.pe.*,"
    " file.code_signature.*, Sysmon 17 and 18's file.name, rule.name, user.domain,"
    " event.category, event.type, winlog.task, event.action, Sysmon 27 and 28's"
    " event.outcome, source.port, source.domain, destination.ip, destination.port,"
    " destination.domain, network.*, registry.path, registry.value, registry.key,"
    " registry.hive, registry.data.*, dns.question.name, dns.answers, dns.resolved_ip,"
    " related.hosts and Sysmon 3's source.ip, Windows PowerShell records"
    " process.command_line, process.args, process.args_count, process.entity_id,"
    " user.name, user.domain, related.user, file.path and the file.* fields from it,"
    " event.sequence, event.category, event.type, winlog.task and event.action, and"
    " PowerShell Operational records user.id, user.name, user.domain, source.user.*,"
    " destination.user.*, related.user, process.command_line, process.args,"
    " process.args_count, process.entity_id, file.path and the file.* fields from it,"
    " event.sequence, event.category, event.type, winlog.task and event.action;"
    " Security records also lack event.category and"
    " event.type in 4717, 4718, 4902, 5024, 5033, 5382 and 1100, and winlog.task and"
    " event.action in records of every task but Security State Change, Security System"
    " Extension, Logon, Logoff, Special Logon, Other Logon/Logoff Events, Registry, Other"
    " Object Access Events, File Share, Detailed File Share, Process Creation, Process"
    " Termination, Audit Policy Change, Authorization Policy Change, User Account"
    " Management, Security Group Management, Credential Validation, Kerberos Service"
    " Ticket Operations and Kerberos Authentication Service; Eventlog records (for"
    " example 1100 and 1102) also lack winlog.task and event.action;"
    " opensearch-mcp-0.6.6.2 records hold Policy Change where this version writes Audit"
    " Policy Change in winlog.task and event.action (for example 4719, 4902 and 4907),"
    " event.category configuration and event.type change in 4907 (this version: iam,"
    " configuration and admin, change), and no Subject account (SubjectUserName) in"
    " 4624's related.user. opensearch-mcp-0.6.6.2 records hold winlog.provider_guid,"
    " winlog.activity_id and winlog.related_activity_id in lower case; this version"
    " writes them braced in upper case."
)
# the fields the ECS parity writes that the guidance names: each one, once or more
ECS_FIELD_NAMES = (
    "user.target.group.*", "user.target.id", "TicketOptionsDescription",
    "TicketEncryptionTypeDescription", "StatusDescription", "winlog.user_data.*",
    "winlog.user.name", "winlog.user.domain", "NewUACList", "NewSdSacl<n>Description",
    "OldSdSacl<n>Description", "winlog.logon.failure.reason",
    "winlog.logon.failure.status", "winlog.logon.failure.sub_status", "winlog.logon.id",
    "winlog.logon.type",
    "user.changes.name", "script_block_text", "sysmon.dns.status", "sysmon.file.archived",
    "sysmon.file.is_executable", "powershell.file.script_block_id",
    "powershell.file.script_block_text", "powershell.sequence",
    "powershell.total", "process.title", "powershell.provider.name",
    "powershell.engine.new_state", "powershell.engine.previous_state",
    "powershell.provider.new_state", "powershell.engine.version",
    "powershell.process.executable_version", "powershell.runspace_id", "powershell.pipeline_id",
    "<Field>Raw", "winlog.task", "event.action", "file.name", "network.protocol",
    "SourcePortName", "powershell.id", "powershell.command.name", "powershell.command.type",
    "powershell.command.value", "powershell.command.invocation_details",
)  # fmt: skip

# windows-triage's line on a hash no baseline build matches, as approved:
# in WINDOWS_TRIAGE and WINTOOLS_MCP, where " — it" also became ". It"
HASH_CLAUSE = ", or for check_file a hash that matches no baseline build of that path"

# sift-mcp's line on looking a field's meaning up, after a space in its
# verify-field-meanings paragraph
LOOKUP_SENTENCE = (
    "Look a meaning up with search_knowledge on forensic-rag-mcp, or get_tool_help on"
    " sift-mcp for the fields a tool writes (get_windows_tool_help for a Windows tool)."
)
# when to record what a subagent brings back: the end of AGENTS.md's rhythm
# paragraph, and in short at the end of forensic-mcp's RECORDING paragraph after a
# space, before the client's cut.
# The line opens the report because a long one can reach the parent cut.
AGENTS_RETURN = (
    "A subagent's return is such a moment: present and record the findings it brought"
    " back before you start more work. When you brief a subagent that hunts for findings,"
    " have it open its final report with one line asking you to present and record its"
    " findings now, and end with the same line, because a long report can reach you"
    " shortened."
)
RETURN_SENTENCE = (
    "When a subagent returns, present and record its findings before more work; brief"
    " finding-hunting subagents to open and end their report by asking you to do so."
)
# the brief line's phrases are each in its one place only (AGENTS.md's two, the
# short form's one in forensic-mcp): not in any file the skills, agents or clients
# install (the Codex agent files and overlay, either CLAUDE.md, the settings), the
# docs, or a package's markdown
BRIEF_PHRASES = {
    "brief a subagent that hunts for findings": "AGENTS.md",
    "present and record its findings now": "AGENTS.md",
    "brief finding-hunting subagents": "FORENSIC_MCP",
}


def _strings():
    out = {}
    for node in ast.parse(INSTRUCTIONS.read_text()).body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            if isinstance(node.value.value, str):
                out[node.targets[0].id] = node.value.value
    return out


def test_forensic_mcp_says_shell_evidence_is_graded_and_marked():
    assert SENTENCE in _strings()["FORENSIC_MCP"]


def test_opensearch_says_long_evtx_values_are_not_indexed():
    assert EVTX_SENTENCE in _strings()["OPENSEARCH"]


def test_opensearch_says_ez_csv_indices_carry_no_event_time_once():
    assert _strings()["OPENSEARCH"].count(EZ_SENTENCE) == 1


def test_opensearch_names_the_record_header_sid_field_once():
    assert _strings()["OPENSEARCH"].count(f", {SID_FIELD}. ") == 1


def test_opensearch_says_who_acted_in_security_records_once():
    text = f"{SID_FIELD}. {USER_FIELDS} {ECS_FIELDS} Key shimcache"
    assert _strings()["OPENSEARCH"].count(text) == 1


def test_opensearch_names_each_field_the_ecs_parity_writes():
    text = _strings()["OPENSEARCH"]
    assert [name for name in ECS_FIELD_NAMES if name not in text] == []


# the fields the Sysmon, PowerShell and Security parity adds to records that had
# none, and the values 0.6.6.2 wrote that this version changes: the sentence on records ingested before
# this version names each one
OLDER_RECORDS_LACK = (
    "process.entity_id", "process.pid", "process.hash.*", "process.pe.*", "rule.name",
    "destination.ip", "destination.port", "registry.path", "registry.value", "registry.key",
    "registry.hive", "dns.question.name", "source.ip", "process.command_line", "process.args",
    "sysmon.file.*", "process.parent.pid", "process.parent.command_line",
    "process.working_directory", "process.thread.id", "file.hash.*", "file.pe.*",
    "file.code_signature.*", "file.name", "user.domain", "event.category", "event.type",
    "winlog.task", "event.action", "event.outcome", "source.port", "source.domain",
    "destination.domain", "network.*", "registry.data.*", "dns.answers", "dns.resolved_ip",
    "related.hosts", "process.parent.entity_id", "user.id", "user.name", "source.user.*",
    "destination.user.*", "file.path", "event.sequence", "Policy Change",
    "event.type change in 4907", "4624's related.user", "process.args_count",
    "related.user", "the file.* fields from it", "winlog.provider_guid",
    "winlog.activity_id", "winlog.related_activity_id", "every task but",
    "Eventlog records",
)  # fmt: skip


def test_opensearch_names_each_field_older_sysmon_and_powershell_records_lack():
    lack = _strings()["OPENSEARCH"].split(
        "Records ingested before this version lack", 1
    )[1]
    lack = lack.split("Key shimcache", 1)[0]
    assert [name for name in OLDER_RECORDS_LACK if name not in lack] == []


def test_opensearch_says_4648_effective_user_is_the_credentials_an_attempt_used():
    # 4648 records an attempt with explicit credentials; its user.effective.* is
    # the TargetUserName those credentials name, not an account anything ran as
    text = _strings()["OPENSEARCH"]
    assert text.count("or whose credentials an explicit logon attempt (4648) used") == 1
    assert "explicit logon (4648) ran as" not in text


def test_opensearch_names_the_ecs_key_evtx_fields():
    keys = f"Key evtx fields: event.code, {EVTX_KEYS[0]}user.name, source.ip, process.name, "
    assert _strings()["OPENSEARCH"].count(keys + EVTX_KEYS[1] + "winlog.channel, ") == 1


def test_opensearch_never_suggests_a_range_on_pipeline_version():
    assert "pipeline_version below" not in _strings()["OPENSEARCH"]


# every version opensearch-mcp stamped on evtx records before 0.6.6.2, the first
# whose process.name is a file name (pyproject.toml's history, 0.1.0 through
# 0.6.6.1); 0.6.6.2 keeps older user.* meanings in some events, 0.6.6.3 none
OLD_PIPELINE_VERSIONS = (
    "0.1.0", "0.6.0", "0.6.1", "0.6.2", "0.6.3", "0.6.4", "0.6.5", "0.6.5.1", "0.6.6",
    "0.6.6.1",
)  # fmt: skip


def test_opensearch_names_the_older_pipeline_versions_not_the_newer_one():
    # a later release stamps a value the text must not read as an older meaning
    text = _strings()["OPENSEARCH"]
    old = ", ".join(OLD_PIPELINE_VERSIONS[:-1]) + " or " + OLD_PIPELINE_VERSIONS[-1]
    assert (
        text.count(f"pipeline_version is opensearch-mcp- followed by {old} keep") == 1
    )
    assert "Records with any other pipeline_version have the meanings above." in text
    assert "pipeline_version is not" not in text
    # 0.6.6.2's user.* sentence, its DOMAIN\name and LogonType sentence, the
    # LogonType sentence's older records, and its task names and its header GUIDs
    # after the lack sentence
    assert text.count("0.6.6.2") == 5
    assert " opensearch-mcp-0.6.6.2 records of 4723," in text
    assert "0.6.6.3" not in text


def test_forensic_mcp_says_a_challenge_is_required():
    assert SKEPTIC_SENTENCE in _strings()["FORENSIC_MCP"]


def test_windows_triage_says_an_unmatched_hash_is_unknown():
    strings = _strings()
    assert HASH_CLAUSE in strings["WINDOWS_TRIAGE"]
    assert HASH_CLAUSE in strings["WINTOOLS_MCP"]


def test_forensic_mcp_says_record_when_a_subagent_returns():
    assert _strings()["FORENSIC_MCP"].count(RETURN_SENTENCE) == 1


def test_agents_md_says_record_when_a_subagent_returns():
    agents = (ROOT / "AGENTS.md").read_text()
    (rhythm,) = [ln for ln in agents.splitlines()
                 if ln.startswith("**Investigation rhythm:**")]  # fmt: skip
    assert rhythm.endswith(" " + AGENTS_RETURN) and agents.count(AGENTS_RETURN) == 1


def test_the_brief_line_is_in_agents_md_and_forensic_mcp_only():
    strings = _strings()
    dirs = ("agents", "claude-code", "codex", "docs", "skills")
    docs = [p for d in dirs for p in (ROOT / d).rglob("*") if p.is_file()]
    docs += [*(ROOT / "packages").rglob("*.md"), *ROOT.glob("*.md")]
    docs.remove(ROOT / "AGENTS.md")
    where = {"AGENTS.md": (ROOT / "AGENTS.md").read_text(), **strings}
    for phrase, home in BRIEF_PHRASES.items():
        assert [n for n, v in where.items() if phrase in v] == [home]
        assert where[home].count(phrase) == 1
        assert [p for p in docs if phrase.encode() in p.read_bytes()] == []


def test_the_backend_instructions_stay_within_their_budget():
    strings = _strings()
    assert len(strings) == 10
    budget = (
        BASE_TOTAL + len(SENTENCE) + len(EVTX_SENTENCE) + len(EZ_SENTENCE)
        + len(SKEPTIC_SENTENCE) + 3
    )  # fmt: skip
    budget += JUDGMENT_GROWTH
    budget += len(TOOL_SYNTAX) + 2
    budget += len(RUN_ID_SENTENCE) + 2
    budget += len(SID_FIELD) + 2
    budget += len(USER_FIELDS) + 1
    budget += len(ECS_FIELDS) + 1
    budget += sum(len(k) for k in EVTX_KEYS)
    budget += 2 * len(HASH_CLAUSE) - 1
    budget += len(LOOKUP_SENTENCE) + 1
    budget += len(RETURN_SENTENCE) + 1
    assert sum(len(v) for v in strings.values()) <= budget


def test_the_agents_core_says_mcp_first_by_advice_never_a_block():
    agents = (ROOT / "AGENTS.md").read_text()
    assert "MCP first, by advice" in agents and "never blocked" in agents


def test_forensic_mcp_states_confidence_and_the_ladder_as_approved():
    lines = _strings()["FORENSIC_MCP"].split("\n\n")
    for line in JUDGMENT_LINES:
        assert line in lines
    assert sum(len(line) for line in JUDGMENT_LINES) == 758


def test_sift_mcp_says_how_to_find_a_tools_syntax():
    assert TOOL_SYNTAX in _strings()["SIFT_MCP"].split("\n\n")


def test_sift_mcp_says_a_long_run_is_collected_not_run_again():
    assert RUN_ID_SENTENCE in _strings()["SIFT_MCP"].split("\n\n")


# A client may keep only the start of a server's instructions: Claude Code
# 2.1.299 shows the first 4,095 characters of forensic-mcp's and cuts the rest.
CLIENT_CUT = 4095
POINTERS = ("suggest_tools", "list_playbooks", "get_procedure", "vhir-start-case")
# where INVESTIGATION STARTUP began before the case-start pointer was added:
# the pointer was paid for earlier in the text, so nothing after it moved later
STARTUP_AT = 4882


def test_forensic_mcp_names_where_tools_and_procedures_are_before_the_cut():
    text = _strings()["FORENSIC_MCP"]
    late = [n for n in POINTERS if n not in text[:CLIENT_CUT]]
    assert late == []


def test_the_case_start_pointer_moved_nothing_later():
    assert _strings()["FORENSIC_MCP"].index("INVESTIGATION STARTUP") <= STARTUP_AT


def test_forensic_mcp_says_record_when_a_subagent_returns_before_the_cut():
    text = _strings()["FORENSIC_MCP"]
    assert text.index(JUDGMENT_LINES[1]) + len(JUDGMENT_LINES[1]) <= CLIENT_CUT
    assert text.index(RETURN_SENTENCE) + len(RETURN_SENTENCE) <= CLIENT_CUT


# the paragraphs a client that keeps only the start must see whole: each ends
# by the cut (RULE ZERO and FINDING QUALITY are in the CLAUDE.md and AGENTS.md
# installed with the client, so they come after the anti-patterns)
WHOLE_BEFORE_CUT = (
    "You are an IR analyst", "Tools:", "EVIDENCE PRESENTATION FORMAT:",
    "If you cannot show the evidence", "HUMAN-IN-THE-LOOP CHECKPOINTS:", "RECORDING:",
    "PROVENANCE:", "CONFIDENCE LEVELS", "EVIDENCE STANDARDS:", "ANTI-PATTERNS:",
)  # fmt: skip


def test_forensic_mcp_keeps_each_paragraph_meant_for_the_start_whole_before_the_cut():
    text = _strings()["FORENSIC_MCP"]
    kept = [p for p in text.split("\n\n") if p.startswith(WHOLE_BEFORE_CUT)]
    assert len(kept) == len(WHOLE_BEFORE_CUT)
    late = [p[:30] for p in kept if text.index(p) + len(p) > CLIENT_CUT]
    assert late == []
