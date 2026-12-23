"""Valhuntir report generation MCP server.

Exposes 6 tools for generating case reports, managing case metadata,
and persisting rendered reports. Data-driven profiles control what
data is included in each report type.
"""

from __future__ import annotations

import errno
import hashlib
import json
import logging
import os
import posixpath
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from mcp.server.fastmcp import FastMCP
from sift_common import file_identity, ioc_types, show_tool_replies, visible_surrogates
from sift_common.audit import (
    AuditWriter,
    CaseResolution,
    every_call_leaves_a_line,
    failed_resolution,
    is_case,
)
from sift_common.case_files import replacement_mode
from sift_common.defang import refang
from sift_common.host_identity import HostLogError, update_case_meta
from sift_common.instructions import REPORT_MCP as _INSTRUCTIONS
from sift_common.oplog import log_lookup, setup_logging
from vhir_cli import case_io as _case_io
from vhir_cli import defang as _defang
from vhir_cli.case_io import display_instant, load_case_meta
from vhir_cli.commands import report as _cli_report
from vhir_cli.commands.evidence import list_evidence_data
from vhir_cli.defang import defang_iocs
from vhir_cli.ledger_verify import (
    approved_view,
    verification_block,
    verification_json,
)
from vhir_cli.provenance_view import provenance_block

from report_mcp.profiles import PROFILES, STRIPPED_FINDING_FIELDS

logger = logging.getLogger(__name__)

_DEFAULT_CASES_DIR = str(Path.home() / "cases")
_ACTIVE_CASE_FILE = Path.home() / ".vhir" / "active_case"
_MAX_FILENAME = 200
_MAX_FIELD = 500
_MAX_REPORT_BYTES = 10 * 1024 * 1024  # 10 MB


# A copy of vhir-cli's case_io._utc, kept in sync by hand (report-mcp imports
# vhir-cli, but this helper isn't part of what it uses from there).
def _utc(ts: object) -> datetime | None:
    """An ISO timestamp as an aware UTC datetime (naive read as UTC), or None.
    The fraction is made 6 digits and ±HHMM gets its colon, for Python 3.10."""
    if not isinstance(ts, str):
        return None
    s = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    s = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], s, count=1)
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
    try:
        dt = datetime.fromisoformat(s)
        return (
            dt.astimezone(timezone.utc)
            if dt.tzinfo
            else dt.replace(tzinfo=timezone.utc)
        )
    except (ValueError, OverflowError):
        return None


def _within(ts: object, bound: str, after: bool) -> bool:
    """Compare instants, with a date-only end bound including its whole UTC
    day; when either side doesn't parse, compare as text, as before."""
    b, v = _utc(bound), _utc(ts)
    if b is None or v is None:
        return ts >= bound if after else ts <= bound
    if after:
        return v >= b
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", bound):
        try:
            return v < b + timedelta(days=1)
        except OverflowError:  # the end is 9999-12-31
            return True
    return v <= b


_WRITING_GUIDANCE = """Report Writing Guidance (forensic-specific):

1. DRAFT STATUS: This is a draft for human curation. Sections marked in
   human_review_required need placeholder guidance, not fabrication. Write
   "[HUMAN INPUT NEEDED: ...]" with specific prompts for what to add.

2. FINDING SYNTHESIS: Group findings by MITRE ATT&CK technique or kill
   chain phase. Tell a coherent attack narrative, not a disconnected list.
   Cross-reference related findings by ID.

3. MITRE ATT&CK IN PROSE: Weave technique references into the narrative
   ("The attacker used credential dumping (T1003) to harvest..."). Do not
   just table-dump technique IDs.

4. IOC PRESENTATION: For executive profile, summarize IOC categories and
   counts. For full/IOC profiles, present structured tables with
   cross-references to source findings.

5. INTEGRITY: If an integrity_warning key is present in this response,
   include a conspicuous integrity statement in the report. Do not bury it.

6. AUDIENCE: Executive summary uses business impact language, no technical
   jargon. Technical sections use forensic precision. Adjust vocabulary
   per section, not per report. For executive profile,
   report_data.findings holds every approved finding, without its raw
   evidence quotes. Account for all of them: lead with the findings that
   carry the business impact, cover the rest in a sentence or two, and state
   the total (summary.findings_approved). If the briefing does not cover a
   finding, end with a line "Not covered in this briefing:" listing each by
   id and title.

7. CONTEXT FIELD: When a finding includes a 'context' field with examiner
   notes, incorporate that context into the narrative. These are
   examiner-verified observations about data exposure, business impact,
   or third-party relevance. Cite them authoritatively.

8. EVIDENCE: Reference evidence in general terms ("forensic analysis of
   the Exchange server logs revealed..."). Do not fabricate specific
   evidence file names or paths not present in the data.

9. PATHS: write paths with spaces in backticks (`C:\\Program Files\\...`),
   the whole path inside them and on one line: words after a closing
   backtick are not read as part of that path. A quote that doesn't close on
   its line isn't read as one, so a path in it is read as unquoted. An
   unquoted path with a later word holding a backslash in its clause (up to
   a , ; | or the paragraph's end: a line break doesn't end it) has an
   ambiguous end, and save_report refuses it unless every reading of it is
   grounded. Registry keys and UNC paths are not checked."""

_HUMAN_REVIEW_REQUIRED = [
    {
        "section": "Business Impact",
        "reason": "Requires organizational knowledge of affected business processes, revenue impact, and regulatory exposure.",
        "prompt": "Describe the business impact: affected operations, estimated financial impact, regulatory implications, customer/partner exposure.",
    },
    {
        "section": "Third-Party Involvement",
        "reason": "Requires knowledge of vendor relationships, shared infrastructure, and contractual obligations.",
        "prompt": "List involved third parties, their role in the incident, notification status, and any contractual obligations triggered.",
    },
    {
        "section": "What Went Well",
        "reason": "Requires organizational context about response effectiveness.",
        "prompt": "Describe what worked well in detection, containment, and response. Include team coordination and tool effectiveness.",
    },
    {
        "section": "Action Items",
        "reason": "Requires management input for owners, deadlines, and budget.",
        "prompt": "Assign owners and deadlines to each recommendation. Include budget estimates where applicable.",
    },
    {
        "section": "Report Changelog",
        "reason": "Human revision tracking — not applicable to initial draft.",
        "prompt": "Track revisions: date, author, sections changed, reason for change.",
    },
]

_GENERATION_CONSTRAINTS = (
    "This report data contains ONLY approved findings and timeline "
    "events. Never reference, count, or speculate about unapproved, "
    "draft, or rejected items in report output. The summary.findings_total "
    "count is for internal tracking only — use summary.findings_approved "
    "as the authoritative count in all report text."
)


def _validate_str_length(value: str | None, field: str, max_len: int) -> None:
    """Reject strings exceeding max_len or containing null bytes."""
    if value is not None and isinstance(value, str):
        if len(value) > max_len:
            raise ValueError(f"{field} exceeds maximum length of {max_len} characters")
        if "\x00" in value:
            raise ValueError(f"{field} contains invalid null byte")


# -- Metadata validation tables --

_ENUM_FIELDS: dict[str, set[str]] = {
    "incident_type": {
        "ransomware",
        "bec",
        "data_breach",
        "insider_threat",
        "supply_chain",
        "malware",
        "unauthorized_access",
        "dos",
        "other",
    },
    "severity": {"critical", "high", "medium", "low"},
    "tlp": {"WHITE", "GREEN", "AMBER", "AMBER+STRICT", "RED"},
}

_DATE_FIELDS = {
    "detected_at",
    "occurred_at",
    "reported_at",
    "contained_at",
    "eradicated_at",
    "recovered_at",
}

_LIST_FIELDS = {
    "affected_systems",
    "affected_accounts",
    "distribution_list",
    "tags",
    "related_cases",
}

_PROTECTED_FIELDS = {
    "case_id",
    "status",
    "created",
    "examiner",
    "closed",
    "close_summary",
    "name",
    "description",
}

# Free text fields that accept any string value
_TEXT_FIELDS = {"lead_examiner", "client", "point_of_contact", "impact_summary"}

# Valid filename characters
_FILENAME_RE = re.compile(r"^[a-zA-Z0-9._-]+$")


# -- Helper functions --


def _resolve_case_dir(case_id: str = "") -> Path:
    """Resolve case directory without sys.exit.

    Same priority as vhir CLI get_case_dir(), but raises ValueError
    instead of calling sys.exit().

    """
    if case_id:
        if ".." in case_id or "/" in case_id or "\\" in case_id:
            raise ValueError(f"Invalid case ID: {case_id}")
        cases_dir = Path(os.environ.get("VHIR_CASES_DIR", _DEFAULT_CASES_DIR))
        case_dir = cases_dir / case_id
        if not case_dir.exists():
            raise ValueError(f"Case not found: {case_id}")
        return case_dir

    # Read active_case file first (detects case switches without restart)
    active_file = _ACTIVE_CASE_FILE
    if active_file.exists():
        try:
            content = active_file.read_text().strip()
        except OSError:
            content = ""
        if content:
            if os.path.isabs(content):
                case_dir = Path(content)
            else:
                if ".." in content or "/" in content or "\\" in content:
                    raise ValueError(f"Invalid case ID in active_case: {content}")
                cases_dir = Path(os.environ.get("VHIR_CASES_DIR", _DEFAULT_CASES_DIR))
                case_dir = cases_dir / content
            if case_dir.is_dir():
                return case_dir

    # Fallback: env var (containers, tests, non-standard deployments)
    env_dir = os.environ.get("VHIR_CASE_DIR")
    if env_dir:
        p = Path(env_dir)
        if not p.is_dir():
            raise ValueError(f"VHIR_CASE_DIR does not exist: {env_dir}")
        return p

    raise ValueError("No active case. Use case_init or case_activate first.")


def _audit_case_dir() -> Path | CaseResolution | None:
    """The case this server's tools act on (_resolve_case_dir: the pointer,
    then VHIR_CASE_DIR), for its audit and lookup lines. When it fails on
    the pointer (one it refuses, or unreadable), the pointer's own kind
    (case gone, write failed): the line goes to the no-case log, never to
    the case another resolver would find (sift-common's VHIR_CASE_DIR
    first). None when there is simply no case."""
    try:
        return _resolve_case_dir()
    except (ValueError, OSError):
        return failed_resolution(_ACTIVE_CASE_FILE)


def _atomic_write(path: Path, content: str) -> None:
    """Write a case file atomically via temp file + rename. Its group can read
    it (replacement_mode)."""
    fd, tmp_path = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(content)
            f.flush()
            replacement_mode(f.fileno(), path)
            os.fsync(f.fileno())
        os.replace(tmp_path, str(path))
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _protected_write(path: Path, content: str) -> None:
    """Write to a chmod-444-protected case data file."""
    try:
        if path.exists():
            os.chmod(path, 0o644)
    except OSError:
        pass
    _atomic_write(path, content)
    try:
        os.chmod(path, 0o444)
    except OSError:
        pass


def _strip_finding(finding: dict) -> dict:
    """Remove internal fields from a finding for report output."""
    return {k: v for k, v in finding.items() if k not in STRIPPED_FINDING_FIELDS}


def _hash_shown(entry):
    """An evidence entry as reported. One registered pending (a job id, no hash
    yet) is given no sha256: its `hash` says it's hashing, with its job, or
    why that job ended without a result."""
    if not isinstance(entry, dict) or entry.get("sha256") or not entry.get("job_id"):
        return entry
    if entry.get("hash_status") == "ERROR" and entry.get("error"):
        return {**entry, "hash": entry["error"]}
    return {**entry, "hash": f"hashing (job {entry['job_id']})"}


# The same labels (ioc_types), patterns and rules as vhir-cli's ioc_groups
# (`vhir review --iocs`, `vhir report`): every view lists a case's IOCs alike,
# but a domain is read within a run of the characters a domain is written in
# (_domains), and a run longer than two DNS names is not read at all (a
# report body holding one is refused).

# The values the findings name that no IOC record of the case holds
_TEXT_ONLY = "Found in text, not recorded"
_TEXT_IPV4 = r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
# The patterns a finding's text is searched with, in this order
_IOC_PATTERNS = (
    ("IPv4", _TEXT_IPV4),
    ("SHA256", r"\b[a-fA-F0-9]{64}\b"),
    ("SHA1", r"(?<![a-fA-F0-9])[a-fA-F0-9]{40}(?![a-fA-F0-9])"),
    ("MD5", r"(?<![a-fA-F0-9])[a-fA-F0-9]{32}(?![a-fA-F0-9])"),
    ("File", r"[A-Z]:\\(?:[^\s,;]+)"),
    (
        "Domain",
        r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|ru|cn|info|biz|xyz|top|cc|tk)\b",
    ),
)


def _sentence_end(value: str) -> str:
    """The value without the punctuation the sentence around it ends with: a
    trailing . , ; : " or ', a ) with no ( to close, and the markdown that
    marks it (a backtick or **). Each ( and ) is counted once, so a long run of
    ) is read in linear time."""
    end, opens, closes = len(value), value.count("("), value.count(")")
    while end:
        last = value[end - 1]
        if end >= 2 and value[end - 2 : end] == "**":
            end -= 2
        elif last in ".,;:\"'`" or (last == ")" and closes > opens):
            closes -= last == ")"
            end -= 1
        else:
            break
    return value[:end]


# The characters a domain match is made of: it never spans any other, so it
# lies within one run of these. The longest name DNS carries is 253 of them
# (RFC 1035: 255 octets on the wire). A run of at most two such (506) is read
# whole; a longer run is not read at all, and no part of it: a part is cut
# from a longer name, and the check never decides from part of a name
_DOMAIN_RUN = re.compile(r"[A-Za-z0-9.-]+")
_READ_WHOLE = 2 * 253
# Why a report body holding a longer run is refused
LONG_RUN = (
    f"longer than {_READ_WHOLE} characters, so no domain in it can be checked;"
    " break it with a space"
)


def _domains(pattern: str, text: str, long: list | None = None) -> list[str]:
    """re.findall(pattern, text) for the Domain pattern, read one run at a
    time (_DOMAIN_RUN) with the character either side of it, which its \\b
    reads, so each run of at most _READ_WHOLE characters gives the matches the
    whole text does there. A longer run gives none, and (the line breaks
    before it, its length, its first 16 characters) is added to `long`: a
    report body holding one is refused, and in a grounding source or the
    listing it names nothing. Each run is read once and at most _READ_WHOLE
    long, so the time is linear in the text's length: the whole text read at
    once is quadratic on a long dotted run that never reaches a TLD (every
    start tries every dot after it)."""
    found = []
    breaks, at = 0, 0  # the line breaks before `at`, counted once
    for run in _DOMAIN_RUN.finditer(text):
        start, end = run.span()
        if end - start <= _READ_WHOLE:
            found += re.findall(pattern, text[max(start - 1, 0) : end + 1])
        elif long is not None:
            breaks, at = breaks + text.count("\n", at, start), start
            long.append((breaks, end - start, text[start : start + 16]))
    return found


def _text_iocs(text: str, long: list | None = None) -> list[tuple[str, str]]:
    """(label, value) for each IOC the text names, by the patterns in order.
    Defanged indicators are read live; a hash or domain is lowercased, a path
    loses the punctuation that ends its sentence, and a 0., 127. or 255.
    address is left out. A domain is read as _domains reads it, each run it
    doesn't read added to `long`."""
    text = refang(text)  # every pattern matches the live form only
    found = []
    for label, pattern in _IOC_PATTERNS:
        values = _domains(pattern, text, long) if label == "Domain" else None
        for v in re.findall(pattern, text) if values is None else values:
            if label == "IPv4":
                if not v.startswith(("0.", "127.", "255.")):
                    found.append((label, v))
            elif label == "File":
                found.append((label, _sentence_end(v)))
            else:
                found.append((label, v.lower()))
    return found


# How grounding reads a Windows path (the listing reads it by _IOC_PATTERNS).
# A path in quotes (" ' or a backtick, closed on its line) is the text between
# them; when the text after its closing quote, up to a space or the next
# drive, holds a backslash, its unquoted readings count too.
# Unquoted, a path's readings are its match and each end past a space up to
# the last word of its clause that holds a backslash. A clause ends at a
# , ; or |, a word holding a drive (X:\, which no path holds), or a word
# starting a UNC path (\\) or a hive's root (HKLM\ ... HKEY_USERS\ ...; any
# other HKEY_ word is a word); never at a sentence end. In a source a line
# break ends it too; in a report body (read a paragraph at a time) any space,
# a line break or NBSP too, only spaces words. A body path with more than one
# reading has an ambiguous end: it grounds only if every reading does, and a
# backslash word past the _CLAUSE_WORDS-th word of its clause refuses it. A
# source's path holds all its readings (and the ends up to _WORDS_AFTER words
# further, for a space in its last part); a field that is wholly one path
# holds only that path. So a path written in backticks can ground on the
# leading words of a spaced path written unquoted in a source (`C:\Program`
# from `C:\Program Files\...`); a path whose end is ambiguous must be written
# in backticks on one line (a quote closes only on its own line)
_PATH = re.compile(dict(_IOC_PATTERNS)["File"])
_DRIVE = re.compile(r"[A-Z]:\\")  # where a path the File pattern reads starts
_QUOTES = "`\"'"
_WORD = re.compile(r"[ \t]+([^\s,;|]+)")  # a source's next word, on its line
_BODY_WORD = re.compile(r"\s+([^\s,;|]+)")  # a body's next word
_NEW_DRIVE = re.compile(r"[A-Za-z]:\\")
_ROOT = re.compile(
    r"\\\\|(?:HKLM|HKCU|HKU|HKCR|HKCC"
    r"|HKEY_(?:LOCAL_MACHINE|CURRENT_USER|USERS|CLASSES_ROOT|CURRENT_CONFIG))\\"
)
_CLAUSE_WORDS = 16
_WORDS_AFTER = 8
UNTOLD = "its end is ambiguous; put it in backticks on one line"


class _Next:
    """Where a pattern next matches in a text, at or after a position
    (len(text) when nowhere). One search answers every position up to the
    match it found, so a scan that asks in order reads the text once."""

    def __init__(self, text: str, pattern: str) -> None:
        self.text, self.search = text, re.compile(pattern).search
        self.asked = self.found = -1

    def __call__(self, pos: int) -> int:
        if not self.asked <= pos <= self.found:
            m = self.search(self.text, pos)
            self.asked, self.found = pos, m.start() if m else len(self.text)
        return self.found


def _clause(
    text: str, at: int, words: re.Pattern[str] = _WORD
) -> tuple[list[int], int, bool]:
    """The clause after an unquoted path's match, which ends at `at`, read a
    word at a time by `words`: the end of each of its first _CLAUSE_WORDS
    words, how many of those run to its last word that holds a backslash,
    and whether a word further out holds one."""
    ends: list[int] = []
    upto = 0
    while w := words.match(text, at):
        word = w.group(1)
        if _NEW_DRIVE.search(word) or _ROOT.match(word):
            break
        if len(ends) < _CLAUSE_WORDS:
            ends.append(w.end())
            if "\\" in word:
                upto = len(ends)
        elif "\\" in word:
            return ends, upto, True
        at = w.end()
    return ends, upto, False


_Path = tuple[int, int, str | None, int | None, tuple]


def _paths(text: str, words: re.Pattern[str] = _WORD) -> list[_Path]:
    """(start, end, quoted, at, clause) of each Windows path the text names,
    in order, in one pass: `quoted` is the text between its quotes (None
    unquoted) and `end` its closing quote, else its match's end; `at` is
    where its unquoted readings start their clause (_clause, by `words`),
    None when its quotes tell its end. An unquoted reading never runs into
    the next drive."""
    found: list[_Path] = []
    stop, line = _Next(text, r"[\s,;]"), _Next(text, "\n")
    space, other = _Next(text, r"\s"), _Next(text, r"(?<![A-Za-z]:)\\")
    drive = _Next(text, _NEW_DRIVE.pattern)
    close = {q: _Next(text, re.escape(q)) for q in _QUOTES}
    pos = 0
    while m := _DRIVE.search(text, pos):
        start = m.start()
        at = stop(start + 3)
        if at == start + 3:  # the File pattern doesn't match here
            pos = start + 1
            continue
        q = text[start - 1] if start else ""
        if q and q in _QUOTES and (c := close[q](start)) < line(start):
            d = drive(c + 1)
            if other(c + 1) >= min(space(c + 1), d):
                found.append((start, c, text[start:c], None, ()))
            elif d < at:
                found.append((start, c, text[start:c], d, ([], 0, False)))
            else:
                found.append((start, c, text[start:c], at, _clause(text, at, words)))
            pos = c + 1
            continue
        found.append((start, at, None, at, _clause(text, at, words)))
        pos = at
    return found


def _readings(text: str, path: _Path, more: int = 0) -> list[str]:
    """Each end a path may have: its quoted text, then its match and each end
    past a space up to its clause's last word that holds a backslash (and
    `more` words after that), shortest first."""
    start, _, quoted, at, clause = path
    found = [] if quoted is None else [quoted]
    if at is not None:
        ends, upto, _ = clause
        found += [_sentence_end(text[start:e]) for e in [at, *ends[: upto + more]]]
    return list(dict.fromkeys(found))


def _body_paths(text: str) -> list[tuple[int, int, list[str], bool, str]]:
    """(start, end, readings, over, name) of each path a report body names:
    `over` when a word past its clause's _CLAUSE_WORDS-th holds a backslash,
    and `name` its longest reading (to the last word read, when over)."""
    found = []
    for path in _paths(text, _BODY_WORD):
        start, end, _, _, clause = path
        readings = _readings(text, path)
        over = bool(clause) and clause[2]
        name = _sentence_end(text[start : clause[0][-1]]) if over else readings[-1]
        found.append((start, end, readings, over, name))
    return found


def _body_iocs(
    text: str,
) -> tuple[
    list[tuple[str, str]],
    list[tuple[str, list[str], bool]],
    list[tuple[int, int, str]],
]:
    """The IOCs a report body names, as _text_iocs reads them but each path as
    _paths does: a path with one reading is that path; (name, readings,
    over) of each path whose end is ambiguous (_body_paths); and each run too
    long to read for a domain (_domains), which refuses the body."""
    text = refang(text)
    long: list[tuple[int, int, str]] = []
    found = [(lb, v) for lb, v in _text_iocs(text, long) if lb != "File"]
    ambiguous = []
    for _, _, readings, over, name in _body_paths(text):
        if len(readings) == 1 and not over:
            found.append(("File", readings[0]))
        else:
            ambiguous.append((name, readings, over))
    return found, ambiguous, long


def _one_path(text: str) -> bool:
    """Whether a field's text is exactly one path: a path from its start with
    fewer than two words of the field after the last word of its clause that
    holds a backslash (_clause)."""
    m = _PATH.match(text)
    if not m:
        return False
    ends, upto, over = _clause(text, m.end())
    return not over and len(text[ends[upto - 1] if upto else m.end() :].split()) < 2


def _source_iocs(text: str, whole: bool) -> list[tuple[str, str]]:
    """The IOCs a grounding source's string holds. A string that is exactly
    one path (`whole`: an IOC's value, an evidence path; _one_path) is that
    path only; any other is prose, where a path holds every reading
    (_readings), and the ends up to _WORDS_AFTER words after them."""
    text = refang(text)
    found = [(lb, v) for lb, v in _text_iocs(text) if lb != "File"]
    one = text.strip()
    if whole and "\n" not in one and _one_path(one):
        return [*found, ("File", one)]
    for path in _paths(text):
        found += [("File", v) for v in _readings(text, path, _WORDS_AFTER)]
    return found


# A record id as forensic-mcp writes it ({prefix}-{examiner}-NNN), in any
# letter case, read after Unicode hyphens are made ASCII ones; an underscore
# may stand on either side, so an id in markdown emphasis (_F-..._) is read
_HYPHENS = dict.fromkeys(
    map(ord, "\u2010\u2011\u2012\u2013\u2014\u2015\u2212\ufe63\uff0d"), "-"
)
_RECORD_ID = re.compile(
    r"(?<![A-Za-z0-9-])(?:IOC|TODO|F|T)-[A-Za-z0-9][A-Za-z0-9-]{0,19}-\d{3,}(?![A-Za-z0-9])",
    re.IGNORECASE,
)
# The audit file and tool of each product writer of reports/
_REPORT_SAVERS = {
    "report-mcp.jsonl": "save_report",
    "vhir-cli.jsonl": "vhir report --save",
}
# list_reports' label of a file in reports/, by the save entries whose
# recorded path is that file's
UNCHANGED = "unchanged"
CHANGED = "changed since it was saved"
NO_HASH = "saved before hashes were recorded: can't confirm it's unchanged"
NO_RECORD = (
    "no save record: Valhuntir can't confirm it saved this file or that it's unchanged"
)
# The most bytes list_reports reads of a file whose save entries record a
# SHA-256 but no size (entries written before sizes were recorded): well above
# the largest file save_report writes (10 MiB of content, which defanging
# grows at most 1.75x, plus the appended block: 17.5 MiB measured with 50
# approved findings). `vhir report --save` has no size cap.
_UNSIZED_READ_CAP = 256 * 1024 * 1024
OVER_CAP = (
    f"larger than {_UNSIZED_READ_CAP >> 20} MiB; its size wasn't recorded when"
    " saved, so it wasn't read. Save it again to record it."
)


def _file_sha256(path: Path, size: int) -> str | None:
    """The SHA-256 of the regular file at `path`, read in 1 MiB chunks so a
    file of any size is never held whole; None when `path` is a link (not
    followed) or isn't a regular file (it isn't the file a save entry
    records), and when the file isn't `size` bytes or changes while it is
    read: its size, inode, mtime or ctime differ after the read from before
    it, or the bytes read aren't `size` (it is never read past `size` + 1).
    Not seen: a rewrite of the same size within one tick of the file
    system's timestamps."""
    try:
        fd = file_identity._case_fd(path, follow=False)
    except file_identity.NotRegularFile:
        return None
    except OSError as e:
        if e.errno == errno.ELOOP:
            return None
        raise
    with os.fdopen(fd, "rb") as f:
        before = _stamp(os.fstat(f.fileno()))
        if before[0] != size:
            return None
        h, read = hashlib.sha256(), 0
        while read <= size and (
            chunk := f.read(min(file_identity._CHUNK, size + 1 - read))
        ):
            h.update(chunk)
            read += len(chunk)
        if read != size or _stamp(os.fstat(f.fileno())) != before:
            return None
    return h.hexdigest()


def _stamp(st: os.stat_result) -> tuple[int, int, int, int, int]:
    """What says a file changed: its size, device, inode, mtime and ctime."""
    return (st.st_size, st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns)


def _record_ids(text: str) -> dict[str, str]:
    """Each record id the text cites, keyed by its case-folded form."""
    ids = (m.group(0) for m in _RECORD_ID.finditer(text.translate(_HYPHENS)))
    return {i.casefold(): i for i in reversed(list(ids))}


# the keys whose string is wholly one value: an IOC's, an evidence file's path
_WHOLE_KEYS = frozenset({"value", "path"})


def _values(item) -> set[tuple[str, str]]:
    """(label, value) of each IOC-shaped value in the strings an item holds,
    as _source_iocs reads them, read as written and as record_finding refangs
    a value (nested brackets, hxxp anywhere)."""
    found: set[tuple[str, str]] = set()
    stack: list[tuple[bool, object]] = [(False, item)]
    while stack:
        whole, v = stack.pop()
        if isinstance(v, dict):
            stack.extend((k in _WHOLE_KEYS, x) for k, x in v.items())
        elif isinstance(v, list):
            stack.extend((False, x) for x in v)
        elif isinstance(v, str):
            found.update(_source_iocs(v, whole))
            found.update(_source_iocs(ioc_types.refang(v), whole))
    return found


def _keys(values) -> set[str]:
    """The keys _report_iocs joins a value on, for each (label, value)."""
    return set().union(*(ioc_types.keys(v) for _, v in values))


def _save_entries(case_dir: Path) -> list[tuple[object, str | None, int | None]]:
    """(recorded filename, lowercased SHA-256 or None, size in bytes or None)
    of each save entry a product writer recorded in its own audit file."""
    entries: list[tuple[object, str | None, int | None]] = []
    for name, tool in _REPORT_SAVERS.items():
        path = case_dir / "audit" / name
        if not path.is_file():
            continue
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(entry, dict):
                    continue
                summary = entry.get("result_summary")
                if entry.get("tool") == tool and isinstance(summary, dict):
                    sha, size = summary.get("sha256"), summary.get("size_bytes")
                    sized = isinstance(size, int) and not isinstance(size, bool)
                    entries.append((
                        summary.get("filename"),
                        sha.lower() if isinstance(sha, str) else None,
                        size if sized and size >= 0 else None,
                    ))  # fmt: skip
    return entries


def _saved_sha256s(case_dir: Path) -> set[str]:
    """The SHA-256 of each report a product writer saved, from its audit entry."""
    return {sha for _, sha, _ in _save_entries(case_dir) if sha is not None}


def _recorded_by_path(
    case_dir: Path,
) -> dict[str, set[tuple[str | None, int | None]]]:
    """The recorded (SHA-256, size in bytes) pairs (None where an entry has none) of
    each recorded path, relative to reports/ and normalised lexically.
    Nothing here opens a path a record names."""
    paths: dict[str, set[tuple[str | None, int | None]]] = {}
    for filename, sha, size in _save_entries(case_dir):
        if isinstance(filename, str):
            paths.setdefault(posixpath.normpath(filename), set()).add((sha, size))
    return paths


def _saved_state(
    path: Path, size: int, recorded: dict[str, set[tuple[str | None, int | None]]]
) -> str:
    """list_reports' note of the file at `path`, `size` bytes, by the save
    entries recording its name. Sizes are compared first: it is read only
    when a recorded size is its size, or when an entry recording no size (one
    written before sizes were) may hold it and it is at most
    _UNSIZED_READ_CAP; no entry with a SHA-256: nothing is read."""
    entries = recorded.get(path.name)
    if entries is None:
        return NO_RECORD
    hashed = {(sha, n) for sha, n in entries if sha is not None}
    if not hashed:
        return NO_HASH
    sized = {sha for sha, n in hashed if n == size}
    unsized = {sha for sha, n in hashed if n is None}
    if not sized and not unsized:
        return CHANGED
    if not sized and size > _UNSIZED_READ_CAP:
        return OVER_CAP
    digest = _file_sha256(path, size)
    return UNCHANGED if digest is not None and digest in sized | unsized else CHANGED


def _ungrounded(
    content: str, case_dir: Path, view: dict, block: list, todos
) -> list[str]:
    """Why the report body can't be saved, one line per id or value: an F-, T-
    or IOC- id that isn't approved, a TODO- id that isn't in the record, and an
    IOC-shaped value that no grounding source holds as the same IOC, as
    _report_iocs joins a citation to a record (a shared key; never a
    substring). The sources: the approved records' field values, the evidence
    registry's paths and sha256s, the appended blocks and the saved reports'
    sha256s; a TODO's values count only in a paragraph that cites its id. The
    body's values are read as the sources' are: as written and as
    record_finding refangs a value (nested brackets, hxxp anywhere). A path
    is read as _paths reads it: one whose end is ambiguous grounds only when
    every reading does. An id inside a path the sources hold is part of that
    path, not a citation. A run too long to read for a domain (_domains)
    refuses the body once, named by its line, its length and how it starts
    as refanged: no part of it is read. Which ids are approved is read from
    the view as stored; the values are compared as a reply shows them
    (visible_surrogates: a byte that isn't UTF-8 as \\udcxx), the form the AI
    cited them in and the report is written in, whichever form the content
    sent."""
    content = visible_surrogates(content)
    approved = {str(r.get("id", "")).casefold() for k in ("findings", "timeline", "iocs")
                for r in view[k] if isinstance(r, dict)}  # fmt: skip
    by_todo = {str(t.get("todo_id", "")).casefold(): t for t in todos.records}
    shown = visible_surrogates([view[k] for k in ("findings", "timeline", "iocs")])
    grounded = _values(shown)
    try:
        evidence = list_evidence_data(case_dir)["evidence"]
    except (ValueError, OSError, AttributeError):  # read as _generate reads it
        evidence = []
    paths = [{"path": e.get("path"), "sha256": e.get("sha256")}
             for e in evidence if isinstance(e, dict)]  # fmt: skip
    grounded |= _values(visible_surrogates(paths))
    # the blocks as the report draws them: built from the view shown, but a
    # case-level failure's message is verify's own read and can hold a byte
    # raw (showing shown text again leaves it as it is)
    grounded |= _values(visible_surrogates(list(block)))
    grounded |= {("SHA256", s) for s in _saved_sha256s(case_dir)}
    keys = _keys(grounded)
    paragraphs = re.split(r"\n[ \t]*\n", content)
    masked = [_blank_held_paths(p, keys) for p in paragraphs]
    lines = []
    for key, rid in _record_ids("\n\n".join(masked)).items():
        if key.startswith("todo-"):
            if todos.why:
                lines.append(f"{rid}: todos.json {todos.why}")
            elif key not in by_todo:
                lines.append(f"{rid}: not in the record")
        elif key not in approved:
            lines.append(f"{rid}: not an approved record")
    # the line each paragraph starts on: neither reading of a paragraph adds
    # or drops a line break, so a run's line in it is its line in the content
    starts = [0, *(m.end() for m in re.finditer(r"\n[ \t]*\n", content))]
    first, line, at = [], 1, 0
    for start in starts:
        line, at = line + content.count("\n", at, start), start
        first.append(line)
    named: dict[str, None] = {}
    untold: dict[str, None] = {}
    for paragraph, ids, top in zip(paragraphs, masked, first, strict=True):
        cited = [by_todo[k] for k in _record_ids(ids) if k in by_todo]
        here = keys | _keys(_values(visible_surrogates(cited)))
        for text in (paragraph, ioc_types.refang(paragraph)):
            read, unsure, long = _body_iocs(text)
            named.update((v, None) for _, v in read if not ioc_types.keys(v) & here)
            untold.update(
                (name, None)
                for name, readings, over in unsure
                if over or not all(ioc_types.keys(v) & here for v in readings)
            )
        # Each run once, as the refanged reading (the last) holds it: refang
        # takes the brackets from around a mark, which joins runs and never
        # cuts one, so each run too long as written lies within one too long
        # refanged, which starts where it starts or before
        lines += [
            f"line {top + breaks}: a run of {n} characters of letters, digits,"
            f' dots and hyphens, "{head}...": {LONG_RUN}'
            for breaks, n, head in long
        ]
    # each name on one line: any run of spaces in it (a line break, NBSP or
    # another) shown as one space; what grounds it is unchanged
    lines += [f"{' '.join(v.split())}: {UNTOLD}" for v in untold]
    lines += [f"{' '.join(v.split())}: not in an approved record" for v in named]
    return list(dict.fromkeys(lines))


def _blank_held_paths(text: str, keys: set[str]) -> str:
    """The text with each path the grounding sources hold (a key in `keys`
    for every reading; _body_paths) blanked, length kept, so an id in its
    name isn't read; in one pass. An ambiguous path blanks only its match or
    quoted text, so an id in a word after it is still read."""
    out, done = [], 0
    for start, end, readings, over, _ in _body_paths(text):
        if not over and all(
            any(ioc_types.keys(x) & keys for x in (v, refang(v), ioc_types.refang(v)))
            for v in readings
        ):
            out += [text[done:start], " " * (end - start)]
            done = end
    out.append(text[done:])
    return "".join(out)


def _ioc_value(v) -> str | None:
    """A stored value as text; None when there is none to list."""
    if v is None:
        return None
    v = v if isinstance(v, str) else str(v)
    return v if v.strip() else None


def _extract_all_iocs(
    findings: list[dict], records: list | None = None, all_records: list | None = None
) -> dict[str, list[dict]]:
    """The IOCs of the report, under one label each, with the findings that
    name them: {label: [{value, source_findings: [ids]}]}.

    The listing is the IOC records given (`records`: the approved ones), each
    under its type's label. A record with no type (empty or null) is labelled
    by the text pattern that matches all of its value, else "Unknown"; a type
    that isn't a string is shown as str(type). Then one group of its own,
    last: the values the findings name, in their `iocs` or their text, that are
    the same IOC as no IOC record of the case (`all_records`, whatever their
    status; `records` when not given). Two values are the same IOC when
    ioc_types.same says so, as forensic-mcp joins a citation to a record;
    values that are the same IOC, directly or through others, are listed
    once, as the one that sorts first. A value's source findings are the
    findings that name the same IOC. Labels and values are sorted."""
    named: list[tuple[str, object, str]] = []  # (as written, type, finding id)
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        text = f"{f.get('observation', '')} {f.get('interpretation', '')}"
        # each value of the iocs field as vhir-cli walks it, typed by its own
        # {"value", "type"} dict, else none (forensic-mcp keys a value under a
        # {type: values} key as a plain value), then each found in the text
        cited = [(own, v) for v, _, own in _defang.structured_iocs([f])]
        cited += [(None, v) for _, v in _text_iocs(text)]
        for t, value in cited:
            if (value := _ioc_value(value)) is not None and ioc_types.ck(value, t):
                named.append((value, t, str(f.get("id", ""))))
    sources: dict[str, set[str]] = {}  # each key → the findings naming it
    for v, t, fid in named:
        for k in ioc_types.keys(v, t):
            sources.setdefault(k, set()).add(fid)

    def entry(value: str, keys: set[str]) -> dict:
        fids = set().union(*(sources.get(k, ()) for k in keys)) - {""}
        return {"value": value, "source_findings": sorted(fids)}

    groups: dict[str, list[dict]] = {}
    for r in records or []:
        if not isinstance(r, dict) or (value := _ioc_value(r.get("value"))) is None:
            continue
        t = r.get("type")
        keys = ioc_types.keys(value, t)
        if ioc_types.untyped(t):
            v = value.strip()
            t = next((lb for lb, p in _IOC_PATTERNS if re.fullmatch(p, v)), "Unknown")
        groups.setdefault(ioc_types.label(t), []).append(entry(value, keys))

    recorded = set()
    for r in (records if all_records is None else all_records) or []:
        if isinstance(r, dict) and (value := _ioc_value(r.get("value"))) is not None:
            recorded |= ioc_types.keys(value, r.get("type"))
    rest = [(v, t) for v, t, _ in named if not ioc_types.keys(v, t) & recorded]
    found_in_text = groups.pop(_TEXT_ONLY, [])
    for group in ioc_types.components(rest):
        keys = set().union(*(ioc_types.keys(*p) for p in group))
        found_in_text.append(entry(min(v for v, _ in group), keys))
    by_value = lambda e: e["value"]  # noqa: E731
    out = {label: sorted(groups[label], key=by_value) for label in sorted(groups)}
    if found_in_text:
        out[_TEXT_ONLY] = sorted(found_in_text, key=by_value)
    return out


# Which values a saved report defangs is vhir-cli's rule, looked up through
# its module (vhir_cli.defang) at each call. These names stay for the tests
# that import them from here.
_network_ioc = _defang.network_ioc
_structured_iocs = _defang.structured_iocs
select_network_ioc = _defang.select_network_ioc


# The IOCs a saved report defangs are gathered by vhir-cli's own function,
# from the records its one reader (vhir_cli.case_io.read_record_files) reads.
_report_iocs = _cli_report._report_iocs


def _build_mitre_mapping(findings: list[dict]) -> dict[str, dict]:
    """Build MITRE ATT&CK mapping from findings.

    Returns {technique_id: {name, findings: [ids]}}. A technique stored as its
    ID alone (forensic-mcp's mitre_ids) has no name: "name" is left out until
    a finding gives one, never shown empty.
    """
    mapping: dict[str, dict] = {}

    for f in findings:
        fid = f.get("id", "")
        techniques = f.get("mitre_techniques") or f.get("mitre_ids")
        if not techniques:
            continue
        if isinstance(techniques, list):
            for t in techniques:
                if isinstance(t, dict):
                    tid = t.get("id", t.get("technique_id", ""))
                    name = t.get("name", "")
                elif isinstance(t, str):
                    tid = t
                    name = ""
                else:
                    continue
                if tid:
                    if tid not in mapping:
                        mapping[tid] = {"findings": []}
                    if fid and fid not in mapping[tid]["findings"]:
                        mapping[tid]["findings"].append(fid)
                    if name and not mapping[tid].get("name"):
                        mapping[tid] = {"name": name, **mapping[tid]}

    return mapping


def _build_summary(
    findings: list[dict],
    timeline: list[dict],
    todos: list[dict],
    evidence_count: int,
    iocs: dict,
) -> dict:
    """Build summary counts."""
    all_findings = findings  # Already loaded (may include non-approved for total count)
    approved_findings = [f for f in findings if f.get("status") == "APPROVED"]
    approved_timeline = [t for t in timeline if t.get("status") == "APPROVED"]
    ioc_count = sum(len(v) for v in iocs.values())
    open_todos = sum(1 for t in todos if t.get("status") == "open")

    return {
        "findings_total": len(all_findings),
        "findings_approved": len(approved_findings),
        "timeline_events": len(approved_timeline),
        "evidence_files": evidence_count,
        "ioc_count": ioc_count,
        "todos_open": open_todos,
    }


def _build_zeltser_guidance(profile_name: str, profile: dict, metadata: dict) -> dict:
    """Construct Zeltser IR Writing MCP guidance for a profile."""
    tools = profile.get("zeltser_tools", [])
    if not tools:
        return {}

    guidance: dict = {
        "tools": tools,
        "workflow": [
            "1. Call ir_get_template() to get the IR report structure",
            "2. Call ir_load_context(incident_type=...) for case-specific guidance",
            "3. Call ir_get_guidelines() for writing best practices",
            "4. Write each narrative section using report_data and Zeltser guidance",
            "5. Call ir_review_report(sections=[...]) to review draft quality",
            "6. Call save_report(filename, content) to persist the final report",
        ],
        "parameters": {},
    }

    # Derive parameters from metadata
    incident_type = metadata.get("incident_type", "")
    if incident_type:
        guidance["parameters"]["ir_load_context"] = {"incident_type": incident_type}

    # Map profile to guidelines topic
    topic_map = {
        "full": "full_report",
        "executive": "executive_summary",
        "timeline": "timeline",
        "findings": "findings",
        "status": "status_brief",
    }
    topic = topic_map.get(profile_name)
    if topic:
        guidance["parameters"]["ir_get_guidelines"] = {"topic": topic}

    return guidance


def _generate(
    profile_name: str,
    case_dir: Path,
    finding_ids: list[str] | None = None,
    start_date: str = "",
    end_date: str = "",
) -> dict:
    """Core report generation logic."""
    profile = PROFILES[profile_name]

    # Load all data
    metadata = load_case_meta(case_dir)
    # findings, timeline, iocs and todos as the one reader reads them, in
    # every profile: an unreadable file holds no records and is named in
    # `unreadable`
    read = _case_io.read_record_files(case_dir)
    all_findings = read["findings.json"].records
    all_timeline = read["timeline.json"].records
    todos = read["todos.json"].records

    # Evidence
    evidence_list: list[dict] = []
    try:
        ev_data = list_evidence_data(case_dir)
        evidence_list = [_hash_shown(e) for e in ev_data.get("evidence", [])]
    except (ValueError, OSError):
        pass
    evidence_count = len(evidence_list)

    # Approved means verified: vhir's verify_case is the one verdict source.
    # Every other APPROVED item is listed in verification.not_verified.
    view = approved_view(case_dir)
    approved_findings = view["findings"]
    approved_timeline = view["timeline"]

    # Apply findings_mode
    findings_mode = profile.get("findings_mode", "all")
    if findings_mode == "all":
        report_findings = approved_findings
    elif findings_mode == "count":
        report_findings = []
    elif findings_mode == "referenced":
        # Include findings referenced by other primary data
        report_findings = approved_findings
    else:
        report_findings = approved_findings

    # Apply finding_ids filter (findings profile)
    if finding_ids and profile.get("filterable", {}).get("finding_ids"):
        id_set = set(finding_ids)
        report_findings = [f for f in report_findings if f.get("id") in id_set]

    # Apply timeline_mode
    timeline_mode = profile.get("timeline_mode", "all")
    if timeline_mode == "all":
        report_timeline = approved_timeline
    elif timeline_mode == "count":
        report_timeline = []
    elif timeline_mode == "referenced":
        report_timeline = approved_timeline
    elif timeline_mode == "none":
        report_timeline = []
    else:
        report_timeline = approved_timeline

    # Apply date filters (timeline profile)
    if start_date and profile.get("filterable", {}).get("start_date"):
        report_timeline = [
            t
            for t in report_timeline
            if _within(t.get("timestamp", ""), start_date, True)
        ]
    if end_date and profile.get("filterable", {}).get("end_date"):
        report_timeline = [
            t
            for t in report_timeline
            if _within(t.get("timestamp", ""), end_date, False)
        ]

    # In time order, matching the CLI to the printed second. A stable sort,
    # so events within one printed second keep their stored order.
    report_timeline = sorted(
        report_timeline, key=lambda t: display_instant(t.get("timestamp"))
    )

    # Strip internal fields from findings; an approval from before signing
    # keeps its label ("approved under 0.6 (before signing)")
    stripped_findings = []
    for f in report_findings:
        out = _strip_finding(f)
        for key in profile.get("findings_omit", ()):
            out.pop(key, None)
        if f.get("id") in view["labels"]:
            out["verification"] = view["labels"][f["id"]]
        stripped_findings.append(out)

    # IOC aggregation
    iocs = _extract_all_iocs(approved_findings, view["iocs"], read["iocs.json"].records)

    # MITRE mapping
    mitre = _build_mitre_mapping(approved_findings)

    # Open TODOs
    open_todos = [t for t in todos if t.get("status") == "open"]

    # Build summary with all findings (not just report-filtered)
    summary = _build_summary(all_findings, all_timeline, todos, evidence_count, iocs)
    summary["findings_approved"] = len(approved_findings)
    summary["timeline_events"] = len(approved_timeline)

    # Assemble report_data based on profile's data_keys
    data_keys = profile.get("data_keys", [])
    report_data: dict = {}
    if "metadata" in data_keys:
        report_data["metadata"] = metadata
    if "findings" in data_keys:
        if findings_mode == "count":
            report_data["findings_count"] = len(approved_findings)
        else:
            report_data["findings"] = stripped_findings
    elif findings_mode == "count":
        # Count-only mode: emit count even if "findings" not in data_keys
        report_data["findings_count"] = len(approved_findings)
    if "timeline" in data_keys:
        if timeline_mode == "count":
            report_data["timeline_count"] = len(approved_timeline)
        else:
            report_data["timeline"] = report_timeline
    elif timeline_mode == "count":
        # Count-only mode: emit count even if "timeline" not in data_keys
        report_data["timeline_count"] = len(approved_timeline)
    if "iocs" in data_keys:
        report_data["iocs"] = iocs
    if "mitre_mapping" in data_keys:
        report_data["mitre_mapping"] = mitre
    if "evidence" in data_keys:
        report_data["evidence"] = evidence_list
    if "todos" in data_keys:
        if findings_mode == "count" or timeline_mode == "count":
            # Status/executive: include open count or full list
            report_data["todos"] = open_todos
        else:
            report_data["todos"] = open_todos
    if "summary" in data_keys:
        report_data["summary"] = summary

    # Build sections
    sections = profile.get("sections", [])

    # Build Zeltser guidance
    zeltser_guidance = _build_zeltser_guidance(profile_name, profile, metadata)

    result: dict = {
        "profile": profile_name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "report_data": report_data,
        "sections": sections,
    }
    if zeltser_guidance:
        result["zeltser_guidance"] = zeltser_guidance

    result["writing_guidance"] = _WRITING_GUIDANCE
    result["human_review_required"] = _HUMAN_REVIEW_REQUIRED
    result["generation_constraints"] = _GENERATION_CONSTRAINTS

    # Every profile carries the case's signing keys with full fingerprints
    # and each chain's head: a copy that leaves this machine is an anchor
    result["verification"] = verification_json(view)
    if view["not_verified"] or view["result"].failures:
        result["integrity_warning"] = (
            "Some APPROVED items didn't verify and are left out of report_data "
            "(see verification.not_verified and verification.case_failures). "
            "Run `vhir review --verify` at the SIFT terminal for each one's fix."
        )
    if unreadable := _case_io.unreadable_of(read):
        result["unreadable"] = [{"file": str(f), "why": why} for f, why in unreadable]

    return result


_ISO_SHAPE = re.compile(
    r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?"
)


def _validate_iso8601(value: str) -> bool:
    """A full ISO 8601 date or datetime that _utc reads, on any Python.
    Takes Z, +0000 and long fractions on 3.10; refuses T12, compact and week
    forms, which datetime.fromisoformat takes on some versions."""
    return (
        isinstance(value, str)
        and _ISO_SHAPE.fullmatch(value) is not None
        and _utc(value) is not None
    )


def create_server() -> FastMCP:
    """Create and configure the report generation MCP server."""
    server = FastMCP("report-mcp", instructions=_INSTRUCTIONS)
    # one resolver for a tool's case and its audit line (the tools' own)
    audit = AuditWriter(mcp_name="report-mcp", case_dir_resolver=_audit_case_dir)

    server._audit = audit

    def _lookup(name: str, args: dict | None = None, case_read: bool = True) -> None:
        """A read with no case audit entry, naming the case the tools act on
        and this server's audit goes to (sift-common's log_lookup: a read of
        a case's data, `case_read`, with no case goes to the no-case log)."""
        log_lookup("report-mcp", name, args, _audit_case_dir, case_read=case_read)

    # ------------------------------------------------------------------
    # Tool 1: generate_report
    # ------------------------------------------------------------------
    @server.tool()
    def generate_report(
        profile: str = "full",
        case_id: str = "",
        finding_ids: list[str] | None = None,
        start_date: str = "",
        end_date: str = "",
    ) -> dict:
        """Generate a structured report with case data filtered by profile.

        Available profiles: full, executive, timeline, ioc, findings, status.
        Use list_profiles() to see descriptions and Zeltser tool mappings.

        Workflow: 1) set_case_metadata with incident details, 2) generate_report
        to create draft, 3) review output, 4) save_report to persist.
        Set metadata before generating; the report uses it for context.

        Returns structured JSON with report_data, sections template, and
        Zeltser IR Writing MCP guidance for narrative sections.

        Optional filters:
        - finding_ids: limit findings profile to specific finding IDs
        - start_date/end_date: limit timeline profile by ISO 8601 date range
          (compared as instants; a date-only end_date includes that whole day, UTC)
        """
        try:
            if profile not in PROFILES:
                return {
                    "error": f"Unknown profile: {profile}. "
                    f"Valid profiles: {', '.join(sorted(PROFILES))}"
                }
            case_dir = _resolve_case_dir(case_id)
            if case_id and not is_case(case_dir):  # as case_status refuses it
                raise ValueError(f"Not a Valhuntir case directory: {case_dir}")
            result = _generate(profile, case_dir, finding_ids, start_date, end_date)
            outcome = audit.record(
                tool="generate_report",
                params={
                    "case_id": case_id,
                    "profile": profile,
                    "finding_ids": finding_ids,
                    "start_date": start_date,
                    "end_date": end_date,
                },
                result_summary={
                    "profile": profile,
                    "findings": len(result.get("report_data", {}).get("findings", [])),
                },
                case_dir=case_dir,  # the case the report was made from
            )  # no entry written (e.g. no CASE.yaml): its line is in the no-case log
            outcome.note(result)
            return result
        except (ValueError, OSError) as e:
            return {"error": str(e)}

    # ------------------------------------------------------------------
    # Tool 2: set_case_metadata
    # ------------------------------------------------------------------
    @server.tool()
    def set_case_metadata(field: str, value: str | list = "") -> dict:
        """Set a single metadata field in CASE.yaml.

        Validated fields: incident_type, severity, tlp (enums);
        detected_at, occurred_at, etc. (ISO 8601 dates);
        affected_systems, tags, etc. (lists).

        Protected fields (case_id, status, name, etc.) are rejected.
        Unknown fields are rejected with a list of valid options.
        """
        try:
            _validate_str_length(field, "field", _MAX_FIELD)
            if isinstance(value, str):
                _validate_str_length(value, "value", 10_000)
            if field in _PROTECTED_FIELDS:
                return {
                    "error": f"Field '{field}' is protected and cannot "
                    f"be set via this tool. Protected fields: "
                    f"{', '.join(sorted(_PROTECTED_FIELDS))}"
                }

            # Validate enum fields (case-insensitive for TLP)
            if field in _ENUM_FIELDS:
                valid = _ENUM_FIELDS[field]
                check_val = value
                # TLP is uppercase by convention
                if field == "tlp" and isinstance(value, str):
                    check_val = value.upper()
                if check_val not in valid:
                    return {
                        "error": f"Invalid value for {field}: {value}. "
                        f"Valid values: {', '.join(sorted(valid))}"
                    }
                value = check_val

            # Validate date fields
            if field in _DATE_FIELDS:
                if not isinstance(value, str) or not _validate_iso8601(value):
                    return {
                        "error": f"Field '{field}' requires an ISO 8601 "
                        f"datetime string."
                    }

            # Validate list fields
            if field in _LIST_FIELDS:
                if not isinstance(value, list):
                    return {
                        "error": f"Field '{field}' requires a JSON array. "
                        f'Example: ["{field}_item1", "{field}_item2"]'
                    }

            # Reject unknown fields
            _ALLOWED_FIELDS = (
                _PROTECTED_FIELDS
                | set(_ENUM_FIELDS)
                | set(_DATE_FIELDS)
                | set(_LIST_FIELDS)
                | set(_TEXT_FIELDS)
            )
            if field not in _ALLOWED_FIELDS:
                return {
                    "error": f"Unknown metadata field: '{field}'. "
                    f"Allowed fields: {sorted(_ALLOWED_FIELDS - _PROTECTED_FIELDS)}"
                }

            case_dir = _resolve_case_dir()
            # Under the case identity's lock, so the UUID mint isn't lost
            update_case_meta(case_dir, {field: value})

            outcome = audit.record(
                tool="set_case_metadata",
                params={"field": field, "value": value},
                result_summary={"status": "set", "field": field},
                case_dir=case_dir,
            )
            result = {"status": "set", "field": field, "value": value}
            outcome.note(result)
            return result
        except (ValueError, OSError, HostLogError) as e:
            return {"error": str(e)}

    # ------------------------------------------------------------------
    # Tool 3: get_case_metadata
    # ------------------------------------------------------------------
    @server.tool()
    def get_case_metadata(field: str = "") -> dict:
        """Retrieve case metadata from CASE.yaml.

        If field is empty, returns all metadata. If field is specified,
        returns that field's value (or null if not set).
        """
        _lookup("get_case_metadata", {"field": field})
        try:
            case_dir = _resolve_case_dir()
            meta = load_case_meta(case_dir)

            if not field:
                return meta

            return {"field": field, "value": meta.get(field)}
        except (ValueError, OSError) as e:
            return {"error": str(e)}

    # ------------------------------------------------------------------
    # Tool 4: list_profiles
    # ------------------------------------------------------------------
    @server.tool()
    def list_profiles() -> dict:
        """List available report profiles with descriptions and
        Zeltser tool mappings."""
        _lookup("list_profiles", case_read=False)  # a reference: the profiles
        profiles = []
        for name, profile in PROFILES.items():
            profiles.append(
                {
                    "name": name,
                    "description": profile["description"],
                    "zeltser_tools": profile.get("zeltser_tools", []),
                }
            )
        return {"profiles": profiles}

    # ------------------------------------------------------------------
    # Tool 5: save_report
    # ------------------------------------------------------------------
    @server.tool()
    def save_report(filename: str, content: str, profile: str | None = None) -> dict:
        """Persist a rendered report to the case reports/ directory.

        Filename is sanitized: only alphanumeric characters, hyphens,
        underscores, and dots are allowed. Path traversal is blocked.
        `profile` is one of list_profiles'; omitted, it is `full`, as
        generate_report's is. A report states only what the case
        record holds: every F-, T- and IOC- id it cites is approved, every
        TODO- id exists, and every IOC-shaped value is in an approved record
        (or in a TODO the same paragraph cites). A case with no approved,
        verified finding or timeline event saves only a `status` report.

        Paths: write paths with spaces in backticks, the whole path inside
        them and on one line: words after a closing backtick are not read as
        part of that path. A quote that doesn't close on its line isn't read
        as one, so a path in it is read as unquoted. An unquoted path with a
        later word holding a backslash in its clause (up to a , ; | or the
        paragraph's end: a line break doesn't end it) has an ambiguous end,
        and is refused unless every reading of it is grounded. Registry keys
        and UNC paths are not checked.
        """
        try:
            # CRLF and lone CR line ends are read as LF, once, here: before
            # the body is split into paragraphs and its paths are read, and
            # the report is saved with them
            content = content.replace("\r\n", "\n").replace("\r", "\n")
            defaulted = profile is None
            if defaulted:
                profile = "full"
            if profile not in PROFILES:
                return {
                    "error": f"Unknown profile: {profile}. "
                    f"Valid profiles: {', '.join(sorted(PROFILES))}. Nothing was saved."
                }
            _validate_str_length(filename, "filename", _MAX_FILENAME)
            if len(content.encode("utf-8", errors="replace")) > _MAX_REPORT_BYTES:
                return {"error": "Report content exceeds maximum size of 10 MB."}
            # Block path traversal
            if ".." in filename or "/" in filename or "\\" in filename:
                return {"error": "Invalid filename: path traversal not allowed."}

            # Sanitize filename
            sanitized = re.sub(r"[^a-zA-Z0-9._-]", "_", filename)
            if not sanitized:
                return {"error": "Filename is empty after sanitization."}

            case_dir = _resolve_case_dir()
            reports_dir = case_dir / "reports"
            report_path = reports_dir / sanitized

            # Version: never overwrite existing reports
            if report_path.exists():
                stem = report_path.stem
                suffix = report_path.suffix
                version = 2
                while True:
                    versioned = reports_dir / f"{stem}_v{version}{suffix}"
                    if not versioned.exists():
                        report_path = versioned
                        sanitized = versioned.name
                        break
                    version += 1
                    if version > 999:
                        return {"error": "Too many report versions (max 999)."}

            # The server appends the verification block; the content can't
            # replace it (the saved file is still writable on this box). Its
            # fence is longer than any backtick run inside it, so no text in
            # the block can end it early. How a viewer renders the report
            # still depends on the content above it; the raw file and
            # `vhir review --findings --verify` are authoritative.
            view = approved_view(case_dir)
            # every IOC recorded in the case is written defanged, whatever its
            # status, the block too: it's a display copy, and nothing reads
            # its text back
            # it reads them from findings.json and iocs.json, read by the one
            # reader just before the write: either one unreadable stops the
            # save, and nothing is written
            read = _case_io.read_record_files(case_dir, ("findings.json", "iocs.json"))
            if unreadable := _case_io.unreadable_of(read):
                lines = _case_io.unreadable_lines(unreadable, view["result"])
                return {
                    "error": "\n".join(
                        [*lines, _case_io.not_saved_line(f for f, _ in unreadable)]
                    ),
                    "files": [str(f) for f, _ in unreadable],
                    "file": str(unreadable[0][0]),
                }
            iocs = _report_iocs(case_dir, view, again=read)
            # and each as the AI saw it (\udcxx), longest first still
            iocs = sorted(
                dict.fromkeys(iocs + visible_surrogates(iocs)), key=len, reverse=True
            )
            # the blocks are built from the record as a reply shows it
            # (\udcxx): their builders write a byte they get raw as "?"
            shown = visible_surrogates(view)
            blocks = [*verification_block(shown), "", *provenance_block(shown)]
            todos = _case_io.read_record_files(case_dir, ("todos.json",))["todos.json"]
            refused = _ungrounded(content, case_dir, view, blocks, todos)
            # rule 3 counts only the verified view: a case that fails
            # verification counts nothing, nor does an approval that doesn't
            # verify here, and the refusal says which
            if not view["findings"] and not view["timeline"] and profile != "status":
                refused.insert(0, (
                    "the case record failed verification: only a `status` report"
                    " can be saved; tell the examiner: `vhir review --findings"
                    " --verify` at the SIFT terminal shows why"
                ) if view["result"].failures else (
                    f"{len(view['not_verified'])} approved item(s) don't verify on this"
                    " machine (e.g. approved under a key not held here): only a"
                    " `status` report can be saved; tell the examiner: `vhir review"
                    " --findings --verify` at the SIFT terminal shows why"
                ) if view["not_verified"] else (
                    "the case has no approved finding or timeline event: only a"
                    " `status` report can be saved"
                ))  # fmt: skip
            if refused:
                return {
                    "error": "\n".join([
                        "Not saved: the report states what the case record doesn't hold.",
                        *refused,
                        "Record a finding for each value and have the examiner approve"
                        " it, cite the TODO that holds it in the same paragraph, or"
                        " remove it. Nothing was written.",
                    ]),
                    "refused": refused,
                }  # fmt: skip
            # the whole document is written as a reply shows it (\udcxx),
            # which UTF-8 carries: every line, whatever it came from (a
            # case-level failure's message is verify's own read, not the
            # view); shown text holds no lone surrogate, so the blocks'
            # lines built shown are left as they are
            parts = visible_surrogates([content, *blocks])
            # the report and its block's lines are defanged as one text and
            # split back, each keeping the newlines it holds: no IOC holds
            # whitespace, and a newline bounds an occurrence as the start or
            # end of a text does
            joined = iter(defang_iocs("\n".join(parts), iocs).split("\n"))
            content, *block = [
                "\n".join(next(joined) for _ in range(part.count("\n") + 1))
                for part in parts
            ]
            runs = [len(r) for r in re.findall(r"`+", "\n".join(block))]
            fence = "`" * max(3, max(runs, default=0) + 1)
            saved = (
                content.rstrip("\n")
                + f"\n\n{fence}\n"
                + "\n".join(block)
                + f"\n{fence}\n"
            )
            reports_dir.mkdir(exist_ok=True)
            _atomic_write(report_path, saved)

            outcome = audit.record(
                tool="save_report",
                params={
                    "filename": sanitized,
                    "profile": f"{profile} (default)" if defaulted else profile,
                    "characters": len(content),
                },
                result_summary=_cli_report.save_record(case_dir, report_path),
                case_dir=case_dir,
            )
            result = {
                "status": "saved",
                "path": str(report_path),
                "filename": sanitized,
                "profile": profile,
                "characters": len(content),
                "verification_block": block,
            }
            outcome.note(result)
            return result
        except (ValueError, OSError) as e:
            return {"error": str(e)}

    # ------------------------------------------------------------------
    # Tool 6: list_reports
    # ------------------------------------------------------------------
    @server.tool()
    def list_reports() -> dict:
        """List saved reports in the case reports/ directory. Each file's
        note says what the save entries of save_report and `vhir report
        --save` that record its path say of it: unchanged; changed since it
        was saved; saved before hashes were recorded (can't confirm it's
        unchanged); not read, being larger than a cap with no size recorded;
        or no save record. A file whose size is no recorded size is changed
        and isn't read. A link under a recorded name is never unchanged: the
        saved file was the file itself."""
        _lookup("list_reports")
        try:
            case_dir = _resolve_case_dir()
            reports_dir = case_dir / "reports"

            if not reports_dir.exists():
                return {"reports": []}

            recorded = _recorded_by_path(case_dir)
            reports = []
            for p in sorted(reports_dir.iterdir()):
                if p.is_file():
                    stat = p.stat()
                    report = {
                        "filename": p.name,
                        "size_bytes": stat.st_size,
                        "created_at": datetime.fromtimestamp(
                            stat.st_ctime, tz=timezone.utc
                        ).isoformat(),
                    }
                    report["note"] = _saved_state(p, stat.st_size, recorded)
                    reports.append(report)
            return {"reports": reports}
        except (ValueError, OSError) as e:
            return {"error": str(e)}
        except MemoryError:
            return {"error": "not enough memory to hash the saved reports; try again"}

    show_tool_replies(server)
    every_call_leaves_a_line(
        server, audit, lambda: os.environ.get("VHIR_CASES_DIR", _DEFAULT_CASES_DIR)
    )
    return server


def main() -> None:
    """Run the report-mcp server."""
    setup_logging("report-mcp")
    logger.info("Starting report-mcp server")
    server = create_server()
    server.run()
