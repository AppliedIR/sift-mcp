"""Case manager: investigation records, TODOs, evidence listing.

Local-first: each examiner owns a flat case directory. Case lifecycle
(init, close, activate) is handled by case-mcp and the vhir CLI.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import logging
import os
import re
import tempfile
import time
import unicodedata
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml
from sift_common import file_identity as fi
from sift_common import ioc_types
from sift_common import provenance as pv
from sift_common.audit import CaseResolution, failed_resolution
from sift_common.case_files import open_case_file, replacement_mode

from forensic_mcp.audit import resolve_examiner
from forensic_mcp.discipline.validation import (
    ISO_TIMESTAMP_HINT,
    ISO_TIMESTAMP_RE,
)
from forensic_mcp.discipline.validation import validate as validate_finding_data

logger = logging.getLogger(__name__)


def _atomic_write(path: Path, content: str) -> None:
    """Write a case file atomically via temp file + rename to prevent data loss
    on crash. Its group can read it (replacement_mode)."""
    fd, tmp_path = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(content)
            f.flush()
            replacement_mode(f.fileno(), path)
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _protected_write(path: Path, content: str) -> None:
    """Write to a chmod-444-protected case data file.

    Uses atomic write (tempfile + rename), then locks (0o444).
    The temp file is created writable, so we only need to unlock the
    existing file for _atomic_write's rename to succeed on the same inode.
    """
    try:
        if path.exists():
            os.chmod(path, 0o644)
    except OSError:
        pass  # May already be writable or on non-POSIX fs
    try:
        _atomic_write(path, content)
    finally:
        # Always re-lock, even if the write failed partway
        try:
            if path.exists():
                os.chmod(path, 0o444)
        except OSError:
            pass  # Non-POSIX filesystem


CASES_DIR_ENV = "VHIR_CASES_DIR"
DEFAULT_CASES_DIR = str(Path.home() / "cases")
_ACTIVE_CASE_FILE = Path.home() / ".vhir" / "active_case"

# Audit ID format: prefix-examiner-YYYYMMDD-<26-char lowercase ULID>, or the
# older -NNN sequence (all lowercase alphanumeric + hyphens)
_AUDIT_ID_PATTERN = re.compile(
    r"^[a-z]+-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?-[0-9]{8}-"
    r"(?:[0-9]{3,}|[0-9a-hjkmnp-tv-z]{26})\Z"
)

# Allowlist: only these fields pass through from user-supplied finding data
_ALLOWED_FINDING_FIELDS = {
    "title",
    "observation",
    "interpretation",
    "confidence",
    "confidence_justification",
    "type",
    "audit_ids",
    "mitre_ids",
    "iocs",
    "event_type",
    "artifact_ref",
    "related_findings",
    "host",
    "event_timestamp",
    "affected_account",
}
_PROTECTED_EVENT_FIELDS = {
    "id",
    "status",
    "staged",
    "modified_at",
    "created_by",
    "examiner",
    # Approval couples an event to its finding by auto_created_from, which
    # only record_finding's auto-timeline sets; approval and integrity state
    # comes from the approve step, never from the caller.
    "auto_created_from",
    "approved_at",
    "approved_by",
    "rejected_at",
    "rejected_by",
    "rejection_reason",
    "verification",
    "examiner_modifications",
    "examiner_notes",
}

# Keys excluded from content hash — volatile/derived fields
# --- The case lock ---------------------------------------------------------
# Every writer of a case's findings, timeline and IOCs holds the case lock from
# load to save, so a signed decision committed meanwhile is never overwritten.
# A copy of vhir_cli.ledger.case_lock (forensic-mcp doesn't depend on
# vhir-cli); a parity test pins the lock path and the case id it locks.
LEDGER_DIR = Path("/var/lib/vhir/ledger")
CASE_LOCK_SECONDS = 30


class CaseLockError(Exception):
    """The case lock couldn't be taken; nothing was recorded."""


def case_lock_path(case_id: str) -> Path:
    if (
        not case_id
        or case_id in (".", "..")
        or ".." in case_id
        or "/" in case_id
        or "\\" in case_id
        or any(ord(c) < 32 or ord(c) == 127 for c in case_id)
    ):
        raise CaseLockError(f"Invalid case ID: {case_id!r}")
    return LEDGER_DIR / f"{case_id}.lock"


@contextmanager
def case_lock(case_id: str, timeout: float | None = None) -> Iterator[None]:
    """`flock` on `{case_id}.lock`, polled for up to `timeout` seconds (30 by
    default). A new descriptor each time; never nested; never creates the
    chain file."""
    path = case_lock_path(case_id)
    limit = CASE_LOCK_SECONDS if timeout is None else timeout
    try:
        fd = os.open(str(path), os.O_CREAT | os.O_RDWR, 0o600)
    except OSError as e:
        raise CaseLockError(
            f"the case lock directory {LEDGER_DIR}/ is missing or not writable "
            f"({e.strerror or e}); run `vhir update` to create it. Nothing was recorded."
        ) from e
    deadline = time.monotonic() + limit
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise CaseLockError(
                        f"another writer held the case lock {path} for {limit:g}s; "
                        "nothing was recorded. Try again."
                    ) from None
                time.sleep(0.05)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


_HASH_EXCLUDE_KEYS = {
    "status",
    "approved_at",
    "approved_by",
    "rejected_at",
    "rejected_by",
    "rejection_reason",
    "examiner_notes",
    "examiner_modifications",
    "content_hash",
    "verification",
    "modified_at",
    "provenance",
    "provenance_warnings",
    "timeline_event_id",
    "source_evidence",
}


def _compute_content_hash(item: dict) -> str:
    """SHA-256 of canonical JSON excluding volatile fields.

    Duplicated from vhir-cli case_io.py — forensic-mcp does NOT depend on
    vhir-cli. Kept in sync manually.
    """
    hashable = {k: v for k, v in item.items() if k not in _HASH_EXCLUDE_KEYS}
    imported = hashable.get("imported_from")
    if isinstance(imported, dict) and "imported_at" in imported:
        # when it was imported isn't content: a re-import keeps the hash
        hashable["imported_from"] = {
            k: v for k, v in imported.items() if k != "imported_at"
        }
    canonical = json.dumps(hashable, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _next_seq(items: list[dict], id_field: str, prefix: str, examiner: str) -> int:
    """Find max sequence number for IDs matching {prefix}-{examiner}-NNN."""
    pattern = f"{prefix}-{examiner}-"
    max_num = 0
    for item in items:
        item_id = item.get(id_field, "")
        if item_id.startswith(pattern):
            try:
                num = int(item_id[len(pattern) :])
                max_num = max(max_num, num)
            except ValueError:
                pass
    return max_num + 1


# --- Alternatives and the challenge marker ---------------------------------
#
# Anything that removes doubt (a ruled-out alternative, a challenge marker, a
# withdrawal) must cite tool output in the case trail, or it is downgraded to
# the doubtful form. Anything that adds doubt is kept.

# Only the evidence backends' own audit files count as tool output: a
# backend not listed can't be cited (fail closed). Case, finding, report and
# knowledge-search entries (and the model's own accounts of commands, which
# case-mcp and forensic-mcp hold) can't contradict an observation, nor can the
# gateway's file, which records every backend's calls.
_EVIDENCE_AUDIT_FILES = {
    "sift-mcp.jsonl",
    "windows-triage-mcp.jsonl",
    "opencti-mcp.jsonl",
    "threatintel-mcp.jsonl",
    "wintools-mcp.jsonl",
}
_EVIDENCE_AUDIT_PREFIXES = ("opensearch-",)  # opensearch-mcp, -ingest-<pid>, ...

# The file-identity log holds the hash jobs' results: one job can be one line
# of hundreds of MB, and parsing it costs several times that. The scanners
# below don't read it. Its ids are checked only where a finding's artifacts
# load the case's provenance, which reads it; elsewhere they are named as not
# checked, never as not found.
_FILE_IDENTITY_LOG = "file-identity.jsonl"
_FILE_IDENTITY_PREFIX = "fileidentity-"
_NOT_CHECKED = "the file-identity log isn't read here"


def _scanned_logs(audit_dir: Path) -> list[Path]:
    """The case's audit logs the scanners read: all but the file-identity log."""
    return [p for p in audit_dir.glob("*.jsonl") if p.name != _FILE_IDENTITY_LOG]


_MAX_ARTIFACTS = 10
_MAX_QUOTE = 64 << 10  # chars of an artifact's content or extraction; longer is refused
# record_finding's reply: a break's texts, each on one line and cut at these
# lengths (findings.json keeps them whole); what tells the AI how to repair
_REPLY_CAPS = {"kind": 100, "reason": 500, "detail": 500, "fix": 1000}
_UNSAFE = frozenset({"Cf", "Cs", "Zl", "Zp"})  # reorder or break the line
_REPAIR = (
    "{fid} is staged and stays as it is: don't record it again to change its grade. "
    "An artifact's break, where it has one, says where its chain stops and what fixes it. "
    "Where a fix leads to a new recorded step, record one corrected finding: each new step "
    "takes the place of the broken artifact it repeats, and every other artifact {fid} "
    "cited stays. Name {fid} in related_findings and say why, then tell the examiner {fid} "
    "should be rejected. Where a fix says to tell the examiner, do only that. If the "
    "corrected chain doesn't support the claim, change the claim, not the chain: never drop "
    "an artifact no new step takes the place of, quote lines the cited output doesn't hold, "
    "register a file you or a tool made, or declare a step that didn't happen"
)


def _reply_line(text, cap: str, finding_id: str) -> str:
    """A break's text for the reply: one line, control, format (bidi,
    zero-width) and line or paragraph separator characters shown as ?, cut at its cap with where to read it whole."""
    s = "".join(
        "?"
        if ord(c) < 32 or 127 <= ord(c) < 160 or unicodedata.category(c) in _UNSAFE
        else c
        for c in str(text or "")
    )
    if len(s) > _REPLY_CAPS[cap]:
        s = (
            s[: _REPLY_CAPS[cap]]
            + f"… (cut: get_findings finding_id={finding_id} has it whole)"
        )
    return s


def _artifact_grades(artifacts: list[dict], finding_id: str) -> list[dict]:
    """Each artifact's grade and reason, and for one that isn't FULL its
    stored break: kind, detail and fix. A fix an earlier artifact's reply
    already gave is "as for artifact N"."""
    grades, given = [], {}
    for n, a in enumerate(artifacts, 1):
        g = {"artifact": n, "grade": a["provenance_grade"],
             "reason": _reply_line(a["provenance_reason"], "reason", finding_id)}  # fmt: skip
        brk = a.get("provenance_break")
        if g["grade"] != "FULL" and isinstance(brk, dict) and brk:
            fix = _reply_line(brk.get("fix"), "fix", finding_id)
            if fix in given:
                fix = f"as for artifact {given[fix]}"
            elif fix:
                given[fix] = n
            g["break"] = {"kind": _reply_line(brk.get("kind"), "kind", finding_id),
                          "detail": _reply_line(brk.get("detail"), "detail", finding_id),
                          "fix": fix}  # fmt: skip
        grades.append(g)
    return grades


_SEND = {  # what each artifact field holds, for the refusal that names it
    "source": "the evidence file or tool the content came from",
    "extraction": "the command or query that produced the content",
    "content": "the output lines the cited operation produced, as returned",
}


class _Refused(ValueError):
    """record_finding refuses the call with this text; no case document changes."""


def _refuse_artifact(n: int, problem: str, send: str) -> dict:
    """The refusal of a call for its nth artifact, counted from 1 as sent."""
    return {"status": "REJECTED",
            "error": f"Artifact {n}: {problem}. Send {send}. The finding wasn't recorded."}  # fmt: skip


_MAX_ALTERNATIVES = 10
_MAX_ALTERNATIVE_IDS = 10
_MAX_SKEPTIC_IDS = 20
_MAX_EXPLANATION = 2000
_MAX_EVIDENCE = 5000
_CHALLENGE_OUTCOMES = {"stands", "revised", "withdrawn", "contested", "not_challenged"}
_CHECK_RESULTS = {"consistent", "contradicts", "nothing found", "not run"}
_MAX_CHECKS = 20
_MAX_NAME = 200
# The payload the examiner's client sends when no skeptic could run: the one
# shape a record_finding without a challenge is pointed to.
NOT_CHALLENGED_PAYLOAD = {"outcome": "not_challenged", "reason": "<why no skeptic ran>"}


@contextlib.contextmanager
def _audit_text(path: Path):
    """An audit file's lines, decoded one at a time: a line that isn't UTF-8
    is skipped with a warning, so it can't block every read of the trail. A
    FIFO, device or socket raises OSError unread, as an unreadable file does."""
    try:
        f = fi.open_regular(path)
    except fi.NotRegularFile as e:
        raise OSError(str(e)) from e
    with f:
        yield _decoded_lines(f, path)


def _decoded_lines(f, path: Path):
    for n, raw in enumerate(f, 1):
        try:
            yield raw.decode("utf-8")
        except UnicodeDecodeError:
            logger.warning("Skipped line %d of %s: not UTF-8", n, path.name)


def _tool_output_ids(case_dir: Path, every_file: bool = False) -> set[str]:
    """Audit ids in the evidence backends' own audit files (see above), or in
    every audit file of the case but the file-identity log (`every_file`)."""
    ids: set[str] = set()
    audit_dir = case_dir / "audit"
    if not audit_dir.is_dir():
        return ids
    for jsonl_file in _scanned_logs(audit_dir):
        if (
            not every_file
            and jsonl_file.name not in _EVIDENCE_AUDIT_FILES
            and not (jsonl_file.name.startswith(_EVIDENCE_AUDIT_PREFIXES))
        ):
            continue
        try:
            with _audit_text(jsonl_file) as f:
                for line in f:
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(entry, dict):
                        continue
                    aid = entry.get("audit_id")
                    if aid:
                        ids.add(str(aid))
        except OSError:
            continue
    return ids


def _cited_ids(raw: Any, limit: int, tool_ids: set[str]) -> tuple[list[str], list]:
    """The ids in raw that are tool output in the trail, and the ones that aren't."""
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        return [], []
    kept: list[str] = []
    removed: list = []
    for aid in raw[:limit]:
        if isinstance(aid, str) and aid in tool_ids:
            if aid not in kept:
                kept.append(aid)
        else:
            removed.append(aid)
    return kept, removed


def _normalize_alternatives(raw: Any, tool_ids: set[str]) -> tuple[list, list[str]]:
    """The alternatives to store (empty: store no key), and warnings.

    ``ruled_out`` stands only with tool output from the trail and evidence
    text; otherwise the alternative stays ``open``.
    """
    warnings: list[str] = []
    if raw is None or raw == [] or raw == "":
        return [], warnings
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            raw = [raw]  # one alternative written as text
    if not isinstance(raw, list):
        return [], ["alternatives dropped: expected a list of alternatives."]
    if len(raw) > _MAX_ALTERNATIVES:
        warnings.append(
            f"{len(raw) - _MAX_ALTERNATIVES} alternative(s) over the limit of "
            f"{_MAX_ALTERNATIVES} dropped."
        )
    stored: list[dict] = []
    for n, entry in enumerate(raw[:_MAX_ALTERNATIVES], 1):
        if isinstance(entry, str):
            entry = {"explanation": entry}
        if not isinstance(entry, dict):
            warnings.append(f"alternative {n} dropped: not an object or text.")
            continue
        explanation = str(entry.get("explanation") or "")
        evidence = str(entry.get("evidence") or "")
        ids, removed = _cited_ids(
            entry.get("audit_ids"), _MAX_ALTERNATIVE_IDS, tool_ids
        )
        if removed:
            warnings.append(
                f"alternative {n}: audit id(s) {removed} removed, not tool output "
                "in this case's audit trail."
            )
        status = "open"
        if entry.get("status") == "ruled_out":
            if ids and evidence.strip():
                status = "ruled_out"
            else:
                warnings.append(
                    f"alternative {n} stored as open: ruling it out needs the tool "
                    "output (evidence) and its audit id."
                )
        if len(explanation) > _MAX_EXPLANATION or len(evidence) > _MAX_EVIDENCE:
            warnings.append(f"alternative {n}: text truncated.")
        alternative: dict = {
            "explanation": explanation[:_MAX_EXPLANATION],
            "status": status,
        }
        if evidence:
            alternative["evidence"] = evidence[:_MAX_EVIDENCE]
        if ids:
            alternative["audit_ids"] = ids
        stored.append(alternative)
    return stored, warnings


def _text(value: Any, limit: int) -> str:
    return value[:limit] if isinstance(value, str) else ""


def _normalize_check(
    raw: Any, n: int, tool_ids: set[str], own_ids: list[str], entries: dict
) -> dict:
    """One check as stored: {name, result, audit_ids, reason, ran}. A result
    its audit ids don't support (none, the finding's own, or not tool output
    in the trail) is stored as "not run", with the server's reason. A kept
    result, and "not run", store the caller's reason; one that isn't a string,
    or is over `_MAX_EXPLANATION` chars, refuses the call. `ran`: what each
    verified id ran, from the trail, so the examiner sees an author's own
    `date` run offered as the skeptic's."""
    if not isinstance(raw, dict):
        return {"name": f"check {n}", "result": "not run", "audit_ids": [],
                "reason": "malformed check: not an object"}  # fmt: skip
    check: dict = {"name": _text(raw.get("name"), _MAX_NAME) or f"check {n}"}
    result = raw.get("result")
    raw_ids = raw.get("audit_ids")
    if isinstance(raw_ids, str):
        raw_ids = [raw_ids]
    raw_ids = raw_ids if isinstance(raw_ids, list) else []
    ids, removed = _cited_ids(
        [a for a in raw_ids if a not in own_ids], _MAX_SKEPTIC_IDS, tool_ids
    )
    own = list(dict.fromkeys(a for a in raw_ids if a in own_ids))
    check["audit_ids"] = ids
    if ids:
        check["ran"] = {
            a: _what_ran(entries[a])[:_MAX_NAME] for a in ids if a in entries
        }
    if not isinstance(result, str) or result not in _CHECK_RESULTS:
        got = json.dumps(result, default=str)[:40]
        check.update(result="not run", reason=f"malformed check: result {got}")
    elif result == "not run":
        check.update(result="not run",
                     reason=_check_reason(raw, check["name"])
                     or "malformed check: not run without a reason")  # fmt: skip
    elif removed or own or not ids:
        # an id the finding cites is the finding's evidence, not a re-run
        why = []
        if own:
            why.append(
                f"audit id {own[0]} is one of the finding's own audit_ids"
                if len(own) == 1
                else f"audit ids {', '.join(own)} are among the finding's own audit_ids"
            )
            why[-1] += "; list the skeptic's ids only in `challenged`"
        if removed or not own:
            # an id in another audit file is named for what it is
            nowhere = [a for a in removed if not (isinstance(a, str) and a in entries)]
            why += [_not_a_rerun(a, entries[a]) for a in removed if a not in nowhere]
            if nowhere or not removed:
                why.append(
                    f"unverified audit id: {', '.join(map(str, nowhere)) or 'none given'}"
                )
        check.update(result="not run", reason="; ".join(why))
    else:
        check["result"] = result
        if reason := _check_reason(raw, check["name"]):
            check["reason"] = reason
    return check


# What a server's calls are, for a check that cites one
_SERVER_KINDS = {"forensic-rag-mcp": "knowledge search", "case-mcp": "case record",
                 "forensic-mcp": "case record", "report-mcp": "case record"}  # fmt: skip
_OWN_ACCOUNTS = ("shell_self_report", "orchestrator_voluntary")


def _not_a_rerun(aid: str, entry: dict) -> str:
    """Why a check's id from an audit file other than an evidence backend's
    own can't count as a re-run, naming what the id is."""
    mcp = entry.get("mcp") if isinstance(entry.get("mcp"), str) else ""
    source = entry.get("source")
    if source in _OWN_ACCOUNTS:
        what = "the model's own account of a command, not an evidence tool's own record"
    elif source == "claude-code-hook":
        what = "the client hook's record of a call, not an evidence tool's own record"
    elif mcp in _SERVER_KINDS:
        what = f"a {mcp} call ({_SERVER_KINDS[mcp]}), not a run of an evidence tool"
    elif mcp:
        what = f"a {mcp} record, not an evidence tool's own record"
    else:
        what = (
            "in this case's audit trail, but not in an evidence tool's own audit file"
        )
    return f"audit id {aid} is {what}: it can't count as a re-run"


def _check_reason(raw: dict, name: str) -> str:
    """A check's reason as sent, or "" with none; one that isn't a string, or
    is over `_MAX_EXPLANATION` chars, refuses the call."""
    reason = raw.get("reason")
    if reason is None or isinstance(reason, str) and len(reason) <= _MAX_EXPLANATION:
        return reason or ""
    got = f"{len(reason):,} chars" if isinstance(reason, str) else "not a string"
    raise _Refused(f"Check {name!r}: its reason is {got}. Send a reason of at most "
                   f"{_MAX_EXPLANATION:,} chars of text. The finding wasn't recorded.")  # fmt: skip


def _not_challenged(reason: str) -> dict:
    return {"outcome": "not_challenged", "reason": reason[:_MAX_EXPLANATION],
            "checks": [], "skeptic_audit_ids": []}  # fmt: skip


def _normalize_challenge(
    raw: Any, tool_ids: set[str], own_ids: list[str], entries: dict | None = None
) -> tuple[dict, list[str]]:
    """The challenge marker to store, and warnings. Never None: a malformed
    challenge is stored as not_challenged, with "malformed challenge: ..." as
    its reason, so the examiner sees it.

    The marker: outcome; checks [{name, result, audit_ids, reason}];
    skeptic_audit_ids (every check's verified ids, for the readers of the
    0.6.4 marker); contradiction; reason (not_challenged); skeptic {client,
    model}, self-reported. A legacy {outcome, skeptic_audit_ids} is one
    "skeptic re-run" check. withdrawn and contested need a contradiction and
    are kept without a verified id: each says the skeptic doubted it."""
    if not isinstance(raw, dict):
        # the shape in words, as the examiner reads it
        kind = {str: "a string", list: "a list", bool: "true or false", int: "a number",
                float: "a number"}.get(type(raw), type(raw).__name__)  # fmt: skip
        marker = _not_challenged(f"malformed challenge: expected an object, not {kind}")
        return marker, [f"challenged: {marker['reason']}; stored as not challenged."]
    outcome = raw.get("outcome")
    if not isinstance(outcome, str) or outcome not in _CHALLENGE_OUTCOMES:
        got = (
            "(it has no outcome)"
            if outcome is None
            else "outcome " + json.dumps(outcome, default=str)[:40]
        )
        marker = _not_challenged(f"malformed challenge: {got}")
        return marker, [f"challenged: {marker['reason']}; stored as not challenged."]
    if outcome == "not_challenged":
        reason = _text(raw.get("reason"), _MAX_EXPLANATION).strip()
        marker = _not_challenged(reason or "malformed challenge: no reason given")
    else:
        checks = raw.get("checks")
        if checks is None and "skeptic_audit_ids" in raw:  # the 0.6.4 shape
            checks = [{"name": "skeptic re-run",
                       "result": "consistent" if outcome in ("stands", "revised")
                       else "contradicts",
                       "audit_ids": raw.get("skeptic_audit_ids")}]  # fmt: skip
        contradiction = _text(raw.get("contradiction"), _MAX_EVIDENCE).strip()
        if not isinstance(checks, list) or not checks:
            marker = _not_challenged("malformed challenge: no checks")
        elif outcome in ("withdrawn", "contested") and not contradiction:
            marker = _not_challenged(
                f"malformed challenge: {outcome} without a contradiction"
            )
        else:
            stored = [_normalize_check(c, n, tool_ids, own_ids, entries or {})
                      for n, c in enumerate(checks[:_MAX_CHECKS], 1)]  # fmt: skip
            marker = {"outcome": outcome, "checks": stored,
                      "skeptic_audit_ids": list(dict.fromkeys(
                          a for c in stored for a in c["audit_ids"]))}  # fmt: skip
            if contradiction:
                marker["contradiction"] = contradiction
            if outcome in ("stands", "revised") and all(
                c["result"] == "not run" for c in stored
            ):  # nothing the skeptic ran stands behind it
                marker["outcome"] = "not_challenged"
                marker["reason"] = (
                    f'every stored check is "not run" (sent as {outcome})'
                )
    skeptic = raw.get("skeptic")
    if isinstance(skeptic, dict):
        marker["skeptic"] = {
            k: _text(skeptic.get(k), _MAX_NAME) for k in ("client", "model")
        }
        marker["skeptic"]["self_reported"] = True
    warnings = []
    if marker["outcome"] == "not_challenged" and (
        outcome != "not_challenged" or marker["reason"].startswith("malformed")
    ):
        warnings.append(f"challenged: {marker['reason']}; stored as not challenged.")
    warnings += [f"challenged: {c['name']}: not run ({c['reason']})."
                 for c in marker["checks"] if c["result"] == "not run"]  # fmt: skip
    return marker, warnings


def _audit_entries(case_dir: Path) -> dict[str, dict]:
    """Every audit entry in the case's trail but the file-identity log's, by
    audit id."""
    out: dict[str, dict] = {}
    audit_dir = case_dir / "audit"
    for jsonl_file in sorted(_scanned_logs(audit_dir)) if audit_dir.is_dir() else []:
        try:
            with _audit_text(jsonl_file) as f:
                for line in f:
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(entry, dict) and entry.get("audit_id"):
                        out.setdefault(str(entry["audit_id"]), entry)
        except OSError:
            continue
    return out


# What a client hook's line for a non-shell call names (it has no params)
_HOOK_TARGETS = ("path", "pattern", "glob", "url", "query", "skill", "description",
                 "mcp_server", "args_sha256", "content_sha256", "prompt_sha256")  # fmt: skip


def _what_ran(entry: dict) -> str:
    """What an audit entry ran: its command, whitespace-normalised, or its
    tool and parameters (a client hook's line: its tool and what it acted
    on). A re-run of the same thing has a new id, not a new key."""
    if entry.get("source") == "claude-code-hook":
        cmd = entry.get("command")
        if isinstance(cmd, str) and cmd.strip():
            return " ".join(cmd.split())
        on = {k: entry[k] for k in _HOOK_TARGETS if entry.get(k)}
        return f"{entry.get('tool', '')} {json.dumps(on, sort_keys=True, default=str)}"
    params = entry.get("params") if isinstance(entry.get("params"), dict) else {}
    cmd = params.get("command")
    if isinstance(cmd, list):
        cmd = " ".join(map(str, cmd))
    if isinstance(cmd, str) and cmd.strip():
        return " ".join(cmd.split())
    args = json.dumps(params, sort_keys=True, default=str)
    return f"{entry.get('mcp', '')} {entry.get('tool', '')} {args}".strip()


def _when(ts: Any) -> datetime | None:
    try:
        when = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def _str_ids(value: Any) -> list[str]:
    """The text ids in an earlier record's list: it is case data, any shape."""
    return [a for a in value if isinstance(a, str)] if isinstance(value, list) else []


def _prior_challenges(findings: list, own_ids: list[str], entries: dict) -> list[dict]:
    """The earlier contested drafts (findings.json) and withdrawals (the
    forensic-mcp audit entries of record_finding) this draft matches by what
    it ran. Each: {kind, ref, contradiction, new_since}. new_since names what
    this draft ran after that challenge that neither it nor its skeptic ran;
    empty is no new evidence. It never clears: the examiner judges."""
    mine = {_what_ran(entries[a]): a for a in own_ids if a in entries}
    if not mine:
        return []
    earlier = [("contested", f.get("id"), f.get("staged"), f["challenged"])
               for f in findings if isinstance(f, dict)
               and isinstance(f.get("challenged"), dict)
               and f["challenged"].get("outcome") == "contested"]  # fmt: skip
    for e in entries.values():
        rs = e.get("result_summary")
        if (e.get("tool") == "record_finding" and isinstance(rs, dict)
                and rs.get("status") == "WITHDRAWN"):  # fmt: skip
            earlier.append(("withdrawn", e["audit_id"], e.get("ts"), rs))
    out = []
    for kind, ref, at, record in earlier:
        own = record.get("audit_ids") if kind == "withdrawn" else None
        if kind == "contested":
            own = next((f.get("audit_ids") for f in findings
                        if isinstance(f, dict) and f.get("id") == ref), [])  # fmt: skip
        theirs = {_what_ran(entries[a]) for a in _str_ids(own) if a in entries}
        if not theirs & mine.keys():
            continue
        seen = theirs | {_what_ran(entries[a])
                         for a in _str_ids(record.get("skeptic_audit_ids")) if a in entries}  # fmt: skip
        since = _when(at)
        new = [{"audit_id": a, "ran": ran[:_MAX_NAME]} for ran, a in mine.items()
               if ran not in seen and since and (_when(entries[a].get("ts")) or since) > since]  # fmt: skip
        out.append({"kind": kind, "ref": str(ref),
                    "contradiction": str(record.get("contradiction") or "")[:_MAX_EVIDENCE],
                    "new_since": new})  # fmt: skip
    return out


def _as_reason(note: str) -> str:
    """A challenge warning as the examiner reads it under the challenge line."""
    text = note.removeprefix("challenged: ")
    return text[:1].upper() + text[1:]


# --- IOC helpers ---

_CONF_RANKS = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "SPECULATIVE": 3}


def _conf_rank(conf: str) -> int:
    return _CONF_RANKS.get(conf.upper() if conf else "", 99)


_refang_ioc = ioc_types.refang  # the one refang and normalize the join keys use
_normalize_ioc = ioc_types.normalize


def _canonical_iocs(iocs):
    """The finding's iocs in new lists and dicts, each type written as its id
    and a whitespace-only type as "". Values are untouched."""

    def entry(e):
        if not isinstance(e, dict) or not isinstance(e.get("type"), str):
            return e
        t = e["type"]
        t = "" if ioc_types.untyped(t) else ioc_types.canonical(t) or t
        return {**e, "type": t}

    if isinstance(iocs, list):
        return [entry(e) for e in iocs]
    if isinstance(iocs, dict):
        return {
            k: [entry(e) for e in v] if isinstance(v, list) else entry(v)
            for k, v in iocs.items()
        }
    return iocs


def _type_kept(record: dict, given: str) -> str:
    stored = record.get("type")
    return (
        f"{record['id']} was already recorded as {stored}, so the type you gave "
        f"({given}) was not applied and the citation joined that record. If "
        f"{stored} is wrong, tell the examiner; a recorded type can't be changed "
        "in this version. The record and its type are on the portal's IOCs tab."
    )


def _rejected_cited(ids: list[str]) -> str:
    if len(ids) == 1:
        it, was, stays, its = "it", "was", "it stays", "Its"
    else:
        it, was, stays, its = "them", "were", "they stay", "Their"
    return (
        f"{', '.join(ids)} {was} rejected by the examiner, so this finding's "
        f"citation of {it} won't appear in the report's IOCs. Tell the examiner "
        f"this finding cites {it}, so they can decide whether {stays} rejected. "
        f"{its} status is on the portal's IOCs tab."
    )


def _kept_apart(new: dict, record: dict) -> str:
    return (
        f"{new['value']} was recorded as a new IOC, {new['id']}, typed "
        f"{new['type']}, separate from {record['id']}, which holds the address "
        f"{record['value']} typed {record.get('type')}. If both are the same host, "
        "send the address typed ipv4-addr, or with no type, in a later finding so "
        f"it joins {record['id']}. Both records are on the portal's IOCs tab."
    )


def _detect_ioc_type(value: str) -> tuple[str, str]:
    """Auto-detect IOC type and category from value pattern."""
    v = value.strip()

    # URL (before domain check)
    if re.match(r"^https?://", v, re.IGNORECASE):
        return "url", "network"

    # Email
    if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", v):
        return "email-addr", "network"

    # File hashes (most specific first)
    if re.match(r"^[a-fA-F0-9]{64}$", v):
        return "file:hash:sha256", "host"
    if re.match(r"^[a-fA-F0-9]{40}$", v):
        return "file:hash:sha1", "host"
    if re.match(r"^[a-fA-F0-9]{32}$", v):
        return "file:hash:md5", "host"

    # IPv4 (strip CIDR/port for detection, store original)
    stripped = re.sub(r"[:/]\d{1,5}$", "", v)
    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", stripped):
        octets = stripped.split(".")
        if all(0 <= int(o) <= 255 for o in octets):
            return "ipv4-addr", "network"

    # IPv6
    if re.match(r"^[0-9a-fA-F:]{6,}$", v) and v.count(":") >= 2:
        return "ipv6-addr", "network"

    # Registry key
    if re.match(r"^HK(EY_|LM|CU|CR|U\\)", v, re.IGNORECASE):
        return "registry-key", "system"

    # Scheduled task
    if v.startswith("\\Microsoft\\") or v.startswith("\\Windows\\"):
        return "scheduled-task", "system"

    # Windows security identifier (S-1-5-21-…-1001, S-1-5-32-544)
    if re.match(r"^S-1-\d+(-\d+)+$", v, re.IGNORECASE):
        return "windows-sid", "identity"

    # User account (domain\user or UPN)
    if re.match(r"^[a-zA-Z0-9._-]+\\[a-zA-Z0-9._-]+$", v):
        return "user-account", "identity"

    # A prefetch file name as Windows writes it: the exe's name, cut at 29
    # characters (so it may have lost its extension), "-", 8 hex digits, ".pf"
    # (EVIL.EXE-1A2B3C4D.pf). Before the domain test, which it passes, since
    # .pf is also a top-level domain. One token: "tool.exe X.EXE-1A2B3C4D.pf"
    # stays a command line
    if re.match(r"^[^/\\\s]{1,29}-[0-9a-f]{8}\.pf$", v, re.IGNORECASE):
        return "file:name", "host"

    # File name with executable extension (before domain — .exe/.sys/.dll match domain regex)
    _EXE_EXTS = (
        ".exe",
        ".sys",
        ".dll",
        ".bat",
        ".ps1",
        ".cmd",
        ".vbs",
        ".js",
        ".msi",
        ".scr",
    )
    if "." in v and v.lower().endswith(_EXE_EXTS) and "/" not in v and "\\" not in v:
        return "file:name", "host"
    # Domain name, unless its extension is a file's and no top-level domain
    # (x.bin, payload.tar.gz); one that is also a TLD (.zip, .sh) stays a domain.
    # Only a domain-shaped value moves: a command line keeps its type below.
    _FILE_EXTS = {
        "bak", "bin", "cfg", "cpl", "dat", "db", "dmp", "doc", "docx", "drv",
        "evtx", "gz", "hta", "img", "inf", "ini", "iso", "jar", "jse", "json",
        "lnk", "log", "ocx", "pdf", "rar", "tar", "tmp", "txt", "vbe", "wsf",
        "xls", "xlsx", "xml",
    }  # fmt: skip
    if re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9-]*\.)+[a-zA-Z]{2,}$", v):
        if v.rpartition(".")[2].casefold() in _FILE_EXTS:
            return "file:name", "host"
        return "domain-name", "network"

    # Process command line
    if ".exe " in v.lower() or ".exe\t" in v.lower():
        return "process:command-line", "system"

    # File path
    if "/" in v or "\\" in v:
        return "file:path", "host"

    # File name (has extension)
    if re.match(r"^[^/\\]+\.[a-zA-Z0-9]{1,10}$", v):
        return "file:name", "host"

    # Service name (strict: alphanumeric, 3-30 chars)
    if re.match(r"^[a-zA-Z][a-zA-Z0-9]{2,29}$", v) and (
        v.lower().endswith("svc") or v.lower().endswith("service")
    ):
        return "service-name", "system"

    return "unknown", "unknown"


def _compute_ioc_hash(ioc: dict) -> str:
    """Compute content hash for IOC using whitelist of stable fields."""
    hashable = {
        k: ioc.get(k)
        for k in (
            "value",
            "type",
            "category",
            "description",
            "tags",
            "mitre_techniques",
        )
        if ioc.get(k) is not None
    }
    canonical = json.dumps(hashable, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _validate_case_id(case_id: str) -> None:
    """Validate case_id to prevent path traversal."""
    if not case_id or not case_id.strip():
        raise ValueError("Case ID cannot be empty")
    if "\x00" in case_id:
        raise ValueError("Case ID contains null byte")
    if ".." in case_id or "/" in case_id or "\\" in case_id:
        raise ValueError(f"Invalid case ID (path traversal characters): {case_id}")


def _validate_examiner(examiner: str) -> None:
    """Validate examiner slug: lowercase alphanumeric + hyphens, max 20 chars."""
    if not examiner:
        raise ValueError("Examiner identity cannot be empty")
    if not re.match(r"^[a-z0-9][a-z0-9-]{0,19}$", examiner):
        raise ValueError(
            f"Invalid examiner '{examiner}': must be lowercase alphanumeric + hyphens, max 20 chars"
        )


# MITRE tactic → event_type mapping for auto-created timeline events
_MITRE_EVENT_TYPE = {
    "T10": "execution",  # T1059 etc.
    "T11": "persistence",  # T1136 etc.
    "T12": "execution",  # T1204 etc.
    "T13": "persistence",  # T1353 etc.
    "T14": "execution",  # T1489 etc.
    "T15": "other",  # T15xx varies
    "T1003": "execution",  # Credential Dumping
    "T1021": "lateral",  # Remote Services
    "T1047": "execution",  # WMI
    "T1053": "persistence",  # Scheduled Task
    "T1055": "execution",  # Process Injection
    "T1059": "execution",  # Command Interpreter
    "T1078": "auth",  # Valid Accounts
    "T1098": "persistence",  # Account Manipulation
    "T1110": "auth",  # Brute Force
    "T1190": "network",  # Exploit Public App
    "T1543": "persistence",  # Create/Modify Service
    "T1547": "persistence",  # Boot/Logon Autostart
    "T1548": "execution",  # Abuse Elevation
    "T1562": "other",  # Impair Defenses
    "T1566": "network",  # Phishing
    "T1570": "lateral",  # Lateral Tool Transfer
}


def _infer_event_type(sanitized: dict) -> str:
    """Best-effort event_type from MITRE technique IDs."""
    mitre_ids = sanitized.get("mitre_ids", [])
    if isinstance(mitre_ids, str):
        mitre_ids = [mitre_ids]
    for mid in mitre_ids:
        mid = mid.strip().upper()
        # Try exact match first (T1021), then prefix (T10)
        if mid in _MITRE_EVENT_TYPE:
            return _MITRE_EVENT_TYPE[mid]
        prefix = mid[:3]  # T10, T11, etc.
        if prefix in _MITRE_EVENT_TYPE:
            return _MITRE_EVENT_TYPE[prefix]
    return ""


def _utc(ts: object) -> datetime | None:
    """An ISO timestamp as an aware UTC datetime (naive read as UTC), or None.

    Python 3.10's fromisoformat takes only 3- or 6-digit fractions and
    ±HH:MM offsets, so the fraction is made 6 digits and ±HHMM gets its colon.
    """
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
    except (ValueError, OverflowError):  # out of range at year 1 or 9999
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


class CaseManager:
    """Manages forensic investigation cases."""

    def __init__(self) -> None:
        self._active_case_id: str | None = None
        self._active_case_path: Path | None = None

    @property
    def cases_dir(self) -> Path:
        return Path(os.environ.get(CASES_DIR_ENV, DEFAULT_CASES_DIR))

    @property
    def active_case_dir(self) -> Path | None:
        if self._active_case_path:
            return self._active_case_path
        if not self._active_case_id:
            return None
        return self.cases_dir / self._active_case_id

    @property
    def examiner(self) -> str:
        return resolve_examiner()

    def audit_case_dir(self) -> Path | CaseResolution | None:
        """The active case directory for audit entries, read from the pointer as
        _require_active_case reads it, but with no side effects: no cached state
        changes and no closed-case check. A pointer that names no valid case
        gives its own kind (case gone, write failed): the line goes to the
        no-case log, never to VHIR_CASE_DIR's case. None with no pointer."""
        try:
            content = _ACTIVE_CASE_FILE.read_text().strip()
            if content:
                if os.path.isabs(content):
                    case_dir = Path(content)
                else:
                    _validate_case_id(content)
                    case_dir = self.cases_dir / content
                if (case_dir / "CASE.yaml").exists():
                    return case_dir
        except (OSError, ValueError):
            pass
        return failed_resolution(_ACTIVE_CASE_FILE)

    def _require_active_case(self) -> Path:
        # Re-read active_case file on every call to detect case switches
        active_file = _ACTIVE_CASE_FILE
        if active_file.exists():
            try:
                content = active_file.read_text().strip()
            except OSError:
                content = ""
            if content:
                if os.path.isabs(content):
                    case_dir = Path(content)
                    new_id = case_dir.name
                else:
                    _validate_case_id(content)
                    case_dir = self.cases_dir / content
                    new_id = content
                if case_dir.is_dir() and (case_dir / "CASE.yaml").exists():
                    if (
                        new_id != self._active_case_id
                        and self._active_case_id is not None
                    ):
                        logger.info(
                            "Case switched: %s → %s", self._active_case_id, new_id
                        )
                    self._active_case_id = new_id
                    self._active_case_path = case_dir
        d = self.active_case_dir
        if d is None or not d.exists():
            raise ValueError("No active case. Run 'vhir case activate <id>' first.")
        # Safety belt: refuse closed cases
        meta_file = d / "CASE.yaml"
        if meta_file.exists():
            try:
                meta = yaml.safe_load(meta_file.read_text()) or {}
                if meta.get("status") == "closed":
                    raise ValueError(
                        f"Case {self._active_case_id} is closed. "
                        f"Run 'vhir case reopen {self._active_case_id}' or "
                        f"'vhir case activate <id>' to work on a different case."
                    )
            except yaml.YAMLError:
                pass
        return d

    def _effective_examiner(self, override: str = "") -> str:
        """Return override if non-empty, otherwise self.examiner.

        Used by gateway to propagate per-request examiner identity.
        """
        return (
            override.strip().lower() if override and override.strip() else self.examiner
        )

    def list_cases(self) -> list[dict]:
        """List all cases."""
        if not self.cases_dir.exists():
            return []
        results = []
        for case_dir in sorted(self.cases_dir.iterdir()):
            if case_dir.is_dir() and (case_dir / "CASE.yaml").exists():
                meta = self._load_case_meta(case_dir)
                results.append(
                    {
                        "case_id": meta["case_id"],
                        "name": meta.get("name", ""),
                        "status": meta.get("status", "unknown"),
                        "created": meta.get("created", ""),
                        "examiner": meta.get("examiner", ""),
                    }
                )
        return results

    # --- Investigation Records ---

    def record_action(
        self,
        description: str,
        tool: str = "",
        command: str = "",
        examiner_override: str = "",
    ) -> dict:
        """Append action to actions.jsonl."""
        case_dir = self._require_active_case()
        ts = datetime.now(timezone.utc).isoformat()
        exam = self._effective_examiner(examiner_override)

        entry: dict[str, Any] = {
            "ts": ts,
            "description": description,
            "examiner": exam,
        }
        if tool:
            entry["tool"] = tool
        if command:
            entry["command"] = command

        try:
            with open(
                case_dir / "actions.jsonl", "a", encoding="utf-8", opener=open_case_file
            ) as f:
                f.write(json.dumps(entry) + "\n")
                f.flush()
                os.fsync(f.fileno())
        except OSError as e:
            logger.warning("Failed to write action log: %s", e)
            return {"status": "write_failed", "timestamp": ts, "error": str(e)}

        return {"status": "recorded", "timestamp": ts}

    def _case_id(self, case_dir: Path) -> str:
        """The id vhir's ledger uses: CASE.yaml's `case_id`, else the folder name."""
        return str(self._load_case_meta(case_dir).get("case_id") or case_dir.name)

    def record_finding(
        self,
        finding: dict,
        examiner_override: str = "",
        supporting_commands: list[dict] | None = None,
        artifacts: list[dict] | None = None,
        audit: Any | None = None,
        withdrawal_unlogged: bool = False,
    ) -> dict:
        """Validate and stage finding as DRAFT.

        A finding whose challenge withdrew it, citing the skeptic's tool output
        and the output that contradicts it, is not staged: the result is
        WITHDRAWN, and the caller's audit entry of this call is the record.

        Args:
            finding: Finding data dict.
            examiner_override: Override examiner identity.
            supporting_commands: List of shell commands that produced evidence.
                Each dict must have command, output_excerpt, purpose.
            audit: AuditWriter instance (needed for shell audit ID generation).
            withdrawal_unlogged: the withdrawal couldn't be logged, so the
                finding is staged for the examiner instead.

        Holds the case lock from the findings load through the auto-created
        timeline event and the IOC extraction (one span). Raises
        CaseLockError, with nothing written, when it can't be taken.
        """
        case_dir = self._require_active_case()
        if not isinstance(finding, dict) or finding.get("challenged") is None:
            return {
                "status": "REJECTED",
                "error": (
                    "challenged is required: challenge the finding with the "
                    "finding-skeptic skill first (an isolated subagent), and pass "
                    "its result. If no skeptic can run, send challenged="
                    + json.dumps(NOT_CHALLENGED_PAYLOAD)
                    + " with the reason; the examiner sees it at approval."
                ),
            }
        with case_lock(self._case_id(case_dir)):
            try:
                return self._record_finding_locked(
                    case_dir,
                    finding,
                    examiner_override,
                    supporting_commands,
                    artifacts,
                    audit,
                    withdrawal_unlogged,
                )
            except _Refused as e:  # a check's reason
                return {"status": "REJECTED", "error": str(e)}

    def _record_finding_locked(
        self,
        case_dir: Path,
        finding: dict,
        examiner_override: str,
        supporting_commands: list[dict] | None,
        artifacts: list[dict] | None,
        audit: Any | None,
        withdrawal_unlogged: bool = False,
    ) -> dict:

        # Every call, a withdrawal too: one carrier (the parameter, or a list
        # here) and at most _MAX_ARTIFACTS
        if "artifacts" in finding:
            if artifacts is not None or not isinstance(finding["artifacts"], list):
                got = type(finding["artifacts"]).__name__
                return {"status": "REJECTED", "error": "artifacts were sent " + (
                    "both as the parameter and in the finding" if artifacts is not None
                    else f"in the finding as {got}, not a list") + ". Send one list, as "
                    "the artifacts parameter. The finding wasn't recorded."}  # fmt: skip
            artifacts = finding["artifacts"]  # popped once it isn't withdrawn
        if artifacts and len(artifacts) > _MAX_ARTIFACTS:
            return {"status": "REJECTED", "error": (
                f"{len(artifacts)} artifacts were sent; a finding takes at most "
                f"{_MAX_ARTIFACTS}. Send the ones that show what the finding says, or "
                "split it into findings. The finding wasn't recorded.")}  # fmt: skip

        challenge = finding.get("challenged")
        if (
            isinstance(challenge, dict)
            and challenge.get("outcome") == "withdrawn"
            and not withdrawal_unlogged
        ):
            withdrawn = self._withdrawal(finding, artifacts, case_dir)
            if withdrawn:
                return withdrawn

        # Validate via discipline module
        validation = validate_finding_data(finding)
        if not validation.get("valid", False):
            return {
                "status": "VALIDATION_FAILED",
                "errors": validation.get("errors", []),
            }
        # Carry forward validation warnings
        validation_warnings = validation.get("warnings", [])

        exam = self._effective_examiner(examiner_override)

        # Auto-extract supporting_commands/artifacts if LLM passed them inline
        if supporting_commands is None and isinstance(
            finding.get("supporting_commands"), list
        ):
            supporting_commands = finding.pop("supporting_commands")
        finding.pop("artifacts", None)

        findings = self._load_findings(case_dir)
        seq = _next_seq(findings, "id", "F", exam)
        finding_id = f"F-{exam}-{seq:03d}"
        now = datetime.now(timezone.utc).isoformat()
        today = datetime.now(timezone.utc).strftime("%Y%m%d")

        # Allowlist: only accepted fields pass through from user input
        sanitized = {k: v for k, v in finding.items() if k in _ALLOWED_FINDING_FIELDS}
        if "iocs" in sanitized:
            sanitized["iocs"] = _canonical_iocs(sanitized["iocs"])

        # Truncate string fields with explicit limits
        if sanitized.get("host"):
            sanitized["host"] = str(sanitized["host"])[:200]
        if sanitized.get("affected_account"):
            sanitized["affected_account"] = str(sanitized["affected_account"])[:200]

        # Process supporting_commands — generate shell audit IDs
        shell_audit_ids: list[str] = []
        validated_commands: list[dict] = []
        audit_warnings: list[str] = []
        shell_note: dict = {}  # one note per distinct outcome
        if supporting_commands:
            for _i, cmd in enumerate(supporting_commands[:5]):
                if not isinstance(cmd, dict):
                    continue
                command = cmd.get("command", "")
                output_excerpt = cmd.get("output_excerpt", "")
                purpose = cmd.get("purpose", "")
                if not command or not purpose:
                    continue
                # Truncate output_excerpt
                if len(output_excerpt) > 2000:
                    output_excerpt = output_excerpt[:2000]
                shell_seq = self._next_shell_seq(case_dir, exam, today)
                shell_eid = f"shell-{exam}-{today}-{shell_seq:03d}"
                shell_audit_ids.append(shell_eid)
                validated_cmd = {
                    "command": command,
                    "output_excerpt": output_excerpt,
                    "purpose": purpose,
                }
                validated_commands.append(validated_cmd)
                # Write audit entry for this shell command
                if audit:
                    audit.record(
                        tool="supporting_command",
                        params={"command": command, "purpose": purpose},
                        result_summary={"output_excerpt": output_excerpt[:200]},
                        source="shell_self_report",
                        audit_id=shell_eid,
                    ).note(shell_note)

        # Each artifact is stored as sent (whitespace stripped), or refuses the call
        validated_artifacts: list[dict] = []
        for place, art in enumerate(artifacts or [], 1):
            if not isinstance(art, dict):
                return _refuse_artifact(place, "not an object",
                                        "{source, extraction, content, audit_id}")  # fmt: skip
            got = {}
            for key, what in _SEND.items():
                value = art.get(key)
                if key == "content" and (value is None or value == "" or (
                        isinstance(value, str) and not value.strip())):  # fmt: skip
                    value = art.get("raw_data")
                if not isinstance(value, str) or not value.strip():
                    return _refuse_artifact(
                        place, f"{key} is missing, empty or not a string", what
                    )
                got[key] = value.strip()
                if key != "source" and len(got[key]) > _MAX_QUOTE:
                    return _refuse_artifact(place, f"{key} is {len(got[key]):,} chars, "
                                            f"over the {_MAX_QUOTE:,} limit",
                                            f"at most {_MAX_QUOTE:,} chars: {what}")  # fmt: skip
            if not pv.quotable(got["content"]):
                return _refuse_artifact(place, "content has no quotable text",
                                        _SEND["content"] + ", not a placeholder")  # fmt: skip
            aid = str(art.get("audit_id") or "")[:100]
            if not aid:
                return _refuse_artifact(place, "audit_id is missing", (
                    "the audit_id from the tool response, or record a Bash command "
                    "with log_external_action first and send its audit_id"))  # fmt: skip
            validated_artifacts.append(
                {
                    "source": got["source"][:500],
                    "extraction": got["extraction"],
                    "content": got["content"],
                    "content_type": str(art.get("content_type", ""))[:50],
                    "purpose": str(art.get("purpose", ""))[:500],
                    "audit_id": aid,
                    "output_ref": str(art.get("output_ref", ""))[:500],
                }
            )
        if validated_artifacts:
            sanitized["artifacts"] = validated_artifacts

        # Each artifact's cited entry must be in the trail (read once, then once
        # more for an entry still being flushed), and its content is checked
        # against what that operation produced before its chain is traced.
        artifact_traces: list = []
        loaded_ids: dict = {}  # every id the case's provenance load read
        identity_read = False  # and that load read the file-identity log
        if validated_artifacts:
            case = pv.load_case(case_dir)
            for place, art in enumerate(validated_artifacts, 1):
                aid = art["audit_id"]
                if aid not in case.by_id:
                    time.sleep(0.1)
                    case = pv.load_case(case_dir)
                if aid not in case.by_id:
                    return _refuse_artifact(place, f"audit_id '{aid}' isn't in the audit "
                                            "trail", "the audit_id from the tool response")  # fmt: skip
            loaded_ids = case.by_id
            identity_read = not any(
                s.startswith(f"audit/{_FILE_IDENTITY_LOG} ") for s in case.skipped
            )
            for art in validated_artifacts:
                t = pv.trace_artifact(case, art["audit_id"], art["content"])
                artifact_traces.append(t)
                art.update(
                    provenance_grade=t.grade,
                    provenance_reason=t.reason,
                    provenance_chain=t.links,
                    provenance_root=t.root,
                    provenance_roots=t.roots,
                    provenance_candidates=t.candidates,
                    provenance_break=t.break_,
                )
                if t.root:
                    art["source_evidence"] = t.root["path"]
            artifact_aids = [a["audit_id"] for a in validated_artifacts]
        else:
            artifact_aids = []

        # Extend audit_ids with shell audit IDs + artifact audit IDs
        audit_ids = list(sanitized.get("audit_ids", []))
        sent_ids = set(audit_ids)  # the finding-level ids, as the caller sent them
        audit_ids.extend(shell_audit_ids)
        audit_ids.extend(artifact_aids)
        sanitized["audit_ids"] = list(dict.fromkeys(audit_ids))

        # The finding's grade: the worst of its evidence artifacts (reference
        # data left out when there's evidence); never PARTIAL
        finding_prov_grade = pv.finding_grade(artifact_traces)
        for art in validated_artifacts:
            if art.get("source_evidence"):
                sanitized["source_evidence"] = art["source_evidence"]
                break

        # Classify provenance
        provenance = self._classify_provenance(
            sanitized["audit_ids"], case_dir, loaded_ids
        )
        unchecked = provenance["unchecked"]
        not_checked = (
            ""
            if not unchecked
            else "Audit ids not found in the file-identity log: "
            + f"{', '.join(unchecked[:5])}."
            if identity_read
            else f"Audit ids not checked ({_NOT_CHECKED}): {', '.join(unchecked[:5])}."
        )

        # Hard gate: reject if all NONE and no supporting_commands
        if provenance["summary"] == "NONE" and not validated_commands:
            return {
                "status": "REJECTED",
                "error": (
                    "Finding rejected: no evidence trail. Every finding needs provenance. "
                    + (not_checked + " " if not_checked else "")
                    + "Options: (1) Pass audit_ids from MCP tool responses. "
                    "(2) Pass supporting_commands as a SEPARATE PARAMETER (not inside the finding dict) "
                    "with command, purpose, and output_excerpt for each shell command used. "
                    "(3) For analytical findings without tool evidence, use "
                    "command='analytical reasoning' in supporting_commands."
                ),
            }

        if not_checked:
            audit_warnings.append(not_checked)
        # A finding-level id the case's audit logs don't hold (or a malformed
        # one) is stored with the finding, and named here so it can be fixed.
        # The ids this call made itself (shell, artifact) aren't named.
        unfound = [a for a in provenance["none"] if a in sent_ids]
        if unfound:
            shown = ", ".join(str(a)[:100] for a in unfound[:5])
            more = f" ({len(unfound)} in all)" if len(unfound) > 5 else ""
            audit_warnings.append(
                f"Audit ids found in no audit log of this case: {shown}{more}."
            )

        # Alternatives and the challenge marker: never merged into audit_ids
        doubt_warnings: list[str] = []
        tool_ids = _tool_output_ids(case_dir)
        if "alternatives" in finding:
            alternatives, notes = _normalize_alternatives(
                finding.get("alternatives"), tool_ids
            )
            doubt_warnings.extend(notes)
            if alternatives:
                sanitized["alternatives"] = alternatives
        # The challenge marker: always stored (record_finding requires one)
        entries = _audit_entries(case_dir)
        marker, notes = _normalize_challenge(
            finding.get("challenged"), tool_ids, sanitized["audit_ids"], entries
        )
        sanitized["challenged"] = marker
        prior = _prior_challenges(findings, sanitized["audit_ids"], entries)
        if prior:  # never blocks, never clears: the examiner sees it at approval
            sanitized["prior_challenge"] = prior
            doubt_warnings.extend(
                f"previously {p['kind']} ({p['ref']}): {p['contradiction'][:200]}"
                for p in prior
            )
        if marker["outcome"] == "withdrawn":
            notes.append(
                "Withdrawal could not be logged; staged for the examiner."
                if withdrawal_unlogged
                else "Withdrawal refused: it needs the skeptic's tool output "
                "and the output that contradicts the observation. "
                "Staged for the examiner."
            )
            # The server's own reason, kept for the examiner at approval,
            # as product text: without the "challenged:" label the
            # warnings carry for the client
            marker["refused"] = " ".join(_as_reason(n) for n in notes)
        doubt_warnings.extend(notes)
        produced_by = finding.get("produced_by")
        if isinstance(produced_by, dict):  # the author's client and model, as it says
            sanitized["produced_by"] = {
                k: _text(produced_by.get(k), _MAX_NAME) for k in ("client", "model")
            } | {"self_reported": True}

        finding_record = {
            **sanitized,
            "id": finding_id,
            "status": "DRAFT",
            "staged": now,
            "modified_at": now,
            "created_by": exam,
            "examiner": exam,
            "provenance_grade": finding_prov_grade,
            "provenance_schema": 2,
        }

        # Store supporting_commands if provided
        if validated_commands:
            finding_record["supporting_commands"] = validated_commands

        # Response warnings (accumulated through remaining steps)
        warnings: list[str] = []

        # Auto-create timeline event for type=finding with event_timestamp
        timeline_event_id = ""
        finding_type = sanitized.get("type", "")
        event_ts = sanitized.get("event_timestamp", "")
        if finding_type == "finding" and event_ts:
            timeline = self._load_timeline(case_dir)
            tl_seq = _next_seq(timeline, "id", "T", exam)
            timeline_event_id = f"T-{exam}-{tl_seq:03d}"
            finding_record["timeline_event_id"] = timeline_event_id
        # Warning for missing event_timestamp handled by validation.py
        # (validation_warnings already added to warnings list)

        # Compute content hash at staging
        finding_record["content_hash"] = _compute_content_hash(finding_record)

        findings.append(finding_record)
        self._save_findings(case_dir, findings)

        # Create auto-linked timeline event (try/except — never blocks finding)
        if timeline_event_id:
            try:
                tl_event = {
                    "id": timeline_event_id,
                    "timestamp": event_ts,
                    "description": sanitized.get("title", ""),
                    "source": sanitized.get("source_evidence", "")
                    or sanitized.get("artifact_ref", "")
                    or (
                        sanitized.get("audit_ids", [""])[0]
                        if sanitized.get("audit_ids")
                        else ""
                    ),
                    "event_type": sanitized.get("event_type")
                    or _infer_event_type(sanitized)
                    or "other",
                    "related_findings": [finding_id],
                    "auto_created_from": finding_id,
                    "status": "DRAFT",
                    "staged": now,
                    "modified_at": now,
                    "created_by": exam,
                    "examiner": exam,
                    "audit_ids": list(sanitized.get("audit_ids", [])),
                }
                tl_event["content_hash"] = _compute_content_hash(tl_event)
                timeline.append(tl_event)
                self._save_timeline(case_dir, timeline)
            except Exception as exc:
                logger.warning("Auto-timeline creation failed: %s", exc)
                warnings.append(f"Timeline auto-creation failed: {exc}")

        # IOC auto-extraction (try/except — never blocks finding save)
        stored_iocs: list[str] = []
        cut_iocs: list[str] = []
        try:
            stored_iocs, cut_iocs, ioc_warnings = self._process_iocs(
                finding_record, case_dir
            )
            warnings.extend(ioc_warnings)
        except Exception as exc:
            logger.warning("IOC processing failed: %s", exc)
            warnings.append(f"IOC processing failed: {exc}")
        if cut_iocs:  # one per item past the limit, named in the text or not
            warnings.append(
                f"{len(cut_iocs)} IOCs past the 100-IOC limit were not stored"
            )
        iocs_extracted = len(set(stored_iocs))  # the IOCs stored, each once

        # IOC completeness check — warn if text mentions IOCs not in the list
        try:
            text = (
                f"{finding.get('observation', '')} {finding.get('interpretation', '')}"
            )
            mentioned_ips = set(
                re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text)
            )
            mentioned_hashes = set(re.findall(r"\b[a-fA-F0-9]{32,64}\b", text))
            # each value as the store keys it, compared with what was stored
            unstored = sorted(m for m in mentioned_ips | mentioned_hashes
                              if _normalize_ioc(m) not in set(stored_iocs))  # fmt: skip
            past = [m for m in unstored if _normalize_ioc(m) in set(cut_iocs)]
            missing = [m for m in unstored if m not in past]
            if missing:
                warnings.append(
                    f"IOC completeness: {len(missing)} value(s) in text but not in iocs list: "
                    + ", ".join(missing[:5])
                )
            if past:
                warnings.append(
                    f"IOC completeness: {len(past)} value(s) in text not stored: "
                    "past the 100-IOC limit: " + ", ".join(past[:5])
                )
        except Exception:
            pass

        result = {
            "status": "STAGED",
            "finding_id": finding_id,
            "provenance_grade": finding_prov_grade,
            "source_evidence": sanitized.get("source_evidence", ""),
        }
        grades = _artifact_grades(validated_artifacts, finding_id)
        if not_full := [g for g in grades if g["grade"] != "FULL"]:
            result["artifact_grades"] = not_full
            # a reason or a detail can quote evidence
            result["data_provenance"] = "tool_output_may_contain_untrusted_evidence"
        if finding_prov_grade != "FULL" or not_full:
            # the artifact that set the grade, among those finding_grade counts
            counted = [g for g, t in zip(grades, artifact_traces, strict=True)
                       if (t.break_ or {}).get("kind") != "reference"] or grades  # fmt: skip
            first = next((g for g in counted if g["grade"] == finding_prov_grade), None)
            result["message"] = f"Finding staged as {finding_prov_grade}" + (
                "."
                if not first
                else f": Artifact {first['artifact']}"
                + (f": {first['reason']}" if first["reason"] else ".")
            )
            result["repair"] = _REPAIR.format(fid=finding_id)
        if timeline_event_id:
            result["timeline_event_id"] = timeline_event_id
        if iocs_extracted:
            result["iocs_extracted"] = iocs_extracted
        dropped_cmd_count = (
            len(supporting_commands) - len(validated_commands)
            if supporting_commands
            else 0
        )
        if dropped_cmd_count > 0:
            warnings.append(
                f"{dropped_cmd_count} supporting_command(s) dropped (missing command or purpose)"
            )
        warnings.extend(audit_warnings)
        if "warning" in shell_note:
            warnings.append(shell_note["warning"])
        if "audit" in shell_note:
            result["audit"] = shell_note["audit"]
        warnings.extend(validation_warnings)
        warnings.extend(doubt_warnings)
        if warnings:
            result["warning"] = " | ".join(w.strip() for w in warnings)
        return result

    def _withdrawal(
        self, finding: dict, artifacts: list[dict] | None, case_dir: Path
    ) -> dict | None:
        """The WITHDRAWN result for a complete withdrawal, else None (stage it).

        Complete: a title and observation, a contradiction quoting the re-run
        output, and at least one skeptic audit id that is tool output in the
        trail other than the finding's own evidence.
        """
        title = str(finding.get("title") or "").strip()
        observation = str(finding.get("observation") or "").strip()
        if not title or not observation:
            return None
        own_ids = [a for a in finding.get("audit_ids") or [] if isinstance(a, str)]
        own_ids += [
            str(a["audit_id"])
            for a in artifacts or []
            if isinstance(a, dict) and a.get("audit_id")
        ]
        marker, _ = _normalize_challenge(
            finding.get("challenged"), _tool_output_ids(case_dir), own_ids
        )
        # only a check whose own ids verified its contradiction withdraws it
        contradicted = any(c["result"] == "contradicts" for c in marker["checks"])
        if marker["outcome"] != "withdrawn" or not contradicted:
            return None
        if not marker.get("contradiction", "").strip():
            return None
        # its own ids that the case's trail holds; any other is named, not listed
        trail = _tool_output_ids(case_dir, every_file=True)
        missing = [a for a in dict.fromkeys(own_ids) if a not in trail]
        unchecked = [
            a
            for a in missing
            if a.startswith(_FILE_IDENTITY_PREFIX) and _AUDIT_ID_PATTERN.match(a)
        ]
        unknown = [a for a in missing if a not in unchecked]
        own_ids = [a for a in own_ids if a in trail]
        return {
            "status": "WITHDRAWN",
            "title": title,
            "observation": observation,
            "interpretation": str(finding.get("interpretation") or ""),
            "confidence": str(finding.get("confidence") or ""),
            "audit_ids": list(dict.fromkeys(own_ids)),  # each once, as staged
            "skeptic_audit_ids": marker["skeptic_audit_ids"],
            "contradiction": marker["contradiction"],
            "message": (
                "Not staged: withdrawn after challenge. It is counted for the "
                "examiner at approval. Tell the examiner now, in one line: the "
                "title and the contradiction."
                + (
                    " Audit ids not in this case's audit trail, so not listed: "
                    + ", ".join(unknown[:5])
                    if unknown
                    else ""
                )
                + (
                    f" Audit ids not checked ({_NOT_CHECKED}), so not listed: "
                    + ", ".join(unchecked[:5])
                    if unchecked
                    else ""
                )
            ),
        }

    def _next_shell_seq(self, case_dir: Path, examiner: str, today: str) -> int:
        """Find next sequence number for shell-{examiner}-{today}-NNN audit IDs."""
        audit_dir = case_dir / "audit"
        prefix = f"shell-{examiner}-{today}-"
        max_num = 0
        if audit_dir.is_dir():
            for jsonl_file in _scanned_logs(audit_dir):  # no shell ids there
                try:
                    with _audit_text(jsonl_file) as f:
                        for line in f:
                            line = line.strip()
                            if not line:
                                continue
                            try:
                                entry = json.loads(line)
                                eid = entry.get("audit_id", "")
                                if eid.startswith(prefix):
                                    try:
                                        num = int(eid[len(prefix) :])
                                        max_num = max(max_num, num)
                                    except ValueError:
                                        pass
                            except json.JSONDecodeError:
                                continue
                except OSError:
                    continue
        return max_num + 1

    def record_timeline_event(self, event: dict, examiner_override: str = "") -> dict:
        """Validate and stage timeline event as DRAFT, under the case lock
        (CaseLockError, with nothing written, when it can't be taken)."""
        case_dir = self._require_active_case()
        with case_lock(self._case_id(case_dir)):
            return self._record_timeline_event_locked(
                case_dir, event, examiner_override
            )

    def _record_timeline_event_locked(
        self, case_dir: Path, event: dict, examiner_override: str
    ) -> dict:

        # Basic validation
        required = ["timestamp", "description"]
        missing = [k for k in required if not event.get(k)]
        if missing:
            return {
                "status": "VALIDATION_FAILED",
                "errors": [f"Missing required fields: {missing}"],
            }
        # The timeline sorts and filters on this string, so it must be the
        # form findings' event_timestamp already has to be.
        ts = event["timestamp"]
        if not isinstance(ts, str) or not ISO_TIMESTAMP_RE.match(ts):
            return {
                "status": "VALIDATION_FAILED",
                "errors": [
                    f"timestamp '{ts}' is not valid ISO 8601. {ISO_TIMESTAMP_HINT}"
                ],
            }

        exam = self._effective_examiner(examiner_override)
        timeline = self._load_timeline(case_dir)
        seq = _next_seq(timeline, "id", "T", exam)
        event_id = f"T-{exam}-{seq:03d}"
        now = datetime.now(timezone.utc).isoformat()

        # Strip protected fields from user input for defense-in-depth
        sanitized = {k: v for k, v in event.items() if k not in _PROTECTED_EVENT_FIELDS}
        event_record = {
            **sanitized,
            "id": event_id,
            "status": "DRAFT",
            "staged": now,
            "modified_at": now,
            "created_by": exam,
            "examiner": exam,
        }
        event_record["content_hash"] = _compute_content_hash(event_record)
        timeline.append(event_record)
        self._save_timeline(case_dir, timeline)

        return {"status": "STAGED", "event_id": event_id}

    def get_findings(
        self, status: str | None = None, case_dir: Path | None = None
    ) -> list[dict]:
        """Return local findings (of `case_dir`, else the active case)."""
        case_dir = case_dir or self._require_active_case()
        findings = self._load_findings(case_dir)
        if status:
            findings = [f for f in findings if f.get("status") == status.upper()]
        return findings

    def get_timeline(
        self,
        status: str | None = None,
        source: str | None = None,
        examiner: str | None = None,
        start_date: str | None = None,
        end_date: str | None = None,
        event_type: str | None = None,
        case_dir: Path | None = None,
    ) -> list[dict]:
        """Return local timeline, sorted chronologically.

        Optional filters narrow the result set:
        - status: DRAFT, APPROVED, REJECTED
        - source: substring match against event source field
        - examiner: exact match against examiner field
        - start_date: ISO date/datetime lower bound on timestamp
        - end_date: ISO date/datetime upper bound on timestamp
        - event_type: exact match against event_type field
        """
        case_dir = case_dir or self._require_active_case()
        events = self._load_timeline(case_dir)
        events.sort(key=lambda t: t.get("timestamp", ""))
        if status:
            events = [e for e in events if e.get("status") == status.upper()]
        if source:
            events = [
                e for e in events if source.lower() in e.get("source", "").lower()
            ]
        if examiner:
            events = [e for e in events if e.get("examiner") == examiner]
        if start_date:
            events = [
                e for e in events if _within(e.get("timestamp", ""), start_date, True)
            ]
        if end_date:
            events = [
                e for e in events if _within(e.get("timestamp", ""), end_date, False)
            ]
        if event_type:
            events = [e for e in events if e.get("event_type", "") == event_type]
        return events

    def get_actions(self, limit: int = 50) -> list[dict]:
        """Return recent actions from actions.jsonl."""
        case_dir = self._require_active_case()
        entries = []
        actions_file = case_dir / "actions.jsonl"
        if actions_file.exists():
            try:
                with open(actions_file, encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            try:
                                entries.append(json.loads(line))
                            except json.JSONDecodeError:
                                logger.warning("Corrupt JSONL line in %s", actions_file)
            except OSError as e:
                logger.warning("Failed to read actions file %s: %s", actions_file, e)
        entries.sort(key=lambda e: e.get("ts", ""))
        return entries[-limit:]

    # --- TODOs ---

    def add_todo(
        self,
        description: str,
        assignee: str = "",
        priority: str = "medium",
        related_findings: list[str] | None = None,
        examiner_override: str = "",
    ) -> dict:
        """Create a new TODO item."""
        case_dir = self._require_active_case()
        exam = self._effective_examiner(examiner_override)
        todos = self._load_todos(case_dir)
        seq = _next_seq(todos, "todo_id", "TODO", exam)
        todo_id = f"TODO-{exam}-{seq:03d}"

        todo = {
            "todo_id": todo_id,
            "description": description,
            "status": "open",
            "priority": priority if priority in ("high", "medium", "low") else "medium",
            "assignee": assignee,
            "related_findings": related_findings or [],
            "created_by": exam,
            "examiner": exam,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "notes": [],
            "completed_at": None,
        }
        todos.append(todo)
        self._save_todos(case_dir, todos)

        return {"status": "created", "todo_id": todo_id}

    def list_todos(self, status: str = "open", assignee: str = "") -> list[dict]:
        """List local TODOs, filtered by status and/or assignee."""
        case_dir = self._require_active_case()
        todos = self._load_todos(case_dir)

        if status != "all":
            todos = [t for t in todos if t.get("status") == status]
        if assignee:
            todos = [t for t in todos if t.get("assignee") == assignee]

        return todos

    def update_todo(
        self,
        todo_id: str,
        status: str = "",
        note: str = "",
        assignee: str = "",
        priority: str = "",
        examiner_override: str = "",
    ) -> dict:
        """Update a TODO item."""
        case_dir = self._require_active_case()
        todos = self._load_todos(case_dir)
        exam = self._effective_examiner(examiner_override)

        for todo in todos:
            if todo["todo_id"] == todo_id:
                if status and status in ("open", "completed"):
                    todo["status"] = status
                    if status == "completed":
                        todo["completed_at"] = datetime.now(timezone.utc).isoformat()
                if assignee:
                    todo["assignee"] = assignee
                if priority and priority in ("high", "medium", "low"):
                    todo["priority"] = priority
                if note:
                    todo["notes"].append(
                        {
                            "note": note,
                            "by": exam,
                            "at": datetime.now(timezone.utc).isoformat(),
                        }
                    )
                self._save_todos(case_dir, todos)
                return {"status": "updated", "todo_id": todo_id}

        return {"status": "not_found", "todo_id": todo_id}

    def complete_todo(self, todo_id: str, examiner_override: str = "") -> dict:
        """Mark a TODO as completed."""
        return self.update_todo(
            todo_id, status="completed", examiner_override=examiner_override
        )

    # --- Evidence ---

    def list_evidence(self) -> list[dict]:
        case_dir = self._require_active_case()
        return self._load_evidence_registry(case_dir).get("files", [])

    # --- Provenance Classification ---

    # Provenance tier priority: MCP > HOOK > SHELL
    _PROVENANCE_TIERS = ("MCP", "HOOK", "SHELL")

    def _classify_provenance(
        self, audit_ids: list[str], case_dir: Path, loaded_ids: Any = ()
    ) -> dict:
        """Classify audit IDs by provenance tier.

        Scans audit/*.jsonl but the file-identity log to determine where each
        audit_id came from:
        - MCP: found in a backend's own audit file (pv.is_backend_audit_file),
          or a file-identity id in `loaded_ids` (what the case's provenance load read)
        - HOOK: found in claude-code.jsonl
        - SHELL: found only in another audit file, which no backend writes
        A "hook-" id is only ever minted by the audit hooks: it is HOOK when
        found in claude-code.jsonl, else SHELL, never MCP. A symlinked
        claude-code.jsonl is not read.
        - UNCHECKED: a file-identity id not in `loaded_ids`, and no evidence
          trail on its own. The caller knows whether that load read the
          file-identity log (then the id isn't in it) or not (then it's
          neither found nor not found).
        - NONE: not found in any audit file or malformed ID

        Evidence IDs must match the format: prefix-examiner-YYYYMMDD-NNN.
        Malformed IDs (path traversal, unicode, injection) are classified as NONE.

        Returns {"summary": tier, "mcp": [...], "hook": [...], "shell": [...],
        "none": [...], "unchecked": [...]}.
        """
        audit_dir = case_dir / "audit"

        # Build audit_id -> source lookup from audit files
        eid_source: dict[str, str] = {}
        rank = self._PROVENANCE_TIERS.index
        if audit_dir.is_dir():
            for jsonl_file in _scanned_logs(audit_dir):
                name = jsonl_file.name
                if name == "claude-code.jsonl" and jsonl_file.is_symlink():
                    continue
                source = "HOOK" if name == "claude-code.jsonl" else "SHELL"
                if pv.is_backend_audit_file(name):
                    source = "MCP"
                try:
                    with _audit_text(jsonl_file) as f:
                        for line in f:
                            line = line.strip()
                            if not line:
                                continue
                            try:
                                entry = json.loads(line)
                                eid = entry.get("audit_id", "")
                                if not eid:
                                    continue
                                tier = source
                                if tier == "MCP" and str(eid).startswith("hook-"):
                                    tier = "SHELL"
                                # MCP > HOOK > SHELL, whatever order the logs are read in
                                old = eid_source.get(eid, tier)
                                eid_source[eid] = min(tier, old, key=rank)
                            except json.JSONDecodeError:
                                continue
                except OSError:
                    continue

        # Classify each audit_id
        result: dict[str, list[str]] = {
            "mcp": [],
            "hook": [],
            "shell": [],
            "none": [],
            "unchecked": [],
        }
        for eid in audit_ids:
            # Reject malformed audit IDs (path traversal, homoglyphs, injection)
            if not _AUDIT_ID_PATTERN.match(eid):
                result["none"].append(eid)
                continue
            source = eid_source.get(eid)
            if source:
                result[source.lower()].append(eid)
            elif eid.startswith(_FILE_IDENTITY_PREFIX):
                result["mcp" if eid in loaded_ids else "unchecked"].append(eid)
            else:
                result["none"].append(eid)

        # Compute summary tier
        tiers_present = set()
        if result["mcp"]:
            tiers_present.add("MCP")
        if result["hook"]:
            tiers_present.add("HOOK")
        if result["shell"]:
            tiers_present.add("SHELL")
        has_none = bool(result["none"] or result["unchecked"])

        if not tiers_present:
            summary = "NONE"
        elif len(tiers_present) == 1 and not has_none:
            summary = next(iter(tiers_present))
        else:
            # Mixed tiers or any NONE with other tiers
            summary = "MIXED"

        result["summary"] = summary  # type: ignore[assignment]
        return result

    # --- Internal helpers ---

    def _resolve_case_dir(self, case_id: str | None) -> Path:
        if case_id:
            _validate_case_id(case_id)
            d = self.cases_dir / case_id
            if not d.exists():
                raise ValueError(f"Case not found: {case_id}")
            return d
        return self._require_active_case()

    def _load_case_meta(self, case_dir: Path) -> dict:
        try:
            with open(case_dir / "CASE.yaml") as f:
                return yaml.safe_load(f) or {}
        except (yaml.YAMLError, OSError) as e:
            logger.warning("Failed to load CASE.yaml from %s: %s", case_dir, e)
            return {}

    # --- Data I/O (case root) ---

    def _load_findings(self, case_dir: Path) -> list[dict]:
        return self._load_json_file(case_dir / "findings.json", [])

    def _save_findings(self, case_dir: Path, findings: list[dict]) -> None:
        _protected_write(
            case_dir / "findings.json", json.dumps(findings, indent=2, default=str)
        )

    def _load_timeline(self, case_dir: Path) -> list[dict]:
        return self._load_json_file(case_dir / "timeline.json", [])

    def _save_timeline(self, case_dir: Path, timeline: list[dict]) -> None:
        _protected_write(
            case_dir / "timeline.json", json.dumps(timeline, indent=2, default=str)
        )

    def _load_iocs(self, case_dir: Path) -> list[dict]:
        return self._load_json_file(case_dir / "iocs.json", [])

    def _save_iocs(self, case_dir: Path, iocs: list[dict]) -> None:
        _protected_write(
            case_dir / "iocs.json", json.dumps(iocs, indent=2, default=str)
        )

    def _process_iocs(
        self, finding: dict, case_dir: Path
    ) -> tuple[list[str], list[str], list[str]]:
        """Extract IOCs from finding, create/update IOC records. A citation joins
        every record it is the same IOC as (`ioc_types.same`). Returns the keys
        (`ioc_types.ck`) of the values cited, those past the 100 limit, and
        warnings for the agent."""
        raw_iocs = finding.get("iocs", [])
        if not raw_iocs:
            return [], [], []
        # Flatten dict format: {"IPv4": ["10.0.1.5"]} → ["10.0.1.5"]
        if isinstance(raw_iocs, dict):
            raw_iocs = [
                v
                for vals in raw_iocs.values()
                if vals is not None
                for v in (vals if isinstance(vals, list) else [vals])
            ]
        if not isinstance(raw_iocs, list):
            return [], [], []

        host = finding.get("host", "")
        finding_id = finding.get("id", "")
        examiner = finding.get("examiner", "")
        confidence = finding.get("confidence", "")
        mitre_ids = finding.get("mitre_ids", [])
        now = datetime.now(timezone.utc).isoformat()

        iocs = self._load_iocs(case_dir)
        by_key: dict[str, list[int]] = {}  # each key → the records holding it

        def index(n: int) -> None:
            for k in ioc_types.keys(iocs[n].get("value", ""), iocs[n].get("type")):
                by_key.setdefault(k, []).append(n)

        for n in range(len(iocs)):
            index(n)

        # Contextual hints for ambiguous IOC classification
        affected_account = finding.get("affected_account", "")
        account_names = set()
        if affected_account:
            account_names.add(affected_account.lower().strip())
            # Also add bare username if domain\user format
            if "\\" in affected_account:
                account_names.add(affected_account.split("\\", 1)[1].lower().strip())

        stored: list[str] = []
        warnings: list[str] = []
        cut = [  # past the limit: never stored, keyed as the text writes them
            _normalize_ioc(re.sub(r":\d{1,5}$", "", _refang_ioc(str(r.get("value", "") if isinstance(r, dict) else r).strip())))
            for r in raw_iocs[100:]
        ]  # fmt: skip
        for raw in raw_iocs[:100]:
            # Support explicit type: {"value": "rsydow-a", "type": "user-account"}
            if isinstance(raw, dict) and "value" in raw:
                given = raw["value"]
                explicit_type = raw.get("type", "")
            else:
                given, explicit_type = raw, ""
            value = _refang_ioc(str(given).strip())
            if not value:
                continue
            if not ioc_types.untyped(explicit_type):
                ioc_type, category = explicit_type, ioc_types.CATEGORY[explicit_type]
            else:
                ioc_type, category = _detect_ioc_type(value)
                # Override unknown → user-account if value matches affected_account
                if ioc_type == "unknown" and value.lower() in account_names:
                    ioc_type, category = "user-account", "identity"
            # Strip port from IPv4 before dedup (10.0.0.1:8443 → 10.0.0.1)
            if ioc_type == "ipv4-addr" and re.search(r":\d{1,5}$", value):
                value = re.sub(r":\d{1,5}$", "", value)
            cited = ioc_types.keys(given, explicit_type)
            stored.append(ioc_types.ck(given, explicit_type))
            matched = {n for k in cited for n in by_key.get(k, [])}
            hits = [iocs[n] for n in sorted(matched)]

            for existing in hits:
                if finding_id not in existing.get("source_findings", []):
                    existing.setdefault("source_findings", []).append(finding_id)
                sighting = {"host": host, "finding_id": finding_id}
                if sighting not in existing.get("sightings", []):
                    existing.setdefault("sightings", []).append(sighting)
                if _conf_rank(confidence) < _conf_rank(existing.get("confidence", "")):
                    existing["confidence"] = confidence
                for mid in mitre_ids or []:
                    if mid not in existing.get("mitre_techniques", []):
                        existing.setdefault("mitre_techniques", []).append(mid)
                existing["modified_at"] = now
                existing["content_hash"] = _compute_ioc_hash(existing)
                if not ioc_types.untyped(explicit_type) and ioc_types.canonical(
                    existing.get("type")
                ) != ioc_types.canonical(explicit_type):
                    warnings.append(_type_kept(existing, explicit_type))
            rejected = [r["id"] for r in hits if r.get("status") == "REJECTED"]
            if hits and len(rejected) == len(hits):
                warnings.append(_rejected_cited(rejected))
            if not hits:
                seq = _next_seq(iocs, "id", "IOC", examiner)
                new_ioc = {
                    "id": f"IOC-{examiner}-{seq:03d}",
                    "value": value,
                    "type": ioc_type,
                    "category": category,
                    "description": "",
                    "status": "DRAFT",
                    "confidence": confidence,
                    "source_findings": [finding_id],
                    "sightings": [{"host": host, "finding_id": finding_id}]
                    if host
                    else [{"host": "", "finding_id": finding_id}],
                    "mitre_techniques": list(mitre_ids) if mitre_ids else [],
                    "tags": [],
                    "manually_reviewed": False,
                    "examiner": examiner,
                    "created_at": now,
                    "modified_at": now,
                }
                new_ioc["content_hash"] = _compute_ioc_hash(new_ioc)
                port = re.match(r"^(.*):\d{1,5}$", value)
                if port and ioc_types.is_ipv4(port.group(1)):
                    address = _normalize_ioc(port.group(1))
                    warnings += [
                        _kept_apart(new_ioc, iocs[n])
                        for n in by_key.get(address, [])
                        if ioc_types.ck(iocs[n].get("value", ""), iocs[n].get("type"))
                        == address
                    ]
                iocs.append(new_ioc)
                index(len(iocs) - 1)

        self._save_iocs(case_dir, iocs)
        return stored, cut, list(dict.fromkeys(warnings))

    def _load_todos(self, case_dir: Path) -> list[dict]:
        return self._load_json_file(case_dir / "todos.json", [])

    def _save_todos(self, case_dir: Path, todos: list[dict]) -> None:
        _atomic_write(case_dir / "todos.json", json.dumps(todos, indent=2, default=str))

    def _load_evidence_registry(self, case_dir: Path) -> dict:
        return self._load_json_file(case_dir / "evidence.json", {"files": []})

    # --- Generic helpers ---

    def _load_json_file(self, path: Path, default: Any) -> Any:
        """Load a JSON file, returning default on missing or corrupt.

        If the file exists and has content but fails to parse, raises
        ValueError to prevent silent data loss on the next write.
        """
        if not path.exists():
            return default
        try:
            raw = fi.read_regular(path)
        except (OSError, fi.NotRegularFile) as e:
            logger.error("Failed to read JSON file %s: %s", path, e)
            raise ValueError(f"Cannot read {path.name}: {e}") from e
        data = raw.decode()
        if not data.strip():
            return default
        try:
            return json.loads(data)
        except json.JSONDecodeError as e:
            logger.error("Corrupt JSON file: %s", path)
            raise ValueError(
                f"{path.name} is corrupt (invalid JSON). "
                f"Refusing to overwrite — fix or restore from backup."
            ) from e
