"""Case dashboard routes — Starlette sub-app for finding review."""

import json
import logging
import os
from pathlib import Path

import anyio
import yaml
from sift_common import byte_note
from sift_common import file_identity as fi
from sift_common import host_identity as hi
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, RedirectResponse, Response
from starlette.routing import Route
from vhir_cli.provenance_view import roots_of

from case_dashboard import JSONResponse, hosts, signing

logger = logging.getLogger(__name__)

_STATIC_DIR = Path(__file__).parent / "static"

# Max delta file size (1 MB)
_MAX_DELTA_SIZE = 1_048_576

_ITEM_FILES = (
    ("findings", "findings.json"),
    ("timeline", "timeline.json"),
    ("iocs", "iocs.json"),
)


def _resolve_case_dir() -> Path | None:
    """Resolve case directory per-request.

    Priority: VHIR_CASE_DIR env var > ~/.vhir/active_case file.
    Returns None if no case is active or directory lacks CASE.yaml.
    """
    from sift_common import resolve_case_dir

    d = resolve_case_dir()
    if not d:
        return None
    p = Path(d)
    return p if p.is_dir() and (p / "CASE.yaml").exists() else None


def _no_case_response() -> JSONResponse:
    return JSONResponse(
        {"error": "No active case. Run `vhir case activate` first."},
        status_code=404,
    )


def _load_json(path: Path) -> list | dict | None:
    """Load a JSON file, return None on missing/corrupt. One that isn't a
    regular file is refused unread (NotRegularFile: not an OSError, so it
    reaches the app's 409)."""
    if not path.exists():
        return None
    try:
        return json.loads(fi.read_document(path).decode("utf-8"))
    except json.JSONDecodeError:
        logger.warning("Corrupt JSON file: %s", path)
        return None
    except OSError as e:
        logger.warning("Failed to read %s: %s", path, e)
        return None


def _load_yaml(path: Path) -> dict | None:
    """Load a YAML file. Returns None if missing. Raises ValueError on corrupt/unreadable."""
    if not path.exists():
        return None
    try:  # non-blocking and checked on the descriptor
        return yaml.safe_load(fi.read_document(path).decode("utf-8")) or {}
    except yaml.YAMLError as e:
        raise ValueError(f"Corrupt YAML: {path}: {e}") from e
    except OSError as e:
        raise ValueError(f"Cannot read YAML: {path}: {e}") from e


def _load_jsonl(path: Path, keep=None) -> list[dict]:
    """Load a JSONL file, skipping corrupt lines."""
    return _read_jsonl(path, keep)[0]


def _may_hold(*words: str):
    """A cheap test on a raw line before it is parsed: whether it can hold one
    of `words`, as written or as JSON escapes it (`\\"`, `\\\\`, `\\t`, ...). A
    line with a long escape (\\u, or \\/ for a slash) or that isn't ASCII is
    always parsed, so an entry is never missed for the way it is written."""
    needles = {f.encode() for w in words for f in (w, json.dumps(w)[1:-1])}
    return lambda raw: (not raw.isascii() or b"\\u" in raw or b"\\/" in raw
                        or any(n in raw for n in needles))  # fmt: skip


class AuditUnreadable(Exception):
    """An audit log that couldn't be read: named (the app's 409 where its
    entries are listed, a note where they are counted), never fewer entries
    without a word."""

    def __init__(self, path: Path, e: OSError):
        self.log = f"audit/{path.name} ({e.strerror or type(e).__name__})"
        super().__init__(f"Couldn't read {self.log}: its entries aren't shown.")


def _read_jsonl(path: Path, keep=None) -> tuple[list[dict], int]:
    """A JSONL file's entries, skipping corrupt lines, and how many lines
    weren't UTF-8 (skipped too). A FIFO or device raises (NotRegularFile:
    the app's 409), never skipped."""
    entries: list[dict] = []
    not_utf8 = 0
    try:
        for raw in fi.case_lines(path):
            if keep is not None and not keep(raw):  # can't hold what's wanted
                continue
            try:
                line = raw.decode("utf-8").strip()
            except UnicodeDecodeError:
                not_utf8 += 1
                continue
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    except FileNotFoundError:  # gone: as before
        pass
    except OSError as e:  # unreadable: by name
        raise AuditUnreadable(path, e) from e
    return entries, not_utf8


# The file-identity log holds the hash jobs' results: one job can be one line
# of hundreds of MB, and parsing it costs several times that. It never holds
# a record_finding entry. The audit scans below don't read it, as
# record_finding's own scans don't.
_FILE_IDENTITY_LOG = "file-identity.jsonl"


def _scanned_logs(audit_dir: Path) -> list[Path]:
    """The case's audit logs the portal scans: all but the file-identity log."""
    return sorted(p for p in audit_dir.glob("*.jsonl") if p.name != _FILE_IDENTITY_LOG)


def _withdrawals(case_dir: Path) -> tuple[list[dict], int, list[str]]:
    """Candidate findings withdrawn after challenge, oldest first.

    Each is a record_finding audit entry whose result is WITHDRAWN. An entry
    repeated in the trail counts once, by audit id and time together, so two
    withdrawals never collapse into one.
    """
    audit_dir = case_dir / "audit"
    if not audit_dir.is_dir():
        return [], 0, []
    seen: set[tuple] = set()
    withdrawals = []
    not_utf8 = 0
    unread: list[str] = []
    for audit_file in _scanned_logs(audit_dir):
        try:
            entries, skipped = _read_jsonl(audit_file, _may_hold("WITHDRAWN"))
        except AuditUnreadable as e:
            unread.append(e.log)
            continue
        not_utf8 += skipped
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("tool") != "record_finding":
                continue
            result = entry.get("result_summary")
            if not isinstance(result, dict) or result.get("status") != "WITHDRAWN":
                continue
            key = (entry.get("audit_id"), entry.get("ts"))
            if key in seen:
                continue
            seen.add(key)
            withdrawals.append(
                {
                    "audit_id": entry.get("audit_id", ""),
                    "ts": entry.get("ts", ""),
                    "examiner": entry.get("examiner", ""),
                    "title": result.get("title", ""),
                    "observation": result.get("observation", ""),
                    "contradiction": result.get("contradiction", ""),
                    "skeptic_audit_ids": result.get("skeptic_audit_ids", []),
                }
            )
    return sorted(withdrawals, key=lambda w: str(w["ts"])), not_utf8, unread


def _resolve_examiner(request: Request) -> str | None:
    """Get examiner from auth middleware, fall back to env var."""
    from vhir_cli.identity import valid_name

    examiner = getattr(request.state, "examiner", None)
    if examiner and examiner != "anonymous":
        return examiner if valid_name(examiner) else None
    # Single-user fallback
    env_examiner = os.environ.get("VHIR_EXAMINER")
    if env_examiner and not valid_name(env_examiner):
        return None
    return env_examiner


# --- Verdicts -------------------------------------------------------------------
# Every badge comes from vhir's verify_case, the one verdict source. The view
# is cached on the files it reads (their mtimes and sizes), and the items the
# portal serves are the records verify judged, so a badge never describes a
# different copy of an item. A served item gains only keys the signed view
# leaves out (`verification`, `content_hash`), so the page can compare a
# signed snapshot with it field by field; the badge's longer text is in the
# case summary, by id.

VALID_NOTE = (
    "Valid (not anchored): compare the public key fingerprint with a copy kept off "
    "this machine."
)
LEGACY_NOTE = "Approved before 0.6.4, before signing: no signature covers it."
_view_cache: dict = {"key": None, "value": None}


def _view_key(case_dir: Path) -> tuple:
    from vhir_cli import keys, ledger
    from vhir_cli.case_io import case_id_of

    try:
        case_id = case_id_of(case_dir)
        paths = [ledger.chain_path(case_id), ledger.legacy_path(case_id)]
    except Exception:  # noqa: BLE001 - an unusable case id is judged by verify
        paths = []
    paths += [case_dir / name for _, name in _ITEM_FILES]
    paths += [case_dir / "CASE.yaml", case_dir / "verification.jsonl"]
    paths += sorted((case_dir / "ledger").rglob("*"))
    paths += sorted(Path(keys.KEYS_DIR).glob("*.json"))
    out = []
    for p in paths:
        try:
            st = p.stat()
            out.append((str(p), st.st_mtime_ns, st.st_size))
        except OSError:
            out.append((str(p), None, None))
    return (str(case_dir), tuple(out))


def _failure_note(status: str) -> str:
    """What the portal shows for an item that fails: the recovery line verify
    prints for its status (or the status itself, when verify prints none)."""
    from vhir_cli.ledger_verify import RECOVERY

    recovery = RECOVERY.get(status)
    return f"{status}. Recovery: {recovery}" if recovery else status


def _judged(case_dir: Path) -> dict:
    """{"records": {file key: [served item]}, "summary": {...}}, from one
    verify_case read."""
    from vhir_cli.case_io import compute_content_hash
    from vhir_cli.ledger_verify import approved_view, verification_json

    view = approved_view(case_dir)
    result = view["result"]
    shown = {
        id(i): view["labels"].get(i.get("id"), "")
        for key in ("findings", "timeline", "iocs")
        for i in view[key]
    }
    failed = {n["id"]: n["status"] for n in view["not_verified"]}
    kinds = {"findings": "finding", "timeline": "timeline", "iocs": "ioc"}
    records: dict[str, list[dict]] = {"findings": [], "timeline": [], "iocs": []}
    notes: dict[str, str] = {}
    byte_notes: dict[str, str] = {}  # an item holding a byte that isn't UTF-8
    for key, rec in result.records:
        if not isinstance(rec, dict):
            continue
        item = dict(rec)
        # the hash a review records, recomputed (the stored one is a cache)
        item["content_hash"] = compute_content_hash(rec)
        rid = str(rec.get("id"))
        status = rec.get("status", "DRAFT")
        verdict = result.verdict(rid)
        if verdict is not None and verdict.item_type != kinds[key]:
            verdict = None
        if id(rec) in shown:
            label = shown[id(rec)]
            if label == "approved under 0.6 (before signing)":
                item["verification"] = label
                notes[rid] = LEGACY_NOTE
            else:
                item["verification"] = "valid (not anchored)"
                # the key of this item's own signing line (an examiner can have several)
                notes[rid] = (
                    VALID_NOTE
                    + (
                        f" Key: {verdict.examiner} {verdict.fingerprint}."
                        if verdict and verdict.fingerprint
                        else ""
                    )
                    + (f" {label}." if label else "")
                )
        elif status == "APPROVED":
            item["verification"] = failed.get(rec.get("id"), "NO_SIGNED_LINE")
            notes[rid] = _failure_note(item["verification"])
        elif verdict is not None and verdict.status not in (
            "VALID",
            "APPROVED_UNDER_0_6",
        ):
            item["verification"] = verdict.status
            notes[rid] = _failure_note(verdict.status)
        elif verdict is not None:
            item["verification"] = "valid (not anchored)"
            notes[rid] = VALID_NOTE
        else:
            item["verification"] = status.lower()
        if note := byte_note(rec):
            byte_notes[rid] = note
        records[key].append(item)
    summary = verification_json(view)
    summary["notices"] = list(result.notices)
    summary["badge_notes"] = notes
    summary["byte_notes"] = byte_notes
    # a case file verify_case couldn't read: refused by name, never an empty list
    unread = {key: msg for code, msg in result.failures if code == "CASE_FILE_UNREADABLE"
              for key, name in _ITEM_FILES if msg.startswith(f"{name} ")}  # fmt: skip
    return {"records": records, "summary": summary, "unread": unread}


def _verdicts(case_dir: Path) -> dict:
    key = _view_key(case_dir)
    if _view_cache["key"] == key:
        return _view_cache["value"]
    try:
        value = _judged(case_dir)
    except Exception as e:  # noqa: BLE001 - shown, never a blank portal
        logger.exception("verify_case failed")
        value = {
            "records": {
                k: [{**i, "verification": "unverified (verify failed)"}
                    for i in (_load_json(case_dir / name) or []) if isinstance(i, dict)]
                for k, name in _ITEM_FILES
            },
            "summary": {"error": f"verify failed: {e}"},
        }  # fmt: skip
        return value
    if _view_key(case_dir) == key:  # nothing changed while it was read
        _view_cache.update(key=key, value=value)
    return value


class CaseFileUnreadable(Exception):
    """A case file verify_case couldn't read: its items aren't served (the app's 409)."""


async def _served(case_dir: Path, file_key: str) -> list[dict]:
    value = await anyio.to_thread.run_sync(_verdicts, case_dir)
    if file_key in value.get("unread", {}):
        raise CaseFileUnreadable(value["unread"][file_key])
    return value["records"][file_key]


# --- Endpoints ---


async def get_findings(request: Request) -> JSONResponse:
    case_dir = _resolve_case_dir()
    if not case_dir:
        return _no_case_response()
    return JSONResponse(await _served(case_dir, "findings"))


async def get_finding_by_id(request: Request) -> JSONResponse:
    case_dir = _resolve_case_dir()
    if not case_dir:
        return _no_case_response()
    finding_id = request.path_params["id"]
    for f in await _served(case_dir, "findings"):
        if f.get("id") == finding_id:
            return JSONResponse(f)
    return JSONResponse({"error": f"Finding {finding_id} not found"}, status_code=404)


async def get_timeline(request: Request) -> JSONResponse:
    case_dir = _resolve_case_dir()
    if not case_dir:
        return _no_case_response()
    return JSONResponse(await _served(case_dir, "timeline"))


def _hash_state(case_dir: Path, item):
    """An entry as listed: one recorded pending (a job id, no hash yet) says
    how its hash stands, as `vhir evidence list` does: PENDING, or ERROR with
    the error when its job ended without a result. The registry is never
    written."""
    if not isinstance(item, dict) or item.get("sha256") or not item.get("job_id"):
        return item
    from vhir_cli.commands import evidence

    listed = getattr(evidence, "_listed", None)  # a vhir without it: PENDING
    return listed(case_dir, item) if listed else {**item, "hash_status": "PENDING"}


# A plain-def endpoint: Starlette runs it in a worker thread (anyio.to_thread),
# so a slow case read never holds the gateway's event loop. So do the others
# below that read case files.
def get_evidence(request: Request) -> JSONResponse:
    case_dir = _resolve_case_dir()
    if not case_dir:
        return _no_case_response()
    raw = _load_json(case_dir / "evidence.json")
    evidence = raw.get("files", []) if isinstance(raw, dict) else (raw or [])
    evidence = [_hash_state(case_dir, e) for e in evidence]

    # Build referenced_by reverse index: evidence path → finding IDs
    findings = _load_json(case_dir / "findings.json") or []
    ref_index: dict[str, list[str]] = {}
    for f in findings:
        fid = f.get("id", "")
        if not fid:
            continue
        # Link by every root each artifact's chain resolved to (else the
        # evidence it names), never by the AI-supplied `source`
        for art in f.get("artifacts") or []:
            if not isinstance(art, dict):
                continue
            roots = roots_of(art)
            paths = [r["path"] for r in roots] or [art.get("source_evidence")]
            # a folder member's root is listed under its folder's row too
            paths += [r["folder"] for r in roots if r.get("folder")]
            for root in paths:
                if root and fid not in ref_index.get(root, []):
                    ref_index.setdefault(root, []).append(fid)

    # Enrich evidence items
    for item in evidence:
        path = item.get("path", "")
        item["referenced_by"] = ref_index.get(path, [])

    return JSONResponse(evidence)


def get_audit_for_finding(request: Request) -> JSONResponse:
    case_dir = _resolve_case_dir()
    if not case_dir:
        return _no_case_response()
    finding_id = request.path_params["finding_id"]

    # Get the finding's audit_ids
    findings = _load_json(case_dir / "findings.json") or []
    audit_ids: set[str] = set()
    for f in findings:
        if f.get("id") == finding_id:
            audit_ids = set(f.get("audit_ids", []))
            # Include provenance chain audit_ids for enriched rendering
            for art in f.get("artifacts", []):
                for step in art.get("provenance_chain", []):
                    if step.get("audit_id"):
                        audit_ids.add(step["audit_id"])
            break

    if not audit_ids:
        return JSONResponse([])

    # Scan audit/*.jsonl for matching audit_ids
    audit_dir = case_dir / "audit"
    if not audit_dir.is_dir():
        return JSONResponse([])

    matches = []
    wanted = _may_hold(*map(str, audit_ids))
    for audit_file in _scanned_logs(audit_dir):
        backend = audit_file.stem
        for entry in _load_jsonl(audit_file, wanted):
            entry_eid = entry.get("audit_id", "")
            if entry_eid in audit_ids:
                entry["_backend"] = backend
                matches.append(entry)

    return JSONResponse(matches)


def get_delta(request: Request) -> JSONResponse:
    case_dir = _resolve_case_dir()
    if not case_dir:
        return _no_case_response()
    delta = _load_json(case_dir / "pending-reviews.json")
    if delta is None:
        return JSONResponse({"items": []})
    return JSONResponse(delta)


def get_case(request: Request) -> JSONResponse:
    case_dir = _resolve_case_dir()
    if not case_dir:
        return _no_case_response()
    try:
        meta = _load_yaml(case_dir / "CASE.yaml")
    except fi.NotRegularFile:
        raise  # the app's 409, by name
    except ValueError as e:
        logger.error("Corrupt CASE.yaml: %s", e)
        return JSONResponse({"error": str(e)}, status_code=500)
    out = dict(meta) if isinstance(meta, dict) else {}
    # the case id a staged-review save is checked against (the folder's name
    # when CASE.yaml names none)
    from vhir_cli.case_io import case_id_of

    out["case_id"] = case_id_of(case_dir)
    # who signs here, the active key's fingerprint, and the case's keys and heads
    out["signing"] = signing.signing_state(
        getattr(request.state, "examiner", None), case_dir
    )
    out["you"] = _resolve_examiner(request)  # whose staged entries this page edits
    out["verification"] = _verdicts(case_dir)["summary"]  # this thread
    return JSONResponse(out)


def get_todos(request: Request) -> JSONResponse:
    case_dir = _resolve_case_dir()
    if not case_dir:
        return _no_case_response()
    todos = _load_json(case_dir / "todos.json") or []
    return JSONResponse(todos)


async def get_iocs(request: Request) -> JSONResponse:
    case_dir = _resolve_case_dir()
    if not case_dir:
        return _no_case_response()
    return JSONResponse(await _served(case_dir, "iocs"))


def _hosts(case_dir: Path) -> dict:
    """The case's machines and its host list's entries, as the Hosts tab counts them."""
    from sift_common import host_identity

    state = host_identity.load(case_dir)
    entries = (state.host_list or {}).get("entries") or []
    return {"machines": len(state.machines), "listed": len(entries)}


def _no_terminal(case_dir: Path, unread: list[str]) -> dict:
    """The approve and reject attempts refused for want of a terminal, as
    `vhir approve` counts them: {total, latest, ids} of the latest. `unread`
    names the audit logs that couldn't be read (they may hold more)."""
    from vhir_cli.case_io import load_no_terminal

    try:
        refused = load_no_terminal(case_dir)
    except Exception as e:  # noqa: BLE001 - said, as the CLI says it; never a 0
        return {"total": 0, "unavailable": True, "error": str(e)[:200]}
    if unread:  # one in a log that wasn't read isn't counted: never a 0
        return {"total": len(refused), "unavailable": True,
                "error": f"Couldn't read {', '.join(unread)}"[:200]}  # fmt: skip
    if not refused:
        return {"total": 0}
    params = refused[-1].get("params")
    ids = params.get("ids") if isinstance(params, dict) else None
    return {"total": len(refused), "latest": str(refused[-1].get("ts", "")),
            "ids": [str(i) for i in ids] if isinstance(ids, list) else []}  # fmt: skip


def get_summary(request: Request) -> JSONResponse:
    case_dir = _resolve_case_dir()
    if not case_dir:
        return _no_case_response()

    findings = _load_json(case_dir / "findings.json") or []
    timeline = _load_json(case_dir / "timeline.json") or []
    raw_ev = _load_json(case_dir / "evidence.json")
    evidence = raw_ev.get("files", []) if isinstance(raw_ev, dict) else (raw_ev or [])
    todos = _load_json(case_dir / "todos.json") or []

    status_counts = {}
    for f in findings:
        s = f.get("status", "DRAFT")
        status_counts[s] = status_counts.get(s, 0) + 1

    timeline_counts = {}
    for t in timeline:
        s = t.get("status", "DRAFT")
        timeline_counts[s] = timeline_counts.get(s, 0) + 1

    open_todos = sum(1 for t in todos if t.get("status", "open") == "open")
    withdrawals, not_utf8, unread = _withdrawals(case_dir)
    withdrawn: dict = {"total": len(withdrawals), "items": withdrawals}
    if not_utf8:
        withdrawn["unreadable_lines"] = not_utf8
        withdrawn["note"] = (
            f"Audit lines skipped because they aren't UTF-8: {not_utf8}. "
            "A withdrawal recorded on them isn't listed."
        )
    if unread:
        withdrawn["unread_logs"] = unread
        withdrawn["note"] = " ".join(
            [f"Couldn't read {', '.join(unread)}: a withdrawal recorded there isn't listed.",
             withdrawn.get("note", "")]).strip()  # fmt: skip

    return JSONResponse(
        {
            "findings": {"total": len(findings), "by_status": status_counts},
            "timeline": {"total": len(timeline), "by_status": timeline_counts},
            "evidence": {"total": len(evidence)},
            "todos": {"total": len(todos), "open": open_todos},
            "withdrawn": withdrawn,
            "no_terminal": _no_terminal(case_dir, unread),
            # machines and listed hosts, as the Hosts tab counts them (host identity)
            "hosts": _hosts(case_dir),  # this thread
        }
    )


async def post_delta(request: Request) -> JSONResponse:
    """Save the poster's staged entries, merged under the case lock: their own
    entries are replaced by the posted ones, and everyone else's are kept.
    The server stamps `staged_by`; a client's value is never stored."""
    case_dir = _resolve_case_dir()
    if not case_dir:
        return _no_case_response()

    # Size check
    content_length = request.headers.get("content-length")
    try:
        if content_length and int(content_length) > _MAX_DELTA_SIZE:
            return JSONResponse(
                {"error": "Request body too large (max 1 MB)"},
                status_code=413,
            )
    except ValueError:
        pass

    body = await request.body()
    if len(body) > _MAX_DELTA_SIZE:
        return JSONResponse(
            {"error": "Request body too large (max 1 MB)"},
            status_code=413,
        )

    # Validate JSON
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)

    if not isinstance(data, dict):
        return JSONResponse({"error": "Expected JSON object"}, status_code=400)
    items = data.get("items")
    if items is not None and not isinstance(items, list):
        return JSONResponse({"error": "'items' must be a list"}, status_code=400)
    for item in items or []:
        problem = signing.entry_problem(item)
        if problem:
            return JSONResponse({"error": problem}, status_code=400)

    poster = _resolve_examiner(request)
    if not poster:
        return JSONResponse({"error": "No examiner identity"}, status_code=401)

    # A page loaded on another case (the active case changed since) never
    # saves its entries into this one
    from vhir_cli.case_io import case_id_of

    active = case_id_of(case_dir)
    if data.get("case_id") != active:
        return JSONResponse(
            {
                "code": "CASE_CHANGED",
                "error": f"The active case is now {active}, not "
                f"{data.get('case_id') or 'the one this page loaded'}. Reload the "
                "page; nothing was saved.",
            },
            status_code=409,
        )

    # Symlink protection
    if signing.is_symlink(case_dir):
        return JSONResponse(
            {"error": "Refusing to write: target is a symlink"},
            status_code=403,
        )

    dropped, refusal = await signing.locked(
        signing._post_locked, case_dir, items or [], poster
    )
    if refusal:
        return refusal
    return JSONResponse({"status": "ok", "dropped": dropped})


async def delete_delta_item(request: Request) -> JSONResponse:
    """Remove the caller's own staged entry for the id, under the case lock.
    A body {"entries": [...]} names the versions the page undoes: only an
    entry of the caller's equal to one of them goes. With no body, the
    caller's entry, else one with no `staged_by`. Others' are never touched."""
    case_dir = _resolve_case_dir()
    if not case_dir:
        return _no_case_response()

    item_id = request.path_params["id"]
    # As POST does: a Content-Length over the limit is refused before reading
    content_length = request.headers.get("content-length")
    try:
        if content_length and int(content_length) > _MAX_DELTA_SIZE:
            return JSONResponse(
                {"error": "Request body too large (max 1 MB)"},
                status_code=413,
            )
    except ValueError:
        pass

    body = await request.body()
    if len(body) > _MAX_DELTA_SIZE:
        return JSONResponse(
            {"error": "Request body too large (max 1 MB)"},
            status_code=413,
        )
    versions = None
    if body:
        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            return JSONResponse({"error": "Invalid JSON"}, status_code=400)
        versions = data.get("entries") if isinstance(data, dict) else None
        if not isinstance(versions, list) or not versions:
            return JSONResponse(
                {"error": 'Expected {"entries": [...]}, one or more'},
                status_code=400,
            )
        for v in versions:
            problem = signing.entry_problem(v)
            if not problem and v["id"] != item_id:
                problem = f"An entry for {v['id']} can't undo {item_id}"
            if problem:
                return JSONResponse({"error": problem}, status_code=400)

    caller = _resolve_examiner(request)
    if not caller:
        return JSONResponse({"error": "No examiner identity"}, status_code=401)

    # Symlink protection
    if signing.is_symlink(case_dir):
        return JSONResponse(
            {"error": "Refusing to write: target is a symlink"},
            status_code=403,
        )
    if not (case_dir / "pending-reviews.json").exists():
        return JSONResponse({"error": "No delta file"}, status_code=404)

    remaining, refusal = await signing.locked(
        signing._delete_locked, case_dir, item_id, caller, versions
    )
    if refusal:
        return refusal
    if remaining is None:
        return JSONResponse(
            {"error": f"Item {item_id} not found in delta"},
            status_code=404,
        )
    return JSONResponse({"status": "ok", "remaining": remaining})


def _folder_hashes(case_dir, paths: list[str]) -> tuple[dict[str, str], str, dict]:
    """A folder's (or one file's) hashes within a request's time, as case-mcp's
    evidence_verify takes them: what a completed background job recorded for
    an unchanged file (its hash, or the error it couldn't be read with, used
    up only by a call that starts no job), read once for all the files; the
    rest hashed now up to the inline limit, else in one background job
    (verify again for its result)."""
    from sift_common import file_identity as fi

    done = fi.completed_hashes(case_dir, paths)
    hashes = {p: r["sha256"] for p, r in done.items() if "sha256" in r}
    errors = {p: r["error"] for p, r in done.items() if "error" in r}
    batch = fi.hash_files_for_call(
        [p for p in paths if p not in done],
        case_dir=case_dir,
        requested_by="portal_verify",
        inline_limit=fi.INLINE_LIMIT,
    )
    hashes.update((p, r.sha256) for p, r in batch.done.items())
    errors.update((p, "not a regular file") for p in batch.not_regular)
    if not batch.job_id:  # used now: the next verify hashes them again
        fi.take_failures(done)
    return hashes, batch.job_id, errors


def _notes(entry: dict) -> list[str]:
    """A registration's notes, which `vhir evidence verify` prints as warnings:
    a hash nothing vouches for, a derivation left unchecked."""
    return [str(entry[k]) for k in ("hash_note", "derivation_note") if entry.get(k)]


def _verify_folder(case_dir: Path, entry: dict) -> dict:
    """A folder root verified as `vhir evidence verify` does: its manifest
    unchanged, and each file in it. Verified when every file is; pending
    while any is still hashing; failed otherwise. Its notes, and those of a
    member registered on its own, are shown with it."""
    from collections import Counter

    from vhir_cli.commands import evidence

    results = evidence._verify_folder(case_dir, entry, _folder_hashes)
    raw = _load_json(case_dir / "evidence.json")
    files = raw.get("files", []) if isinstance(raw, dict) else (raw or [])
    members = {r["path"] for r in results}
    notes = _notes(entry) + [n for e in files if isinstance(e, dict)
                             and e.get("kind") != "folder" and e.get("path") in members
                             for n in _notes(e)]  # fmt: skip
    counts = Counter(r["status"] for r in results)
    # a change found is never hidden behind files still hashing; an empty
    # folder (registered with no files) has nothing that differs
    bad = counts["MODIFIED"] + counts["MISSING"] + counts["ERROR"]
    status = "failed" if bad else "pending" if counts["PENDING"] else "verified"
    return {
        "path": entry["path"],
        "kind": "folder",
        "status": status,
        "files": len(results),
        "counts": dict(counts),
        "not_ok": [r for r in results if r["status"] != "OK"],
        **({"note": "registered with no files"} if not results else {}),
        **({"notes": list(dict.fromkeys(notes))} if notes else {}),
    }


_UNREGISTERED = "hash recorded, not yet in the registry: run vhir evidence verify"


async def verify_evidence(request: Request) -> JSONResponse:
    """A file's hash against the registry's. One registered pending (no hash
    in the registry yet) is never compared: once its hash is known it's
    "unregistered", and the registry is left for `vhir evidence verify`."""
    case_dir = _resolve_case_dir()
    if not case_dir:
        return _no_case_response()

    req_path = request.path_params["path"]

    # Look up in evidence registry — the registry is the source of truth
    raw_ev = _load_json(case_dir / "evidence.json")
    evidence = raw_ev.get("files", []) if isinstance(raw_ev, dict) else (raw_ev or [])
    entry = None
    for item in evidence:
        if item.get("path") == req_path:
            entry = item
            break

    if entry is None:
        return JSONResponse(
            {"error": f"Not in evidence registry: {req_path}"},
            status_code=404,
        )

    if entry.get("kind") == "folder":  # file by file against its manifest, as vhir does
        return JSONResponse(
            await anyio.to_thread.run_sync(_verify_folder, case_dir, entry)
        )

    stored_hash = entry.get("sha256", "")
    file_path = Path(entry["path"])

    # Path traversal protection on the registered path
    if ".." in str(file_path):
        return JSONResponse({"error": "Invalid path"}, status_code=400)

    if not file_path.is_file():
        return JSONResponse(
            {"error": f"File not found: {entry['path']}"},
            status_code=404,
        )

    # Hashed as a folder's files are: inline up to the limit, else in a
    # background job the page asks about again (a large image would outlast
    # the page's request)
    p = str(file_path)
    hashes, job_id, errors = await anyio.to_thread.run_sync(
        _folder_hashes, case_dir, [p]
    )
    if p in errors:
        logger.error("Cannot read evidence file %s: %s", file_path, errors[p])
        return JSONResponse({"error": "Cannot read file"}, status_code=500)
    if p not in hashes:
        return JSONResponse(
            {
                "path": entry["path"],
                "status": "pending",
                "job_id": job_id,
                **({"notes": _notes(entry)} if _notes(entry) else {}),
            }
        )
    computed_hash = hashes[p]
    if not stored_hash:  # registered pending: nothing in the registry to compare
        return JSONResponse(
            {
                "path": entry["path"],
                "computed_sha256": computed_hash,
                "status": "unregistered",
                "note": _UNREGISTERED,
                **({"notes": _notes(entry)} if _notes(entry) else {}),
            }
        )

    match = computed_hash == stored_hash
    return JSONResponse(
        {
            "path": entry["path"],
            "computed_sha256": computed_hash,
            "stored_sha256": stored_hash,
            "status": "verified" if match else "failed",
            **({"notes": _notes(entry)} if _notes(entry) else {}),
        }
    )


_V2_STATIC_DIR = _STATIC_DIR / "v2"


async def serve_v2_index(request: Request) -> Response:
    index_path = _V2_STATIC_DIR / "index.html"
    if not index_path.exists():
        return JSONResponse(
            {"error": "Dashboard v2 not built yet"},
            status_code=404,
        )
    # revalidated on every load, so a browser shows the page an update installed
    return FileResponse(
        index_path, media_type="text/html", headers={"Cache-Control": "no-cache"}
    )


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        response = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; "
            "script-src 'unsafe-inline'; "
            "style-src 'unsafe-inline'; "
            "img-src 'self'; "
            "connect-src 'self'"
        )
        return response


def _dashboard_api_routes() -> list[Route]:
    """The Portal's API routes."""
    return [
        Route("/api/findings", get_findings, methods=["GET"]),
        Route("/api/findings/{id}", get_finding_by_id, methods=["GET"]),
        Route("/api/timeline", get_timeline, methods=["GET"]),
        Route("/api/evidence", get_evidence, methods=["GET"]),
        Route("/api/audit/{finding_id}", get_audit_for_finding, methods=["GET"]),
        Route("/api/delta", get_delta, methods=["GET"]),
        Route("/api/delta", post_delta, methods=["POST"]),
        Route("/api/delta/{id}", delete_delta_item, methods=["DELETE"]),
        Route("/api/case", get_case, methods=["GET"]),
        Route("/api/todos", get_todos, methods=["GET"]),
        Route("/api/iocs", get_iocs, methods=["GET"]),
        Route("/api/summary", get_summary, methods=["GET"]),
        Route("/api/evidence/{path:path}/verify", verify_evidence, methods=["POST"]),
        Route("/api/commit/plan", signing.post_commit_plan, methods=["POST"]),
        Route("/api/commit/key", signing.post_commit_key, methods=["POST"]),
        Route("/api/commit", signing.post_commit, methods=["POST"]),
        Route("/api/hosts", hosts.get_hosts, methods=["GET"]),
        Route("/api/hosts/decisions", hosts.post_host_decision, methods=["POST"]),
        Route("/api/hosts/runs", hosts.get_runs, methods=["GET"]),
        Route("/api/hosts/ops", hosts.get_ops, methods=["GET"]),
        Route("/api/hosts/ops", hosts.post_op, methods=["POST"]),
        Route("/api/hosts/{m16}", hosts.get_host, methods=["GET"]),
    ]


# The legacy dashboard is retired: its every path, whatever the method, is sent
# to the Portal. The target is fixed (never the request's path or query), and a
# 303 makes a stray POST a plain GET, so no body is replayed.
_ALL_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]


async def dashboard_retired(request: Request) -> Response:
    return RedirectResponse("/portal/", status_code=303)


def retired_dashboard_routes() -> list[Route]:
    """/dashboard and everything under it: a redirect to the Portal, and nothing else."""
    return [
        Route("/dashboard", dashboard_retired, methods=_ALL_METHODS),
        Route("/dashboard/{rest:path}", dashboard_retired, methods=_ALL_METHODS),
    ]


async def _refused(request: Request, exc: Exception) -> JSONResponse:
    """A case file refused unread (not a regular file, a host log that can't
    be read) a route didn't answer itself: 409, by name."""
    logger.warning("Refused: %s", exc)
    return JSONResponse({"error": str(exc)}, status_code=409)


_REFUSALS = {
    c: _refused
    for c in (
        fi.NotRegularFile,
        hi.HostLogError,
        AuditUnreadable,
        CaseFileUnreadable,
    )
}


async def serve_v2_static(request: Request) -> Response:
    """Serve static files from the v2 directory (images, icons, etc.)."""
    filename = request.path_params.get("filename", "")
    if not filename or ".." in filename or "/" in filename or "\\" in filename:
        return JSONResponse({"error": "not found"}, status_code=404)
    allowed_ext = {".png", ".jpg", ".svg", ".ico", ".css", ".js"}
    if Path(filename).suffix.lower() not in allowed_ext:
        return JSONResponse({"error": "not found"}, status_code=404)
    file_path = _V2_STATIC_DIR / filename
    if not file_path.is_file():
        return JSONResponse({"error": "not found"}, status_code=404)
    media_types = {
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".svg": "image/svg+xml",
        ".ico": "image/x-icon",
        ".css": "text/css",
        ".js": "application/javascript",
    }
    return FileResponse(
        file_path,
        media_type=media_types.get(
            Path(filename).suffix.lower(), "application/octet-stream"
        ),
    )


def create_dashboard_v2_app() -> Starlette:
    """Create the v2 dashboard sub-app for mounting on the gateway."""
    routes = _dashboard_api_routes()
    routes.append(Route("/{filename}", serve_v2_static, methods=["GET"]))
    routes.append(Route("/", serve_v2_index, methods=["GET"]))
    return Starlette(routes=routes, middleware=[Middleware(SecurityHeadersMiddleware)],
                     exception_handlers=_REFUSALS)  # fmt: skip
