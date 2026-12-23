"""Provenance: trace a file, or a recorded operation, to the registered evidence
it came from, through links the case recorded and nothing else.

A link is one of: the file is a registered root (by its path); it's listed in
a registered folder's manifest; it's an earlier operation's recorded output at
the same path with the same SHA-256; it was read through a recorded mount; an
operation's recorded inputs. A path alone, a name, an order or a host never
links. A trace is graded FULL (every link recorded, to its roots: an
operation reading several registered files lists each), DECLARED (a link the
AI or a non-backend writer asserted), AMBIGUOUS (one file with more than one
recorded origin, all named) or BROKEN (with the kind of break, what's missing
and how to fix it).
"""

from __future__ import annotations

import bisect
import codecs
import hashlib
import json
import os
import re
from collections import defaultdict
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sift_common import file_identity, visible_surrogates
from sift_common.file_identity import NotRegularFile, open_regular, read_regular

NO_ORIGIN = "no recorded origin: made outside recorded tools"
_FIX_ORIGIN = (
    "re-make it with run_command from registered evidence or a recorded output; "
    "or, for a finding only, declare how it was made with log_external_action, "
    "naming registered evidence or recorded outputs in input_files and this file "
    "in output_files. Declare first: reads made before the declaration don't link, "
    "so re-run them after it or cite the declaration's audit_id. Never register a file "
    "you or a tool made as evidence: only the examiner's originals are evidence"
)
_FIX_CLOCK = ("; this input names the step that made it, but the two times are on different clocks: the case's audit/wintools-mcp.jsonl has the Windows "
              "machine's time and the other logs in audit/ have this SIFT machine's. Ask the examiner to check the Windows machine's clock, then run the tool again")  # fmt: skip
_FIX_UNHASHED = ("its hash job hasn't ended: wait for it (evidence_verify fills in a "
                 "registered file's hash) before relying on this step")  # fmt: skip
_FIX_EXAMINER = "Tell the examiner: {}. Don't retry it or repair anything yourself"
_FIX_NO_INPUTS = ("cite the step that read the evidence this came from; if no recorded "
                  "step did, tell the examiner")  # fmt: skip
_FIX_QUOTE = ("quote, word for word, lines the cited operation's output holds that support "
              "the same claim. If its saved output is too large to check, run a step with "
              "smaller output and cite that; if it is missing or changed, tell the examiner "
              "and don't retry")  # fmt: skip
_FIX_REINGEST = "re-ingest its source with this version, then query again and cite that"


_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
_REMOTE_LOG, _SKEW = "wintools-mcp.jsonl", timedelta(minutes=5)  # the guest's clock


def entry_sha256(line: bytes) -> str:
    """The SHA-256 of an audit entry's line, as written (without its newline)."""
    return hashlib.sha256(bytes(line)).hexdigest()


def _line_sha256(case: Case | None, line: bytes) -> str:
    """entry_sha256, once per line per case: a gate over a folder names the
    same producing entries once per file, and their lines can be MBs. The case
    already holds each line, so only the hashes are added, and they go with it."""
    if case is None:
        return entry_sha256(line)
    seen = case.cache.setdefault("line_sha256", {})
    got = seen.get(id(line))
    if got is None or got[0] is not line:  # an id is reused only once its line is gone
        got = seen[id(line)] = (line, entry_sha256(line))
    return got[1]


@dataclass
class Case:
    dir: Path
    roots: list[dict]  # the registry's entries: files, and folders with a manifest
    by_id: dict[str, list[tuple[dict, bytes]]]  # audit id -> (entry, its line)
    # id(entry) -> (ts, log, line): when; the trail's own order breaks a tie
    order: dict[int, tuple] = field(default_factory=dict)
    # indexes built once, on first use: folders' manifest rows, recorded
    # outputs by real path, hash jobs, mounts and unmounts
    cache: dict = field(default_factory=dict, repr=False)
    # this folder's realpath, and id(entry) -> the relocations recorded after
    # the entry in its own log, in order: ((former roots), new root)
    here: str = ""
    moves: dict[int, tuple] = field(default_factory=dict, repr=False)
    # audit logs that couldn't be read, each "audit/<name> (<why>)"
    skipped: list[str] = field(default_factory=list)
    # id(entry) -> when a call the gateway proxied ended, on the SIFT clock (its
    # gateway entry's ts); `order` holds the call's start
    ends: dict[int, str] = field(default_factory=dict, repr=False)
    remote: int | None = None  # the guest's log, by its place in the trail's order
    # id(entry) -> its log's name, for an entry in a log no backend writes
    unlisted: dict[int, str] = field(default_factory=dict, repr=False)


@dataclass
class Trace:
    grade: str  # FULL, DECLARED, AMBIGUOUS or BROKEN
    root: dict | None = None  # {path, sha256, label}: the first root
    roots: list[dict] = field(default_factory=list)
    links: list[dict] = field(default_factory=list)  # root first
    candidates: list[dict] = field(default_factory=list)
    break_: dict | None = None  # {kind, detail, fix}
    reason: str = ""  # one line, for every grade but FULL

    def as_dict(self) -> dict:
        return {"grade": self.grade, "root": self.root, "roots": self.roots,
                "links": self.links, "candidates": self.candidates,
                "break": self.break_, "reason": self.reason}  # fmt: skip


# The backends' own audit logs, each audit/<name> from AuditWriter(<name>) (audit.py)
BACKEND_AUDIT_FILES = frozenset(
    {
        "case-mcp.jsonl",  # case_mcp/server.py
        "forensic-mcp.jsonl",  # forensic_mcp/server.py
        "forensic-rag-mcp.jsonl",  # rag_mcp/server.py
        "opencti-mcp.jsonl",  # opencti_mcp/server.py
        "report-mcp.jsonl",  # report_mcp/server.py
        "sift-mcp.jsonl",  # sift_mcp/server.py
        "windows-triage-mcp.jsonl",  # windows_triage/server.py
        "sift-gateway.jsonl",  # sift_gateway/server.py: each proxied call's result
        "wintools-mcp.jsonl",  # wintools-mcp's wintools_mcp/audit.py
        "opensearch-mcp.jsonl",  # opensearch-mcp's server.py and ops.py
    }
)
# opensearch-mcp's ingest_cli.py: a log per ingest (0.6.2/0.6.3: preflight) pid
_INGEST_LOG = re.compile(r"opensearch-(ingest|preflight)-[0-9]+\.jsonl")


def is_backend_audit_file(name: str) -> bool:
    """Whether audit/<name> is a backend's own audit log (exact, case-sensitive)."""
    return name in BACKEND_AUDIT_FILES or bool(_INGEST_LOG.fullmatch(name))


def load_case(case_dir) -> Case:
    """The registry's roots and every audit entry with its line bytes, read once."""
    d = Path(case_dir)
    try:
        registry = json.loads(read_regular(d / "evidence.json").decode("utf-8"))
    except (OSError, ValueError):
        registry = {}
    files = registry.get("files") if isinstance(registry, dict) else registry
    roots = [e for e in files or [] if isinstance(e, dict) and e.get("path")]
    by_id: dict[str, list[tuple[dict, bytes]]] = defaultdict(list)
    order: dict[int, tuple] = {}
    here, moves, remote = os.path.realpath(d), {}, None
    skipped: list[str] = []
    unlisted: dict[int, str] = {}
    for n_log, log in enumerate(sorted((d / "audit").glob("*.jsonl"))):
        remote = n_log if log.name == _REMOTE_LOG else remote
        try:
            data = read_regular(log)
        except NotRegularFile:
            skipped.append(f"audit/{log.name} (not a regular file)")
            continue
        except OSError as e:
            skipped.append(f"audit/{log.name} ({e.strerror or type(e).__name__})")
            continue
        entries = []
        own = log.name in ("claude-code.jsonl", "file-identity.jsonl")  # own grading
        listed = own or is_backend_audit_file(log.name)
        for n, line in enumerate(data.splitlines()):
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if isinstance(entry, dict) and isinstance(entry.get("audit_id"), str):
                by_id[entry["audit_id"]].append((entry, line))
                if not listed:
                    unlisted[id(entry)] = log.name
                order[id(entry)] = (str(entry.get("ts", "")), n_log, n)
                entries.append(entry)
        after: tuple = ()  # by position in the log, never by a recorded time
        for entry in reversed(entries):
            if after:
                moves[id(entry)] = after
            if edge := _edge(entry, here):
                after = (edge, *after)
    ends: dict[int, str] = {}
    for aid, (start, end) in _gateway_spans(by_id).items():
        for entry, _line in by_id.get(aid, ()):
            order[id(entry)] = (start, *order[id(entry)][1:])
            ends[id(entry)] = end
    case = Case(d, roots, dict(by_id), order, here=here, moves=moves, skipped=skipped,
                ends=ends, remote=remote)  # fmt: skip
    case.unlisted = unlisted
    return case


def _root(path: str) -> str:
    return "/" + os.path.normpath(path).strip("/")


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def _edge(e: dict, here: str) -> tuple | None:
    """A restore's relocation entry as ((former roots), new root). None for
    any other entry, and for one naming `/`, this folder or a folder above it
    as a former root."""
    frm, to = e.get("relocated_from"), e.get("to")
    if e.get("tool") != "restore" or not isinstance(to, str) or not to.startswith("/"):
        return None
    frm = [frm] if isinstance(frm, str) else frm if isinstance(frm, list) else []
    if not frm or not all(isinstance(r, str) and r.startswith("/") for r in frm):
        return None
    roots = tuple(_root(r) for r in frm)
    if any(r == "/" or _under(here, r) for r in roots):
        return None
    return roots, _root(to)


def relocated(case: Case, entry: dict, path):
    """A path `entry` recorded, where it is now: taken through each relocation
    recorded after the entry in its own log, in order, each once, and used
    only when the last one taken ends at this case's folder. Any other path,
    one already in the case, or one with a `..` (it may climb out of the
    folder it names) is the path as recorded."""
    edges = case.moves.get(id(entry))
    if not edges or not isinstance(path, str) or _under(path, case.here):
        return path
    if ".." in path.split("/"):
        return path
    p, last = path, None
    for roots, to in edges:
        for r in roots:
            if _under(p, r):
                p, last = to + p[len(r) :], to
                break
    return p if last == case.here else path


def _gateway_spans(by_id: dict) -> dict[str, tuple[str, str]]:
    """Backend audit id -> (start, end) of its call on the SIFT clock: the end
    is the ts of the one gateway entry naming it (backend_audit_id), the start
    that ts less its elapsed_ms. None for an id two entries name, an
    elapsed_ms that isn't a finite number, or a ts that isn't a time with its
    offset: that backend entry is ordered by its own ts."""
    naming: dict[str, list[dict]] = defaultdict(list)
    for entries in by_id.values():
        for e, _line in entries:
            if isinstance(e.get("backend_audit_id"), str):
                naming[e["backend_audit_id"]].append(e)
    spans = {}
    for aid, (*more, gw) in naming.items():
        ms = gw.get("elapsed_ms")
        if more or isinstance(ms, bool) or not isinstance(ms, int | float):
            continue
        try:
            end = datetime.fromisoformat(str(gw.get("ts", "")))
            start = end - timedelta(milliseconds=ms)
        except (ValueError, OverflowError):
            continue
        if end.tzinfo is not None:
            spans[aid] = tuple(
                t.astimezone(timezone.utc).isoformat() for t in (start, end)
            )
    return spans


def _when(case: Case, entry: dict) -> tuple:
    return case.order.get(id(entry), (str(entry.get("ts", "")), 0, 0))


def _before(case: Case, entry: dict, at: tuple) -> bool:
    """Whether `entry` came before `at`: earlier in time, or at the same time
    and earlier in the same log. A tie across logs is neither before nor after."""
    ts, log, n = _when(case, entry)
    return ts < at[0] or (ts == at[0] and log == at[1] and n < at[2])


def _done(case: Case, entry: dict) -> tuple:
    """When `entry`'s call was done: a proxied call at its end, so one still
    running at a reader's start isn't done before it; any other as `_when`."""
    ts, log, n = _when(case, entry)
    return case.ends.get(id(entry), ts), log, n


def _after(case: Case, entry: dict, at: tuple, done: bool = False) -> bool:
    ts, log, n = (_done if done else _when)(case, entry)
    return ts > at[0] or (ts == at[0] and log == at[1] and n > at[2])


def _not_before(case: Case, entry: dict, at: tuple) -> bool:
    """Whether `entry`, an origin, wasn't done before `at`: done later in time,
    or at the same time and not earlier in the same log. Logs have no order
    between them."""
    ts, log, n = _done(case, entry)
    return ts > at[0] or (ts == at[0] and log == at[1] and n >= at[2])


def _same_clock(case: Case, entry: dict, at: tuple) -> bool:
    """Whether `entry`'s time and the read's at `at`, one of them in the
    guest's log, are on the same clock. The other side's time is always this
    machine's; the guest side's is the guest's own clock unless the gateway
    dates it (its span, on this machine's clock). So the guest side's span
    decides, and the clock skew is allowed exactly when the two times are on
    different clocks."""
    if _when(case, entry)[1] == case.remote:
        return id(entry) in case.ends
    if "spanned" not in case.cache:  # the reads' places: (log, line) of each
        case.cache["spanned"] = {case.order[i][1:] for i in case.ends if i in case.order}  # fmt: skip
    return tuple(at[1:]) in case.cache["spanned"]


def _named(case: Case, entry: dict, at: tuple, linked, late=False) -> bool:
    """Whether the reading input names `entry` in ``produced_by``, one in the guest's
    log and one not, done at most _SKEW after the read (`late`: more than that; its hash is still
    tested). Done is `_done`: a call the gateway dates at its span's end, so one still running
    past the _SKEW isn't earlier though it began first. When the two times are on one clock
    (`_same_clock`), there's no _SKEW: named only when done before the read started, never late."""
    log = _when(case, entry)[1]
    if entry.get("audit_id") not in linked or (log == case.remote) == (at[1] == case.remote):  # fmt: skip
        return False
    same = _same_clock(case, entry, at)
    read, made = _zoned(at[0]), _zoned(_done(case, entry)[0])
    if read is None or made is None:  # a time that doesn't parse, or one with no zone
        return False
    if same:  # logs have no order between them: done at the read's start is before it
        return not late and made <= read
    try:
        return (read >= made - _SKEW) != late
    except OverflowError:  # a time too near the earliest one: unknown
        return False


def _zoned(ts) -> datetime | None:
    """`ts` as a time, when it is one with its offset; None for any other
    value: the step it dates is unknown, never named."""
    try:
        t = datetime.fromisoformat(ts)
    except (TypeError, ValueError):
        return None
    return t if t.tzinfo is not None else None


def _the_named(case: Case, found: list, at, linked, n: int) -> list:
    """The one match the input names, if only one operation is (a folder staged
    again; a file its writer recorded twice)."""
    named = [c for c in found if at is not None and _named(case, c[n], at, linked)]
    return named[:1] if len({id(c[n]) for c in named}) == 1 else found


def _broken(kind: str, detail: str, fix: str = "", reason: str = "", links=()) -> Trace:
    return Trace("BROKEN", links=list(links), reason=reason or detail,
                 break_={"kind": kind, "detail": detail, "fix": fix})  # fmt: skip


def _link(method: str, frm: dict, to: dict, entry=None, line=b"", case=None) -> dict:
    return {"method": method, "audit_id": (entry or {}).get("audit_id", ""),
            "entry_sha256": _line_sha256(case, line) if line else "", "from": frm, "to": to}  # fmt: skip


def _once(links: list[dict]) -> list[dict]:
    """Each step once, the first kept, in order: two links are one step when
    their JSON objects are equal with keys sorted."""
    kept: dict[str, dict] = {}
    for link in links:
        kept.setdefault(json.dumps(link, sort_keys=True, default=str), link)
    return list(kept.values())


def _manifest_rows(case: Case, folder: dict) -> list[dict]:
    """A folder root's manifest rows; none when it's missing or no longer has
    the hash recorded at registration."""
    try:
        data = read_regular(case.dir / folder["manifest_path"])
        if hashlib.sha256(data).hexdigest() != folder.get("manifest_sha256"):
            return []
        rows = json.loads(data)["files"]
    except (OSError, ValueError, KeyError, TypeError):
        return []
    return [r for r in rows if isinstance(r, dict)]


def _other_hash(real: str, recorded: str, registered: str) -> Trace | None:
    """A break when the operation recorded a hash for a registered file and it
    isn't the registered one: those weren't the registered bytes."""
    if (
        recorded
        and not recorded.startswith("pending:")
        and registered
        and (recorded != registered)
    ):
        return _broken("hash-mismatch", f"{real} was recorded with SHA-256 {recorded}, "
                       f"but is registered with {registered}", "call evidence_verify. If it "
                       "reports the evidence unchanged, run the step again and cite that; "
                       "otherwise tell the examiner the evidence changed, and don't retry "
                       "or register anything")  # fmt: skip
    return None


def registrant(entry: dict) -> str:
    """Who registered an evidence entry: "ai", "examiner" or "unknown".
    registered_via says it: "mcp" for the AI's tools, "cli" for the examiner
    at the terminal. Without it, a folder is the examiner's (the AI's have
    always recorded "mcp"); any other entry doesn't say who registered it:
    entries from before this release don't record who registered them."""
    via = entry.get("registered_via")
    if via == "mcp":
        return "ai"
    if via == "cli" or (via is None and entry.get("kind") == "folder"):
        return "examiner"
    return "unknown"


def _label(root: dict) -> str:
    """Who registered a root: an acquisition, the AI, the examiner, or
    registrant unknown."""
    if root.get("acquired_by"):
        return f"acquired by {root['acquired_by']}"
    return {"ai": "AI-registered", "examiner": "examiner-registered"}.get(
        registrant(root), "registrant unknown"
    )


def _registered(case: Case, real: str, sha256: str) -> Trace | None:
    """FULL when the path is a registered root (a file, with the registry's
    hash, unread; or a folder, with its manifest's hash), or a file listed in a
    registered folder's manifest. A read recorded "pending:<job>" is compared
    and linked with the hash its job closed with. A file registered pending (a
    job id, no hash yet) has no registry hash to link to: a named break."""
    for r in case.roots:
        if r["path"] == real:  # a file, or a folder root's own path
            if r.get("kind") != "folder" and not r.get("sha256"):
                why = f"hash pending (job {r.get('job_id', '')}): {real}"
                return _broken("hash-pending", why, _FIX_UNHASHED)
            sha256 = _settled(case, real, sha256)
            frm = {"path": real, "sha256": sha256}
            sha = r.get(
                "manifest_sha256" if r.get("kind") == "folder" else "sha256", ""
            )
            if r.get("kind") != "folder" and (bad := _other_hash(real, sha256, sha)):
                return bad
            root = {"path": real, "sha256": sha, "label": _label(r)}
            to = {"path": real, "sha256": root["sha256"]}
            return Trace("FULL", root, [root], [_link("registered-path", frm, to)])
    rel = os.path.relpath(real, case.dir.resolve())
    for r in case.roots:
        if r.get("kind") == "folder" and real.startswith(r["path"] + os.sep):
            key = ("rows", r["path"])
            if key not in case.cache:
                case.cache[key] = {x.get("path"): x for x in _manifest_rows(case, r)}
            row = case.cache[key].get(rel)
            if row:
                sha256 = _settled(case, real, sha256)
                frm = {"path": real, "sha256": sha256}
            if row and (bad := _other_hash(real, sha256, row.get("sha256", ""))):
                return bad
            if row:
                root = {
                    "path": real,
                    "sha256": row.get("sha256", ""),
                    "folder": r["path"],
                    "label": _label(r),
                }
                to = {"path": real, "sha256": root["sha256"]}
                return Trace("FULL", root, [root], [_link("manifest", frm, to)])
    return None


def case_relative(sift_path) -> str:
    """A record's sift_path when it is a path relative to the case, with '/'
    separators as wintools writes it: no ":", no "\\" anywhere, no leading
    "/", no ".." part. Anything else is "", read as absent.

    A named limit: older wintools wrote a path outside its share with its
    leading "/" stripped ("tmp/x"); that can't be told apart from a path in
    the case, so it is read as one."""
    if not isinstance(sift_path, str) or not sift_path:
        return ""
    if ":" in sift_path or "\\" in sift_path or sift_path.startswith("/"):
        return ""
    if ".." in sift_path.split("/"):
        return ""
    return sift_path


def _where(case: Case, record: dict, e=None):
    """A record's path on this box: wintools records its SIFT path relative to
    the case ('/' separators), never compared by its Windows path. One that
    isn't relative to the case (case_relative) is read as absent."""
    rel = case_relative(record.get("sift_path"))
    return str(case.dir.joinpath(*rel.split("/"))) if rel else (
        relocated(case, e, record.get("path")))  # fmt: skip


def _outputs(case: Case, entry: dict) -> list[tuple[str, str]]:
    """An entry's recorded outputs (path, SHA-256): one record each
    (`outputs[]`), its output files, and its saved stdout."""
    out = [(_where(case, o), o.get("sha256")) for o in entry.get("outputs") or []
           if isinstance(o, dict)]  # fmt: skip
    rs = entry.get("result_summary")
    if not isinstance(rs, dict):
        rs = {}
    files, shas = rs.get("output_files") or [], rs.get("output_sha256s") or []
    out += list(zip(files, shas, strict=False))
    if rs.get("output_file"):
        out.append((rs["output_file"], rs.get("output_sha256", "")))
    if (resp := _saved_reply(entry)) is not None:  # a query's reply, as given
        out.append((resp.get("path"), resp.get("sha256")))
    return [(relocated(case, entry, p), h) for p, h in out
            if isinstance(p, str) and isinstance(h, str) and h]  # fmt: skip


def _saved_reply(entry: dict) -> dict | None:
    """A query's saved reply ({path, sha256}, top level), never a reference
    lookup's: one read by a later run is graded through the query's records."""
    resp = entry.get("response")
    if isinstance(resp, dict) and not isinstance(entry.get("reference"), dict):
        return resp
    return None


def _index(case: Case, name: str, build) -> dict:
    """An index of the trail, built once per case: `build(entry, line)` gives
    the (key, value) pairs each entry adds."""
    if name not in case.cache:
        index: dict = defaultdict(list)
        for items in case.by_id.values():
            for e, line in items:
                for key, value in build(e, line):
                    index[key].append(value)
        case.cache[name] = index
    return case.cache[name]


def _job(case: Case, real: str, job_id: str) -> tuple[str, Trace | dict]:
    """What background hash job `job_id` recorded for the file: its hash and
    the `recorded-id` link to the entry that closed the job; or a named break,
    "hash pending" while nothing has closed it, "hash failed" with its reason.
    AMBIGUOUS, each named, when the closing entry's id is on several entries
    or two closing entries disagree."""
    closes = _index(case, "jobs", lambda e, line: [
        ((e.get("job_id"), os.path.realpath(relocated(case, e, str(row.get("path", ""))))),
         (e, line, row))
        for row in (e.get("files") or [e]) if isinstance(row, dict)]
        if e.get("tool") in ("hash_complete", "hash_failed") else []).get((job_id, real), [])  # fmt: skip
    if not closes:
        return "", _broken("hash-pending", f"hash pending (job {job_id}): {real}",
                           _FIX_UNHASHED)  # fmt: skip
    if len({(r.get("sha256"), r.get("error")) for _e, _l, r in closes}) > 1:
        named = [{"audit_id": e.get("audit_id", ""), "entry_sha256": _line_sha256(case, line),
                  "path": real, "sha256": r.get("sha256", "")} for e, line, r in closes]  # fmt: skip
        return "", Trace("AMBIGUOUS", candidates=named, reason=f"job {job_id} was closed "
                         f"{len(named)} times for {real}, with different results")  # fmt: skip
    e, line, row = closes[0]
    if (twice := _one_entry(case, e.get("audit_id", ""))) is not None:
        return "", twice
    if row.get("sha256"):
        frm = {"path": real, "sha256": f"pending:{job_id}"}
        to = {"path": real, "sha256": row["sha256"]}
        return row["sha256"], _link("recorded-id", frm, to, e, line, case)
    why = f"hash of {real} failed (job {job_id}): {row.get('error', '')}"
    return "", _broken("hash-failed", why, "run the step again so the file is hashed")


def _settled(case: Case, real: str, sha256: str) -> str:
    """A hash recorded "pending:<job>", as the job closed it for the file; as
    recorded while the job gives none (still open, failed, or closed twice)."""
    if isinstance(sha256, str) and sha256.startswith("pending:"):
        return _job(case, real, sha256.split(":", 1)[1])[0] or sha256
    return sha256


def _mount_link(case, real, sha, st_dev, mnt_id, at, seen) -> Trace | None:
    """A file under a recorded mount point links only by that mount: the same
    filesystem (st_dev, and the mount id where both record one), read inside
    the mount's recorded life, which ends at the first `umount` entry naming
    that point's realpath and mount id; with no read time, only while the
    mount is still live. None when no recorded mount holds the path."""
    points = _index(case, "mounts", lambda e, line: [
        ("point", (e, line, p)) for p in (e["mount"].get("points") or [])
        if isinstance(p, dict) and isinstance(p.get("realpath"), str)]
        if isinstance(e.get("mount"), dict) else []).get("point", [])  # fmt: skip
    entries = _index(case, "umounts", lambda e, line: [("umount", (e, line))]
                     if isinstance(e.get("umount"), dict) else []).get("umount", [])  # fmt: skip
    under = [(e, line, p) for e, line, p in points
             if (real + os.sep).startswith(p["realpath"].rstrip(os.sep) + os.sep)]  # fmt: skip
    if not under:
        return None
    matches = []
    for e, line, p in under:
        start = _when(case, e)
        # this mount's unmounts: its point's realpath and mount id, not before it
        # (or a nested tool's unmount that lists this point among those it took down)
        ends = [u for u, _ in entries if _ends(u["umount"], p)
                and not _before(case, u, start)]  # fmt: skip
        # live at the read: its mount call done not after it, and no unmount
        # (dated by its start) before it (a tie across logs counts as neither);
        # with no read time, only if never unmounted
        live = (not ends if at is None else not _after(case, e, at, done=True)
                and not any(_before(case, u, at) for u in ends))  # fmt: skip
        if (st_dev is not None and p.get("st_dev") == st_dev
                and (mnt_id is None or p.get("mnt_id") is None or mnt_id == p["mnt_id"])
                and live):  # fmt: skip
            matches.append((e, line, p))
    if (
        len(matches) > 1
    ):  # more than one mount could have served the read: never the first
        named = [{"audit_id": e.get("audit_id", ""), "entry_sha256": _line_sha256(case, line),
                  "path": p["realpath"], "image": e["mount"].get("image", "")}
                 for e, line, p in matches]  # fmt: skip
        return Trace("AMBIGUOUS", candidates=named, reason=f"{real} could have been read "
                     f"through {len(named)} recorded mounts: " + ", ".join(
                         x["audit_id"] for x in named))  # fmt: skip
    if matches:
        e, line, p = matches[0]
        to = {"path": p["realpath"], "sha256": ""}
        trace = _trace_entry(case, e, line, seen, to)
        return _extend(trace, _link("recorded-mount", {"path": real, "sha256": sha}, to,
                                    e, line, case))  # fmt: skip
    why = (" (no read time recorded, so only a mount still live counts)"
           if at is None else "")  # fmt: skip
    return _broken("mount-mismatch", f"{real} is under a recorded mount point, but not "
                   f"read from that mount's filesystem during its recorded life{why}",
                   "read it through a mount made with run_command and cite that read. "
                   "A past mount can't be recorded after the fact: if no recorded mount "
                   "tool can open this evidence, tell the examiner")  # fmt: skip


def _folder_trace(case: Case, real: str, folder: dict, at, seen, linked=()) -> Trace:
    """A folder input recorded with its digest: FULL only when exactly one
    registered folder's manifest rows, or one earlier run's recorded outputs,
    under it give that digest (the shared ``folder_digest``). The digest is
    over every member a run wrote there; of the runs that give it, those that
    count (`_counted`) compete, as a file's producers do. A pending hash is
    taken through its job; while one is open, that's the named break."""
    base, cands, waiting = str(case.dir.resolve()), [], None
    for r in case.roots:  # a registered folder root holding it
        root = os.path.realpath(r["path"])
        if r.get("kind") == "folder" and real.startswith(root + os.sep):
            rows = [(os.path.normpath(os.path.join(base, str(x.get("path", "")))),
                     x.get("sha256", "")) for x in _manifest_rows(case, r)]  # fmt: skip
            pairs = [
                (q[len(real) + 1 :], h) for q, h in rows if q.startswith(real + os.sep)
            ]
            cands.append((pairs, {**r, "path": root}, None, []))
    outputs = _index(case, "outputs", lambda e, line: [
        (os.path.realpath(out), (e, line, h)) for out, h in _outputs(case, e)])  # fmt: skip
    if "output_keys" not in case.cache:  # sorted once per case: a prefix is a range
        case.cache["output_keys"] = sorted(outputs)
    keys, runs, late = case.cache["output_keys"], {}, {}
    for key in keys[bisect.bisect_left(keys, real + os.sep) :]:
        if not key.startswith(real + os.sep):
            break
        member = key[len(real) + 1 :]
        for e, line, h in outputs[key]:
            if at is not None and not _named(case, e, at, linked) and _not_before(case, e, at):  # fmt: skip
                late.setdefault(id(e), (e, {}))[1][member] = _settled(case, key, h)
                continue  # only an earlier operation, or the one named, can be its origin
            job = None
            if h.startswith("pending:"):
                h, job = _job(case, key, h.split(":", 1)[1])
                if not h:
                    waiting = (
                        job if waiting is None or job.grade == "AMBIGUOUS" else waiting
                    )
                    runs.setdefault(id(e), ({}, e, line, {}))[0][member] = None  # its digest can't be known  # fmt: skip
                    continue
            run = runs.setdefault(id(e), ({}, e, line, {}))  # every member it wrote
            if job:
                run[3].setdefault(job["audit_id"], job)
            run[0][member] = h
    cands += [(list(m.items()), e, line, list(jobs.values()))
              for m, e, line, jobs in runs.values() if None not in m.values()]  # fmt: skip
    digest = folder["sha256"]

    def fits(pairs: list) -> bool:  # an all-empty folder never links
        return any(h != _EMPTY_SHA256 for _, h in pairs) and file_identity.folder_digest(pairs) == digest  # fmt: skip

    fit = [c for c in cands if fits(c[0])]
    held, dropped = _counted(case, real, [(c[1], c) for c in fit if c[2] is not None])
    matches = [c for c in fit if c[2] is None] + [c for _e, c in held]
    matches = _the_named(case, matches, at, linked, 1)
    if len(matches) > 1:
        named = [{"audit_id": (e or {}).get("audit_id", ""), "path": real, "sha256": digest,
                  "entry_sha256": _line_sha256(case, line) if line else ""}
                 for _p, e, line, _j in matches]  # fmt: skip
        return Trace("AMBIGUOUS", candidates=named, reason=f"{real} holds exactly what "
                     f"{len(named)} recorded origins hold")  # fmt: skip
    if waiting is not None:
        return waiting
    here = {"path": real, "sha256": digest}
    if matches and matches[0][2] is None:  # the registered folder's rows
        r = matches[0][1]
        root = {
            "path": r["path"],
            "sha256": r.get("manifest_sha256", ""),
            "label": _label(r),
        }
        to = {"path": r["path"], "sha256": root["sha256"]}
        return Trace("FULL", root, [root], [_link("folder-digest", here, to)])
    if matches:
        _p, e, line, jobs = matches[0]
        t = _trace_entry(case, e, line, seen, here)
        if dropped:
            t.reason = "; ".join(filter(None, [t.reason, *(f"{q} supersedes {p}" for q, p in dropped)]))  # fmt: skip
        for link in jobs:  # one per job that gave a member its hash
            t = _extend(t, link)
        return _extend(t, _link("folder-digest", here, here, e, line, case))
    why = (f"{real} is a folder of {folder.get('files')} files: no registered folder or "
           "single earlier recorded run holds exactly those files")  # fmt: skip
    return _broken("no-recorded-origin", why, "give the tool the files themselves, or a "
                   "folder holding exactly what one recorded run wrote" + (_FIX_CLOCK if any(fits(list(p.items())) and _named(case, e, at, linked, True) for e, p in late.values()) else ""))  # fmt: skip


def declared(e: dict) -> bool:
    """An entry the AI declared (log_external_action): its account of a step,
    never a tool's output. It links as declared."""
    return e.get("declared") is True or e.get("tool") == "log_external_action"


def _superseded(case: Case, producers: list) -> tuple[list, list]:
    """The producers less each declaration a later declaration among them
    names in `supersedes`: the AI correcting its own account of how this file
    was made. A recorded run is never dropped, and what's left is still
    declared; for the reason, each dropped id with the one that dropped it."""
    pairs = sorted({
        (q["audit_id"], p["audit_id"])
        for p, *_ in producers
        if declared(p)
        for q, *_ in producers
        if declared(q) and _after(case, q, _when(case, p))
        and p["audit_id"] in _supersedes(q)
    })  # fmt: skip
    drop = {p for _, p in pairs}
    return [x for x in producers if x[0]["audit_id"] not in drop], pairs


def _supersedes(e: dict) -> list:  # a list of ids; any other value names none
    return s if isinstance(s := e.get("supersedes"), list) and all(isinstance(x, str) for x in s) else []  # fmt: skip


def _member(case: Case, e: dict, real: str) -> bool:
    """Whether declaration `e` holds `real` only as a member of a folder it
    named (`folders`): such a record never competes with an earlier one, nor
    with any recorded run's."""
    return declared(e) and any(isinstance(f, str) and _under(real, relocated(case, e, f))
                               for f in e.get("folders") or [])  # fmt: skip


def _counted(case: Case, real: str, found: list) -> tuple[list, list]:
    """The recorded producers of `real` (each a tuple, its entry first) that
    count: less each superseded declaration (`_superseded`), then each member
    record another producer competes with (`_member`). With the dropped
    pairs, for the reason."""
    found, dropped = _superseded(case, found)
    found = [x for x in found if not (_member(case, x[0], real) and any(
        _before(case, q, _when(case, x[0])) or not declared(q) for q, *_ in found))]  # fmt: skip
    return found, dropped


def _producers(case: Case, real: str, found: list, at, linked) -> tuple[list, list]:
    """The producers of file `real` with one content that count (`_counted`),
    then the one the input names, if only one is (`_the_named`). With the
    dropped pairs, for the reason."""
    found, dropped = _counted(case, real, found)
    return _the_named(case, found, at, linked, 0), dropped


def _kept(case: Case, e: dict, i: dict) -> bool:
    """Whether input `i` is `e`'s program with its text kept in the case: the
    copy run_command made there holds the bytes the run read."""
    p = i.get("program")
    copy = relocated(case, e, p.get("copy")) if isinstance(p, dict) else None
    if not isinstance(copy, str) or not _under(os.path.realpath(copy), case.here):
        return False
    try:
        return file_identity.hash_file(copy).sha256 == p.get("sha256") == i["sha256"]
    except (OSError, ValueError):
        return False


def trace_file(
    case: Case, path, sha256: str | None = None, *, realpath=None, st_dev=None, mnt_id=None,
    folder=None, _at=None, _seen=frozenset(), _linked=(),
) -> Trace:  # fmt: skip
    """The registered evidence a file came from: the file is a registered root,
    or in a registered folder's manifest; or it was read through a recorded
    mount of a registered image (its st_dev matching, inside the mount's life);
    or it's an earlier operation's recorded output at this path with this
    SHA-256, traced on through that operation's inputs ("earlier": before the
    reading entry, in time, then in the trail's order, unless the reading
    input names it in ``produced_by``, ``_linked``, across the guest's clock:
    see _named; when only one match is named, it's the origin). A hash at
    another path never links.

    An ingest accepts an input whose trace is FULL, and refuses any other with
    the trace's `break_["fix"]`, or its `reason` when it has no break."""
    real = realpath or os.path.realpath(path)
    sha = sha256 or ""
    found = _registered(case, real, sha) or _mount_link(
        case, real, sha, st_dev, mnt_id, _at, _seen
    )
    if found:
        return found
    if not sha and isinstance(folder, dict) and isinstance(folder.get("sha256"), str):
        return _folder_trace(case, real, folder, _at, _seen, _linked)
    via = []  # the job link, when the file's own hash was recorded pending
    if sha.startswith("pending:"):
        sha, got = _job(case, real, sha.split(":", 1)[1])
        if not sha:
            return got
        via = [got]
    # each recorded output at this path; one recorded pending is taken through
    # its job, and while no job gives it a hash, that's the named break
    producers, waiting, late = [], None, False
    outputs = _index(case, "outputs", lambda e, line: [
        (os.path.realpath(out), (e, line, h)) for out, h in _outputs(case, e)])  # fmt: skip
    for e, line, out_sha in outputs.get(real, []):
        if _at is not None and not _named(case, e, _at, _linked) and _not_before(case, e, _at):  # fmt: skip
            late |= _settled(case, real, out_sha) == sha != _EMPTY_SHA256 and _named(case, e, _at, _linked, True)  # fmt: skip
            continue  # only an earlier operation can be its origin
        job_link = None
        if out_sha.startswith("pending:"):
            out_sha, got = _job(case, real, out_sha.split(":", 1)[1])
            if not out_sha:
                if waiting is None or got.grade == "AMBIGUOUS":  # never lost to order
                    waiting = got
                continue
            job_link = got
        if sha and sha != _EMPTY_SHA256 and out_sha == sha:  # empty: no origin
            producers.append((e, line, out_sha, job_link))
    if waiting is not None and waiting.grade == "AMBIGUOUS":
        return waiting  # an origin that can't be named isn't passed over for another
    producers, dropped = _producers(case, real, producers, _at, _linked)
    if len(producers) > 1:  # never the last writer: each is named
        named = [{"audit_id": e["audit_id"], "entry_sha256": _line_sha256(case, line),
                  "path": real, "sha256": h} for e, line, h, _j in producers]  # fmt: skip
        return Trace("AMBIGUOUS", candidates=named, reason=f"{real} is a recorded "
                     f"output of {len(named)} operations: " + ", ".join(
                         x["audit_id"] for x in named))  # fmt: skip
    if producers:
        e, line, out_sha, job_link = producers[0]
        frm, to = {"path": real, "sha256": sha}, {"path": real, "sha256": out_sha}
        t = _trace_entry(case, e, line, _seen, to)
        if dropped:
            t.reason = "; ".join(filter(None, [t.reason, *(f"{q} supersedes {p}" for q, p in dropped)]))  # fmt: skip
        for link in ([job_link] if job_link else []) + via:  # the jobs' hashes
            t = _extend(t, link)
        return _extend(t, _link("hash+place", frm, to, e, line, case))
    if waiting is not None:
        return waiting
    if sha and (changed := _changed_reply(case, real, sha)) is not None:
        return changed
    return _broken("no-recorded-origin", f"{real} (SHA-256 {sha or 'not recorded'}) "
                   "has no recorded origin", _FIX_ORIGIN + (_FIX_CLOCK if late else ""), NO_ORIGIN)  # fmt: skip


_FIX_REPLY = ("run the query again and filter its new saved reply "
              "(extractions/<new audit id>/response.json) without changing it, then cite "
              "that run; or quote the records from the query's own reply and cite the query")  # fmt: skip


def _replies(case: Case) -> dict:
    """Each query's saved reply by its real path: [(entry, recorded SHA-256)]."""
    return _index(case, "replies", lambda e, line: [
        (os.path.realpath(relocated(case, e, r["path"])), (e, r.get("sha256")))
        for r in [_saved_reply(e)] if r is not None and isinstance(r.get("path"), str)])  # fmt: skip


def saved_reply_of(case: Case, real: str) -> str:
    """The audit id of the query whose saved reply is at `real` (a real path),
    else "": the reply is the query's answer, never evidence of its own."""
    return next((e["audit_id"] for e, _sha in _replies(case).get(real, [])), "")


def _changed_reply(case: Case, real: str, sha: str) -> Trace | None:
    """The break for a query's saved reply read with another hash than the
    query recorded: changed after it was saved, so it links to nothing."""
    for e, saved in _replies(case).get(real, []):
        if isinstance(saved, str) and saved and saved != sha:
            detail = (f"{real} is {e['audit_id']}'s saved reply, recorded with SHA-256 "
                      f"{saved}; it was read with {sha}: it changed after the query saved it")  # fmt: skip
            return _broken("saved-reply-changed", detail, _FIX_REPLY, detail)
    return None


def trace_op(case: Case, audit_id: str, _seen: frozenset = frozenset()) -> Trace:
    """The registered evidence a recorded operation's inputs came from."""
    items = case.by_id.get(audit_id)
    if not items:
        return _broken("no-entry", f"no audit entry records {audit_id}",
                       _FIX_EXAMINER.format("the case's audit trail has no entry for "
                                            "this id"))  # fmt: skip
    return _trace_entry(case, *items[0], _seen)


def _one_entry(case: Case, audit_id: str) -> Trace | None:
    """AMBIGUOUS, naming each, when one audit id is on several entries, however
    the trace reached it: never the last copy (until ids are unique)."""
    items = case.by_id.get(audit_id) or []
    if len(items) < 2:
        return None
    named = [{"audit_id": audit_id, "entry_sha256": _line_sha256(case, line),
              "tool": e.get("tool", "")} for e, line in items]  # fmt: skip
    return Trace("AMBIGUOUS", candidates=named,
                 reason=f"{audit_id} is on {len(items)} audit entries")  # fmt: skip


_WORST = ("BROKEN", "AMBIGUOUS", "DECLARED", "FULL")


def _extend(t: Trace, link: dict) -> Trace:
    t.links.append(link)
    return t


def _unopened(path: str) -> str | None:
    """A record with no realpath whose path isn't in normal form (a `..`, a
    trailing `/` or `/.`): one the kernel opened nothing at, taken as
    recorded, never resolved onto the file a normal form names."""
    return path if path != os.path.normpath(path) else None


def _inputs(case: Case, e: dict) -> list[dict]:
    """An entry's inputs: one record each (`inputs[]`, a registered one with
    its hash from `input_registered`), else the parallel lists.
    An input the AI declared is marked: `found: declared` or `declared: true`
    on its record, or, in the lists, one the AI listed (`llm`) that isn't in
    the command. A mount's own target is never one of its inputs: the command
    names the folder it mounts on (or, for a nested tool such as
    vhir-mount-image, the folder its points are made inside), but reads nothing
    there; the folder was stat'ed on the filesystem below, before the mount
    covered it, so traced as a read it would break on the mount itself. Only
    the exact points (and a nested tool's folder) are dropped. An overlay
    mount's lower, upper and work folders are added as inputs: they are what it
    shows, though only its -o options name them."""
    own = _own_points(e)
    inputs = [i for i in _recorded_inputs(case, e)
              if (i["realpath"] or os.path.realpath(i["path"])) not in own]  # fmt: skip
    # An overlay's folders are what it shows: each is an input, traced like
    # any other (one with no recorded origin breaks the mount)
    named = {i["realpath"] or i["path"] for i in inputs}
    for d in _overlay_dirs(e):
        if d not in named and os.path.realpath(d) not in named:
            inputs.append({"path": d, "sha256": "", "realpath": None, "st_dev": None,
                           "mnt_id": None, "folder": None, "linked": [],
                           "declared": False, "program": None})  # fmt: skip
    return inputs


def _ends(umount: dict, p: dict) -> bool:
    """Whether an umount record takes down mount point ``p``: its own realpath
    and mount id, or one of the points a nested tool's unmount lists."""

    def same(x) -> bool:
        return (isinstance(x, dict) and x.get("realpath") == p["realpath"]
                and x.get("mnt_id") == p.get("mnt_id"))  # fmt: skip

    return same(umount) or any(same(x) for x in umount.get("points") or [])


def _own_points(e: dict) -> set[str]:
    """The paths a mount entry's own target names: each point its mount
    record made, and, for a nested tool (vhir-mount-image), the folder it
    makes them in. Only these, exactly: a folder that merely holds a point
    (bind-mounted onto a folder inside itself) is still read, and traced."""
    m = e.get("mount")
    if not isinstance(m, dict):
        return set()
    points = {p["realpath"] for p in m.get("points") or []
              if isinstance(p, dict) and isinstance(p.get("realpath"), str)}  # fmt: skip
    if _command_tool(e) == "vhir-mount-image":
        points |= {os.path.dirname(p) for p in points}
    return points


_WRAPPERS = {"sudo", "timeout", "nice", "ionice", "env", "stdbuf"}


def _command_tool(e: dict) -> str:
    """The program an entry's command runs, past sudo and similar wrappers."""
    command = (e.get("params") or {}).get("command")
    if not isinstance(command, list):
        return ""
    for t in command:
        name = os.path.basename(str(t))
        if (
            name
            and name not in _WRAPPERS
            and not str(t).startswith("-")
            and "=" not in name
        ):
            return name
    return ""


def _overlay_dirs(e: dict) -> list[str]:
    """An overlay mount's lower, upper and work folders, from its -o options:
    the files it shows come from them, though no positional names them."""
    command = (e.get("params") or {}).get("command")
    if not isinstance(command, list) or _command_tool(e) != "mount":
        return []
    args = [str(t) for t in command]
    joined = " ".join(args)
    if not re.search(r"(?:^|\s)(?:-t\s*|--types[=\s])overlay(?:\s|$)", joined):
        return []
    dirs: list[str] = []
    for n, a in enumerate(args):
        opts = args[n + 1] if a == "-o" and n + 1 < len(args) else (
            a[2:] if a.startswith("-o") and len(a) > 2 else "")  # fmt: skip
        for o in opts.split(","):
            k, _, v = o.partition("=")
            if k in ("lowerdir", "upperdir", "workdir") and v:
                dirs += [d for d in v.split(":") if d]
    return dirs


def _recorded_inputs(case: Case, e: dict) -> list[dict]:
    """The inputs as the entry records them (see `_inputs`)."""
    if isinstance(e.get("inputs"), list):
        # a registered input's record carries no hash: the registry's, as the
        # run read it, is in input_registered ([{path, sha256}]), so a file
        # registered again with other bytes since breaks rather than links
        reg = {relocated(case, e, r["path"]): r.get("sha256") or ""
               for r in e.get("input_registered") or []
               if isinstance(r, dict) and isinstance(r.get("path"), str)}  # fmt: skip
        return [{"path": _where(case, i, e),
                 "sha256": i.get("sha256") or reg.get(r or "")
                 or reg.get(_where(case, i, e)) or "",
                 "realpath": r, "st_dev": i.get("st_dev"),
                 "mnt_id": i.get("mnt_id"), "folder": i.get("folder"),
                 "linked": [x for x in ([p] if isinstance(p, str) else p if isinstance(p, list) else []) if isinstance(x, str)],
                 "declared": i.get("found") == "declared" or i.get("declared") is True,
                 "program": i.get("program")}
                for i in e["inputs"] if isinstance(i, dict) and isinstance(_where(case, i, e), str)
                for r in [relocated(case, e, i.get("realpath")) or _unopened(_where(case, i, e))]
                for p in [i.get("produced_by")]]  # fmt: skip
    files = e.get("input_files") or []
    shas = e.get("input_sha256s") or []
    reals = e.get("input_realpaths") or []
    devs = e.get("input_st_devs") or []
    mnts = e.get("input_mnt_ids") or []
    command = (e.get("params") or {}).get("command")
    said = {str(t) for t in command} if isinstance(command, list) else set()
    said |= {os.path.realpath(t) for t in said}
    llm = e.get("input_detection_method") == "llm"
    return [{"path": relocated(case, e, f), "sha256": shas[n] if n < len(shas) else "",
             "realpath": relocated(case, e, reals[n]) if n < len(reals) else None,
             "st_dev": devs[n] if n < len(devs) else None,
             "mnt_id": mnts[n] if n < len(mnts) else None, "folder": None, "linked": [],
             "declared": llm and f not in said and os.path.realpath(f) not in said}
            for n, f in enumerate(files) if isinstance(f, str)]  # fmt: skip


def _trace_entry(
    case: Case, e: dict, line: bytes, seen: frozenset, output: dict | None = None
) -> Trace:
    """An operation's trace: each recorded input's, then the operation, to the
    output being followed (else its saved stdout)."""
    aid = e["audit_id"]
    if aid in seen:
        return _broken("cycle", f"{aid} is recorded as its own origin", _FIX_EXAMINER.format(
            "the audit trail records a step as its own origin"))  # fmt: skip
    if (twice := _one_entry(case, aid)) is not None:
        return twice
    inputs = _inputs(case, e)
    bad = list(dict.fromkeys(map(str, e["undecodable"]))) if isinstance(e.get("undecodable"), list) else []  # fmt: skip
    why = "".join(f"; {u} doesn't decode, so it names no file" for u in bad)
    if not inputs and not bad and _saved_reply(e) is not None:
        return _reply_chain(
            case, e, line, seen
        )  # a query: its reply, through its records
    # what it read through such a URI has no origin, whatever else it read
    if bad or not inputs:
        said = "read a file it doesn't name" if inputs else "recorded no inputs"
        fix = ("a name in this run's command doesn't read as text, so its record can't name the file it points to. Ask the examiner to place a "
               "copy under a name that reads as text. Register it as evidence only if the examiner supplied it. Then run the command "
               "again on the copy's plain path") if bad else _FIX_NO_INPUTS  # fmt: skip
        return _broken("unnamed-input" if inputs else "no-inputs", f"{aid} {said}{why}", fix)  # fmt: skip
    traces, used = [], []
    for i in inputs:
        t = trace_file(case, i["path"], i["sha256"], realpath=i["realpath"],
                       st_dev=i["st_dev"], mnt_id=i["mnt_id"], folder=i["folder"],
                       _at=_when(case, e), _linked=() if i["declared"] else i["linked"],
                       _seen=seen | {aid})  # fmt: skip
        if (
            (t.break_ or {}).get("kind") == "no-recorded-origin"
            and not t.links
            and _kept(case, e, i)
        ):
            continue  # the program, with no origin of its own: its text is in the case
        if i["declared"] and t.grade == "FULL":  # an input only the AI named
            real = i["realpath"] or os.path.realpath(i["path"])
            f = {"path": real, "sha256": _settled(case, real, i["sha256"])}
            t = Trace("DECLARED", t.root, t.roots, t.links + [_link("declared", f, f, e, line, case)],
                      reason=f"declared by the AI: {f['path']}, an input of {aid}")  # fmt: skip
        traces.append(t)
        used.append(i)
    if not traces:
        return _broken(
            "no-inputs", f"{aid} recorded no inputs but its program", _FIX_NO_INPUTS
        )
    rs = e.get("result_summary") if isinstance(e.get("result_summary"), dict) else {}
    first = used[0]
    real = first["realpath"] or os.path.realpath(first["path"])
    frm = {"path": real, "sha256": _settled(case, real, first["sha256"])}
    to = output or {
        "path": rs.get("output_file", ""),
        "sha256": rs.get("output_sha256", ""),
    }
    # inputs from one image reach its steps once each
    links = _once([link for t in traces for link in t.links])
    links.append(
        _link("declared" if declared(e) else "recorded-id", frm, to, e, line, case)
    )
    worst = min(traces, key=lambda t: _WORST.index(t.grade))
    roots = list({r["path"]: r for t in traces for r in t.roots}.values())
    if worst.grade in ("BROKEN", "AMBIGUOUS"):
        return Trace(worst.grade, worst.root, roots, links, worst.candidates,
                     worst.break_, worst.reason)  # fmt: skip
    if declared(e):
        reason = f"declared by the AI: {aid} ({e.get('tool', '')})"
        return Trace("DECLARED", roots[0], roots, links, reason=reason)
    if worst.grade != "FULL":
        return Trace(worst.grade, worst.root, roots, links, worst.candidates,
                     worst.break_, worst.reason)  # fmt: skip
    return Trace("FULL", roots[0], roots, links)


# --- Artifacts: what a finding cites, checked against what it quotes ---------

ARTIFACT_GRADES = ("CITED-UNVERIFIED", "BROKEN", "AMBIGUOUS", "DECLARED", "FULL")
_ENRICHMENT = ("triage", "threat_intel")  # fields written by enrichment, not evidence
# opensearch-mcp's queries; from 0.6.4 each records the ingests its results came from
_QUERIES = frozenset({"idx_search", "idx_count", "idx_aggregate", "idx_get_event",
                      "idx_timeline", "idx_field_values", "idx_case_summary",
                      "idx_list_detections", "idx_host_inventory"})  # fmt: skip
BEFORE_064 = "recorded before 0.6.4"
# An audit id's tail before 0.6.4 was a counter; from 0.6.4 it's a ULID
_COUNTER_ID = re.compile(r"-[0-9]{3,}\Z")


def _norm(text: str) -> str:
    return " ".join(text.split())


def quotable(content) -> bool:
    """Whether a quote has any text to check (a letter or digit), not only
    whitespace, ellipses or punctuation."""
    return any(ch.isalnum() for ch in str(content or ""))


def _quote_lines(content: str) -> list[str]:
    """A quote's lines, normalized; blank lines and elisions ("...") skipped."""
    lines = [_norm(line) for line in str(content).splitlines()]
    return [line for line in lines if line and line not in ("...", "…")]


_QUOTE_FILE_CAP = 64 << 20  # a recorded output file larger than this isn't read
_CHUNK = 1 << 20


def _found_in(path, sha256, lines: list[str], cap: int | None) -> tuple[set, str]:
    """Which quoted lines a saved file holds, read in bounded chunks with an
    overlap (whitespace normalized across them), the file counted only when it
    still has its recorded SHA-256. Returns (found, why skipped): a file over
    `cap` isn't read at all, and says so."""
    try:
        size = os.path.getsize(path)
    except (OSError, TypeError):
        return set(), ""
    if cap is not None and size > cap:
        return set(), f"output too large to check ({path})"
    if not sha256:
        return set(), ""
    digest = hashlib.sha256()
    decode = codecs.getincrementaldecoder("utf-8")(errors="surrogateescape").decode
    keep = max((len(q) for q in lines), default=0)
    found, carry = set(), ""
    try:
        with open_regular(path) as f:
            for chunk in iter(lambda: f.read(_CHUNK), b""):
                digest.update(chunk)
                text = re.sub(r"\s+", " ", visible_surrogates(decode(chunk)))
                if carry.endswith(" ") and text.startswith(" "):
                    text = text[1:]
                window = carry + text
                found |= {q for q in lines if q in window}
                carry = window[-keep:] if keep else ""
    except (OSError, NotRegularFile):
        return set(), ""
    return (found if digest.hexdigest() == sha256 else set()), ""


def _saved_values(path, sha256, pairs=None, shown=None) -> tuple[list[str] | None, str]:
    """A saved response's values as returned: the JSON decoded, every value
    normalized; the text itself when it isn't JSON. None when it's missing or
    no longer has its recorded SHA-256, or too large to check, with why.
    Never the JSON-escaped text. Given a set, `pairs` also gets each
    `"field": value` line the decoded JSON holds (see `_pairs`), and `shown`
    each line of the reply as the AI was shown it (see `_rendered`)."""
    try:
        if os.path.getsize(path) > _QUOTE_FILE_CAP:
            return None, f"saved response too large to check ({path})"
        data = read_regular(path)
    except (OSError, TypeError, NotRegularFile):
        return None, ""
    if not sha256 or hashlib.sha256(data).hexdigest() != sha256:
        return None, ""
    text = visible_surrogates(data.decode("utf-8", errors="surrogateescape"))
    try:
        decoded = visible_surrogates(json.loads(text))
    except ValueError:
        return [_norm(text)], ""
    if pairs is not None:
        pairs.update(_pairs(decoded))
    if shown is not None:
        shown.update(_rendered(decoded))
    return [v for _f, v in _flat(decoded)], ""


def _pairs(record, key=None) -> list[str]:
    """Each scalar under its own key as a JSON reply shows it, normalized:
    `"outcome": "MATCH"`, `"found": true`; a string as returned, never
    JSON-escaped. A list's items aren't paired with the list's key."""
    if isinstance(record, dict):
        return [p for k, v in record.items() for p in _pairs(v, k)]
    if isinstance(record, list):
        return [p for v in record for p in _pairs(v)]
    if key is None:
        return []
    value = f'"{record}"' if isinstance(record, str) else json.dumps(record)
    return [_norm(f'"{key}": {value}')]


_STRUCTURAL = {"{", "}", "[", "]", "{}", "[]"}


def _bare(q: str) -> str:
    """A line without the one trailing comma an indented JSON reply ends it with."""
    return q[:-1] if q.endswith(",") else q


def _rendered(obj) -> list[str]:
    """`obj`'s lines as an MCP reply shows it (indent=2 JSON), normalized,
    each without its trailing comma, in order: what a quote copies."""
    text = json.dumps(obj, indent=2, ensure_ascii=False, default=str)
    return [n for n in (_bare(_norm(line)) for line in text.splitlines()) if n]


def _in_values(quote: list[str], values: list[str], pairs=frozenset()) -> bool:
    """Each quoted line is in a value, or is a whole `"field": value` pair,
    with or without the one comma an indented JSON reply ends it with."""
    return all(
        q in pairs
        or (q.endswith(",") and q[:-1] in pairs)
        or any(q in v for v in values)
        for q in quote
    )


def _unverified(why: str, links=()) -> Trace:
    return Trace("CITED-UNVERIFIED", links=list(links), reason=why,
                 break_={"kind": "cited-unverified", "detail": why,
                         "fix": _FIX_QUOTE})  # fmt: skip


def _run_missing(case: Case, e: dict, quote: list[str]) -> tuple[list[str], list[str]]:
    """The quoted lines a run's saved output and recorded output files don't
    hold, each file only while it has its recorded hash; and the files too
    large to check. The saved stdout is searched first, then each output file
    (up to the size cap) only while lines are still missing."""
    rs = e.get("result_summary") if isinstance(e.get("result_summary"), dict) else {}
    missing, skipped = list(quote), []
    sources = [
        (relocated(case, e, rs.get("output_file")), rs.get("output_sha256"), None)
    ]
    sources += [(p, h, _QUOTE_FILE_CAP) for p, h in _outputs(case, e)]
    for path, sha256, cap in sources:
        if not missing:
            break
        if not path:
            continue
        if isinstance(sha256, str) and sha256.startswith("pending:"):
            sha256, got = _job(case, os.path.realpath(path), sha256.split(":", 1)[1])
            if not sha256:  # the job is still running or failed: not checkable yet
                skipped.append(got.reason)
                continue
        found, why = _found_in(path, sha256, missing, cap)
        if why:
            skipped.append(why)
        missing = [q for q in missing if q not in found]
    return missing, skipped


def _flat(record, prefix: str = "") -> list[tuple[str, str]]:
    """(dotted field, normalized value) for every scalar in a returned record."""
    if isinstance(record, dict):
        return [x for k, v in record.items() for x in _flat(v, f"{prefix}{k}.")]
    if isinstance(record, list):
        return [x for v in record for x in _flat(v, prefix)]
    # a string as returned; any other scalar as JSON spells it (true, null, 3)
    text = record if isinstance(record, str) else json.dumps(record)
    return [(prefix.rstrip("."), _norm(text))]


def _reference_link(case: Case, e: dict, line: bytes) -> dict:
    """The link to the operation that looked reference data up."""
    ref = e.get("reference") if isinstance(e.get("reference"), dict) else {}
    resp = ref.get("response") if isinstance(ref.get("response"), dict) else {}
    link = _link("reference", {"path": "", "sha256": ""},
                 {"path": resp.get("path", ""), "sha256": resp.get("sha256", "")}, e, line, case)  # fmt: skip
    link["reference"] = {"source": ref.get("source", ""),
                         "source_version": ref.get("source_version", "")}  # fmt: skip
    return link


def _reference(case: Case, e: dict, line: bytes) -> Trace:
    """Reference data (threat intel, a triage baseline) links to the operation
    that looked it up; it never stands in for evidence."""
    link = _reference_link(case, e, line)
    ref = e.get("reference") if isinstance(e.get("reference"), dict) else {}
    why = f"reference data from {ref.get('source') or e.get('tool', '')}, not evidence"
    return Trace("BROKEN", links=[link], reason=why,
                 break_={"kind": "reference", "detail": why, "fix": "this is expected: reference "
                         "data never stands in for evidence. Keep it, and also cite evidence that "
                         "supports the claim"})  # fmt: skip


def trace_artifact(case: Case, audit_id: str, content: str) -> Trace:
    """`_trace_artifact`, at most DECLARED when an entry in its chain is in a
    log no backend writes, and the audit logs it couldn't read: one could hold
    another entry for any id, so with one skipped the trace is never better
    than AMBIGUOUS, and its reason names each skipped log."""
    t = _trace_artifact(case, audit_id, content)
    ids = (audit_id, *(k["audit_id"] for k in t.links))
    logs = [case.unlisted.get(id(e)) for a in ids for e, _ in case.by_id.get(a, ())]
    if t.grade == "FULL" and any(logs):  # no backend wrote it: its writer's word
        name = next(filter(None, logs))
        t.grade = "DECLARED"
        t.reason = f"recorded in audit/{name}, not a backend's audit file"
    if not case.skipped:
        return t
    why = (f"couldn't read {', '.join(case.skipped)}: an entry there could "
           f"change {audit_id}'s trace")  # fmt: skip
    reason = (
        f"{t.reason}; {why}" if t.reason else why
    )  # a DECLARED's own reason stays first
    if t.grade in ("FULL", "DECLARED"):
        fix = _FIX_EXAMINER.format("audit logs named here couldn't be read")
        return Trace("AMBIGUOUS", t.root, t.roots, t.links, t.candidates,
                     {"kind": "audit-unreadable", "detail": why, "fix": fix}, reason)  # fmt: skip
    t.reason = reason
    return t


def _trace_artifact(case: Case, audit_id: str, content: str) -> Trace:
    """A finding artifact: its quoted content checked against what the cited
    operation produced, then its chain to registered evidence.

    - A run: each quoted line must be in its saved output, or in one of its
      recorded output files, unchanged since; then the run's trace.
    - A query: the saved response must be unchanged; each line must be in a
      returned record (a document query, then only the matched records are
      followed through their ingests) or in the response (a summary, then
      every ingest it counted is followed).
    - Reference data (a lookup) links to the operation that looked it up,
      graded BROKEN "reference"; cited by the backend's own id, it links to
      the gateway's one entry for that call. A `"field": value` line counts
      when the response holds that field with that value. A line found only in
      a record's enrichment fields links to the operation that wrote them, and
      the record is followed to its evidence as usual.
    - A query logged before 0.6.4 recorded nothing to follow: BROKEN, "recorded
      before 0.6.4".
    A quote the operation didn't produce is CITED-UNVERIFIED."""
    items = case.by_id.get(audit_id) or []
    if len(items) <= 1 and not any(
        isinstance(e.get("reference"), dict) for e, _ in items
    ):
        # a backend's own id, as its reply gave it: the gateway's one reference
        # entry for that call, when there is exactly one
        saved = _index(case, "by_backend_id", lambda e, line: [
            (e["backend_audit_id"], (e, line))] if isinstance(e.get("reference"), dict)
            and isinstance(e.get("backend_audit_id"), str) and e["backend_audit_id"]
            else [])  # fmt: skip
        if len(saved.get(audit_id, [])) == 1:
            items = saved[audit_id]
    if len(items) != 1:
        return trace_op(case, audit_id)  # no entry, or one id on several
    e, line = items[0]
    quote = _quote_lines(content)
    if not quote or not quotable(content):  # a placeholder: nothing to check
        return _unverified(f"nothing quotable was given for {audit_id}: quote the "
                           "output it produced")  # fmt: skip
    if isinstance(e.get("reference"), dict):
        resp = e["reference"].get("response") or {}
        pairs: set = set()
        values, why = (_saved_values(relocated(case, e, resp.get("path")), resp.get("sha256"),
                                     pairs, pairs)
                       if resp else (None, ""))  # fmt: skip
        if resp and (values is None or not _in_values(quote, values, pairs)):
            return _unverified(why or f"the quote isn't in {audit_id}'s saved response")
        return _reference(case, e, line)
    params = e.get("params") if isinstance(e.get("params"), dict) else {}
    if "result_docs" in params or "result_ingests" in params or "response" in e:
        return _trace_query(case, e, line, params, quote)
    if e.get("tool") in _QUERIES and _COUNTER_ID.search(audit_id):
        # neither results nor a response, and a counter id: an older query
        return _broken("recorded-before-0.6.4", f"{audit_id} was {BEFORE_064}: it "
                       "records no results to follow", "run the query again and cite that",
                       reason=f"{BEFORE_064}: {audit_id} records no results to follow")  # fmt: skip
    if e.get("tool") in _QUERIES:  # from 0.6.4 a query with neither was refused
        said = e.get("result_summary")
        said = f": {said}" if isinstance(said, str) and said else ""
        return _broken("nothing-searched", f"{audit_id} was refused before it searched "
                       f"anything{said}", "check index= and the case, then search again "
                       "and cite that")  # fmt: skip
    missing, skipped = _run_missing(case, e, quote)
    if missing and (said := _declared_summary(e)) is not None:
        missing = [q for q in missing if q not in said]
    if missing:
        return _unverified(f"{missing[0]!r} isn't in {audit_id}'s saved output or its "
                           "recorded output files, as they were recorded"
                           + "".join(f"; {why}" for why in skipped))  # fmt: skip
    return trace_op(case, audit_id)


def _declared_summary(e: dict) -> str | None:
    """A log_external_action entry's own output_summary, normalized, when the
    step recorded no output to check a quote against."""
    if e.get("tool") != "log_external_action":
        return None
    rs = e.get("result_summary") if isinstance(e.get("result_summary"), dict) else {}
    if rs.get("output_file") or rs.get("output_files") or e.get("outputs"):
        return None
    said = (e.get("params") if isinstance(e.get("params"), dict) else {}).get(
        "output_summary"
    )
    return _norm(said) if isinstance(said, str) else None


def _trace_query(
    case: Case, e: dict, line: bytes, params: dict, quote: list[str]
) -> Trace:
    aid = e["audit_id"]
    docs = [d for d in params.get("result_docs") or [] if isinstance(d, dict)]
    ingests = [i for i in params.get("result_ingests") or [] if isinstance(i, str)]
    if not docs and not ingests:
        # it counted records, none with an ingest id: say that, not "no results"
        if (unrecorded := _summary_break(e, params)) is not None:
            return unrecorded
        if not isinstance(params.get("searched"), dict):
            return _broken("no-results-recorded", f"{aid} found nothing, and records nothing "
                           "that says what it searched", "run it again on an opensearch-mcp "
                           "that records what a search covered, and cite the new audit_id; "
                           "or record the rule-out, and the examiner gives a reason when "
                           "approving it")  # fmt: skip
    resp = e.get("response") if isinstance(e.get("response"), dict) else {}
    shown: set = set()
    values, why = _saved_values(
        relocated(case, e, resp.get("path")), resp.get("sha256"), shown=shown
    )
    if values is None:
        return _unverified(
            why or f"{aid}'s saved response is missing or changed since the query"
        )
    if not _in_values(quote, values, shown):
        return _unverified(f"the quote isn't in what {aid} returned")
    if docs and e.get("tool") != "idx_list_detections":
        return _match_back(case, e, line, docs, quote)
    # a summary (or detections) counts records it can't trace: never FULL
    if (unrecorded := _summary_break(e, params)) is not None:
        return unrecorded
    if not docs and not ingests:  # found nothing: traced through what it searched
        return _searched_empty(case, e, line, params)
    follow = [(d.get("ingest_audit_id", ""), d) for d in docs] or [
        (i, None) for i in ingests
    ]
    return _follow(case, e, line, follow)


def _summary_break(e: dict, params: dict) -> Trace | None:
    """A summary's break when it counted records no listed ingest wrote."""
    aid = e["audit_id"]
    missing = _count(params.get("result_ingests_missing"))
    overflow = _count(params.get("result_ingests_overflow"))
    if missing:
        return _broken("ingests-unrecorded", f"{aid} counted {missing} documents with "
                       "no recorded ingest", "query only records that carry "
                       "vhir.ingest_audit_id (an ingest wrote them) and cite that; the "
                       "finding then claims only the count that query returned")  # fmt: skip
    if overflow:
        return _broken("ingests-unrecorded", f"{aid}: ingests not fully listed "
                       f"({overflow})", "narrow the query so every ingest it counts "
                       "is listed, and cite that")  # fmt: skip
    return None


_FIX_CUT = ("narrow the query until its reply holds every record it counts, filter that "
            "reply and cite the run; or quote the records from the query's reply and cite the query")  # fmt: skip


def _reply_chain(case: Case, e: dict, line: bytes, seen: frozenset) -> Trace:
    """A query's saved reply as a later run read it: a filter can keep any part
    of it, so every record the query recorded is followed (a summary's, each
    ingest it counted), with every enrichment group a record carries, and the
    worst grade stands. A reply that lists records is never better than
    AMBIGUOUS when it left some out, or can't be read as saved."""
    aid = e["audit_id"]
    params = e.get("params") if isinstance(e.get("params"), dict) else {}
    docs = [d for d in params.get("result_docs") or [] if isinstance(d, dict)]
    ingests = [i for i in params.get("result_ingests") or [] if isinstance(i, str)]
    if not docs and not ingests:
        if (unrecorded := _summary_break(e, params)) is not None:
            return unrecorded
        if isinstance(params.get("searched"), dict):  # as when the search is cited
            return _searched_empty(case, e, line, params, seen)
        return _broken("no-results-recorded", f"{aid} recorded no results to follow",
                       "run the query again and cite that")  # fmt: skip
    if (unrecorded := _summary_break(e, params)) is not None:
        return unrecorded
    t = _follow(case, e, line, [(d.get("ingest_audit_id", ""), d) for d in docs]
                or [(i, None) for i in ingests], seen | {aid})  # fmt: skip
    resp = _saved_reply(e) or {}
    reply, unread = _read_reply(
        relocated(case, e, resp.get("path")), resp.get("sha256")
    )
    one = e.get("tool") == "idx_get_event"  # its reply is the record itself
    shown = _shown_groups(reply, one)
    followed, enriched = {}, {}
    for d in docs:
        key = (d.get("_index"), d.get("_id"))
        said = d.get("enrichment") if isinstance(d.get("enrichment"), dict) else {}
        if groups := (set(said) | shown.get(key, set())) & set(_ENRICHMENT):
            followed[key], enriched[key] = d, groups
    t = _reference_steps(case, e, t, followed, enriched)
    if not docs or one:
        # a summary counts only records its listed ingests wrote, and one
        # event's reply is that record: what a filter takes from either is traced
        return t
    cut = unread or _cut_reply(reply, len(docs))
    if cut and _WORST.index(t.grade) > _WORST.index("AMBIGUOUS"):
        detail = (
            f"{aid}'s saved reply {cut}: what a filter took from it isn't all traced"
        )
        return Trace("AMBIGUOUS", t.root, t.roots, t.links, t.candidates,
                     {"kind": "reply-cut", "detail": detail, "fix": _FIX_CUT}, detail)  # fmt: skip
    return t


def _read_reply(path, sha256) -> tuple[dict | None, str]:
    """A saved reply as the query saved it, else None and why it can't be
    read so."""
    try:
        if os.path.getsize(path) > _QUOTE_FILE_CAP:
            return None, "is too large to check"
        data = read_regular(path)
    except (OSError, TypeError, NotRegularFile):
        return None, "can't be read"
    if not sha256 or hashlib.sha256(data).hexdigest() != sha256:
        return None, "changed since the query saved it"
    try:
        reply = json.loads(data)
    except ValueError:
        return None, "isn't JSON"
    if not isinstance(reply, dict):
        return None, "isn't a JSON object"
    return reply, ""


def _shown_groups(reply: dict | None, one: bool) -> dict:
    """The enrichment groups each record in a saved reply shows, by its
    (index, id): one event's reply is that record."""
    if reply is None:
        return {}
    listed = reply.get("results")
    records = [reply] if one else listed if isinstance(listed, list) else []
    out: dict = {}
    for r in records:
        if isinstance(r, dict):
            groups = {k.split(".")[0] for k in r if k.split(".")[0] in _ENRICHMENT}
            out.setdefault((r.get("_index"), r.get("_id")), set()).update(groups)
    return out


def _cut_reply(reply: dict, docs: int) -> str:
    """Why a saved reply speaks for records it doesn't hold ("" when it holds
    them all): it says it left some out or answered from only some shards, or
    counts more than it lists. What it lists is its own count (`returned`, its
    list), not the records the query recorded: a detection's are its related
    documents."""
    left = [k for k in ("too_large", "not_returned", "page_note", "next_offset")
            if k in reply]  # fmt: skip
    left += [
        k for k in ("truncated", "partial", "total_capped") if reply.get(k) is True
    ]
    if left:
        return f"left records out ({', '.join(left)})"
    listed = reply.get("returned")
    if not isinstance(listed, int) or isinstance(listed, bool):
        items = reply.get("results", reply.get("findings"))
        listed = len(items) if isinstance(items, list) else docs
    total = reply.get("total")
    if isinstance(total, int) and not isinstance(total, bool) and total > listed:
        return f"counted {total} records and listed {listed}"
    return ""


def _count(value) -> int:
    return value if isinstance(value, int) and value > 0 else 0


# where each query's saved reply says how many records matched
_REPLY_TOTALS = {
    "idx_search": "total",
    "idx_count": "count",
    "idx_aggregate": "total_docs",
}


def _n(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _searched_empty(
    case: Case, e: dict, line: bytes, params: dict, seen: frozenset = frozenset()
) -> Trace:
    """A query that found nothing, traced through what it searched
    (`params.searched`, recorded from the query's own request): every record in
    the indices it searched, not only those its query or window looked at.
    FULL only when every shard answered in time, it counted exactly 0, as its
    saved reply says too, no index was closed, every record searched came from
    a listed, recorded ingest that finished with as many records as it counted
    and lost none, and a window left none out for having no @timestamp; then
    the worst of those ingests. Anything else is BROKEN."""
    aid, s = e["audit_id"], params["searched"]
    if untraceable := s.get("untraceable"):
        return _broken("ingests-unrecorded", f"{aid} searched {', '.join(map(str, untraceable[:5]))}, "
                       "which keep vhir.ingest_audit_id other than as a keyword, so their "
                       "records can't be traced", "narrow index= to indices whose records "
                       "Valhuntir ingested, then search again and cite that")  # fmt: skip
    resp = e.get("response") if isinstance(e.get("response"), dict) else {}
    hits = _n(s.get("hits"))
    if hits != 0 or s.get("hits_relation") != "eq" or s.get("v") != 1:
        if hits:
            return _broken("no-results-recorded", f"{aid} counted {hits} records but "
                           "returned none", "page with offset or narrow the query, and cite "
                           "the reply that returned them")  # fmt: skip
        return _broken("no-results-recorded", f"{aid} records what it searched in a form "
                       "this version can't read", "run it again and cite that")  # fmt: skip
    shards = s.get("shards") if isinstance(s.get("shards"), dict) else {}
    total, done, skipped, failed = (
        _n(shards.get(k)) for k in ("total", "successful", "skipped", "failed")
    )
    incomplete = _broken("search-incomplete", f"{aid}: {done} of {total} shards answered"
                         f"{', timed out' if s.get('timed_out') is not False else ''}: a 0 "
                         "from part of the indices isn't 'nothing found'", "repair the index "
                         "its partial_warning names, or narrow index=, then search again and "
                         "cite that")  # fmt: skip
    if None in (total, done, skipped, failed) or failed or skipped or done != total:
        return incomplete
    if s.get("timed_out") is not False:
        return incomplete
    if total == 0:
        return _broken("nothing-searched", f"{aid} searched no index", "check index= and "
                       "the case, ingest the evidence, then search again and cite that")  # fmt: skip
    closed = s.get("closed")
    if not isinstance(closed, list) or closed:
        left = f"left out closed {', '.join(map(str, closed[:5]))}" if closed else (
            "doesn't record whether it left out a closed index")  # fmt: skip
        return _broken("search-incomplete", f"{aid} {left}: a 0 from part of the indices "
                       "isn't 'nothing found'", "open the closed index, or narrow index= to "
                       "open indices, then search again and cite that")  # fmt: skip
    reply = _saved_json(relocated(case, e, resp.get("path")), resp.get("sha256"))
    said = _REPLY_TOTALS.get(e.get("tool", ""))
    if (
        not said
        or not isinstance(reply, dict)
        or _n(reply.get(said)) != 0
        or reply.get("partial")
    ):
        return _broken("search-incomplete", f"{aid}'s saved reply doesn't say 0 from every "
                       "shard", "search again and cite that")  # fmt: skip
    indices = [i for i in s.get("indices") or [] if isinstance(i, dict)]
    ingests = _searched_ingests(case, e, s)
    if ingests is None:
        return _broken("ingests-unrecorded", f"{aid}'s list of the ingests it searched "
                       "(searched.json) is missing or changed since the search", "search "
                       "again and cite that")  # fmt: skip
    records = _n(s.get("records"))
    counts = [_n(i.get("records")) for i in indices + ingests]
    ids = [i.get("id") for i in ingests]
    named = all(isinstance(i, str) and i for i in ids) and all(
        isinstance(i.get("index"), str) for i in indices
    )
    missing, over = (
        _n(s.get("ingests_missing")),
        [_n(s.get(k)) for k in ("indices_overflow", "ingests_overflow")],
    )
    if None in (records, missing, *over, *counts) or not named:
        return _broken("ingests-unrecorded", f"{aid} doesn't fully record the records it "
                       "searched", "search again and cite that")  # fmt: skip
    if (
        missing
        or any(over)
        or sum(counts[: len(indices)]) != records
        or sum(counts[len(indices) :]) != records
    ):
        return _broken("ingests-unrecorded", f"{aid} searched {records} records, not all "
                       f"from a listed ingest ({missing} with none)", "narrow index= to "
                       "indices whose records Valhuntir ingested, then search again and "
                       "cite that")  # fmt: skip
    if not ingests:
        return _broken("nothing-searched", f"{aid}: the indices it searched held no records",
                       "check index= and the case, ingest the evidence, then search again "
                       "and cite that")  # fmt: skip
    window = {k: params[k] for k in ("time_from", "time_to") if params.get(k)}
    # a window in the query itself (idx_count and idx_aggregate have no other)
    if window or "@timestamp" in str(params.get("query") or ""):
        untimed = [(i["index"], _n(i.get("untimed"))) for i in indices]
        if any(n is None for _, n in untimed):
            return _broken("search-incomplete", f"{aid} doesn't record which records its "
                           "window left out for having no @timestamp", "search again and "
                           "cite that")  # fmt: skip
        if out := [f"{n} in {i}" for i, n in untimed if n]:
            return _broken("search-incomplete", f"{aid}'s window left out records with no "
                           f"@timestamp, so it never looked at them: {', '.join(out[:5])}",
                           "search those indices without time_from and time_to, by their "
                           "own time field, then cite that")  # fmt: skip
    again = _ingests_whole(case, e, aid, ingests, {i["index"] for i in indices})
    if isinstance(again, Trace):
        return again
    # an ingest run again is traced beside the one it stands for
    t = _follow(case, e, line, [(i, None) for i in dict.fromkeys(ids + again)],
                seen | {aid})  # fmt: skip
    marker = {"hits": 0, "indices": [{"index": i["index"], "records": i["records"]}
                                     for i in indices]}  # fmt: skip
    if isinstance(params.get("query"), str):
        marker["query"] = params["query"]
    if window:
        marker["window"] = window
    # each step once, ingests of one source sharing its steps, and the query
    # once, last: with no record to name, its link is the same for every ingest
    own = [k for k in t.links if k.get("audit_id") == aid]
    t.links = _once([k for k in t.links if k.get("audit_id") != aid])
    t.links.append({**own[0], "searched": marker})
    return t


_WHOLE_FIX = (
    "let the ingest finish, or ingest again the file whose records it lost, then search "
    "again and cite that"
)
_NO_OUTCOME_FIX = (
    "if it is still running, let it finish; if not, ingest the same file again, or its "
    "evidence in a new case when that doesn't change this; then search again and cite that"
)


def _outcomes(case: Case) -> dict[str, list[tuple[dict, dict]]]:
    """Each step's outcomes, (entry, params.outcome), in the trail's order:
    the entries `about` it that opensearch-mcp writes after its records. Only
    from the logs a backend writes."""
    about = _index(case, "outcomes", lambda e, line: [
        (e["about"], e) for _ in [0]
        if isinstance(e.get("about"), str) and id(e) not in case.unlisted
        and isinstance((e.get("params") or {}).get("outcome"), dict)
    ])  # fmt: skip
    return {k: [(o, o["params"]["outcome"]) for o in sorted(v, key=lambda o: case.order.get(id(o), ()))]
            for k, v in about.items()}  # fmt: skip


def _whole(o: dict) -> str:
    """ "" when an outcome says its step finished and lost no record; else why not."""
    if o.get("v") != 1:
        return "records its outcome in a form this version can't read"
    if o.get("failed"):
        return f"failed: {' '.join(str(o['failed']).split())[:160]}"
    lost, gaps = _n(o.get("lost")), o.get("incomplete")
    if lost is None or not isinstance(gaps, list) or _n(o.get("stored")) is None:
        return "doesn't record what became of its records"
    if lost:
        return f"lost {lost} records (rejected, or unreadable to its parser)"
    if gaps:
        return "never read part of its input: " + "; ".join(map(str, gaps[:3]))
    return ""


# a mounted image's own folder, new on every run: the path in the image follows it
_INGEST_MOUNT = re.compile(r"^.*/tmp/ingest-[^/]+/[^/]+/")


def _asked(case: Case, step: str) -> tuple | None:
    """What the step was asked to do, from its own entry: its tool, its input
    hashes and its params (host, index, file, options), all but the run and the
    folder an image was mounted at. An ingest run again asks the same; one of a
    file with the same bytes from another host or folder doesn't. None when it
    recorded no input hash."""
    for e, _line in case.by_id.get(step, []):
        source = tuple(sorted(str(h) for h in e.get("input_sha256s") or []))
        params = e.get("params") if isinstance(e.get("params"), dict) else {}
        said = {k: _INGEST_MOUNT.sub("", v) if k == "file" and isinstance(v, str) else v
                for k, v in params.items() if k != "run_id"}  # fmt: skip
        return (
            (e.get("tool"), source, json.dumps(said, sort_keys=True))
            if source
            else None
        )
    return None


def _by_ask(case: Case, every: dict) -> dict[tuple, list[str]]:
    """The ingests that recorded an outcome, by what they were asked to do."""
    out: dict[tuple, list[str]] = {}
    for step in every:
        if (ask := _asked(case, step)) is not None:
            out.setdefault(ask, []).append(step)
    return out


def _ran_again(case: Case, e: dict, every: dict, asks: dict, ingest: str, n: int | None,
               searched: set) -> str | None:  # fmt: skip
    """The later ingest that says what became of the records of one that lost
    some, or recorded no outcome (0.6.6.3 and before). A record already stored
    keeps the ingest that stored it first, so running it again adds nothing to
    that one's count; the later one's outcome speaks for the same records. It
    was asked for the same, ended whole before the search, only into indices
    the search looked in, and sent at least as many records as the search
    counted for the first."""
    own = [case.order.get(id(x), ()) for x, _line in case.by_id.get(ingest, [])]
    own += [case.order.get(id(x), ()) for x, _o in every.get(ingest, [])]
    end = case.order.get(id(e), ())
    for other in asks.get(_asked(case, ingest), []):
        said = every[other]
        if (other != ingest and n is not None and own
                and all(not _whole(o) and o.get("indices")
                        and {str(i) for i in o["indices"]} <= searched
                        and max(own) < case.order.get(id(x), ()) < end for x, o in said)
                and sum(_n(o.get("sent")) or 0 for _x, o in said) >= n):  # fmt: skip
            return other
    return None


def _ingests_whole(
    case: Case, e: dict, aid: str, ingests: list, searched: set
) -> Trace | list[str]:
    """The later ingests that stand for one the search counted (`_ran_again`),
    none as a rule, when every ingest whose records the search counted finished, lost
    none, and stores exactly as many as it counted, and no other ingest into
    the indices it searched lost records or stores some it didn't count; else
    BROKEN search-incomplete naming the ingest. An ingest's first entry is
    written before its records, so only its outcome can say. One that failed,
    lost records or recorded no outcome is passed over when the same ingest was
    run again and ended whole."""
    every = _outcomes(case)
    asks, again = _by_ask(case, every), []
    counted = {i["id"]: _n(i["records"]) for i in ingests}
    for ingest, n in counted.items():
        said = every.get(ingest, [])
        if not said or any(_whole(o) for _entry, o in said):
            if later := _ran_again(case, e, every, asks, ingest, n, searched):
                again.append(later)
                continue
        if not said:
            return _broken("search-incomplete", f"{aid} searched ingest {ingest}, which "
                           "records no outcome: it was still indexing, or ran on Valhuntir "
                           "0.6.6.3 or before, which didn't record one", _NO_OUTCOME_FIX)  # fmt: skip
        for _entry, o in said:
            if why := _whole(o):
                return _broken("search-incomplete", f"{aid} searched ingest {ingest}, which "
                               f"{why}", _WHOLE_FIX)  # fmt: skip
            if _n(o.get("stored")) != n:
                return _broken("search-incomplete", f"{aid} counted {n} records of ingest "
                               f"{ingest}, which stored {o.get('stored')}: it was still "
                               "indexing, or its records changed since", _WHOLE_FIX)  # fmt: skip
    for ingest, said in every.items():  # the others into the indices it searched
        if ingest in counted:
            continue
        for entry, o in said:
            into = {str(i) for i in o.get("indices") or []} & searched
            if not into:
                continue
            why = _whole(o)
            if not why and _n(o.get("stored")):
                why = f"stores {o.get('stored')} records there that the search didn't count"
            if not why or _replaced(case, every, asks, ingest, entry, into):
                continue
            return _broken("search-incomplete", f"{aid} searched {', '.join(sorted(into))}, "
                           f"into which ingest {ingest} {why}", _WHOLE_FIX)  # fmt: skip
    return again


def _replaced(
    case: Case, every: dict, asks: dict, ingest: str, entry: dict, into: set
) -> bool:
    """Whether the same ingest, run again later into the same indices, ended
    whole: one run again over a file it failed on."""
    at = case.order.get(id(entry), ())
    return any(
        other != ingest and not _whole(o)
        and into <= {str(i) for i in o.get("indices") or []}
        and case.order.get(id(later), ()) > at
        for other in asks.get(_asked(case, ingest), []) for later, o in every[other]
    )  # fmt: skip


def _searched_ingests(case: Case, e: dict, s: dict) -> list[dict] | None:
    """The ingests a search that found nothing searched, from the file saved
    beside its reply (`ingests_file`), with the hash and count its entry
    recorded; None when it isn't that file."""
    f = s.get("ingests_file") if isinstance(s.get("ingests_file"), dict) else {}
    rows = _saved_json(relocated(case, e, f.get("path")), f.get("sha256"))
    if not isinstance(rows, list) or len(rows) != _n(f.get("count")):
        return None
    return rows if all(isinstance(i, dict) for i in rows) else None


def _saved_json(path, sha256):
    """A saved reply decoded, when it still has its recorded SHA-256; else None."""
    try:
        if os.path.getsize(path) > _QUOTE_FILE_CAP:
            return None
        data = read_regular(path)
        if not sha256 or hashlib.sha256(data).hexdigest() != sha256:
            return None
        return json.loads(data.decode("utf-8", errors="surrogateescape"))
    except (OSError, TypeError, ValueError, NotRegularFile):
        return None


def _match_back(
    case: Case, e: dict, line: bytes, docs: list[dict], quote: list[str]
) -> Trace:
    """Each quoted line in a returned record; only those records are followed.
    A line is in a record when it is in one of its values, or is a whole line
    of the record as the reply showed it (its evidence fields, or one
    enrichment group's). A quote with a JSON line (`"field": value`, a brace)
    counts only when its lines appear together and in order in one record as
    shown, and only those records are followed; bare values follow the
    records holding every line, when any does. A line only of the reply's own
    (`"total": 2`) speaks for every record it returned, and the other checks
    still run. A line found only in a record's enrichment fields also links to
    the operation that wrote them: reference data, annotated, never the grade."""
    aid = e["audit_id"]
    try:
        path = relocated(case, e, e["response"]["path"])
        returned = json.loads(read_regular(path).decode("utf-8"))
    except (OSError, ValueError, KeyError, TypeError):
        returned = {}
    listed = isinstance(returned, dict) and isinstance(returned.get("results"), list)
    records = [
        r
        for r in (returned["results"] if listed else [returned])
        if isinstance(r, dict)
    ]
    top = (
        set(_rendered({k: v for k, v in returned.items() if k != "results"}))
        if listed
        else set()
    )
    # each record as the reply showed it, one line each, to find a quote's lines in
    texts = ["\n" + "\n".join(_rendered(r)) + "\n" for r in records]

    def groups(
        r,
    ):  # each record's lines as shown: its evidence fields, each enrichment group
        parts = [{k: v for k, v in r.items() if k.split(".")[0] not in _ENRICHMENT}]
        parts += [
            {k: v for k, v in r.items() if k.split(".")[0] == g} for g in _ENRICHMENT
        ]
        names = ["evidence", *_ENRICHMENT]
        return [
            (n, set(_rendered(sub))) for n, sub in zip(names, parts, strict=True) if sub
        ]

    grouped = [(r, groups(r)) for r in records]
    # each record's values, and all of them in one string: a line is looked
    # for once per record, and its fields only in a record that holds it
    flats = [
        (r, flat, "\0".join(v for _f, v in flat))
        for r in records
        for flat in [_flat(r)]
    ]
    by_key = {(d.get("_index"), d.get("_id")): d for d in docs}
    followed, enriched, summary = (
        {},
        {},
        False,
    )  # enriched: record -> the groups matched
    per_line = []  # (quoted line, its hits)
    block = []  # the quoted lines that are a record's, braces included, in order
    for q in quote:
        if _bare(q) in _STRUCTURAL:
            block.append(q)  # a brace names no record, but is part of what was shown
            continue
        hits = [
            (r, f)
            for r, flat, joined in flats
            if q in joined
            for f, v in flat
            if q in v
        ]
        hits += [(r, g) for r, gl in grouped for g, lines in gl if _bare(q) in lines]
        if not hits:
            if _bare(q) in top:
                summary = True
                continue
            return _unverified(f"{q!r} is in no record {aid} returned")
        per_line.append((q, hits))
        block.append(q)
    last = block[-1] if block else ""
    if last.startswith('"') and '": ' in last and _bare(last).endswith(("{", "[")):
        # an opener claims the object or list it opens: it needs its child quoted
        return _unverified(f"{last!r} isn't followed by a line it opens: quote the lines "
                           "under it too")  # fmt: skip
    if len(block) > 1 and any(_bare(q) in _STRUCTURAL or (q.startswith('"') and '": ' in q)
                              for q in block):  # fmt: skip
        # JSON lines count only as shown: together, in order, in one record
        wanted = "\n" + "\n".join(_bare(q) for q in block) + "\n"
        whole = {
            id(r) for r, text in zip(records, texts, strict=True) if wanted in text
        }
        if not whole:
            return _unverified(
                f"lines don't appear together in one returned record ({aid})"
            )
    else:
        # bare values: the records holding every line, when any does, are
        # followed, not every record sharing one of them
        whole = (set.intersection(*[{id(r) for r, _f in h} for _q, h in per_line])
                 if per_line else set())  # fmt: skip
    for _q, hits in per_line:
        if whole:
            hits = [(r, f) for r, f in hits if id(r) in whole]
        ev = [r for r, f in hits if f.split(".")[0] not in _ENRICHMENT]
        for r in ev or [r for r, _f in hits]:
            d = by_key.get((r.get("_index"), r.get("_id")))
            if d is None:
                return _broken("no-results-recorded", f"{aid} didn't record the "
                               f"record {r.get('_id')} it returned", _FIX_EXAMINER.format(
                                   "a query returned a record it didn't record"))  # fmt: skip
            key = (d.get("_index"), d.get("_id"))
            followed[key] = d
            if not ev:
                enriched.setdefault(key, set()).update(
                    f.split(".")[0] for hit, f in hits if hit is r
                )
    if summary:  # a line of the reply's own speaks for every record it returned
        params = e.get("params") if isinstance(e.get("params"), dict) else {}
        if (unrecorded := _summary_break(e, params)) is not None:
            return unrecorded
        followed.update(by_key)
    t = _follow(
        case, e, line, [(d.get("ingest_audit_id", ""), d) for d in followed.values()]
    )
    counted = returned.get("total") if listed else None
    if (summary and isinstance(counted, int) and counted > len(records)
            and _WORST.index(t.grade) > _WORST.index("AMBIGUOUS")):  # fmt: skip
        t = Trace("AMBIGUOUS", t.root, t.roots, t.links, t.candidates, None,
                  f"{aid} counted {counted} records and returned {len(records)}: "
                  "the ones not returned aren't traced")  # fmt: skip
    return _reference_steps(case, e, t, followed, enriched)


def _reference_steps(
    case: Case, e: dict, t: Trace, followed: dict, enriched: dict
) -> Trace:
    """Each followed record's enrichment groups (`enriched`: record key -> the
    groups) linked to the step that wrote each: reference data, annotated,
    never the grade. BROKEN when no recorded step wrote one, AMBIGUOUS when a
    step's id is on several entries."""
    notes = []
    for key, groups in enriched.items():  # each record's own steps, per group matched
        d = followed[key]
        for group in sorted(groups):
            ops = _group_ops(d.get("enrichment"), group)
            if not ops:
                return _broken("reference-not-recorded", f"{e['audit_id']}: record "
                               f"{d.get('_id')}'s {group} data names no step that wrote it",
                               "enrich again, then query and cite that", links=t.links)  # fmt: skip
            for op in ops:
                found = case.by_id.get(op) or []
                if not found:
                    return _broken("reference-not-recorded", f"{e['audit_id']}: record "
                                   f"{d.get('_id')}'s {group} data is from {op}, which "
                                   "isn't recorded", "enrich again, then query and cite that",
                                   links=t.links)  # fmt: skip
                if (twice := _one_entry(case, op)) is not None:
                    # the worse grade stands, with the evidence's links
                    if _WORST.index(t.grade) < _WORST.index("AMBIGUOUS"):
                        t.candidates += twice.candidates
                        return t
                    return Trace("AMBIGUOUS", t.root, t.roots, t.links,
                                 t.candidates + twice.candidates, None, twice.reason)  # fmt: skip
                link = _reference_link(case, *found[0])
                if link not in t.links:  # one step enriching several records links once
                    t.links.append(link)
                ref = link["reference"]
                notes.append(f"reference: {ref['source'] or found[0][0].get('tool', '')}, "
                             f"{ref['source_version'] or 'version not recorded'}, op {op}")  # fmt: skip
    if notes:
        t.reason = "; ".join([t.reason, *notes] if t.reason else notes)
    return t


def _group_ops(groups, group: str) -> list[str]:
    """The step ids a returned record names for one enrichment group."""
    v = groups.get(group) if isinstance(groups, dict) else None
    return [v] if isinstance(v, str) else [x for x in v or [] if isinstance(x, str)]


def _follow(
    case: Case, e: dict, line: bytes, follow: list, seen: frozenset = frozenset()
) -> Trace:
    """Each followed record's ingest traced to its roots, its recorded original
    compared with them. Each ingest is traced once: its links, then the query's
    own link for each record that resolved through it, ingests in the order
    their first record came."""
    if not follow:
        return _broken("no-results-recorded", f"{e['audit_id']}: no returned record "
                       "was followed")  # fmt: skip
    traces, traced, records = [], {}, {}
    for ingest, doc in follow:
        if ingest not in traced:
            traced[ingest] = trace_op(case, ingest, seen) if ingest else _broken(
                "no-results-recorded", f"{e['audit_id']} returned a record with no ingest",
                _FIX_REINGEST)  # fmt: skip
        t = replace(traced[ingest])  # a record's own checks stay its own
        if (t.grade == "BROKEN" and (t.break_ or {}).get("kind") == "no-recorded-origin"
                and doc is not None and not doc.get("content_hash")
                and _COUNTER_ID.search(ingest)):  # fmt: skip
            # an ingest whose id ends in a counter ran before 0.6.4, and a
            # record with no content hash was never stamped: not made outside
            # recorded tools, but indexed with no provenance to follow
            old = _broken("recorded-before-0.6.4", f"record {doc.get('_id')} ({ingest}) "
                          "was indexed before 0.6.4 and carries no provenance",
                          _FIX_REINGEST,
                          reason=f"{BEFORE_064}: this record was indexed before 0.6.4 and "
                          "carries no provenance; re-ingest its source in 0.6.4 to trace it")  # fmt: skip
            t.break_, t.reason = old.break_, old.reason  # its links and roots stay
        if doc is not None and t.grade in ("FULL", "DECLARED"):
            original = doc.get("original_sha256")
            stamped = {original} if isinstance(original, str) else set(original or [])
            reached = {r.get("sha256") for r in t.roots}
            # Ingest stamps a folder member's records with the folder's
            # manifest hash: a root reached through that manifest is named by it
            manifests = {r["path"]: r.get("manifest_sha256", "")
                         for r in case.roots if r.get("kind") == "folder"}  # fmt: skip
            by_folder = {manifests.get(r["folder"], "") if r.get("folder")
                         else r.get("sha256") for r in t.roots}  # fmt: skip
            if stamped - {""} and stamped not in (reached, by_folder):
                t = _broken("stamp-mismatch", f"record {doc.get('_id')} is stamped as from "
                            f"{sorted(stamped)}, but its chain reaches {sorted(reached)}",
                            _FIX_EXAMINER.format("a record's stamp names other evidence "
                                                 "than its chain reaches"), links=t.links)  # fmt: skip
        traces.append(t)
        link = _link(
            "recorded-id",
            {"path": "", "sha256": ""},
            {"path": "", "sha256": ""},
            e,
            line,
            case,
        )
        if doc is not None:
            link["document"] = {"_index": doc.get("_index", ""), "_id": doc.get("_id", ""),
                                "content_hash": doc.get("content_hash", "")}  # fmt: skip
        records.setdefault(ingest, []).append(link)
    links = [link for ingest, t in traced.items() for link in t.links + records[ingest]]
    # of equally bad records, one indexed before 0.6.4 never hides another break
    worst = min(traces, key=lambda t: (_WORST.index(t.grade),
                                       (t.break_ or {}).get("kind") == "recorded-before-0.6.4"))  # fmt: skip
    roots = list({r["path"]: r for t in traces for r in t.roots}.values())
    if worst.grade != "FULL":
        return Trace(worst.grade, worst.root, roots, links, worst.candidates,
                     worst.break_, worst.reason)  # fmt: skip
    return Trace("FULL", roots[0], roots, links)


def finding_grade(artifacts: list[Trace]) -> str:
    """A finding's grade: the worst of its evidence artifacts. Reference
    artifacts (threat intel, baselines, enrichment) are left out when there's
    evidence; a finding with no artifacts is DECLARED. Never PARTIAL."""
    evidence = [t for t in artifacts if (t.break_ or {}).get("kind") != "reference"]
    graded = evidence or artifacts
    if not graded:
        return "DECLARED"
    return min((t.grade for t in graded), key=ARTIFACT_GRADES.index)
