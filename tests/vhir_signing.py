"""Sign a test case's APPROVED items, as vhir's approve command does.

Rows whose subject isn't signing (reports, the portal's views) still need
approvals that verify, because only verified approvals count as approved.
This signs every APPROVED item with one fresh key into the (redirected) box
chain and stamps `approved_by`/`approved_at` from the signed line. A copy of
vhir's own test helper (its tests aren't installed).
"""

from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from vhir_cli import keys, ledger, verification
from vhir_cli.case_io import load_case_meta, signed_text

AT = "2026-10-08T10:00:00+00:00"
_FILES = (
    ("findings.json", "finding"),
    ("timeline.json", "timeline"),
    ("iocs.json", "ioc"),
)
_KEYS: dict[tuple[str, str], Ed25519PrivateKey] = {}
# What vhir's approving paths sign for an item that records no chain (as
# every test item here): the approval checks don't apply
NOT_CHECKED = {"result": "not-applicable", "items": []}


def _rewrite(path: Path, items: list) -> None:
    mode = path.stat().st_mode
    path.chmod(0o644)
    path.write_text(json.dumps(items, indent=2))
    path.chmod(mode)


HELD_REASON = "test signing key, held here"


def hold(examiner: str, public_b64: str) -> None:
    """Record a signing key as held here (a retired record, not a restore), as
    an approving examiner's key is: an approval signed with a key this box
    doesn't hold, and that no pin covers, reads UNANCHORED."""
    data = keys.load(examiner) or keys.public_only()
    if keys.add_retired(data, public_b64, HELD_REASON):
        keys.save(examiner, data)


def sign_approved(
    case_dir: Path, examiner: str = "tester", *, held: bool = True
) -> Ed25519PrivateKey:
    """Sign every APPROVED item; returns the key that signed them. The key is
    held here unless `held` is False (an approval this box can't anchor)."""
    case_id = load_case_meta(case_dir).get("case_id") or case_dir.name
    key = _KEYS.setdefault((str(case_dir), examiner), Ed25519PrivateKey.generate())
    pub = keys.b64(keys.public_raw(key))
    if held:
        hold(examiner, pub)
    ledger.LEDGER_DIR.mkdir(parents=True, exist_ok=True)
    for name, kind in _FILES:
        path = case_dir / name
        if not path.exists():
            continue
        items = json.loads(path.read_text())
        approved = [
            i for i in items if isinstance(i, dict) and i.get("status") == "APPROVED"
        ]
        for item in approved:
            item["approved_by"] = examiner
            item["approved_at"] = AT
        decisions = [
            {"item_id": i["id"], "type": kind, "decision": "approve",
             "status_after": "APPROVED", "coupled_from": None,
             "content_snapshot": signed_text(i, kind),
             **({"checks": NOT_CHECKED} if kind != "ioc" else {})}
            for i in approved
        ]  # fmt: skip
        if not decisions:
            continue
        bodies = ledger.prepare(case_id, decisions, examiner, pub, "cli", AT)
        with ledger.case_lock(case_id) as lock:
            ledger.commit(lock, bodies, [ledger.sign_body(b, key) for b in bodies], pub)
        _rewrite(path, items)
    return key


def approve_under_0_6(case_dir: Path, ids, examiner: str = "tester") -> None:
    """Items approved under 0.6 (before signing): APPROVED, with a 0.6 line
    in the (redirected) 0.6 file. The case has no signed line."""
    case_id = load_case_meta(case_dir).get("case_id") or case_dir.name
    verification.VERIFICATION_DIR.mkdir(parents=True, exist_ok=True)
    for name, kind in _FILES:
        path = case_dir / name
        if not path.exists():
            continue
        items = json.loads(path.read_text())
        for item in items:
            if isinstance(item, dict) and item.get("id") in ids:
                item.update(status="APPROVED", approved_by=examiner, approved_at=AT)
                with open(
                    verification.VERIFICATION_DIR / f"{case_id}.jsonl", "a"
                ) as fh:
                    fh.write(json.dumps({
                        "finding_id": item["id"], "type": kind, "hmac": "00",
                        "hmac_version": 2, "content_snapshot": signed_text(item, kind, 0),
                        "approved_by": examiner, "approved_at": AT, "case_id": case_id,
                    }) + "\n")  # fmt: skip
        _rewrite(path, items)
