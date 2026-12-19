"""Hash-chained, tamper-evident audit log with TSA anchoring (spec section 10)."""
from __future__ import annotations

import base64
import datetime as dt
import json
import threading
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.crypto.canonical import canonicalize, sha512_hex
from app.db.models import AuditEntry
from app.timestamp.tst_validate import TimestampInvalid, validate_tst

GENESIS = "0" * 128

ACTIONS = {
    "LOGIN_SUCCESS", "LOGIN_FAILURE", "MFA_SUCCESS", "MFA_FAILURE", "ACCOUNT_LOCKED", "LOGOUT",
    "TOKEN_REFRESHED", "HOLDER_ACTIVATED", "DOCUMENT_ISSUED", "DOCUMENT_ISSUE_FAILED",
    "DOCUMENT_REVOKED", "DOCUMENT_DOWNLOADED", "TIMESTAMP_OBTAINED", "TIMESTAMP_FAILED",
    "AUDIT_ANCHOR_TIMESTAMPED", "KEY_GENERATED", "KEY_LOADED", "KEY_ROTATED", "KEY_REVOKED",
    "OFFICER_CREATED", "OFFICER_DISABLED", "ROLE_CHANGED", "CONFIG_CHANGED", "SERVICE_STARTED",
    "SERVICE_STOPPED", "ADMIN_CREATED", "USER_MFA_RESET", "USER_DEACTIVATED", "USER_REACTIVATED",
    "ACTIVATION_CODE_REISSUED", "USER_KEY_GENERATED", "USER_KEY_REGISTERED", "USER_KEY_REVOKED",
    "SIGNING_KEY_REQUESTED", "REAUTH_FAILURE", "OTP_SENT", "SECRET_KEY_SENT", "SECRET_KEY_SEND_FAILED",
    "PASSWORD_CHANGED", "OFFICER_CODE_VIEWED",
    "ADMIN_CONTACTS_CHANGED", "CONSENT_REQUESTED", "CONSENT_GRANTED", "CONSENT_DENIED",
}


def _now_iso() -> str:
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.") + \
        f"{dt.datetime.now(dt.UTC).microsecond // 1000:03d}Z"


def compute_hash(prev_hash: str, entry_without_hash: dict) -> str:
    return sha512_hex(prev_hash.encode("ascii") + canonicalize(entry_without_hash))


@dataclass
class ChainReport:
    ok: bool
    entries: int
    first_broken_seq: int | None = None
    reason: str | None = None
    anchors_checked: int = 0
    head_hash: str | None = None

    def as_dict(self) -> dict:
        return self.__dict__.copy()


class AuditService:
    def __init__(self, session_factory: Callable[[], Session], logs_dir: Path):
        self._sf = session_factory
        self.logs_dir = Path(logs_dir)
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    # ----- writing ---------------------------------------------------------
    def log(self, action: str, outcome: str = "SUCCESS", *, actor: dict | None = None,
            target: dict | None = None, details: dict | None = None,
            request_id: str | None = None) -> dict:
        if action not in ACTIONS:
            raise ValueError(f"unknown audit action {action}")
        with self._lock, self._sf() as s:
            last = s.execute(select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(1)).scalar()
            seq = (last.seq + 1) if last else 1
            prev = last.entry_hash if last else GENESIS
            entry = {
                "seq": seq,
                "event_id": uuid.uuid4().hex,
                "timestamp": _now_iso(),
                "action": action,
                "outcome": outcome,
                "actor": actor,
                "target": target,
                "details": details or {},
                "request_id": request_id,
                "prev_hash": prev,
            }
            entry_hash = compute_hash(prev, entry)
            row = AuditEntry(
                seq=seq, timestamp=entry["timestamp"], action=action, outcome=outcome,
                actor_user_id=(actor or {}).get("user_id"), actor_username=(actor or {}).get("username"),
                doc_id=(target or {}).get("doc_id"),
                entry_json=json.dumps(entry, sort_keys=True, separators=(",", ":")),
                prev_hash=prev, entry_hash=entry_hash,
            )
            s.add(row)
            s.commit()
            full = {**entry, "entry_hash": entry_hash}
            self._append_file(full)
            return full

    def _append_file(self, full: dict) -> None:
        day = full["timestamp"][:10]
        path = self.logs_dir / f"audit-{day}.jsonl"
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(full, sort_keys=True, separators=(",", ":")) + "\n")
            f.flush()

    # ----- reading ---------------------------------------------------------
    def head(self) -> tuple[int, str] | None:
        with self._sf() as s:
            last = s.execute(select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(1)).scalar()
            return (last.seq, last.entry_hash) if last else None

    def search(self, *, actor: str | None = None, action: str | None = None, doc_id: str | None = None,
               since: str | None = None, until: str | None = None, limit: int = 100,
               offset: int = 0) -> list[dict]:
        with self._sf() as s:
            q = select(AuditEntry).order_by(AuditEntry.seq.desc())
            if actor:
                q = q.where((AuditEntry.actor_username == actor) | (AuditEntry.actor_user_id == actor))
            if action:
                q = q.where(AuditEntry.action == action)
            if doc_id:
                q = q.where(AuditEntry.doc_id == doc_id)
            if since:
                q = q.where(AuditEntry.timestamp >= since)
            if until:
                q = q.where(AuditEntry.timestamp <= until)
            rows = s.execute(q.limit(min(limit, 1000)).offset(offset)).scalars().all()
            return [self._row_dict(r) for r in rows]

    def iter_all(self) -> Iterator[dict]:
        with self._sf() as s:
            for r in s.execute(select(AuditEntry).order_by(AuditEntry.seq)).scalars():
                yield self._row_dict(r)

    @staticmethod
    def _row_dict(r: AuditEntry) -> dict:
        e = json.loads(r.entry_json)
        e["entry_hash"] = r.entry_hash
        return e

    def export_jsonl(self) -> Iterator[str]:
        for e in self.iter_all():
            yield json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n"

    # ----- anchoring -------------------------------------------------------
    def anchor_head(self, timestamp_service, *, actor: dict | None = None) -> dict | None:
        """Timestamp the current chain head with the TSA (the head is itself a SHA-512 digest)."""
        h = self.head()
        if h is None:
            return None
        seq, head_hash = h
        try:
            res = timestamp_service.stamp_digest(bytes.fromhex(head_hash))[0]
        except Exception as e:  # noqa: BLE001
            self.log("TIMESTAMP_FAILED", "FAILURE", actor=actor,
                     details={"purpose": "audit_anchor", "error": type(e).__name__})
            return None
        return self.log("AUDIT_ANCHOR_TIMESTAMPED", actor=actor, details={
            "anchored_seq": seq, "anchored_hash": head_hash,
            "tst": base64.b64encode(res.token).decode(), "tsa": res.tsa,
            "tst_gen_time": res.info.gen_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
        })

    # ----- verification ----------------------------------------------------
    def verify_chain(self, tsa_roots: list | None = None) -> ChainReport:
        prev = GENESIS
        expected_seq = 1
        n = 0
        anchors = 0
        by_seq: dict[int, str] = {}
        with self._sf() as s:
            rows = s.execute(select(AuditEntry).order_by(AuditEntry.seq)).scalars().all()
        for r in rows:
            n += 1
            if r.seq != expected_seq:
                return ChainReport(False, n, expected_seq, "sequence gap or reorder")
            try:
                entry = json.loads(r.entry_json)
            except ValueError:
                return ChainReport(False, n, r.seq, "entry is not valid JSON")
            if entry.get("seq") != r.seq or entry.get("prev_hash") != prev or r.prev_hash != prev:
                return ChainReport(False, n, r.seq, "prev_hash link broken")
            if compute_hash(prev, entry) != r.entry_hash:
                return ChainReport(False, n, r.seq, "entry hash mismatch (entry was modified)")
            if (r.action != entry.get("action") or r.doc_id != (entry.get("target") or {}).get("doc_id")
                    or r.actor_user_id != (entry.get("actor") or {}).get("user_id")):
                return ChainReport(False, n, r.seq, "indexed columns differ from signed entry")
            by_seq[r.seq] = r.entry_hash
            if r.action == "AUDIT_ANCHOR_TIMESTAMPED":
                d = entry["details"]
                if by_seq.get(d["anchored_seq"]) != d["anchored_hash"]:
                    return ChainReport(False, n, r.seq, "anchor does not match chain entry")
                if tsa_roots is not None:
                    try:
                        info = validate_tst(base64.b64decode(d["tst"]), bytes.fromhex(d["anchored_hash"]),
                                            tsa_roots)
                        ts = entry["timestamp"][:19] + "Z"
                        if info.gen_time > dt.datetime.fromisoformat(ts.replace("Z", "+00:00")) + \
                                dt.timedelta(minutes=5):
                            return ChainReport(False, n, r.seq, "anchor timestamp is after the entry")
                    except (TimestampInvalid, ValueError, KeyError):
                        return ChainReport(False, n, r.seq, "anchor timestamp invalid")
                anchors += 1
            prev = r.entry_hash
            expected_seq += 1
        # the append-only file copy must agree with the DB
        file_err = self._compare_files({r.seq: r.entry_hash for r in rows})
        if file_err:
            return ChainReport(False, n, file_err[0], file_err[1], anchors, prev)
        return ChainReport(True, n, None, None, anchors, prev if n else None)

    def _compare_files(self, db_hashes: dict[int, str]) -> tuple[int, str] | None:
        seen: dict[int, str] = {}
        for p in sorted(self.logs_dir.glob("audit-*.jsonl")):
            for line in p.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                try:
                    e = json.loads(line)
                    seen[e["seq"]] = e["entry_hash"]
                except (ValueError, KeyError):
                    return (0, f"unreadable line in {p.name}")
        for seq, h in seen.items():
            if db_hashes.get(seq) != h:
                return (seq, "DB and JSONL file differ (entry missing or modified in DB)")
        for seq in db_hashes:
            if seq not in seen:
                return (seq, "entry missing from JSONL file")
        return None


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()
