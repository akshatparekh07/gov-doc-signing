"""Signed bulk revocation status list (verifiers never query single documents)."""
from __future__ import annotations

import datetime as dt
import threading
from collections.abc import Callable
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.crypto import jws
from app.db.models import Document

ISSUER_ID = "DEMO-GOV-AUTH"


@dataclass
class StatusList:
    token: str
    iat: dt.datetime
    exp: dt.datetime
    revoked: frozenset[str]


class StatusService:
    def __init__(self, session_factory: Callable[[], Session], signer_provider, ttl_days: int,
                 clock: Callable[[], dt.datetime]):
        self._sf = session_factory
        self._signer = signer_provider  # callable -> Signer | None
        self._ttl = dt.timedelta(days=ttl_days)
        self._clock = clock
        self._cached: StatusList | None = None
        self._lock = threading.Lock()

    def invalidate(self) -> None:
        with self._lock:
            self._cached = None

    def current(self) -> StatusList:
        with self._lock:
            now = self._clock()
            c = self._cached
            if c is not None and now < c.exp - self._ttl / 2:
                return c
            signer = self._signer()
            if signer is None:
                raise RuntimeError("signing key not loaded")
            with self._sf() as s:
                ids = sorted(s.execute(select(Document.doc_id).where(Document.status == "REVOKED"))
                             .scalars().all())
            iat = now.replace(microsecond=0)
            exp = iat + self._ttl
            payload = {
                "v": 1, "type": "REVOCATION_STATUS_LIST", "issuer": ISSUER_ID,
                "iat": iat.strftime("%Y-%m-%dT%H:%M:%SZ"), "exp": exp.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "revoked": ids,
            }
            token = jws.sign_jws(payload, signer, typ=jws.TYP_STATUS)
            self._cached = StatusList(token, iat, exp, frozenset(ids))
            return self._cached

    def revoked_ids_verified(self, trust) -> frozenset[str]:
        """Re-verify our own list against the trust store before relying on it."""
        sl = self.current()
        parsed = jws.parse_jws(sl.token)
        cert = trust.get_issuer_cert(parsed.header.get("kid", ""))
        if cert is None or not trust.chains_to_root(cert) or not jws.verify_signature(
                parsed, cert.public_key()):
            raise RuntimeError("status list signature invalid")
        return sl.revoked
