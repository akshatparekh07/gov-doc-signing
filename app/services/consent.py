"""Holder consent: an officer sees a document's full details only after the holder reads out a one-time code
that was sent to the phone number on file for the document holder."""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import secrets
import uuid
from contextvars import ContextVar

from sqlalchemy import func, select

from app.core.errors import Conflict, NotFound, TooManyRequests, Unauthorized
from app.db.models import ConsentChallenge, Document, User

CONSENT_TTL_S = 180
MAX_TRIES = 3
MAX_REQUESTS_PER_HOUR = 4  # per document: stops an officer from pestering a holder with codes

# officer_id sentinel for a consent request started from the public QR verdict page (/v/<token>), where there
# is no logged-in officer. The holder's one-time code is still the gate; this only records who asked.
PUBLIC_REQUESTER = "public-verify-link"

# Set only while an officer's confirmed request is being answered; the verifier then returns everything.
FULL_DISCLOSURE: ContextVar[bool] = ContextVar("full_disclosure", default=False)

# What a roadside verifier sees without the holder's consent. The current policy makes every printed field
# public (including the home address), so nothing is redacted and redact() marks the result "full". The set
# and redact() are kept so a stricter policy can drop fields later and re-enable the consent reveal.
BASIC_KEYS = {"doc_id", "doc_type", "licence_number", "passport_number", "id_number", "card_number", "family_name",
              "given_names", "date_of_birth", "sex", "height_cm", "eye_colour", "conditions", "nationality",
              "place_of_birth", "region", "address", "licence_classes", "issue_date", "expiry_date", "photo"}


def mask_phone(phone: str) -> str:
    return phone[:2] + "•" * max(0, len(phone) - 6) + phone[-4:] if len(phone) > 6 else "••••"


def redact(out: dict) -> dict:
    """Public roadside view. Keeps only BASIC_KEYS. With the current policy every field is public, so nothing
    is dropped and the result is marked "full" (no consent reveal is offered). If a stricter policy drops a
    field, the result is marked "basic" and the holder-consent reveal is offered for the hidden fields."""
    doc = out.get("document")
    if doc is not None:
        kept = {k: v for k, v in doc.items() if k in BASIC_KEYS}
        if len(kept) == len(doc):
            out["disclosure"] = "full"
        else:
            out["document"] = kept
            out["disclosure"] = "basic"
            if "derived" in out:
                out["derived"] = {k: v for k, v in out["derived"].items() if k.startswith("age_over")}
    return out


class ConsentService:
    def __init__(self, ctx):
        self.ctx = ctx
        self._key = hmac.new(ctx.settings.vault_key if isinstance(ctx.settings.vault_key, bytes)
                             else str(ctx.settings.vault_key).encode(), b"consent-code", hashlib.sha256).digest()

    def _h(self, cid: str, code: str) -> str:
        return hmac.new(self._key, f"{cid}|{code}".encode(), hashlib.sha256).hexdigest()

    def request(self, officer: dict, doc_id: str, request_id: str | None, ip: str | None) -> dict:
        ctx = self.ctx
        actor = {"user_id": officer["user_id"], "username": officer.get("username"), "role": "officer",
                 "source_ip": ip}
        now = ctx.now()
        with ctx.session() as s:
            d = s.get(Document, doc_id)
            if d is None:
                raise NotFound("document not found")
            holder = s.get(User, d.holder_id)
            phone = holder.phone if holder else None
            tg = holder.telegram_chat_id if holder else None
            if not phone:
                ctx.audit.log("CONSENT_DENIED", "FAILURE", actor=actor, target={"doc_id": doc_id},
                              details={"reason": "no holder phone"}, request_id=request_id)
                raise Conflict("This document has no phone number on file, so the holder cannot give consent here.",
                               "HOLDER_PHONE_MISSING")
            recent = s.execute(select(func.count()).select_from(ConsentChallenge).where(
                ConsentChallenge.doc_id == doc_id,
                ConsentChallenge.created_at > now - dt.timedelta(hours=1))).scalar() or 0
            if recent >= MAX_REQUESTS_PER_HOUR:
                raise TooManyRequests("Too many codes were requested for this document. Try again later.")
            for old in s.execute(select(ConsentChallenge).where(ConsentChallenge.doc_id == doc_id,
                                                                ConsentChallenge.used.is_(False))).scalars():
                old.used = True
            cid = uuid.uuid4().hex
            code = f"{secrets.randbelow(10**6):06d}"
            s.add(ConsentChallenge(id=cid, doc_id=doc_id, officer_id=officer["user_id"], holder_id=d.holder_id,
                                   code_hash=self._h(cid, code),
                                   expires_at=now + dt.timedelta(seconds=CONSENT_TTL_S)))
            s.commit()
        ctx.auth.notifier.send_phone_code(phone, code, CONSENT_TTL_S, tg)
        ctx.audit.log("CONSENT_REQUESTED", actor=actor, target={"doc_id": doc_id},
                      details={"sent_to": mask_phone(phone)}, request_id=request_id)
        return {"challenge_id": cid, "sent_to": mask_phone(phone), "expires_in": CONSENT_TTL_S}

    def confirm(self, officer: dict, challenge_id: str, code: str, request_id: str | None, ip: str | None) -> dict:
        ctx = self.ctx
        actor = {"user_id": officer["user_id"], "username": officer.get("username"), "role": "officer",
                 "source_ip": ip}
        now = ctx.now()
        with ctx.session() as s:
            ch = s.get(ConsentChallenge, challenge_id)
            if ch is None or ch.officer_id != officer["user_id"]:
                raise Unauthorized("invalid code")
            if ch.used or ch.expires_at < now or ch.attempts >= MAX_TRIES:
                raise Unauthorized("this code has expired. Ask the holder for a new one")
            ch.attempts += 1
            ok = code.isdigit() and len(code) == 6 and hmac.compare_digest(self._h(ch.id, code), ch.code_hash)
            if not ok:
                s.commit()
                ctx.audit.log("CONSENT_DENIED", "FAILURE", actor=actor, target={"doc_id": ch.doc_id},
                              details={"reason": "wrong code"}, request_id=request_id)
                raise Unauthorized("invalid code")
            ch.used = True  # one code, one look
            doc_id = ch.doc_id
            d = s.get(Document, doc_id)
            vault_pdf = d.vault_pdf if d else None
            s.commit()
        if vault_pdf is None:
            raise NotFound("document not found")
        pdf = ctx.vault.get(vault_pdf)
        token = FULL_DISCLOSURE.set(True)
        try:
            result = ctx.verification.verify_pdf(pdf)
        finally:
            FULL_DISCLOSURE.reset(token)
        result["disclosure"] = "full"
        ctx.audit.log("CONSENT_GRANTED", actor=actor, target={"doc_id": doc_id}, request_id=request_id)
        return result

    # --- public QR verdict page (/v/<token>): same holder-code gate, no logged-in officer ------------------
    def request_public(self, doc_id: str, request_id: str | None, ip: str | None) -> dict:
        """Send the holder a one-time code so a roadside verifier (who scanned the QR) can see full details.
        The QR token already proves the verifier has the licence in hand; the holder's code is still required."""
        ctx = self.ctx
        actor = {"role": "public", "source_ip": ip}
        now = ctx.now()
        with ctx.session() as s:
            d = s.get(Document, doc_id)
            if d is None:
                raise NotFound("document not found")
            holder = s.get(User, d.holder_id)
            phone = holder.phone if holder else None
            tg = holder.telegram_chat_id if holder else None
            if not phone:
                ctx.audit.log("CONSENT_DENIED", "FAILURE", actor=actor, target={"doc_id": doc_id},
                              details={"reason": "no holder phone"}, request_id=request_id)
                raise Conflict("This document has no phone number on file, so the holder cannot give consent here.",
                               "HOLDER_PHONE_MISSING")
            recent = s.execute(select(func.count()).select_from(ConsentChallenge).where(
                ConsentChallenge.doc_id == doc_id,
                ConsentChallenge.created_at > now - dt.timedelta(hours=1))).scalar() or 0
            if recent >= MAX_REQUESTS_PER_HOUR:
                raise TooManyRequests("Too many codes were requested for this document. Try again later.")
            for old in s.execute(select(ConsentChallenge).where(ConsentChallenge.doc_id == doc_id,
                                                                ConsentChallenge.used.is_(False))).scalars():
                old.used = True
            cid = uuid.uuid4().hex
            code = f"{secrets.randbelow(10**6):06d}"
            s.add(ConsentChallenge(id=cid, doc_id=doc_id, officer_id=PUBLIC_REQUESTER, holder_id=d.holder_id,
                                   code_hash=self._h(cid, code),
                                   expires_at=now + dt.timedelta(seconds=CONSENT_TTL_S)))
            s.commit()
        ctx.auth.notifier.send_phone_code(phone, code, CONSENT_TTL_S, tg)
        ctx.audit.log("CONSENT_REQUESTED", actor=actor, target={"doc_id": doc_id},
                      details={"sent_to": mask_phone(phone), "via": "verify-link"}, request_id=request_id)
        return {"challenge_id": cid, "sent_to": mask_phone(phone), "expires_in": CONSENT_TTL_S}

    def confirm_public(self, doc_id: str, challenge_id: str, code: str, request_id: str | None,
                       ip: str | None) -> dict:
        """Check the holder's code for a challenge started from this document's QR link, and on success return
        the full, freshly verified document once. The challenge is bound to this doc_id and the public path."""
        ctx = self.ctx
        actor = {"role": "public", "source_ip": ip}
        now = ctx.now()
        with ctx.session() as s:
            ch = s.get(ConsentChallenge, challenge_id)
            if ch is None or ch.officer_id != PUBLIC_REQUESTER or ch.doc_id != doc_id:
                raise Unauthorized("invalid code")
            if ch.used or ch.expires_at < now or ch.attempts >= MAX_TRIES:
                raise Unauthorized("this code has expired. Ask the holder for a new one")
            ch.attempts += 1
            ok = code.isdigit() and len(code) == 6 and hmac.compare_digest(self._h(ch.id, code), ch.code_hash)
            if not ok:
                s.commit()
                ctx.audit.log("CONSENT_DENIED", "FAILURE", actor=actor, target={"doc_id": doc_id},
                              details={"reason": "wrong code"}, request_id=request_id)
                raise Unauthorized("invalid code")
            ch.used = True  # one code, one look
            d = s.get(Document, doc_id)
            vault_pdf = d.vault_pdf if d else None
            s.commit()
        if vault_pdf is None:
            raise NotFound("document not found")
        pdf = ctx.vault.get(vault_pdf)
        token = FULL_DISCLOSURE.set(True)
        try:
            result = ctx.verification.verify_pdf(pdf)
        finally:
            FULL_DISCLOSURE.reset(token)
        result["disclosure"] = "full"
        ctx.audit.log("CONSENT_GRANTED", actor=actor, target={"doc_id": doc_id},
                      details={"via": "verify-link"}, request_id=request_id)
        return result
