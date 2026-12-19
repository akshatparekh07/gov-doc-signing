"""Issuance flow (spec 8.1) and revocation flow (spec 8.2)."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import secrets
import uuid
from dataclasses import dataclass

from pydantic import ValidationError
from sqlalchemy import select

from app.core.errors import BadRequest, Conflict, NotFound, ServiceUnavailable, Unprocessable
from app.crypto import jws
from app.crypto.canonical import sha512, sha512_hex
from app.db.models import ActivationCode, Document, User
from app.pdf import embed, pades, render
from app.qr import codec
from app.schemas.payload import DOC_TYPES, PayloadV1, add_years
from app.services import verifylink
from app.services.photo import PhotoError, normalise_photo
from app.timestamp.tsa_client import TimestampUnavailable

ISSUER = {"id": "DEMO-GOV-AUTH", "name": "Demo Government Authority"}
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
REVOKE_REASONS = {"LOST", "STOLEN", "SUSPENDED", "DATA_ERROR", "SUPERSEDED"}


def check_digits(body: str) -> str:
    """Two-digit check (weighted sum mod 97) over the 8 licence-number characters."""
    total = sum((CROCKFORD.index(ch) + 1) * (i + 3) for i, ch in enumerate(body))
    return f"{total % 97:02d}"


def new_document_number(prefix: str = "DL") -> str:
    body = "".join(secrets.choice(CROCKFORD) for _ in range(8))
    return f"{prefix}-{body[:4]}-{body[4:]}-{check_digits(body)}"


def new_licence_number() -> str:
    return new_document_number("DL")


def licence_number_ok(num: str) -> bool:
    body = num[3:7] + num[8:12]
    return check_digits(body) == num[-2:]


@dataclass
class IssueResult:
    doc_id: str
    licence_number: str  # the document number of any type (kept under this name for compatibility)
    holder_id: str
    activation_code: str | None
    kid: str
    tsa: str
    tst_gen_time: str
    pdf_download_path: str
    qr_version: int
    doc_type: str = "DRIVERS_LICENCE"
    key_sent_to: str | None = None  # masked phone the secret key was texted to (then it is not shown to staff)


def _deliver_key(ctx, phone: str | None, code: str, holder_id: str, request_id: str | None) -> str | None:
    """Text the holder's secret key to the phone on the document, like an OTP.

    Returns the masked phone when it was sent. Returns None when there is no phone or delivery is not set up or
    failed; the caller then shows the key once to the officer instead, so the holder is never locked out.
    """
    from app.auth.service import mask_phone
    notifier = ctx.auth.notifier
    if not phone or not notifier.can_send():
        return None
    try:
        notifier.send_secret_key(phone, code)
    except ServiceUnavailable:
        ctx.audit.log("SECRET_KEY_SEND_FAILED", "FAILURE", actor={"user_id": holder_id, "role": "holder"},
                      request_id=request_id)
        return None
    ctx.audit.log("SECRET_KEY_SENT", actor={"user_id": holder_id, "role": "holder"}, request_id=request_id,
                  details={"channel": "phone"})
    return mask_phone(phone)


def _iso(t: dt.datetime) -> str:
    return t.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


LIFETIME = dt.timedelta(days=36500)  # activation codes do not expire; one holder, one secret key for life


class IssuanceService:
    def __init__(self, ctx):
        self.ctx = ctx

    # ------------------------------------------------------------------
    def issue(self, officer: dict, data, photo_raw: bytes, request_id: str | None,
              doc_type: str = "DRIVERS_LICENCE"):
        ctx = self.ctx
        signer = ctx.signer
        if signer is None:
            raise ServiceUnavailable("signing key is not loaded", "KEY_UNAVAILABLE")
        if ctx.trust.revoked_at(signer.kid) is not None:
            raise ServiceUnavailable("the issuing key has been revoked; rotate the key", "KEY_REVOKED")
        actor = {"user_id": officer["user_id"], "username": officer["username"], "role": officer["role"],
                 "mfa": True, "source_ip": officer.get("ip")}
        doc_id = str(uuid.uuid4())
        if doc_type not in DOC_TYPES:
            raise Unprocessable("unknown document type", "UNKNOWN_DOC_TYPE")
        target = {"doc_id": doc_id, "doc_type": doc_type}
        try:
            return self._issue(actor, officer, data, photo_raw, request_id, doc_id, target, doc_type)
        except (BadRequest, Unprocessable):
            ctx.audit.log("DOCUMENT_ISSUE_FAILED", "FAILURE", actor=actor, target=target,
                          details={"reason": "validation"}, request_id=request_id)
            raise
        except ServiceUnavailable:
            raise
        except Exception as e:  # noqa: BLE001
            ctx.audit.log("DOCUMENT_ISSUE_FAILED", "FAILURE", actor=actor, target=target,
                          details={"reason": type(e).__name__}, request_id=request_id)
            raise

    def _issue(self, actor, officer, data, photo_raw, request_id, doc_id, target, doc_type):
        ctx = self.ctx
        signer = ctx.signer
        now = ctx.now().replace(microsecond=0)
        today = now.date()

        # 1-3: validate, normalise, generate
        spec = DOC_TYPES[doc_type]
        if doc_type == "DRIVERS_LICENCE":
            classes_ok = set(ctx.settings.licence_classes)
            bad = [c for c in data.licence_classes if c not in classes_ok]
            if bad:
                raise Unprocessable(f"unknown licence class(es): {', '.join(bad)}")
        issue_date = data.issue_date or today
        expiry = data.expiry_date or add_years(issue_date, spec.default_years)
        try:
            photo, photo_hash = normalise_photo(photo_raw, ctx.settings.photo_checks)
        except PhotoError as e:
            raise Unprocessable(str(e), "INVALID_PHOTO") from e
        holder_phone = None
        if getattr(data, "holder_phone", None):
            from app.auth.service import clean_phone
            holder_phone = clean_phone(data.holder_phone)
        if ctx.settings.disclosure_mode == "consent":
            has_phone = holder_phone is not None
            if data.holder_id and not has_phone:
                with ctx.session() as s0:
                    h0 = s0.get(User, data.holder_id)
                    has_phone = bool(h0 and h0.phone)
            if not has_phone:
                raise Unprocessable("holder_phone is required: the holder's consent code is sent to this number "
                                    "when someone asks for the full details", "HOLDER_PHONE_REQUIRED")
        licence_number = new_document_number(spec.prefix)
        try:
            fields = data.model_dump(exclude={"holder_id", "holder_phone", "issue_date", "expiry_date"})
            subject = spec.subject_model(**{spec.number_field: licence_number, **fields,
                                            "issue_date": issue_date, "expiry_date": expiry})
        except ValidationError as e:
            raise Unprocessable("; ".join(f"{'.'.join(map(str, x['loc'])) or 'subject'}: {x['msg']}"
                                          for x in e.errors())) from e

        # 4: payload, canonicalize (JCS), sign (PS512)
        exp = dt.datetime.combine(expiry, dt.time(23, 59, 59), tzinfo=dt.UTC)
        payload = {
            "v": 1, "doc_id": doc_id, "doc_type": doc_type, "issuer": ISSUER,
            "subject": subject.model_dump(mode="json", exclude_none=True),
            "photo_sha512": photo_hash, "iat": _iso(now), "nbf": _iso(now), "exp": _iso(exp),
        }
        PayloadV1.model_validate(payload)  # never sign something we would not accept
        token = jws.sign_jws(payload, signer)
        parsed = jws.parse_jws(token)

        # 5: RFC 3161 timestamp on SHA-512(signature); no timestamp, no issuance
        try:
            stamps = ctx.timestamps.stamp_digest(sha512(parsed.signature))
        except TimestampUnavailable as e:
            ctx.audit.log("TIMESTAMP_FAILED", "FAILURE", actor=actor, target=target,
                          details={"jws_sha512": sha512_hex(token.encode())}, request_id=request_id)
            ctx.audit.log("DOCUMENT_ISSUE_FAILED", "FAILURE", actor=actor, target=target,
                          details={"reason": "TIMESTAMP_UNAVAILABLE"}, request_id=request_id)
            raise ServiceUnavailable("no trusted timestamp could be obtained; nothing was issued",
                                     "TIMESTAMP_UNAVAILABLE") from e
        st = stamps[0]
        ctx.audit.log("TIMESTAMP_OBTAINED", actor=actor, target=target, request_id=request_id, details={
            "tsa": st.tsa, "tst_serial": str(st.info.serial), "tst_gen_time": _iso(st.info.gen_time)})

        # 6: render PDF, embed credential files, QR, PAdES-B-T
        link = verifylink.make_link(ctx.settings.public_base_url, ctx.settings.vault_key, doc_id)
        qr_png, qr_ver = codec.qr_png(link.encode(), box_size=8)  # short link: scans easily from a phone
        pdf = render.render_document_pdf(payload, photo, qr_png)
        pdf = embed.embed_files(pdf, {embed.JWS_NAME: token.encode("ascii"), embed.TSR_NAME: st.token,
                                      embed.PHOTO_NAME: photo})
        pdf = pades.sign_pades_bt(pdf, signer, ctx.tsa_clients)

        # 7: store (registry holds no PII; vault encrypted)
        with ctx.session() as s:
            holder_id = data.holder_id
            code: str | None = None
            if holder_id:
                h = s.get(User, holder_id)
                if h is None or h.role != "holder" or not h.active:
                    raise NotFound("holder not found")
                if holder_phone:
                    h.phone = holder_phone
            else:
                h = User(role="holder", active=True, phone=holder_phone)
                s.add(h)
                s.flush()
                holder_id = h.id
                code = "-".join("".join(secrets.choice(CROCKFORD) for _ in range(4)) for _ in range(4))
                s.add(ActivationCode(
                    holder_id=holder_id, code_hash=hashlib.sha256(code.encode()).hexdigest(),
                    expires_at=ctx.now() + LIFETIME))
            pdf_name, photo_name = f"{doc_id}.pdf.enc", f"{doc_id}.photo.enc"
            ctx.vault.put(pdf_name, pdf)
            ctx.vault.put(photo_name, photo)
            s.add(Document(
                doc_id=doc_id, doc_type=doc_type, status="ACTIVE", kid=signer.kid,
                jws_sha512=sha512_hex(token.encode()),
                licence_number_sha256=hashlib.sha256(licence_number.encode()).hexdigest(),
                tst=st.token, tsa_name=st.tsa, tst_gen_time=st.info.gen_time, iat=now, exp=exp,
                holder_id=holder_id, issued_by=officer["user_id"], vault_pdf=pdf_name,
                vault_photo=photo_name))
            try:
                s.commit()
            except Exception:
                ctx.vault.delete(pdf_name)
                ctx.vault.delete(photo_name)
                raise

        # 8: audit
        extra = {}
        if len(stamps) > 1:
            extra["second_tst"] = {"tsa": stamps[1].tsa, "tst": base64.b64encode(stamps[1].token).decode()}
        ctx.audit.log("DOCUMENT_ISSUED", actor=actor, target=target, request_id=request_id, details={
            "kid": signer.kid, "jws_sha512": sha512_hex(token.encode()), "pdf_sha512": sha512_hex(pdf),
            "tsa": st.tsa, "tst_serial": str(st.info.serial), "tst_gen_time": _iso(st.info.gen_time),
            **extra})

        sent_to = _deliver_key(ctx, holder_phone, code, holder_id, request_id) if code else None
        return IssueResult(doc_id, licence_number, holder_id, None if sent_to else code, signer.kid, st.tsa,
                           _iso(st.info.gen_time), f"/api/v1/holder/documents/{doc_id}/pdf", qr_ver, doc_type,
                           key_sent_to=sent_to)

    # ------------------------------------------------------------------
    def revoke(self, officer: dict, doc_id: str, reason: str, request_id: str | None) -> dict:
        ctx = self.ctx
        if reason not in REVOKE_REASONS:
            raise Unprocessable(f"reason must be one of {sorted(REVOKE_REASONS)}", "INVALID_REASON")
        with ctx.session() as s:
            d = s.get(Document, doc_id)
            if d is None:
                raise NotFound("document not found")
            if d.status == "REVOKED":
                return {"doc_id": doc_id, "status": "REVOKED", "already": True}
            d.status = "REVOKED"
            d.revoked_at = ctx.now()
            d.revoke_reason = reason
            dtype = d.doc_type
            s.commit()
        ctx.status.invalidate()
        ctx.status.current()  # regenerate the signed list now
        ctx.audit.log("DOCUMENT_REVOKED", actor={
            "user_id": officer["user_id"], "username": officer["username"], "role": officer["role"],
            "mfa": True, "source_ip": officer.get("ip")},
            target={"doc_id": doc_id, "doc_type": dtype}, details={"reason": reason},
            request_id=request_id)
        return {"doc_id": doc_id, "status": "REVOKED", "already": False}

    def reissue_activation_code(self, officer: dict, doc_id: str, request_id: str | None) -> dict:
        """Fresh one-time code for a holder who has not activated yet (lost or expired code).

        Older unused codes for that holder stop working. Holders who already have an account keep it.
        """
        ctx = self.ctx
        with ctx.session() as s:
            d = s.get(Document, doc_id)
            if d is None:
                raise NotFound("document not found")
            if d.status == "REVOKED":
                raise Unprocessable("this document is revoked", "DOCUMENT_REVOKED")
            dtype = d.doc_type
            h = s.get(User, d.holder_id)
            hid, hphone = (h.id, h.phone) if h is not None else (None, None)
            if h is None or h.password_hash is not None:
                raise Conflict("the holder has already activated an account", "ALREADY_ACTIVATED")
            for old in s.execute(select(ActivationCode).where(ActivationCode.holder_id == h.id,
                                                              ActivationCode.used.is_(False))).scalars():
                old.used = True
                old.revoked = True
            code = "-".join("".join(secrets.choice(CROCKFORD) for _ in range(4)) for _ in range(4))
            exp = ctx.now() + LIFETIME
            s.add(ActivationCode(holder_id=h.id, code_hash=hashlib.sha256(code.encode()).hexdigest(),
                                 expires_at=exp))
            s.commit()
        ctx.audit.log("ACTIVATION_CODE_REISSUED", actor={
            "user_id": officer["user_id"], "username": officer["username"], "role": officer["role"],
            "mfa": True, "source_ip": officer.get("ip")},
            target={"doc_id": doc_id, "doc_type": dtype}, request_id=request_id)
        sent_to = _deliver_key(ctx, hphone, code, hid, request_id)
        return {"doc_id": doc_id, "activation_code": None if sent_to else code, "secret_key_sent_to": sent_to,
                "expires_at": _iso(exp)}

    def metadata(self, doc_id: str) -> dict:
        with self.ctx.session() as s:
            d = s.get(Document, doc_id)
            if d is None:
                raise NotFound("document not found")
            return {
                "doc_id": d.doc_id, "doc_type": d.doc_type, "status": d.status, "kid": d.kid,
                "issued_at": _iso(d.iat), "expires_at": _iso(d.exp), "holder_id": d.holder_id,
                "issued_by": d.issued_by, "tsa": d.tsa_name, "tst_gen_time": _iso(d.tst_gen_time),
                "revoked_at": _iso(d.revoked_at) if d.revoked_at else None,
                "revoke_reason": d.revoke_reason,
            }


_unused = select
