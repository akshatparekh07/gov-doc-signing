"""Verification flow (spec 8.3). Checks run in the specified order; verifiers only ever see data
from the *verified payload*, never from what the PDF page shows. Nothing is stored or logged."""
from __future__ import annotations

import base64
import datetime as dt
import io
import json
import re

from pydantic import ValidationError

from app.crypto import jws
from app.crypto.canonical import sha512
from app.db.models import Document
from app.pdf import integrity as pdf_integrity
from app.pdf import pades
from app.pdf.extract import PDFFormatError, extract_credential
from app.qr import codec
from app.schemas.payload import PayloadV1, age_on, parse_payload
from app.services import consent as _consent
from app.timestamp.tst_validate import TimestampInvalid, validate_tst

RESULTS = ["VALID", "VALID_WITH_WARNINGS", "EXPIRED", "NOT_YET_VALID", "REVOKED", "INVALID_SIGNATURE",
           "UNKNOWN_ISSUER", "TIMESTAMP_INVALID", "PHOTO_MISMATCH", "PDF_ALTERED", "MALFORMED"]
CHECKS = ["format", "algorithm", "issuer", "signature", "timestamp", "schema", "validity_period", "photo",
          "revocation", "pdf_signature"]
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
MAX_IMAGE = 5 * 1024 * 1024
MAX_PDF = 10 * 1024 * 1024

# Plain-language messages for the "cannot even read a credential out of this" cases (MALFORMED). These are
# shown to a non-technical verifier. They are deliberately NOT "altered": a file with no embedded credential is
# not a Gov-Doc document at all, whereas a genuine signed PDF that was edited is reported as PDF_ALTERED (with the
# field-by-field breakdown) by the checks further down.
NO_CREDENTIAL_MESSAGE = (
    "This isn't a genuine Gov-Doc licence, or it was changed when another app saved it. Please upload the "
    "original PDF straight from the Gov-Doc app. Renaming the file is fine.")


def _friendly_pdf_error(detail: str) -> str:
    d = (detail or "").lower()
    if "credential.jws" in d:  # missing, or present but unreadable
        return NO_CREDENTIAL_MESSAGE
    if "not a pdf" in d:
        return "This is not a PDF file. Upload the PDF you downloaded from Gov-Doc."
    if "encrypted" in d:
        return ("This PDF is password-protected, so it cannot be checked. Upload the original, unprotected PDF "
                "from Gov-Doc.")
    return detail


# Shown when a QR code / pasted code can't be read or isn't a Gov-Doc code at all (not when a genuine code was
# edited -- that still goes through the checks and comes back as altered / not genuine).
UNREADABLE_QR_MESSAGE = (
    "This code can't be read. It may have been changed, or it isn't a genuine Gov-Doc code. Please scan the "
    "QR code on the licence again, or upload the original licence PDF.")


def _qr_is_recoloured(image_bytes: bytes) -> bool:
    """True if an uploaded QR image carries real colour. The issuer's QR is plain black-on-white, so meaningful
    colour means the code was redrawn / recoloured. This is an APPEARANCE signal only -- it never changes the
    signature-based verdict. Limits: a greyscale shade change is not detected (no colour), and a strong colour
    cast from a photo, scan or screen can trip it. Works for every licence (the issued QR is always black/white)."""
    try:
        from PIL import Image
        im = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        im.thumbnail((96, 96))
    except Exception:
        return False
    raw = im.tobytes()  # flat RGB bytes
    n = len(raw) // 3
    if n == 0:
        return False
    coloured = sum(1 for i in range(0, 3 * n, 3) if (max(raw[i:i + 3]) - min(raw[i:i + 3])) > 60)
    return coloured / n > 0.05


def _friendly_qr_image_error(detail: str) -> str:
    d = (detail or "").lower()
    if "too large" in d:
        return "That image is too large. Please upload a smaller, clear photo of the QR code."
    if "no qr" in d or "not a readable image" in d:
        return ("We couldn't find a QR code in that image. Please upload a clear photo of the QR code on the "
                "licence, or the original licence PDF.")
    return UNREADABLE_QR_MESSAGE


class _Stop(Exception):
    def __init__(self, result: str, check: str, message: str):
        self.result, self.check, self.message = result, check, message


def _iso(t: dt.datetime) -> str:
    return t.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class VerificationService:
    def __init__(self, ctx):
        self.ctx = ctx

    # --- public entry points -----------------------------------------------------
    def verify_pdf(self, pdf: bytes) -> dict:
        try:
            ex = extract_credential(pdf)
        except PDFFormatError as e:
            return self._response("MALFORMED", {"format": "fail"}, [], message=_friendly_pdf_error(str(e)))
        return self._run(ex.jws, tst=ex.tsr, photo=ex.photo, pdf=pdf, mode="pdf")

    def verify_link_token(self, token: str) -> dict:
        """Check the stored signed PDF behind a QR link. Unknown or forged links are reported as malformed."""
        from app.db.models import Document
        from app.services import verifylink
        doc_id = verifylink.parse_token(self.ctx.settings.vault_key, token)
        if doc_id is None:
            return self._response("MALFORMED", {"format": "fail"}, [], message="this verification link is not valid")
        with self.ctx.session() as s:
            d = s.get(Document, doc_id)
            name = d.vault_pdf if d is not None else None
        if not name:
            return self._response("MALFORMED", {"format": "fail"}, [], message="this verification link is not valid")
        return self.verify_pdf(self.ctx.vault.get(name))

    def verify_qr_text(self, text: str | None = None, qr_base64: str | None = None) -> dict:
        from app.services import verifylink
        link = verifylink.token_from_url(text or qr_base64 or "")
        if link:
            return self.verify_link_token(link)
        try:
            token = self._token_from_text(qr_base64 if qr_base64 is not None else (text or ""))
        except (codec.QRFormatError, ValueError, UnicodeError):
            return self._response(
                "MALFORMED", {"format": "fail"}, [],
                message=UNREADABLE_QR_MESSAGE)
        return self._run(token, tst=None, photo=None, pdf=None, mode="qr")

    @staticmethod
    def _token_from_text(raw: str) -> str:
        """Accept the signed text (JWS), or the QR bytes as base64/base64url, with stray quotes/spaces/newlines."""
        t = "".join(raw.strip().strip("\"'`<>").split())
        if t.startswith("eyJ") and t.count(".") == 2:
            return t
        if t[:2] == "GD":
            return codec.qr_bytes_to_jws(t.encode("latin-1"))
        pad = t + "=" * (-len(t) % 4)
        try:
            blob = base64.urlsafe_b64decode(pad)
        except ValueError:
            blob = base64.b64decode(pad, validate=False)
        if blob[:2] == b"GD":
            return codec.qr_bytes_to_jws(blob)
        inner = blob.decode("ascii", "ignore").strip()
        if inner.startswith("eyJ") and inner.count(".") == 2:
            return inner
        raise codec.QRFormatError("unreadable QR content")

    def verify_qr_image(self, image: bytes) -> dict:
        if len(image) > MAX_IMAGE:
            return self._response("MALFORMED", {"format": "fail"}, [],
                                  message=_friendly_qr_image_error("image too large"))
        try:
            cands = codec.decode_qr_image(image)
        except codec.QRFormatError as e:
            return self._response("MALFORMED", {"format": "fail"}, [], message=_friendly_qr_image_error(str(e)))
        from app.services import verifylink
        for c in cands:
            link = verifylink.token_from_url(c.decode("utf-8", "ignore"))
            if link:
                return self._mark_qr_appearance(self.verify_link_token(link), image)
        for c in cands:
            try:
                return self._mark_qr_appearance(
                    self._run(codec.qr_bytes_to_jws(c), tst=None, photo=None, pdf=None, mode="qr"), image)
            except codec.QRFormatError:
                continue
            except ValueError:
                continue
        # maybe the QR holds a plain JWS string (other issuers / scanners)
        for c in cands:
            try:
                txt = c.decode("ascii").strip()
            except UnicodeDecodeError:
                continue
            if txt.count(".") == 2:
                return self._mark_qr_appearance(self._run(txt, tst=None, photo=None, pdf=None, mode="qr"), image)
        return self._response("MALFORMED", {"format": "fail"}, [], message=UNREADABLE_QR_MESSAGE)

    @staticmethod
    def _mark_qr_appearance(result: dict, image: bytes) -> dict:
        """Add a SECONDARY appearance note when a genuine code was uploaded as a recoloured image. Advisory only:
        it never flips the verdict (that stays driven by the signature on the QR's data)."""
        if result.get("result") in ("VALID", "VALID_WITH_WARNINGS") and _qr_is_recoloured(image):
            result.setdefault("warnings", []).append({
                "code": "QR_APPEARANCE_DIFFERS",
                "message": "Note: this code looks different from the one we issued (for example its colour, or a "
                           "photo/scan of it). The signed details are genuine and unchanged."})
        return result

    # --- core ---------------------------------------------------------------------
    def _run(self, token: str, *, tst: bytes | None, photo: bytes | None, pdf: bytes | None,
             mode: str) -> dict:
        ctx = self.ctx
        trust = ctx.trust
        checks = {k: "not_run" for k in CHECKS}
        warnings: list[dict] = []
        doc: dict | None = None
        payload: PayloadV1 | None = None
        tst_info = None
        kid = None
        integrity: list[dict] = []
        try:
            # 1: format
            try:
                parsed = jws.parse_jws(token)
            except jws.JWSError as e:
                raise _Stop("MALFORMED", "format", str(e)) from e
            checks["format"] = "pass"
            # 2: algorithm allow-list
            try:
                jws.check_alg(parsed)
            except jws.AlgorithmNotAllowed as e:
                raise _Stop("INVALID_SIGNATURE", "algorithm", str(e)) from e
            checks["algorithm"] = "pass"
            # 3: kid -> certificate chaining to the pinned root
            kid = parsed.header.get("kid")
            cert = trust.get_issuer_cert(kid) if isinstance(kid, str) else None
            if cert is None or not trust.chains_to_root(cert):
                raise _Stop("UNKNOWN_ISSUER", "issuer", "signing certificate is not trusted")
            checks["issuer"] = "pass"
            # 4: signature
            if parsed.header.get("typ") != jws.TYP_DOC or not jws.verify_signature(
                    parsed, cert.public_key()):  # type: ignore[arg-type]
                raise _Stop("INVALID_SIGNATURE", "signature", "signature does not verify")
            checks["signature"] = "pass"
            raw = parsed.payload  # data from here on is signed data
            # 5: trusted timestamp
            tst_info = self._check_timestamp(parsed, raw, cert, kid, tst, mode, checks, warnings)
            # 6: schema
            try:
                payload = parse_payload(raw)
            except (ValidationError, ValueError) as e:
                raise _Stop("MALFORMED", "schema", "payload does not match the schema") from e
            checks["schema"] = "pass"
            doc = self._document(payload, None)
            # 7: validity period
            now = ctx.now()
            iat, nbf, exp = payload.times()
            if now < nbf:
                raise _Stop("NOT_YET_VALID", "validity_period", "document is not valid yet")
            if now >= exp:
                raise _Stop("EXPIRED", "validity_period", "document has expired")
            checks["validity_period"] = "pass"
            # 8: photo
            if mode == "pdf":
                if photo is None or sha512(photo).hex() != payload.photo_sha512:
                    doc = self._document(payload, None)
                    raise _Stop("PHOTO_MISMATCH", "photo", "embedded photo does not match the signed hash")
                checks["photo"] = "pass"
                doc = self._document(payload, photo)
            else:
                checks["photo"] = "warn"
                warnings.append({"code": "PHOTO_NOT_VERIFIED",
                                 "message": "QR-only verification cannot check the photo; compare against the holder."})
            # 9: revocation (bulk signed list)
            try:
                revoked = ctx.status.revoked_ids_verified(trust)
            except Exception:  # noqa: BLE001
                raise _Stop("INVALID_SIGNATURE", "revocation", "revocation list unavailable or invalid") from None
            if payload.doc_id in revoked:
                reason = self._revoke_reason_label(payload.doc_id)
                raise _Stop("REVOKED", "revocation",
                            "The authority has cancelled this document. Do not accept it."
                            + (f" Reason: {reason}." if reason else ""))
            checks["revocation"] = "pass"
            # 10: the PDF file itself: signature over every byte, then what is printed on the page
            if mode == "pdf":
                res = pades.check_pades(pdf or b"", trust.root, list(trust.issuing.values()), trust.tsa_roots)
                facts = res.facts or {}
                integrity.append({
                    "check": "file_signature", "title": "Issuer's signature covers every byte of the file",
                    "status": "changed" if res.tampered else ("ok" if res.ok else "note"),
                    "detail": ("No byte of the file was changed since the issuer signed it." if res.ok
                               else res.detail)})
                if facts.get("changes_after_signing") not in (None, "NONE"):
                    integrity[-1]["detail"] += f" (kind of change: {facts['changes_after_signing']})"
                from app.services import verifylink

                def _qr_ok(text: str) -> bool:
                    tok = verifylink.token_from_url(text)
                    return bool(tok) and verifylink.parse_token(ctx.settings.vault_key, tok) == payload.doc_id

                integrity.extend(pdf_integrity.inspect_pdf(
                    pdf or b"", payload.model_dump(mode="json", exclude_none=True), photo, _qr_ok))
                altered = res.tampered or any(i["status"] == "changed" for i in integrity)
                if altered:
                    checks["pdf_signature"] = "fail"
                    raise _Stop("PDF_ALTERED", "pdf_signature",
                                "This PDF was changed after it was issued. Do not trust what it shows: the "
                                "authentic signed record is displayed below.")
                if res.ok:
                    checks["pdf_signature"] = "pass"
                else:
                    checks["pdf_signature"] = "warn"
                    warnings.append({"code": "PDF_SIGNATURE_UNCHECKED", "message":
                                     "The PDF's own signature could not be fully checked (" + res.detail + "). "
                                     "The signed data below was verified."})
            else:
                checks["pdf_signature"] = "skipped"
            result = "VALID_WITH_WARNINGS" if warnings else "VALID"
            return self._response(result, checks, warnings, doc=doc, payload=payload, tst_info=tst_info,
                                  kid=kid, tsa_name=tst_info.tsa_name if tst_info else None, integrity=integrity)
        except _Stop as stop:
            checks[stop.check] = "fail"
            show_doc = doc if stop.result in ("EXPIRED", "NOT_YET_VALID", "REVOKED", "PHOTO_MISMATCH",
                                              "PDF_ALTERED") else None
            return self._response(stop.result, checks, warnings, doc=show_doc, payload=payload if show_doc else None,
                                  tst_info=tst_info, kid=kid, message=stop.message, integrity=integrity)

    def _check_timestamp(self, parsed, raw, cert, kid, tst, mode, checks, warnings):
        ctx = self.ctx
        trust = ctx.trust
        doc_id = raw.get("doc_id") if isinstance(raw, dict) else None
        if tst is None and mode == "qr" and isinstance(doc_id, str) and UUID_RE.match(doc_id):
            with ctx.session() as s:
                d = s.get(Document, doc_id)
                if d is not None:
                    tst = d.tst
        if tst is None:
            if mode == "pdf":
                raise _Stop("TIMESTAMP_INVALID", "timestamp", "no timestamp embedded in the PDF")
            # signing time unprovable: only accept if the signing key was never revoked and is valid now
            if trust.revoked_at(kid) is not None or not trust.valid_at(cert, ctx.now()):
                raise _Stop("TIMESTAMP_INVALID", "timestamp",
                            "signing key is revoked or expired and the signing time cannot be proven")
            checks["timestamp"] = "warn"
            warnings.append({"code": "TIMESTAMP_NOT_CHECKED",
                             "message": "The trusted timestamp could not be retrieved or checked."})
            return None
        try:
            info = validate_tst(tst, sha512(parsed.signature), trust.tsa_roots)
        except TimestampInvalid as e:
            raise _Stop("TIMESTAMP_INVALID", "timestamp", str(e)) from e
        if not trust.valid_at(cert, info.gen_time):
            raise _Stop("TIMESTAMP_INVALID", "timestamp", "issuing certificate was not valid at signing time")
        rev = trust.revoked_at(kid)
        if rev is not None and info.gen_time >= rev:
            raise _Stop("TIMESTAMP_INVALID", "timestamp", "signed after the signing key was revoked")
        if info.gen_time > ctx.now() + dt.timedelta(minutes=5):
            raise _Stop("TIMESTAMP_INVALID", "timestamp", "timestamp lies in the future")
        iat = raw.get("iat") if isinstance(raw, dict) else None
        if isinstance(iat, str):
            try:
                t_iat = dt.datetime.strptime(iat, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.UTC)
                if info.gen_time < t_iat - dt.timedelta(minutes=5):
                    raise _Stop("TIMESTAMP_INVALID", "timestamp", "timestamp predates the document")
            except ValueError:
                pass
        checks["timestamp"] = "pass"
        return info

    # --- response shaping -----------------------------------------------------------
    _REVOKE_REASON_LABELS = {"LOST": "Reported lost", "STOLEN": "Reported stolen",
                             "SUSPENDED": "Suspended by the authority", "DATA_ERROR": "Issued with incorrect details",
                             "SUPERSEDED": "Replaced by a newer document"}

    def _revoke_reason_label(self, doc_id: str) -> str | None:
        """Friendly text for why a document was revoked, read from the registry (demo: not part of the signed list)."""
        from app.db.models import Document
        try:
            with self.ctx.session() as s:
                d = s.get(Document, doc_id)
                code = d.revoke_reason if d is not None else None
        except Exception:  # noqa: BLE001  the verdict stands even if the reason can't be read
            return None
        return self._REVOKE_REASON_LABELS.get(code, code) if code else None

    def _document(self, p: PayloadV1, photo: bytes | None) -> dict:
        s = p.subject.model_dump(mode="json", exclude_none=True)
        d = {"doc_id": p.doc_id, "doc_type": p.doc_type, **s}
        if photo is not None:
            d["photo"] = "data:image/jpeg;base64," + base64.b64encode(photo).decode()
        return d

    def _response(self, result: str, checks: dict, warnings: list, *, doc: dict | None = None,
                  payload: PayloadV1 | None = None, tst_info=None, kid: str | None = None,
                  tsa_name: str | None = None, message: str | None = None,
                  integrity: list | None = None) -> dict:
        ctx = self.ctx
        if not isinstance(checks, dict) or "format" not in checks or len(checks) < len(CHECKS):
            full = {k: "not_run" for k in CHECKS}
            full.update(checks)
            checks = full
        out: dict = {"result": result, "checked_at": _iso(ctx.now()), "checks": checks,
                     "warnings": warnings}
        if message:
            out["message"] = message
        if integrity:
            out["integrity"] = integrity
        if doc is not None:
            out["document"] = doc
            if ctx.settings.enable_age_derivation and payload is not None:
                age = age_on(payload.subject.date_of_birth, ctx.now().date())
                out["derived"] = {"age_years": age, "age_over_18": age >= 18, "age_over_19": age >= 19,
                                  "age_over_21": age >= 21}
        if payload is not None and doc is not None:
            out["issuance"] = {
                "issuer": payload.issuer.name, "kid": kid, "signed_at": payload.iat,
                "timestamp_authority": tst_info.tsa_name if tst_info else None,
                "timestamped_at": _iso(tst_info.gen_time) if tst_info else None,
            }
        if ctx.settings.disclosure_mode == "consent" and not _consent.FULL_DISCLOSURE.get():
            _consent.redact(out)
        return out


_unused = json
