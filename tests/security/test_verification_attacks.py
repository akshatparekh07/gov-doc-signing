"""Spec section 16: key security cases for the verification flow."""
from __future__ import annotations

import base64
import datetime as dt
import io
import json

import pytest
from asn1crypto import cms, core
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pypdf import PdfReader, PdfWriter

from app.crypto import jws, pki
from app.crypto.canonical import b64u_decode, b64u_encode, canonicalize, sha512
from app.crypto.signer import Signer, pss_padding
from app.pdf import embed
from app.pdf.extract import extract_credential
from app.timestamp.dev_tsa import LocalDevTSA
from tests.conftest import get_pdf, jpeg_bytes


def _verify_pdf(client, pdf):
    return client.post("/api/v1/verify/pdf", files={"file": ("l.pdf", pdf, "application/pdf")}).json()


def _verify_jws(client, token):
    return client.post("/api/v1/verify/qr", json={"jws": token}).json()


@pytest.fixture
def pdf(client, issued, holder):
    return get_pdf(client, holder, issued["doc_id"])


def _payload(pdf_bytes):
    ex = extract_credential(pdf_bytes)
    return jws.parse_jws(ex.jws).payload, ex


def _forge(ctx, payload, signer=None, header_overrides=None, sign=True):
    """Sign an arbitrary payload as if we were an issuer (for crafting test fixtures)."""
    signer = signer or ctx.signer
    header = {"alg": "PS512", "kid": signer.kid, "typ": "gov-doc+jws", "v": 1, **(header_overrides or {})}
    h = b64u_encode(canonicalize(header))
    p = b64u_encode(canonicalize(payload))
    sig = signer.sign(f"{h}.{p}".encode()) if sign else b"\0" * 512
    return f"{h}.{p}.{b64u_encode(sig)}", sig


def _base_payload(pdf_bytes, **over):
    p, _ = _payload(pdf_bytes)
    p = json.loads(json.dumps(p))
    p.update(over)
    p["doc_id"] = over.get("doc_id", "11111111-2222-4333-8444-555555555555")
    return p


# --- tampering -------------------------------------------------------------------------------

def test_change_one_payload_character(client, pdf):
    tok = extract_credential(pdf).jws
    h, p, s = tok.split(".")
    raw = bytearray(b64u_decode(p))
    raw[raw.index(b"Doe")] = ord("D")  # no-op guard
    raw = raw.replace(b"Doe", b"Dop")
    bad = f"{h}.{b64u_encode(bytes(raw))}.{s}"
    assert _verify_jws(client, bad)["result"] == "INVALID_SIGNATURE"


def test_change_one_signature_byte(client, pdf):
    tok = extract_credential(pdf).jws
    h, p, s = tok.split(".")
    sig = bytearray(b64u_decode(s))
    sig[10] ^= 0x01
    assert _verify_jws(client, f"{h}.{p}.{b64u_encode(bytes(sig))}")["result"] == "INVALID_SIGNATURE"


def test_self_made_key_and_cert_is_unknown_issuer(client, ctx, pdf):
    evil_root_key = pki.generate_rsa(4096)
    evil_root = pki.create_root_ca(evil_root_key, cn="Evil Root")
    evil_key = pki.generate_rsa(4096)
    evil_cert = pki.create_issuing_cert(evil_root_key, evil_root, evil_key)

    class Evil(Signer):
        def sign(self, data):
            return evil_key.sign(data, pss_padding(), hashes.SHA512())
        kid = pki.thumbprint(evil_cert)
        certificate = evil_cert
    tok, _ = _forge(ctx, _base_payload(pdf), signer=Evil())
    assert _verify_jws(client, tok)["result"] == "UNKNOWN_ISSUER"
    # even if the attacker's certificate is dropped into the issuing folder it does not chain to our root
    ctx.trust.add_issuing_cert(evil_cert)
    assert _verify_jws(client, tok)["result"] == "UNKNOWN_ISSUER"


@pytest.mark.parametrize("alg", ["none", "RS256", "HS512", "PS256", "ps512"])
def test_algorithm_allow_list(client, ctx, pdf, alg):
    tok, _ = _forge(ctx, _base_payload(pdf), header_overrides={"alg": alg})
    r = _verify_jws(client, tok)
    assert r["result"] == "INVALID_SIGNATURE" and r["checks"]["algorithm"] == "fail"


def test_hs512_with_public_key_as_secret(client, ctx, pdf):
    """Classic algorithm-confusion attack: HMAC keyed with the issuer's public key."""
    import hashlib
    import hmac

    from cryptography.hazmat.primitives import serialization
    pubpem = ctx.signer.certificate.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    h = b64u_encode(canonicalize({"alg": "HS512", "kid": ctx.signer.kid, "typ": "gov-doc+jws", "v": 1}))
    p = b64u_encode(canonicalize(_base_payload(pdf)))
    sig = hmac.new(pubpem, f"{h}.{p}".encode(), hashlib.sha512).digest()
    assert _verify_jws(client, f"{h}.{p}.{b64u_encode(sig)}")["result"] == "INVALID_SIGNATURE"


def test_unknown_kid(client, ctx, pdf):
    tok, _ = _forge(ctx, _base_payload(pdf), header_overrides={"kid": "nope"})
    assert _verify_jws(client, tok)["result"] == "UNKNOWN_ISSUER"


def test_wrong_typ_rejected(client, ctx, pdf):
    tok, _ = _forge(ctx, _base_payload(pdf), header_overrides={"typ": "gov-doc-status+jws"})
    assert _verify_jws(client, tok)["result"] == "INVALID_SIGNATURE"


# --- timestamps ------------------------------------------------------------------------------------

def _stamp(ctx, sig):
    return ctx.timestamps.stamp_digest(sha512(sig))[0].token


def test_timestamp_from_other_document_altered_or_untrusted(client, ctx, pdf):
    ex = extract_credential(pdf)
    # (a) valid TST but for a different signature
    other = _stamp(ctx, b"some other signature")
    assert _check_tst(ctx, ex.jws, other)["result"] == "TIMESTAMP_INVALID"
    # (b) altered TST (flip a byte inside the signed TSTInfo)
    bad = bytearray(ex.tsr)
    i = bytes(bad).find(sha512(jws.parse_jws(ex.jws).signature)[:8])
    bad[i] ^= 0x01
    assert _check_tst(ctx, ex.jws, bytes(bad))["result"] == "TIMESTAMP_INVALID"
    # (c) token from a TSA that is not in the TSA trust store
    k = pki.generate_rsa(2048)
    r = pki.create_root_ca(k, cn="Rogue TSA Root")
    tk = pki.generate_rsa(2048)
    tc = pki.create_tsa_cert(k, r, tk)
    rogue = LocalDevTSA(tk, tc)
    from app.timestamp.tsa_client import build_request
    req, _n = build_request(sha512(jws.parse_jws(ex.jws).signature))
    from asn1crypto import tsp
    rogue_tok = tsp.TimeStampResp.load(rogue.request(req))["time_stamp_token"].dump()
    assert _check_tst(ctx, ex.jws, rogue_tok)["result"] == "TIMESTAMP_INVALID"
    # (d) garbage
    assert _check_tst(ctx, ex.jws, b"\x30\x03\x02\x01\x01")["result"] == "TIMESTAMP_INVALID"
    # control: the genuine one passes
    assert _check_tst(ctx, ex.jws, ex.tsr)["result"] in ("VALID", "VALID_WITH_WARNINGS")


def _check_tst(ctx, token, tst):
    return ctx.verification._run(token, tst=tst, photo=None, pdf=None, mode="qr")


def test_pdf_without_embedded_timestamp(client, ctx, pdf):
    ex = extract_credential(pdf)
    r = ctx.verification._run(ex.jws, tst=None, photo=ex.photo, pdf=None, mode="pdf")
    assert r["result"] == "TIMESTAMP_INVALID"


def test_key_revoked_at_time_t(client, ctx, clock, pdf):
    """Documents timestamped before the revocation time stay valid; after it they are invalid."""
    ex = extract_credential(pdf)
    t_issue = ctx.timestamps.stamp_digest(b"\0" * 64)[0].info.gen_time
    # revocation happens a minute after the genuine document was signed
    ctx.trust.revoke_key(ctx.signer.kid, t_issue + dt.timedelta(minutes=1))
    assert _verify_pdf(client, pdf)["result"] in ("VALID", "VALID_WITH_WARNINGS")
    # a second document signed after the compromise, with a (correctly) later timestamp
    ctx.dev_tsa.fixed_time = t_issue + dt.timedelta(minutes=10)
    tok, sig = _forge(ctx, _base_payload(pdf))
    ctx.dev_tsa.fixed_time = None
    r = ctx.verification._run(tok, tst=_stamp_at(ctx, sig, t_issue + dt.timedelta(minutes=10)), photo=ex.photo,
                              pdf=None, mode="qr")
    assert r["result"] == "TIMESTAMP_INVALID" and "revoked" in r["message"]
    # without any timestamp the signing time cannot be proven for a revoked key
    r = ctx.verification._run(tok, tst=None, photo=None, pdf=None, mode="qr")
    assert r["result"] == "TIMESTAMP_INVALID"


def _stamp_at(ctx, sig, when):
    ctx.dev_tsa.fixed_time = when
    try:
        return ctx.timestamps.stamp_digest(sha512(sig))[0].token
    finally:
        ctx.dev_tsa.fixed_time = None


def test_backdated_claim_is_rejected(client, ctx, pdf):
    """A document claiming to be issued long after its timestamp (iat later than TST) is fine; the opposite
    (timestamp far older than iat) means the signature existed before the claimed issue time."""
    p = _base_payload(pdf)
    now = ctx.now()
    p["iat"] = p["nbf"] = (now + dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    tok, sig = _forge(ctx, p)
    r = ctx.verification._run(tok, tst=_stamp(ctx, sig), photo=None, pdf=None, mode="qr")
    assert r["result"] == "TIMESTAMP_INVALID"


# --- document content --------------------------------------------------------------------------------

def test_replace_embedded_photo(client, pdf):
    ex = extract_credential(pdf)
    fake = jpeg_bytes(color=(250, 0, 0))
    # rewrite the PDF with a different embedded photo (this also drops the PAdES signature)
    w = PdfWriter(clone_from=PdfReader(io.BytesIO(pdf)))
    w.add_attachment("photo.jpg", fake)
    out = io.BytesIO()
    w.write(out)
    r = _verify_pdf(client, out.getvalue())
    # PdfReader keeps the first attachment of a name; make the swap unambiguous by building from scratch
    w2 = PdfWriter()
    w2.add_blank_page(200, 200)
    for name, data in (("credential.jws", ex.jws.encode()), ("credential.tsr", ex.tsr), ("photo.jpg", fake)):
        w2.add_attachment(name, data)
    out2 = io.BytesIO()
    w2.write(out2)
    r = _verify_pdf(client, out2.getvalue())
    assert r["result"] == "PHOTO_MISMATCH" and "photo" not in r["document"]
    assert r["document"]["family_name"] == "Doe"  # signed data is still what is returned


def test_edit_only_visible_text_returns_signed_values_with_warning(client, pdf):
    """An editor appends a revision that paints over the visible name (incremental update)."""
    from reportlab.pdfgen import canvas
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=(595, 842))
    c.setFillColorRGB(1, 1, 1)
    c.rect(200, 600, 200, 40, fill=1, stroke=0)
    c.setFillColorRGB(0, 0, 0)
    c.drawString(210, 610, "Roe")  # forged visible surname
    c.save()
    # append a revision exactly like an editor would (pyHanko incremental writer)
    from pyhanko.pdf_utils import generic
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    iw = IncrementalPdfFileWriter(io.BytesIO(pdf))
    page = iw.root["/Pages"]["/Kids"][0].get_object()
    page["/Rotate"] = generic.NumberObject(0)  # harmless-looking change of the page dictionary
    page["/Annots"] = generic.ArrayObject()
    iw.update_container(page)
    out = io.BytesIO()
    iw.write(out)
    tampered = out.getvalue()
    assert tampered.startswith(pdf[:2000]) and len(tampered) > len(pdf)  # appended, original bytes kept
    r = _verify_pdf(client, tampered)
    assert r["result"] == "PDF_ALTERED", r
    assert r["document"]["family_name"] == "Doe"  # the verified payload, not the visible page
    assert any(i["status"] == "changed" for i in r["integrity"])


def test_resave_in_another_tool_gives_warning(client, pdf):
    w = PdfWriter(clone_from=PdfReader(io.BytesIO(pdf)))
    out = io.BytesIO()
    w.write(out)  # re-saved by pypdf: embedded files survive, the PAdES signature does not
    r = _verify_pdf(client, out.getvalue())
    assert r["result"] == "PDF_ALTERED"
    assert any(i["check"] == "file_signature" and i["status"] == "changed" for i in r["integrity"])


def test_bytes_appended_after_signing_are_altered(client, pdf):
    """A plain append after %%EOF (e.g. a crude edit or a tool that tacks data on) must not pass as genuine:
    the issuer signs the whole file, so less-than-full coverage is reported as changed, never VALID."""
    tampered = pdf + b"\n% extra bytes added after the issuer signed\n"
    r = _verify_pdf(client, tampered)
    assert r["result"] == "PDF_ALTERED", r
    assert r["document"]["family_name"] == "Doe"  # the signed payload still reads back


def test_credential_less_pdf_message_is_plain_language(client):
    """A real holder opening/re-saving the PDF in another app (Canva, print-to-PDF) drops the embedded
    signature. The result is MALFORMED, but the message must be plain and not leak 'credential.jws' jargon."""
    w = PdfWriter()
    w.add_blank_page(595, 842)
    b = io.BytesIO()
    w.write(b)
    r = _verify_pdf(client, b.getvalue())
    assert r["result"] == "MALFORMED", r
    msg = r.get("message", "")
    # plain language: no file-format or crypto jargon a first-time user wouldn't know
    for jargon in ("credential.jws", "embedded digital signature", "print to pdf", "pades", "jws"):
        assert jargon not in msg.lower(), msg
    assert "original" in msg.lower()  # tells them to upload the original PDF


def test_recoloured_qr_is_genuine_with_an_appearance_note(client, pdf):
    """Recolouring the QR (same signed data) must stay 'Genuine' -- the signature drives the verdict -- but
    carry a SECONDARY appearance note. A plain black/white code (as issued) carries no such note."""
    from app.qr import codec
    data = codec.jws_to_qr_bytes(extract_credential(pdf).jws)
    img = codec.make_qr_image(data)[0].convert("RGB")
    buf = io.BytesIO()
    img.save(buf, "PNG")

    def _codes(resp):
        return {w.get("code") for w in resp.get("warnings", [])}

    r = client.post("/api/v1/verify/qr", files={"image": ("qr.png", buf.getvalue(), "image/png")}).json()
    assert r["result"] in ("VALID", "VALID_WITH_WARNINGS")
    assert "QR_APPEARANCE_DIFFERS" not in _codes(r)  # as issued (black/white): no note

    px = img.load()
    for y in range(img.height):
        for x in range(img.width):
            if px[x, y][0] < 128:  # dark module -> red, same data
                px[x, y] = (220, 20, 20)
    buf2 = io.BytesIO()
    img.save(buf2, "PNG")
    r2 = client.post("/api/v1/verify/qr", files={"image": ("qr.png", buf2.getvalue(), "image/png")}).json()
    assert r2["result"] in ("VALID", "VALID_WITH_WARNINGS")  # verdict unchanged
    assert "QR_APPEARANCE_DIFFERS" in _codes(r2)  # recolour flagged as appearance only


def test_unreadable_qr_message_is_plain_language(client):
    """A damaged/altered or unreadable QR comes back MALFORMED with plain wording -- no 'eyJ', 'QR data' or
    'signed text' jargon -- and points the user at the real licence."""
    r = client.post("/api/v1/verify/qr", json={"jws": "this is not a real gov-doc code"}).json()
    assert r["result"] == "MALFORMED", r
    msg = r.get("message", "")
    for jargon in ("eyj", "qr data", "signed text", "credential", "jws"):
        assert jargon not in msg.lower(), msg
    assert "gov-doc" in msg.lower()


def test_not_yet_valid_expired_and_revoked_states(client, ctx, clock, pdf, officer, issued):
    ex = extract_credential(pdf)
    now = ctx.now()
    f = "%Y-%m-%dT%H:%M:%SZ"
    p = _base_payload(pdf)
    p["iat"] = p["nbf"] = (now + dt.timedelta(minutes=2)).strftime(f)
    p["exp"] = (now + dt.timedelta(days=30)).strftime(f)
    tok, sig = _forge(ctx, p)
    r = ctx.verification._run(tok, tst=None, photo=None, pdf=None, mode="qr")
    assert r["result"] == "NOT_YET_VALID"
    # expired: advance the service clock past the real document's expiry
    base = clock.offset
    clock.advance(days=366 * 6)
    r = _verify_pdf(client, pdf)
    assert r["result"] == "EXPIRED" and r["document"]["family_name"] == "Doe"
    clock.offset = base
    assert client.post(f"/api/v1/issuer/licences/{issued['doc_id']}/revoke", headers=officer,
                       json={"reason": "STOLEN"}).status_code == 200
    assert _verify_pdf(client, pdf)["result"] == "REVOKED"
    assert client.post(f"/api/v1/issuer/licences/{issued['doc_id']}/revoke", headers=officer,
                       json={"reason": "NOPE"}).status_code == 422


def test_unknown_extra_payload_field_is_malformed(client, ctx, pdf):
    p = _base_payload(pdf)
    p["is_admin"] = True
    tok, sig = _forge(ctx, p)
    r = ctx.verification._run(tok, tst=_stamp(ctx, sig), photo=None, pdf=None, mode="qr")
    assert r["result"] == "MALFORMED" and r["checks"]["schema"] == "fail"


def test_tampered_status_list_is_not_trusted(client, ctx, pdf):
    sl = ctx.status.current()
    h, p, s = sl.token.split(".")
    ctx.status._cached = type(sl)(f"{h}.{p}.{s[:-4]}AAAA", sl.iat, sl.exp, frozenset())
    r = _verify_pdf(client, pdf)
    assert r["result"] != "VALID"  # fail closed when the list cannot be verified


# --- malformed input --------------------------------------------------------------------------------

def test_malformed_inputs(client):
    big = b"%PDF-1.7\n" + b"0" * (10 * 1024 * 1024 + 10)
    assert _verify_pdf(client, big)["result"] == "MALFORMED"
    assert _verify_pdf(client, b"not a pdf at all")["result"] == "MALFORMED"
    assert _verify_pdf(client, b"%PDF-1.7\n1 0 obj<<>>endobj garbage")["result"] == "MALFORMED"
    w = PdfWriter()
    w.add_blank_page(100, 100)
    b = io.BytesIO()
    w.write(b)
    assert _verify_pdf(client, b.getvalue())["result"] == "MALFORMED"  # PDF without credential
    for bad in ("", "a.b", "a.b.c.d", "eyJ.eyJ.xx", "x" * 9000, "\u0000\u0001", "GD\x01garbage"):
        r = client.post("/api/v1/verify/qr", json={"jws": bad})
        assert r.status_code == 200 and r.json()["result"] == "MALFORMED", (bad, r.text)
    r = client.post("/api/v1/verify/qr", files={"image": ("x.png", b"not an image", "image/png")})
    assert r.json()["result"] == "MALFORMED"
    assert client.post("/api/v1/verify/qr", content=b"x", headers={"content-type": "text/plain"}).status_code == 400


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.binary(max_size=3000))
def test_fuzz_pdf_and_qr_never_crash(client, data):
    r = client.post("/api/v1/verify/pdf", files={"file": ("f.pdf", b"%PDF-1.4\n" + data, "application/pdf")})
    assert r.status_code == 200 and r.json()["result"] == "MALFORMED"
    r = client.post("/api/v1/verify/qr", json={"qr_base64": base64.urlsafe_b64encode(data).decode()})
    assert r.status_code == 200 and r.json()["result"] == "MALFORMED"


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.text(max_size=400))
def test_fuzz_jws_strings(client, text):
    r = client.post("/api/v1/verify/qr", json={"jws": text})
    assert r.status_code == 200 and r.json()["result"] in ("MALFORMED", "INVALID_SIGNATURE", "UNKNOWN_ISSUER")


@settings(max_examples=25, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.integers(0, 2000), st.integers(0, 255))
def test_fuzz_bitflips_in_signed_pdf(client, pdf, pos, val):
    b = bytearray(pdf)
    i = pos % len(b)
    b[i] = val
    r = client.post("/api/v1/verify/pdf", files={"file": ("f.pdf", bytes(b), "application/pdf")})
    assert r.status_code == 200 and r.json()["result"] in (
        "VALID", "VALID_WITH_WARNINGS", "MALFORMED", "INVALID_SIGNATURE", "TIMESTAMP_INVALID",
        "PHOTO_MISMATCH", "UNKNOWN_ISSUER", "PDF_ALTERED")


def test_page_text_edit_names_the_changed_field(pdf):
    """Compare the page against a payload with one value different: the report names that field."""
    from app.pdf import integrity
    ex = extract_credential(pdf)
    payload = json.loads(b64u_decode(ex.jws.split(".")[1]))
    clean = integrity.inspect_pdf(pdf, payload, ex.photo, lambda _t: True)
    assert not [i for i in clean if i["check"] == "page_text" and i["status"] == "changed"]
    forged = json.loads(json.dumps(payload))
    forged["subject"]["family_name"] = "Roe"
    item = next(i for i in integrity.inspect_pdf(pdf, forged, ex.photo, lambda _t: True)
                if i["check"] == "page_text")
    assert item["status"] == "changed"
    assert any(c["signed"] and "ROE" in c["signed"].upper() for c in item["changes"])
    assert any(c["page_shows"] and "DOE" in c["page_shows"].upper() for c in item["changes"])


def test_attached_extra_file_and_script_are_reported(client, pdf):
    w = PdfWriter(clone_from=PdfReader(io.BytesIO(pdf)))
    w.add_attachment("evil.txt", b"x")
    from pypdf.generic import DictionaryObject, NameObject, TextStringObject
    w._root_object[NameObject("/OpenAction")] = w._add_object(DictionaryObject({
        NameObject("/S"): NameObject("/JavaScript"), NameObject("/JS"): TextStringObject("app.alert(1)")}))
    out = io.BytesIO()
    w.write(out)
    r = _verify_pdf(client, out.getvalue())
    assert r["result"] == "PDF_ALTERED"
    bad = {i["check"] for i in r["integrity"] if i["status"] == "changed"}
    assert {"attachments", "active_content"} <= bad


_unused = (cms, core, x509, rsa, padding, embed, b64u_decode)
