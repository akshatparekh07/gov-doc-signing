"""The driver's licence is the only document type: it works end to end and every other type is refused."""
from __future__ import annotations

import json

import pytest

from tests.conftest import LICENCE, get_pdf, issue, jpeg_bytes

REMOVED_TYPES = ["PASSPORT", "NATIONAL_ID", "HEALTH_CARD"]


def issue_doc(client, officer, doc_type, data, photo=None):
    return client.post("/api/v1/issuer/documents", headers=officer,
                       data={"doc_type": doc_type, "data": json.dumps(data)},
                       files={"photo": ("p.jpg", photo or jpeg_bytes(), "image/jpeg")})


def test_licence_issues_downloads_and_verifies_through_the_documents_endpoint(client, officer, actors):
    r = issue_doc(client, officer, "DRIVERS_LICENCE", LICENCE)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["doc_type"] == "DRIVERS_LICENCE" and body["document_number"].startswith("DL-")
    holder = client.post("/api/v1/auth/holder/activate", json={
        "activation_code": body["activation_code"], "username": "dl.holder", "password": "Holder-Passw0rd-1"})
    assert holder.status_code == 201
    hdr = actors.login("dl.holder", "Holder-Passw0rd-1", body["activation_code"])
    pdf = get_pdf(client, hdr, body["doc_id"])
    v = client.post("/api/v1/verify/pdf", files={"file": ("d.pdf", pdf, "application/pdf")}).json()
    assert v["result"] in ("VALID", "VALID_WITH_WARNINGS"), v
    assert v["document"]["doc_type"] == "DRIVERS_LICENCE"
    assert v["document"]["licence_number"] == body["document_number"]
    qr = client.get(f"/api/v1/holder/documents/{body['doc_id']}/qr", headers=hdr)
    v2 = client.post("/api/v1/verify/qr", files={"image": ("q.png", qr.content, "image/png")}).json()
    assert v2["document"]["doc_type"] == "DRIVERS_LICENCE"


def test_one_holder_can_have_separate_licences(client, officer, actors):
    first = issue(client, officer).json()  # the first licence creates the holder
    code, hid = first["activation_code"], first["holder_id"]
    assert client.post("/api/v1/auth/holder/activate", json={
        "activation_code": code, "username": "multi.holder", "password": "Holder-Passw0rd-1"}).status_code == 201
    r = issue_doc(client, officer, "DRIVERS_LICENCE", {**LICENCE, "holder_id": hid})
    assert r.status_code == 201, r.text
    second = r.json()
    assert second["holder_id"] == hid and second["activation_code"] is None
    hdr = actors.login("multi.holder", "Holder-Passw0rd-1", code)
    docs = client.get("/api/v1/holder/documents", headers=hdr).json()["documents"]
    assert {d["doc_id"] for d in docs} == {first["doc_id"], second["doc_id"]}
    # revoking one leaves the other valid
    assert client.post(f"/api/v1/issuer/licences/{first['doc_id']}/revoke", headers=officer,
                       json={"reason": "LOST"}).status_code == 200
    for doc_id in (first["doc_id"], second["doc_id"]):
        pdf = get_pdf(client, hdr, doc_id)
        res = client.post("/api/v1/verify/pdf", files={"file": ("d.pdf", pdf, "application/pdf")}).json()["result"]
        assert (res == "REVOKED") == (doc_id == first["doc_id"]), res


@pytest.mark.parametrize("doc_type", [*REMOVED_TYPES, "DIPLOMA"])
def test_other_types_cannot_be_issued(client, officer, doc_type):
    r = issue_doc(client, officer, doc_type, LICENCE)
    assert r.status_code == 422 and "DRIVERS_LICENCE" in r.text


def test_licence_refuses_unknown_and_missing_fields(client, officer):
    assert issue_doc(client, officer, "DRIVERS_LICENCE", {**LICENCE, "nationality": "CA"}).status_code == 422
    assert issue_doc(client, officer, "DRIVERS_LICENCE",
                     {k: v for k, v in LICENCE.items() if k != "licence_classes"}).status_code == 422


def test_payload_of_another_type_is_malformed(ctx):
    from app.schemas.payload import parse_payload
    subject = {"licence_number": "DL-0000-0000-00", "family_name": "A", "given_names": "B",
               "date_of_birth": "1990-01-01", "address": LICENCE["address"], "licence_classes": ["G"],
               "issue_date": "2026-01-01", "expiry_date": "2027-01-01"}
    base = {"v": 1, "doc_id": "0" * 8 + "-0000-0000-0000-" + "0" * 12, "doc_type": "DRIVERS_LICENCE",
            "issuer": {"id": "x", "name": "y"}, "photo_sha512": "0" * 128, "iat": "2026-01-01T00:00:00Z",
            "nbf": "2026-01-01T00:00:00Z", "exp": "2027-01-01T00:00:00Z", "subject": subject}
    assert parse_payload(base).doc_type == "DRIVERS_LICENCE"
    for doc_type in REMOVED_TYPES:
        with pytest.raises(ValueError, match="unsupported document type"):
            parse_payload({**base, "doc_type": doc_type})
    with pytest.raises(ValueError):
        parse_payload({**base, "subject": {**subject, "passport_number": "PP-0000-0000-00"}})


def test_officer_only_and_listing_of_types(client, officer, holder, admin):
    assert issue_doc(client, holder, "DRIVERS_LICENCE", LICENCE).status_code == 403
    assert issue_doc(client, admin, "DRIVERS_LICENCE", LICENCE).status_code == 403
    types = client.get("/api/v1/issuer/document-types", headers=officer).json()["types"]
    assert [t["doc_type"] for t in types] == ["DRIVERS_LICENCE"]


def test_files_in_the_wrong_box_and_messy_pasted_text_still_verify(client, officer, actors):
    body = issue_doc(client, officer, "DRIVERS_LICENCE", LICENCE).json()
    client.post("/api/v1/auth/holder/activate", json={"activation_code": body["activation_code"],
                                                      "username": "box.holder", "password": "Holder-Passw0rd-1"})
    hdr = actors.login("box.holder", "Holder-Passw0rd-1", body["activation_code"])
    pdf = get_pdf(client, hdr, body["doc_id"])
    png = client.get(f"/api/v1/holder/documents/{body['doc_id']}/qr?kind=offline", headers=hdr).content
    # PDF put in the QR-image box
    r = client.post("/api/v1/verify/qr", files={"image": ("d.pdf", pdf, "application/pdf")}).json()
    assert r["result"] in ("VALID", "VALID_WITH_WARNINGS"), r
    # QR image put in the PDF box
    r = client.post("/api/v1/verify/pdf", files={"file": ("q.png", png, "image/png")}).json()
    assert r["document"]["doc_type"] == "DRIVERS_LICENCE"
    # pasted signed text with quotes, spaces and newlines, and the QR bytes as ordinary base64
    from app.qr import codec
    jws = codec.qr_bytes_to_jws(codec_decode(client, png))
    messy = '"' + jws[:50] + "\n  " + jws[50:] + '"'
    assert client.post("/api/v1/verify/qr", json={"jws": messy}).json()["result"] in ("VALID", "VALID_WITH_WARNINGS")
    import base64
    std = base64.b64encode(codec_decode(client, png)).decode()
    assert client.post("/api/v1/verify/qr", json={"qr_base64": std}).json()["result"] in ("VALID", "VALID_WITH_WARNINGS")
    # junk gives a helpful message, not a crash
    j = client.post("/api/v1/verify/qr", json={"qr_base64": "not a credential"}).json()
    assert j["result"] == "MALFORMED" and "paste the signed text" in j["message"]


def codec_decode(client, png):
    from app.qr import codec
    return codec.decode_qr_image(png)[0]
