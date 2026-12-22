"""Passport, national ID and health card next to the driver's licence: separate documents, one holder."""
from __future__ import annotations

import json

import pytest

from tests.conftest import LICENCE, get_pdf, issue, jpeg_bytes

PASSPORT = {"family_name": "Doe", "given_names": "Jane Marie", "date_of_birth": "1998-04-12", "sex": "F",
            "nationality": "XX", "place_of_birth": "Sampletown"}
NATIONAL_ID = {"family_name": "Doe", "given_names": "Jane Marie", "date_of_birth": "1998-04-12",
               "address": LICENCE["address"]}
HEALTH = {"family_name": "Doe", "given_names": "Jane Marie", "date_of_birth": "1998-04-12", "region": "Demo Province"}
CASES = [("PASSPORT", PASSPORT, "PP-"), ("NATIONAL_ID", NATIONAL_ID, "ID-"), ("HEALTH_CARD", HEALTH, "HC-")]


def issue_doc(client, officer, doc_type, data, photo=None):
    return client.post("/api/v1/issuer/documents", headers=officer,
                       data={"doc_type": doc_type, "data": json.dumps(data)},
                       files={"photo": ("p.jpg", photo or jpeg_bytes(), "image/jpeg")})


@pytest.mark.parametrize("doc_type,data,prefix", CASES)
def test_each_type_issues_downloads_and_verifies(client, officer, actors, doc_type, data, prefix):
    r = issue_doc(client, officer, doc_type, data)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["doc_type"] == doc_type and body["document_number"].startswith(prefix)
    holder = client.post("/api/v1/auth/holder/activate", json={
        "activation_code": body["activation_code"], "username": "pp.holder", "password": "Holder-Passw0rd-1"})
    assert holder.status_code == 201
    hdr = actors.login("pp.holder", "Holder-Passw0rd-1", body["activation_code"])
    pdf = get_pdf(client, hdr, body["doc_id"])
    v = client.post("/api/v1/verify/pdf", files={"file": ("d.pdf", pdf, "application/pdf")}).json()
    assert v["result"] in ("VALID", "VALID_WITH_WARNINGS"), v
    assert v["document"]["doc_type"] == doc_type
    assert (body["document_number"]) in str(v["document"])
    qr = client.get(f"/api/v1/holder/documents/{body['doc_id']}/qr", headers=hdr)
    v2 = client.post("/api/v1/verify/qr", files={"image": ("q.png", qr.content, "image/png")}).json()
    assert v2["document"]["doc_type"] == doc_type


def test_one_holder_many_separate_documents(client, officer, actors):
    first = issue(client, officer).json()  # driver's licence creates the holder
    code = first["activation_code"]
    assert client.post("/api/v1/auth/holder/activate", json={
        "activation_code": code, "username": "multi.holder", "password": "Holder-Passw0rd-1"}).status_code == 201
    hid = first["holder_id"]
    ids = {first["doc_id"]: "DRIVERS_LICENCE"}
    for doc_type, data, _ in CASES:
        r = issue_doc(client, officer, doc_type, {**data, "holder_id": hid})
        assert r.status_code == 201, r.text
        assert r.json()["holder_id"] == hid and r.json()["activation_code"] is None
        ids[r.json()["doc_id"]] = doc_type
    hdr = actors.login("multi.holder", "Holder-Passw0rd-1", code)
    docs = client.get("/api/v1/holder/documents", headers=hdr).json()["documents"]
    assert {d["doc_id"]: d["doc_type"] for d in docs} == ids
    # revoking the passport leaves the other three valid
    passport_id = next(i for i, t in ids.items() if t == "PASSPORT")
    assert client.post(f"/api/v1/issuer/licences/{passport_id}/revoke", headers=officer,
                       json={"reason": "LOST"}).status_code == 200
    for doc_id, t in ids.items():
        if t == "PASSPORT":
            # the revoked document can no longer be downloaded by the holder
            assert client.get(f"/api/v1/holder/documents/{doc_id}/pdf", headers=hdr).status_code == 403
            continue
        pdf = get_pdf(client, hdr, doc_id)
        res = client.post("/api/v1/verify/pdf", files={"file": ("d.pdf", pdf, "application/pdf")}).json()["result"]
        assert res != "REVOKED", (t, res)


def test_a_type_cannot_carry_another_types_fields_or_be_relabelled(client, officer):
    bad = issue_doc(client, officer, "PASSPORT", {**PASSPORT, "licence_classes": ["G"]})
    assert bad.status_code == 422
    bad = issue_doc(client, officer, "PASSPORT", {k: v for k, v in PASSPORT.items() if k != "nationality"})
    assert bad.status_code == 422
    assert issue_doc(client, officer, "DRIVERS_LICENCE", PASSPORT).status_code == 422
    assert issue_doc(client, officer, "DIPLOMA", PASSPORT).status_code == 422
    assert issue_doc(client, officer, "HEALTH_CARD", {**HEALTH, "expiry_date": "2099-01-01"}).status_code == 422


def test_forged_payload_with_wrong_subject_for_its_type_is_malformed(ctx):
    from app.schemas.payload import parse_payload
    base = {"v": 1, "doc_id": "0" * 8 + "-0000-0000-0000-" + "0" * 12, "doc_type": "PASSPORT",
            "issuer": {"id": "x", "name": "y"}, "photo_sha512": "0" * 128, "iat": "2026-01-01T00:00:00Z",
            "nbf": "2026-01-01T00:00:00Z", "exp": "2027-01-01T00:00:00Z"}
    with pytest.raises(ValueError):
        parse_payload({**base, "subject": {"licence_number": "DL-0000-0000-00", "family_name": "A",
                                           "given_names": "B", "date_of_birth": "1990-01-01",
                                           "address": LICENCE["address"], "licence_classes": ["G"],
                                           "issue_date": "2026-01-01", "expiry_date": "2027-01-01"}})


def test_officer_only_and_listing_of_types(client, officer, holder, admin):
    assert issue_doc(client, holder, "PASSPORT", PASSPORT).status_code == 403
    assert issue_doc(client, admin, "PASSPORT", PASSPORT).status_code == 403
    types = client.get("/api/v1/issuer/document-types", headers=officer).json()["types"]
    assert {t["doc_type"] for t in types} == {"DRIVERS_LICENCE", "PASSPORT", "NATIONAL_ID", "HEALTH_CARD"}


def test_files_in_the_wrong_box_and_messy_pasted_text_still_verify(client, officer, actors):
    body = issue_doc(client, officer, "PASSPORT", PASSPORT).json()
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
    assert r["document"]["doc_type"] == "PASSPORT"
    # pasted signed text with quotes, spaces and newlines, and the QR bytes as ordinary base64
    from app.qr import codec
    jws = codec.qr_bytes_to_jws(codec_decode(client, png))
    messy = '"' + jws[:50] + "\n  " + jws[50:] + '"'
    assert client.post("/api/v1/verify/qr", json={"jws": messy}).json()["result"] in ("VALID", "VALID_WITH_WARNINGS")
    import base64
    std = base64.b64encode(codec_decode(client, png)).decode()
    assert client.post("/api/v1/verify/qr", json={"qr_base64": std}).json()["result"] in ("VALID", "VALID_WITH_WARNINGS")
    # junk gives a helpful, plain-language message, not a crash or jargon
    j = client.post("/api/v1/verify/qr", json={"qr_base64": "not a credential"}).json()
    assert j["result"] == "MALFORMED"
    assert "gov-doc" in j["message"].lower() and "eyj" not in j["message"].lower()


def codec_decode(client, png):
    from app.qr import codec
    return codec.decode_qr_image(png)[0]
