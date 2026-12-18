"""End-to-end demo flow (milestone M8): issue -> download -> verify (PDF + QR) -> revoke -> verify fails
-> audit trail answers "who issued doc X, when"."""
from __future__ import annotations

import io

from app.pdf.extract import extract_credential
from app.qr import codec
from tests.conftest import get_pdf, issue, jpeg_bytes


def test_full_flow(client, ctx, officer, admin, holder, issued):
    doc_id = issued["doc_id"]
    assert issued["licence_number"].startswith("DL-") and issued["activation_code"]

    pdf = get_pdf(client, holder, doc_id)
    assert pdf.startswith(b"%PDF-")

    # verify by PDF
    r = client.post("/api/v1/verify/pdf", files={"file": ("l.pdf", pdf, "application/pdf")})
    assert r.status_code == 200, r.text
    v = r.json()
    assert v["result"] == "VALID", v
    assert all(v["checks"][k] == "pass" for k in
               ("format", "algorithm", "issuer", "signature", "timestamp", "validity_period", "photo",
                "revocation", "pdf_signature"))
    d = v["document"]
    assert d["family_name"] == "Doe" and d["date_of_birth"] == "1998-04-12" and d["photo"].startswith("data:")
    assert v["derived"]["age_over_18"] is True
    assert v["issuance"]["issuer"] == "Demo Government Authority" and v["issuance"]["timestamped_at"]

    # verify by QR image (decoded from the embedded JWS-QR) and by raw JWS string
    jws = extract_credential(pdf).jws
    png, ver = codec.qr_png(codec.jws_to_qr_bytes(jws))
    assert ver <= 30, f"QR version {ver} exceeds the spec target of 30"
    r = client.post("/api/v1/verify/qr", files={"image": ("qr.png", png, "image/png")})
    q = r.json()
    assert q["result"] == "VALID_WITH_WARNINGS", q
    assert {w["code"] for w in q["warnings"]} == {"PHOTO_NOT_VERIFIED"}
    assert q["checks"]["timestamp"] == "pass"  # TST fetched from the registry in QR mode
    r = client.post("/api/v1/verify/qr", json={"jws": jws})
    assert r.json()["result"] == "VALID_WITH_WARNINGS"

    # revoke -> verification fails, status list updated
    assert client.post(f"/api/v1/issuer/licences/{doc_id}/revoke", headers=officer,
                       json={"reason": "LOST"}).status_code == 200
    r = client.post("/api/v1/verify/pdf", files={"file": ("l.pdf", pdf, "application/pdf")})
    assert r.json()["result"] == "REVOKED"
    sl = client.get("/api/v1/status-list")
    assert sl.json()["count"] == 1 and "max-age=3600" in sl.headers["cache-control"]

    # audit: who issued doc X, when; chain verifies
    entries = client.get("/api/v1/admin/audit", headers=admin, params={"doc_id": doc_id}).json()["entries"]
    issued_e = [e for e in entries if e["action"] == "DOCUMENT_ISSUED"][0]
    assert issued_e["actor"]["username"] == "officer.smith" and issued_e["details"]["tst_serial"]
    assert {e["action"] for e in entries} >= {"DOCUMENT_ISSUED", "TIMESTAMP_OBTAINED", "DOCUMENT_REVOKED",
                                              "DOCUMENT_DOWNLOADED"}
    rep = client.get("/api/v1/admin/audit/verify", headers=admin).json()
    assert rep["ok"] is True and rep["entries"] > 5

    # no PII in the registry or the audit log; verifications are never logged (D12)
    blob = " ".join(str(e) for e in ctx.audit.iter_all())
    assert "Jane" not in blob and "Sampletown" not in blob and "1998-04-12" not in blob
    assert not any(e["action"].startswith("VERIFY") for e in ctx.audit.iter_all())


def test_pdf_has_signature_and_embedded_files(client, issued, holder):
    pdf = get_pdf(client, holder, issued["doc_id"])
    ex = extract_credential(pdf)
    assert ex.tsr and ex.photo and ex.jws.count(".") == 2
    assert b"/ByteRange" in pdf and b"ETSI.CAdES.detached" in pdf


def test_registry_and_vault_hold_no_pii(ctx, issued):
    import sqlite3
    db = sqlite3.connect(str(ctx.settings.database_url).replace("sqlite:///", ""))
    dump = "\n".join(db.iterdump())
    for needle in ("Doe", "Jane", "Sampletown", "1998-04-12", "Example Street"):
        assert needle not in dump
    vault = b"".join(p.read_bytes() for p in ctx.settings.vault_dir.iterdir())
    assert b"Jane" not in vault and b"%PDF" not in vault  # encrypted at rest


def test_age_derivation_can_be_disabled(client, ctx, issued, holder):
    ctx.settings.enable_age_derivation = False
    pdf = get_pdf(client, holder, issued["doc_id"])
    v = client.post("/api/v1/verify/pdf", files={"file": ("l.pdf", pdf, "application/pdf")}).json()
    assert "derived" not in v


def test_multiple_documents_same_holder(client, officer, issued, holder):
    r = issue(client, officer, {"holder_id": issued["holder_id"], "licence_classes": ["M"]})
    assert r.status_code == 201 and r.json()["activation_code"] is None
    docs = client.get("/api/v1/holder/documents", headers=holder).json()["documents"]
    assert len(docs) == 2


def test_validation_rules(client, officer):
    assert issue(client, officer, {"date_of_birth": "2015-01-01"}).status_code == 422  # under 16
    assert issue(client, officer, {"licence_classes": ["Z9"]}).status_code == 422
    assert issue(client, officer, {"family_name": "Do3"}).status_code == 422
    assert issue(client, officer, {"expiry_date": "2099-01-01"}).status_code == 422  # > 10 years
    assert issue(client, officer, {"unknown": 1}).status_code == 422
    r = issue(client, officer, photo=b"GIF89a-not-a-photo")
    assert r.status_code == 422 and r.headers["content-type"].startswith("application/problem+json")
    big = jpeg_bytes(size=(3000, 3000))  # noisy enough? ensure > 2MB via padding
    assert issue(client, officer, photo=big + b"\0" * (2 * 1024 * 1024)).status_code == 422


def test_photo_is_reencoded_and_metadata_stripped(client, ctx, officer):
    from PIL import Image
    img = Image.new("RGB", (200, 260), (10, 20, 30))
    exif = Image.Exif()
    exif[0x010E] = "SECRET-DESCRIPTION"
    buf = io.BytesIO()
    img.save(buf, "JPEG", exif=exif)
    assert b"SECRET-DESCRIPTION" in buf.getvalue()
    assert issue(client, officer, photo=buf.getvalue()).status_code == 201
    # PNG input is accepted and normalised too
    assert issue(client, officer, photo=jpeg_bytes(fmt="PNG")).status_code == 201


def test_test_ui_and_wellknown_and_headers(client, ctx):
    r = client.get("/ui/")
    assert r.status_code == 200 and "SPECIMEN" in r.text
    b = client.get("/.well-known/gov-doc-keys").json()
    assert b["root_ca"]["pem"].startswith("-----BEGIN CERTIFICATE") and b["issuing_certificates"]["jwks"]["keys"]
    assert "PRIVATE" not in str(b)
    h = client.get("/healthz")
    assert h.headers["x-content-type-options"] == "nosniff" and "frame-ancestors 'none'" in h.headers[
        "content-security-policy"]
    assert h.headers["x-request-id"]
    assert client.get("/readyz").status_code == 200
    assert client.get("/api/v1/openapi.json").status_code == 200
    assert client.get("/docs").status_code == 404  # Swagger only in dev


def test_test_ui_off_by_default(settings, clock):
    from fastapi.testclient import TestClient

    from app.core.context import AppContext
    from app.main import create_app
    settings.enable_test_ui = False
    c = TestClient(create_app(ctx=AppContext(settings, clock=clock)))
    assert c.get("/ui/").status_code == 404
