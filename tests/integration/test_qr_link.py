"""The QR holds a short link; opening it verifies the stored signed PDF."""
from __future__ import annotations

import logging
import re

from app.qr import codec
from tests.conftest import issue

HOLDER_PW = "Holder-Passw0rd-1"


def _holder(client, actors, officer, name="lk.holder"):
    b = issue(client, officer).json()
    client.post("/api/v1/auth/holder/activate", json={"activation_code": b["activation_code"],
                                                      "username": name, "password": HOLDER_PW})
    return b, actors.login(name, HOLDER_PW, b["activation_code"])


def _link(client, hdr, doc_id):
    png = client.get(f"/api/v1/holder/documents/{doc_id}/qr", headers=hdr).content
    text = codec.decode_qr_image(png)[0].decode()
    assert re.fullmatch(r"http://localhost:8000/v/[0-9a-f-]{36}\.[A-Za-z0-9_-]{22}", text), text
    return text


def test_qr_is_a_short_link_and_opens_a_verified_page(client, officer, actors):
    b, hdr = _holder(client, actors, officer)
    link = _link(client, hdr, b["doc_id"])
    assert len(link) < 90
    r = client.get(link.replace("http://localhost:8000", ""))
    assert r.status_code == 200 and "Genuine and unchanged" in r.text and "Doe" in r.text and b["licence_number"] in r.text
    assert "<script" not in r.text.lower()
    assert "script-src" not in r.headers["content-security-policy"] and "default-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["cache-control"] == "no-store"
    pdf = client.get(link.replace("http://localhost:8000", "") + "/pdf")
    assert pdf.status_code == 200 and pdf.content[:5] == b"%PDF-" and "inline" in pdf.headers["content-disposition"]


def test_consent_mode_shows_roadside_fields_but_not_the_full_pdf(client, officer, actors, ctx):
    """A roadside scan in consent mode must still show who the licence belongs to and that it is valid
    (name, photo, number, classes, expiry, verdict) while never handing over the full PII PDF."""
    b, hdr = _holder(client, actors, officer)
    path = _link(client, hdr, b["doc_id"]).replace("http://localhost:8000", "")
    object.__setattr__(ctx.settings, "disclosure_mode", "consent")
    try:
        page = client.get(path).text
        # what a roadside check needs is shown:
        assert "Genuine and unchanged" in page                 # the verdict
        assert "Jane Marie" in page and "Doe" in page          # who it belongs to
        assert b["licence_number"] in page                     # the document number
        assert "src=\"data:image/" in page                     # the signed photo, to compare against the holder
        assert "Valid until" in page and "Classes" in page     # validity + licence classes
        assert "1998-04-12" not in page and "123 Example" not in page  # DOB and address held back until the code
        assert "See all details" in page                       # the holder-consent step is offered
        # but the full signed PDF is still never handed over from the public link
        assert "/pdf" not in page                              # no full-PDF button
        pdf = client.get(path + "/pdf")
        assert pdf.status_code == 403 and pdf.content[:5] != b"%PDF-"
    finally:
        object.__setattr__(ctx.settings, "disclosure_mode", "open")
    # back in open mode the signed PDF is served as before
    assert client.get(path + "/pdf").content[:5] == b"%PDF-"


def test_forged_or_guessed_links_are_refused(client, officer, actors):
    b, hdr = _holder(client, actors, officer)
    path = _link(client, hdr, b["doc_id"]).replace("http://localhost:8000", "")
    flipped = path[:-1] + ("A" if path[-1] != "A" else "B")
    assert client.get(flipped).status_code == 404
    other = "/v/00000000-0000-4000-8000-000000000000." + path.rsplit(".", 1)[1]
    assert client.get(other).status_code == 404
    assert client.get("/v/not-a-token").status_code == 404
    assert client.get(path.split(".")[0] + ".AAAAAAAAAAAAAAAAAAAAAA/pdf").status_code == 404


def test_revoked_document_does_not_show_valid(client, officer, actors):
    b, hdr = _holder(client, actors, officer)
    path = _link(client, hdr, b["doc_id"]).replace("http://localhost:8000", "")
    # before revoking, the holder can download their PDF
    assert client.get(f"/api/v1/holder/documents/{b['doc_id']}/pdf", headers=hdr).status_code == 200
    r = client.post(f"/api/v1/issuer/licences/{b['doc_id']}/revoke", headers=officer, json={"reason": "LOST"})
    assert r.status_code in (200, 204), r.text
    # scanning the QR shows revoked, with the reason
    page = client.get(path)
    assert "Genuine and unchanged" not in page.text and "REVOKED" in page.text.upper()
    assert "Reported lost" in page.text
    # the holder can no longer download or share the revoked licence, but its QR still works
    assert client.get(f"/api/v1/holder/documents/{b['doc_id']}/pdf", headers=hdr).status_code == 403
    assert client.get(f"/api/v1/holder/documents/{b['doc_id']}/qr", headers=hdr).status_code == 200


def test_scanned_link_text_and_image_verify_through_the_api(client, officer, actors):
    b, hdr = _holder(client, actors, officer)
    link = _link(client, hdr, b["doc_id"])
    r = client.post("/api/v1/verify/qr", json={"jws": link}).json()
    assert r["result"] in ("VALID", "VALID_WITH_WARNINGS") and r["document"]["doc_id"] == b["doc_id"]
    png = client.get(f"/api/v1/holder/documents/{b['doc_id']}/qr", headers=hdr).content
    r = client.post("/api/v1/verify/qr", files={"image": ("q.png", png, "image/png")}).json()
    assert r["result"] in ("VALID", "VALID_WITH_WARNINGS")
    bad = client.post("/api/v1/verify/qr", json={"jws": link[:-2] + "xx"}).json()
    assert bad["result"] == "MALFORMED"


def test_link_visits_are_not_written_to_the_access_log(client, officer, actors, caplog):
    b, hdr = _holder(client, actors, officer)
    path = _link(client, hdr, b["doc_id"]).replace("http://localhost:8000", "")
    caplog.set_level(logging.INFO)
    client.get(path)
    assert b["doc_id"] not in caplog.text.replace("/qr", "") or "access: GET /v/" not in caplog.text
    assert not any("/v/" in r.getMessage() and "access" in r.name for r in caplog.records)


def test_offline_qr_still_carries_the_full_credential(client, officer, actors):
    b, hdr = _holder(client, actors, officer)
    png = client.get(f"/api/v1/holder/documents/{b['doc_id']}/qr?kind=offline", headers=hdr).content
    raw = codec.decode_qr_image(png)[0]
    assert raw[:2] == b"GD" and len(raw) > 1000
    assert client.get(f"/api/v1/holder/documents/{b['doc_id']}/qr?kind=weird", headers=hdr).status_code == 404


def test_shared_wifi_mode_only_exposes_verification_links(settings, clock):
    from fastapi.testclient import TestClient

    from app.core.context import AppContext
    from app.main import create_app
    s = settings.model_copy(update={"lan_public_only": True})
    ctx = AppContext(s, clock=clock)
    with TestClient(create_app(ctx=ctx), client=("192.168.1.50", 5555)) as c:
        assert c.get("/ui/").status_code == 404
        assert c.get("/api/v1/status-list").status_code == 404
        assert c.get("/v/not-a-token").status_code == 404 and "not valid" in c.get("/v/not-a-token").text
    with TestClient(create_app(ctx=ctx), client=("127.0.0.1", 5555)) as c:
        assert c.get("/ui/").status_code == 200


def test_tunnel_requests_are_treated_as_remote(settings, clock):
    from fastapi.testclient import TestClient

    from app.core.context import AppContext
    from app.main import create_app
    ctx = AppContext(settings.model_copy(update={"lan_public_only": True}), clock=clock)
    with TestClient(create_app(ctx=ctx), client=("127.0.0.1", 5555)) as c:  # a tunnel connects from this computer
        assert c.get("/ui/").status_code == 200
        assert c.get("/ui/", headers={"CF-Connecting-IP": "203.0.113.9"}).status_code == 404
        assert c.get("/api/v1/status-list", headers={"X-Forwarded-For": "203.0.113.9"}).status_code == 404
        assert "not valid" in c.get("/v/not-a-token", headers={"X-Forwarded-For": "203.0.113.9"}).text
