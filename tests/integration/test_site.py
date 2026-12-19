"""The public website: served at /, strict headers, no inline script, wallet and officer endpoints it relies on."""
from __future__ import annotations

import re
from pathlib import Path

from tests.conftest import issue

HOLDER_PW = "Holder-Passw0rd-1"
SITE = Path(__file__).resolve().parents[2] / "app" / "web" / "site"


def _holder(client, actors, officer, name):
    b = issue(client, officer).json()
    client.post("/api/v1/auth/holder/activate", json={"activation_code": b["activation_code"],
                                                      "username": name, "password": HOLDER_PW})
    return b, actors.login(name, HOLDER_PW, b["activation_code"])


def test_home_page_and_app_files_are_served_with_strict_headers(client):
    r = client.get("/")
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "'unsafe-inline'" not in csp and "frame-ancestors 'none'" in csp
    assert r.headers["permissions-policy"].startswith("camera=(self)")
    assert "<script>" not in r.text and "onclick=" not in r.text and "style=" not in r.text
    for path, ctype in (("/site/site.css", "text/css"), ("/site/js/app.js", "javascript"), ("/sw.js", "javascript"),
                        ("/manifest.webmanifest", "manifest+json"), ("/site/vendor/jsqr.js", "javascript"),
                        ("/site/icons/icon-192.png", "image/png")):
        x = client.get(path)
        assert x.status_code == 200 and ctype in x.headers["content-type"], path
    assert client.get("/sw.js").headers["service-worker-allowed"] == "/"
    assert client.get("/api/v1/status-list").headers["content-security-policy"].startswith("default-src 'none'")


def test_site_code_has_no_inline_styles_or_unsafe_sinks():
    """The CSP forbids inline styles and scripts; keep the sources honest so a change cannot break that quietly."""
    for f in (SITE / "js").glob("*.js"):
        src = f.read_text()
        assert not re.search(r"\.innerHTML\s*=|insertAdjacentHTML|document\.write|\beval\(|new Function\(", src), f.name
        assert "setAttribute('style'" not in src, f.name
    assert "style=" not in (SITE / "index.html").read_text()


def test_site_can_be_switched_off(settings, ctx):
    from fastapi.testclient import TestClient

    from app.main import create_app
    settings.enable_site = False
    with TestClient(create_app(settings, ctx)) as c:
        r = c.get("/", follow_redirects=False)
        assert r.status_code == 307 and r.headers["location"] == "/ui/"  # the console is the front page
        assert c.get("/site/site.css").status_code == 404


def test_wallet_list_has_name_and_number_and_photo_is_owner_only(client, officer, actors):
    b, hdr = _holder(client, actors, officer, "site.holder")
    docs = client.get("/api/v1/holder/documents", headers=hdr).json()["documents"]
    assert docs[0]["holder_name"] and docs[0]["document_number"] == b["licence_number"]
    ph = client.get(f"/api/v1/holder/documents/{b['doc_id']}/photo", headers=hdr)
    assert ph.status_code == 200 and ph.content[:3] == b"\xff\xd8\xff" and ph.headers["cache-control"] == "no-store"
    _, other = _holder(client, actors, officer, "site.other")
    assert client.get(f"/api/v1/holder/documents/{b['doc_id']}/photo", headers=other).status_code == 404
    assert client.get(f"/api/v1/holder/documents/{b['doc_id']}/photo").status_code == 401


def test_officer_sees_only_their_own_recent_documents(client, officer, actors):
    a = issue(client, officer).json()
    mine = client.get("/api/v1/issuer/documents", headers=officer).json()["documents"]
    assert [d["doc_id"] for d in mine] == [a["doc_id"]] and set(mine[0]) == {
        "doc_id", "doc_type", "status", "issued_at", "expires_at"}
    actors.make_user("officer.two", "officer")
    other = actors.login("officer.two")
    assert client.get("/api/v1/issuer/documents", headers=other).json()["documents"] == []
    _, holder_hdr = _holder(client, actors, officer, "site.h3")
    assert client.get("/api/v1/issuer/documents", headers=holder_hdr).status_code == 403
    assert client.get("/api/v1/issuer/documents").status_code == 401


def test_rate_limit_message_is_plain_language(client):
    from app.api.deps import limiter
    limiter.enabled = True
    try:
        codes = [client.post("/api/v1/auth/holder/activate", json={"activation_code": "X", "username": "u", "password": "p"}
                             ).status_code for _ in range(7)]
        last = client.post("/api/v1/auth/holder/activate", json={"activation_code": "X", "username": "u", "password": "p"})
    finally:
        limiter.enabled = False
    assert 429 in codes and "wait a minute" in last.json()["detail"] and last.headers["retry-after"] == "60"
