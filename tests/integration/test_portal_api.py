"""API endpoints behind the website: holder wallet, officer document list, rate-limit message."""
from __future__ import annotations

from tests.conftest import issue

HOLDER_PW = "Holder-Passw0rd-1"


def _holder(client, actors, officer, name):
    b = issue(client, officer).json()
    client.post("/api/v1/auth/holder/activate", json={"activation_code": b["activation_code"],
                                                      "username": name, "password": HOLDER_PW})
    return b, actors.login(name, HOLDER_PW)


def test_front_page_leads_to_the_console(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 307 and r.headers["location"] == "/ui/"
    assert client.get("/site/site.css").status_code == 404 and client.get("/sw.js").status_code == 404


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
