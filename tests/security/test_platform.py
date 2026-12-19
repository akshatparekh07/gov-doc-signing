"""Audit log, auth/RBAC/IDOR, TSA outage, key start-up and API hardening tests."""
from __future__ import annotations

import json

import httpx
import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select, update

from app.core.context import AppContext
from app.db.models import AuditEntry, Document
from app.main import create_app
from tests.conftest import PASSPHRASE, get_pdf, issue

# ---------------------------------------------------------------- audit log


@pytest.fixture
def busy_log(client, officer, admin, issued, holder):
    """A log with login, issue, timestamp, activation and download events."""
    get_pdf(client, holder, issued["doc_id"])
    return client.get("/api/v1/admin/audit/verify", headers=admin).json()


def test_audit_chain_ok_and_hash_chained(ctx, busy_log):
    assert busy_log["ok"] is True
    prev = "0" * 128
    for e in ctx.audit.iter_all():
        assert e["prev_hash"] == prev
        prev = e["entry_hash"]


def test_audit_edit_detected_at_seq(client, ctx, admin, busy_log):
    target = [e for e in ctx.audit.iter_all() if e["action"] == "DOCUMENT_ISSUED"][0]["seq"]
    with ctx.session() as s:
        row = s.get(AuditEntry, target)
        row.entry_json = row.entry_json.replace("officer.smith", "someone.else")
        s.commit()
    rep = client.get("/api/v1/admin/audit/verify", headers=admin).json()
    assert rep["ok"] is False and rep["first_broken_seq"] == target


def test_audit_edit_with_recomputed_hash_still_detected(client, ctx, admin, busy_log):
    """An insider who also fixes the row's own hash breaks the next link and the JSONL copy."""
    from app.services.audit import compute_hash
    seq = 5
    with ctx.session() as s:
        row = s.get(AuditEntry, seq)
        e = json.loads(row.entry_json)
        e["outcome"] = "FAILURE"
        row.entry_json = json.dumps(e, sort_keys=True, separators=(",", ":"))
        row.entry_hash = compute_hash(row.prev_hash, e)
        s.commit()
    rep = client.get("/api/v1/admin/audit/verify", headers=admin).json()
    assert rep["ok"] is False and rep["first_broken_seq"] in (seq, seq + 1)


def test_audit_delete_and_reorder_detected(client, ctx, admin, busy_log):
    with ctx.session() as s:
        s.execute(delete(AuditEntry).where(AuditEntry.seq == 4))
        s.commit()
    rep = client.get("/api/v1/admin/audit/verify", headers=admin).json()
    assert rep["ok"] is False and rep["first_broken_seq"] == 4


def test_audit_reorder_detected(client, ctx, admin, busy_log):
    with ctx.session() as s:
        s.execute(update(AuditEntry).where(AuditEntry.seq == 3).values(seq=1003))
        s.execute(update(AuditEntry).where(AuditEntry.seq == 4).values(seq=3))
        s.execute(update(AuditEntry).where(AuditEntry.seq == 1003).values(seq=4))
        s.commit()
    rep = client.get("/api/v1/admin/audit/verify", headers=admin).json()
    assert rep["ok"] is False and rep["first_broken_seq"] in (3, 4)


def test_audit_anchor_timestamped_and_verified(client, ctx, admin, busy_log):
    r = client.post("/api/v1/admin/audit/anchor", headers=admin).json()
    assert r["anchored"] is True
    rep = client.get("/api/v1/admin/audit/verify", headers=admin).json()
    assert rep["ok"] is True and rep["anchors_checked"] == 1
    # rewriting history before the anchor is caught by the anchor/hash chain
    with ctx.session() as s:
        row = s.get(AuditEntry, 1)
        row.entry_json = row.entry_json.replace("LOGIN", "LOGON")
        s.commit()
    assert client.get("/api/v1/admin/audit/verify", headers=admin).json()["ok"] is False


def test_audit_jsonl_copy_must_match_db(client, ctx, admin, busy_log):
    f = sorted(ctx.settings.logs_dir.glob("audit-*.jsonl"))[0]
    lines = f.read_text().splitlines()
    f.write_text("\n".join(lines[:-1]) + "\n")  # delete last line from the file copy
    assert client.get("/api/v1/admin/audit/verify", headers=admin).json()["ok"] is False


def test_audit_search_export_and_no_mutation_api(client, admin, officer, issued):
    r = client.get("/api/v1/admin/audit", headers=admin, params={"action": "DOCUMENT_ISSUED"}).json()
    assert len(r["entries"]) == 1 and r["entries"][0]["actor"]["username"] == "officer.smith"
    assert client.get("/api/v1/admin/audit", headers=admin, params={"actor": "officer.smith"}).json()["entries"]
    x = client.get("/api/v1/admin/audit/export", headers=admin)
    assert x.headers["content-type"].startswith("application/x-ndjson")
    assert all(json.loads(line)["entry_hash"] for line in x.text.splitlines())
    for m in (client.put, client.delete, client.patch):
        assert m("/api/v1/admin/audit", headers=admin).status_code == 405


# ---------------------------------------------------------------- auth, RBAC, IDOR


def test_holder_cannot_read_other_holders_pdf(client, officer, issued, holder, actors):
    second = issue(client, officer).json()
    client.post("/api/v1/auth/holder/activate", json={
        "activation_code": second["activation_code"], "username": "bob.holder", "password": "Holder-Passw0rd-2"})
    bob = actors.login("bob.holder", "Holder-Passw0rd-2", second["activation_code"])
    r = client.get(f"/api/v1/holder/documents/{issued['doc_id']}/pdf", headers=bob)
    assert r.status_code == 404
    assert r.json()["detail"] == client.get(
        "/api/v1/holder/documents/00000000-0000-4000-8000-000000000000/pdf", headers=bob).json()["detail"]
    assert client.get(f"/api/v1/holder/documents/{second['doc_id']}/pdf", headers=bob).status_code == 200
    assert [d["doc_id"] for d in client.get("/api/v1/holder/documents", headers=bob).json()["documents"]] == [
        second["doc_id"]]


def test_rbac(client, officer, admin, holder, issued):
    d = issued["doc_id"]
    assert client.post("/api/v1/issuer/licences").status_code == 401
    assert client.get("/api/v1/admin/audit", headers=officer).status_code == 403
    assert client.get("/api/v1/admin/audit", headers=holder).status_code == 403
    assert client.post(f"/api/v1/issuer/licences/{d}/revoke", headers=holder, json={"reason": "LOST"}).status_code == 403
    assert client.post(f"/api/v1/issuer/licences/{d}/revoke", headers=admin, json={"reason": "LOST"}).status_code == 403
    assert client.get("/api/v1/holder/documents", headers=officer).status_code == 403
    assert client.get("/api/v1/holder/documents", headers={"Authorization": "Bearer junk"}).status_code == 401


def test_officer_login_requires_mfa(client, actors):
    actors.make_user("officer.jones", "officer")
    r = client.post("/api/v1/auth/login", json={"username": "officer.jones", "password": "Str0ng-Passw0rd!x"}).json()
    assert r["mfa_required"] and "access_token" not in r
    assert client.get("/api/v1/holder/documents", headers={"Authorization": f"Bearer {r['mfa_token']}"}).status_code == 401
    bad = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": r["mfa_token"], "code": "000000"})
    assert bad.status_code == 401


def test_totp_code_cannot_be_replayed(client, actors, clock):
    actors.make_user("officer.re", "officer")
    for _ in range(2):
        r = client.post("/api/v1/auth/login", json={"username": "officer.re", "password": "Str0ng-Passw0rd!x"}).json()
        code = pyotp.TOTP(actors.secrets["officer.re"]).at(clock())
        res = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": r["mfa_token"], "code": code})
        if _ == 0:
            assert res.status_code == 200
        else:
            assert res.status_code == 401


def test_lockout_after_five_failures(client, ctx, actors, clock):
    actors.make_user("officer.lock", "officer")
    for _ in range(5):
        assert client.post("/api/v1/auth/login", json={"username": "officer.lock", "password": "wrong"}).status_code == 401
    # even the right password is refused while locked
    assert client.post("/api/v1/auth/login", json={"username": "officer.lock", "password": "Str0ng-Passw0rd!x"}).status_code == 401
    assert [e for e in ctx.audit.iter_all() if e["action"] == "ACCOUNT_LOCKED"]
    clock.advance(seconds=40)  # back-off elapsed
    assert client.post("/api/v1/auth/login", json={"username": "officer.lock", "password": "Str0ng-Passw0rd!x"}).status_code == 200
    # unknown user looks the same as a wrong password
    u = client.post("/api/v1/auth/login", json={"username": "nobody", "password": "x"})
    w = client.post("/api/v1/auth/login", json={"username": "officer.lock", "password": "x"})
    assert u.status_code == w.status_code == 401 and u.json()["detail"] == w.json()["detail"]


def test_refresh_rotation_and_reuse_detection(client, holder, actors, issued):
    r = client.post("/api/v1/auth/login", json={"username": "jane.holder", "password": "Holder-Passw0rd-1",
                                                  "secret_key": issued["activation_code"]}).json()
    a = client.post("/api/v1/auth/refresh", json={"refresh_token": r["refresh_token"]})
    assert a.status_code == 200 and a.json()["refresh_token"] != r["refresh_token"]
    # reusing the rotated token is treated as theft: the whole family dies
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": r["refresh_token"]}).status_code == 401
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": a.json()["refresh_token"]}).status_code == 401
    b = client.post("/api/v1/auth/login", json={"username": "jane.holder", "password": "Holder-Passw0rd-1",
                                                  "secret_key": issued["activation_code"]}).json()
    h = {"Authorization": f"Bearer {b['access_token']}"}
    assert client.post("/api/v1/auth/logout", headers=h, json={"refresh_token": b["refresh_token"]}).status_code == 204
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": b["refresh_token"]}).status_code == 401


def test_access_token_expires_after_15_minutes(client, holder, clock):
    assert client.get("/api/v1/holder/documents", headers=holder).status_code == 200
    clock.advance(minutes=16)
    assert client.get("/api/v1/holder/documents", headers=holder).status_code == 401


def test_activation_code_single_use_and_weak_password(client, issued):
    code = issued["activation_code"]
    weak = client.post("/api/v1/auth/holder/activate", json={"activation_code": code, "username": "x.holder", "password": "short"})
    assert weak.status_code == 422
    ok = client.post("/api/v1/auth/holder/activate", json={"activation_code": code, "username": "x.holder", "password": "Holder-Passw0rd-1"})
    assert ok.status_code == 201
    again = client.post("/api/v1/auth/holder/activate", json={"activation_code": code, "username": "y.holder", "password": "Holder-Passw0rd-1"})
    assert again.status_code == 401
    assert client.post("/api/v1/auth/holder/activate", json={"activation_code": "AAAA-BBBB-CCCC", "username": "z.holder", "password": "Holder-Passw0rd-1"}).status_code == 401


def test_passwords_hashed_with_argon2id_and_totp_encrypted(ctx, actors):
    from app.db.models import User
    res = actors.make_user("officer.hash", "officer")
    with ctx.session() as s:
        u = s.execute(select(User).where(User.username == "officer.hash")).scalar()
        assert u.password_hash.startswith("$argon2id$")
        assert res["totp_secret"].encode() not in u.totp_secret_enc


def test_admin_creates_officer_with_totp_enrolment(client, admin):
    r = client.post("/api/v1/admin/officers", headers=admin, json={"username": "new.officer", "password": "Another-Passw0rd-9"})
    assert r.status_code == 201 and r.json()["totp_provisioning_uri"].startswith("otpauth://totp/")


def test_rate_limiting(settings, clock):
    settings.rate_limit_enabled = True
    c = TestClient(create_app(ctx=AppContext(settings, clock=clock)))
    codes = [c.post("/api/v1/auth/login", json={"username": "a", "password": "b"}).status_code for _ in range(14)]
    assert 429 in codes
    assert c.post("/api/v1/auth/login", json={"username": "a", "password": "b"}).headers["content-type"].startswith("application/problem+json")
    from app.api.deps import limiter
    limiter.reset()
    limiter.enabled = False


# ---------------------------------------------------------------- TSA, keys, readiness


def test_tsa_unavailable_means_no_issuance(client, ctx, officer, admin):
    ctx.timestamps.clients = [_DeadTSA()]
    ctx.tsa_clients[:] = [_DeadTSA()]
    ctx.timestamps.retries = 0
    r = issue(client, officer)
    assert r.status_code == 503 and r.json()["code"] == "TIMESTAMP_UNAVAILABLE"
    with ctx.session() as s:
        assert s.execute(select(Document)).first() is None  # nothing issued
    actions = [e["action"] for e in ctx.audit.iter_all()]
    assert "TIMESTAMP_FAILED" in actions and "DOCUMENT_ISSUE_FAILED" in actions and "DOCUMENT_ISSUED" not in actions
    assert not list(ctx.settings.vault_dir.iterdir())


class _DeadTSA:
    name = "dead.example"

    def request(self, req):
        raise httpx.ConnectError("down")


def test_tsa_fallback_to_second_authority(ctx, client, officer):
    ctx.timestamps.clients = [_DeadTSA(), ctx.dev_tsa]
    ctx.timestamps.retries = 0
    assert issue(client, officer).status_code == 201


def test_http_tsa_client_roundtrip(ctx):
    """The HTTP client speaks RFC 3161 over HTTP (served here by the dev TSA through a mock transport)."""
    from app.timestamp.tsa_client import HTTPTSAClient, TimestampService

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["content-type"] == "application/timestamp-query"
        return httpx.Response(200, content=ctx.dev_tsa.request(request.content),
                              headers={"content-type": "application/timestamp-reply"})
    c = HTTPTSAClient("https://tsa.example/tsr", transport=httpx.MockTransport(handler))
    svc = TimestampService([c], lambda: ctx.trust.tsa_roots, retries=0)
    assert svc.stamp_digest(b"\x01" * 64)[0].tsa == "tsa.example"


def test_dual_stamp_needs_both(ctx):
    from app.timestamp.tsa_client import TimestampService, TimestampUnavailable
    svc = TimestampService([ctx.dev_tsa, ctx.dev_tsa], lambda: ctx.trust.tsa_roots, 0, dual_stamp=True)
    assert len(svc.stamp_digest(b"\x02" * 64)) == 2
    svc = TimestampService([ctx.dev_tsa, _DeadTSA()], lambda: ctx.trust.tsa_roots, 0, dual_stamp=True)
    with pytest.raises(TimestampUnavailable):
        svc.stamp_digest(b"\x02" * 64)


def test_wrong_key_passphrase_fails_readiness(settings, clock):
    settings.signing_key_passphrase = "definitely-wrong"
    ctx = AppContext(settings, clock=clock)
    assert ctx.signer is None and ctx.key_error
    c = TestClient(create_app(ctx=ctx), raise_server_exceptions=False)
    r = c.get("/readyz")
    assert r.status_code == 503 and r.json()["checks"]["signing_key_loaded"] is False
    assert "definitely-wrong" not in r.text
    assert c.get("/healthz").status_code == 200  # liveness unaffected


def test_missing_passphrase_fails_readiness(settings, clock):
    settings.signing_key_passphrase = None
    ctx = AppContext(settings, clock=clock)
    assert ctx.signer is None


def test_key_file_permissions_and_encryption(pki_dir):
    import stat
    p = pki_dir / "issuing.key.pem"
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert b"ENCRYPTED PRIVATE KEY" in p.read_bytes()
    root_key = pki_dir / "offline-root" / "root.key.pem"
    assert stat.S_IMODE(root_key.stat().st_mode) == 0o600


def test_issuance_refused_after_key_revocation(client, ctx, officer, admin):
    kid = ctx.signer.kid
    assert client.post(f"/api/v1/admin/keys/{kid}/revoke", headers=admin, json={"current_password": "Str0ng-Passw0rd!x"}).status_code == 200
    r = issue(client, officer)
    assert r.status_code == 503 and r.json()["code"] == "KEY_REVOKED"
    assert [e for e in ctx.audit.iter_all() if e["action"] == "KEY_REVOKED"]
    assert client.post("/api/v1/admin/keys/unknown/revoke", headers=admin, json={"current_password": "Str0ng-Passw0rd!x"}).status_code == 404


def test_problem_json_and_no_leaks(client, officer):
    r = client.get("/api/v1/does-not-exist")
    assert r.status_code == 404 and r.headers["content-type"].startswith("application/problem+json")
    r = client.post("/api/v1/auth/login", json={"username": 1})
    assert r.status_code == 422 and r.json()["code"] == "VALIDATION_ERROR"
    assert "Traceback" not in r.text


def test_verify_requests_leave_no_trace(client, ctx, issued, holder, caplog):
    pdf = get_pdf(client, holder, issued["doc_id"])
    n = len(list(ctx.audit.iter_all()))
    caplog.set_level("DEBUG")
    start = len(caplog.records)
    client.post("/api/v1/verify/pdf", files={"file": ("l.pdf", pdf, "application/pdf")}, headers={"X-Request-ID": "rid-123"})
    assert len(list(ctx.audit.iter_all())) == n
    text = "\n".join(r.getMessage() for r in caplog.records
                     if r.name == "access" and r.getMessage().startswith("verify"))
    assert text == "verify request status=200 latency_ms=" + text.rsplit("=", 1)[1]  # id/status/latency only
    assert issued["doc_id"] not in text and "testclient" not in text and "Doe" not in text
    assert not any(issued["doc_id"] in r.getMessage() for r in caplog.records[start:])


_unused = PASSPHRASE


class TestHourlyOfficerCode:
    """Officer codes last one hour; admin codes stay at 30 s."""

    def _settings(self, settings):
        return settings.model_copy(update={"officer_mfa_period_s": 3600})

    def test_officer_hourly_code_works_and_30s_code_is_refused(self, settings, clock):
        from fastapi.testclient import TestClient

        from app.core.context import AppContext
        from app.main import create_app
        ctx = AppContext(self._settings(settings), clock=clock)
        app = create_app(ctx=ctx)
        with TestClient(app) as c:
            made = ctx.auth.create_user("officer.hr", "Str0ng-Passw0rd!x", "officer")
            assert "period=3600" in made["totp_provisioning_uri"]
            first = c.post("/api/v1/auth/login", json={"username": "officer.hr", "password": "Str0ng-Passw0rd!x"}).json()
            assert first["mfa_period_s"] == 3600
            wrong = pyotp.TOTP(made["totp_secret"]).at(clock())  # a 30-second code
            right = pyotp.HOTP(made["totp_secret"]).at(int(clock().timestamp()) // 3600)
            assert wrong != right
            assert c.post("/api/v1/auth/mfa/verify", json={"mfa_token": first["mfa_token"], "code": wrong}).status_code == 401
            assert c.post("/api/v1/auth/mfa/verify", json={"mfa_token": first["mfa_token"], "code": right}).status_code == 200
            # the same hourly code works again in the same hour (log out and back in) ...
            again = c.post("/api/v1/auth/login", json={"username": "officer.hr", "password": "Str0ng-Passw0rd!x"}).json()
            assert c.post("/api/v1/auth/mfa/verify", json={"mfa_token": again["mfa_token"], "code": right}).status_code == 200
            # ... and is dead in the next hour
            clock.advance(seconds=3601)
            nxt = c.post("/api/v1/auth/login", json={"username": "officer.hr", "password": "Str0ng-Passw0rd!x"}).json()
            assert c.post("/api/v1/auth/mfa/verify", json={"mfa_token": nxt["mfa_token"], "code": right}).status_code == 401


def test_holder_login_needs_their_own_secret_key(client, officer, issued, holder, actors):
    """A holder's password alone is not enough, and another holder's secret key does not work either."""
    from tests.conftest import issue
    second = issue(client, officer, {"family_name": "Other"}).json()
    assert client.post("/api/v1/auth/holder/activate", json={
        "activation_code": second["activation_code"], "username": "bob.key", "password": "Holder-Passw0rd-2"}).status_code == 201
    pw = {"username": "jane.holder", "password": "Holder-Passw0rd-1"}
    assert client.post("/api/v1/auth/login", json=pw).status_code == 401
    wrong = client.post("/api/v1/auth/login", json={**pw, "secret_key": second["activation_code"]})
    assert wrong.status_code == 401 and wrong.json()["detail"] == "invalid credentials"
    assert client.post("/api/v1/auth/login", json={**pw, "secret_key": issued["activation_code"]}).status_code == 200
    # officers do not need a secret key
    assert client.post("/api/v1/auth/login", json={"username": "officer.smith", "password": "Str0ng-Passw0rd!x"}).status_code == 200
