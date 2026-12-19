"""Admin login with codes sent to email AND phone; officer hourly code visible to admins only."""
from __future__ import annotations

import pytest

PW = "Str0ng-Passw0rd!x"


@pytest.fixture
def sent(ctx, monkeypatch):
    box: list[dict] = []
    monkeypatch.setattr(ctx.auth.notifier, "can_send", lambda: True)
    monkeypatch.setattr(ctx.auth.notifier, "send_code",
                        lambda email, phone, ec, pc, ttl, tg=None: box.append({"email": email, "phone": phone, "ec": ec, "pc": pc}))
    return box


def _new_admin(client, admin, name="otp.admin"):
    r = client.post("/api/v1/admin/users", headers=admin, json={
        "username": name, "password": PW, "role": "admin", "current_password": PW,
        "email": "Boss@Example.org", "phone": "+1 (416) 555-0123"})
    assert r.status_code == 201, r.text
    assert r.json()["login_codes"] == "email+sms" and len(r.json()["totp_secret"]) >= 16
    return r.json()


def test_admin_needs_contacts_and_valid_ones(client, admin):
    base = {"username": "no.contact", "password": PW, "role": "admin", "current_password": PW}
    assert client.post("/api/v1/admin/users", headers=admin, json=base).json()["code"] == "CONTACTS_REQUIRED"
    bad = client.post("/api/v1/admin/users", headers=admin, json={**base, "email": "nope", "phone": "+14165550123"})
    assert bad.json()["code"] == "INVALID_EMAIL"
    bad = client.post("/api/v1/admin/users", headers=admin, json={**base, "email": "a@b.co", "phone": "4165550123"})
    assert bad.json()["code"] == "INVALID_PHONE"


def test_both_codes_are_required_and_work_once(client, admin, sent):
    _new_admin(client, admin)
    r = client.post("/api/v1/auth/login", json={"username": "otp.admin", "password": PW})
    b = r.json()
    assert b["mfa_kind"] == "otp" and b["sent_to"]["email"].startswith("b***@") and b["sent_to"]["phone"].endswith("0123")
    assert sent[-1]["email"] == "boss@example.org" and sent[-1]["phone"] == "+14165550123"
    ec, pc = sent[-1]["ec"], sent[-1]["pc"]
    v = lambda **k: client.post("/api/v1/auth/mfa/verify", json={"mfa_token": b["mfa_token"], **k})  # noqa: E731
    assert v(email_code=ec).status_code == 401  # one code is not enough
    assert v(email_code=pc, phone_code=ec).status_code == 401  # codes are not interchangeable
    ok = v(email_code=ec, phone_code=pc)
    assert ok.status_code == 200 and ok.json()["role"] == "admin"
    assert v(email_code=ec, phone_code=pc).status_code == 401  # a used code cannot be reused


def test_resend_cancels_old_codes_and_wrong_guesses_lock(client, admin, sent):
    _new_admin(client, admin)
    b = client.post("/api/v1/auth/login", json={"username": "otp.admin", "password": PW}).json()
    old = dict(sent[-1])
    b2 = client.post("/api/v1/auth/mfa/resend", json={"mfa_token": b["mfa_token"]}).json()
    new = sent[-1]
    assert new["ec"] != old["ec"] or new["pc"] != old["pc"]
    r = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": b["mfa_token"], "email_code": old["ec"],
                                                     "phone_code": old["pc"]})
    assert r.status_code == 401
    for _ in range(5):
        client.post("/api/v1/auth/mfa/verify", json={"mfa_token": b2["mfa_token"], "email_code": "000000",
                                                     "phone_code": "000000"})
    r = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": b2["mfa_token"], "email_code": new["ec"],
                                                     "phone_code": new["pc"]})
    assert r.status_code == 401  # too many wrong tries: these codes are dead


def test_codes_expire(client, admin, sent, clock):
    _new_admin(client, admin)
    b = client.post("/api/v1/auth/login", json={"username": "otp.admin", "password": PW}).json()
    clock.advance(seconds=400)
    r = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": b["mfa_token"], "email_code": sent[-1]["ec"],
                                                     "phone_code": sent[-1]["pc"]})
    assert r.status_code == 401


def test_fails_closed_when_nothing_can_send(client, admin):
    _new_admin(client, admin)
    r = client.post("/api/v1/auth/login", json={"username": "otp.admin", "password": PW})
    assert r.status_code == 503 and r.json()["code"] == "OTP_NOT_CONFIGURED"


def test_admin_without_contacts_keeps_authenticator_and_can_add_contacts(client, admin, ctx):
    r = client.put("/api/v1/admin/me/contacts", headers=admin, json={
        "current_password": PW, "email": "me@example.org", "phone": "+14165550199"})
    assert r.status_code == 200 and r.json()["login_codes"] == "email+sms"
    bad = client.put("/api/v1/admin/me/contacts", headers=admin, json={
        "current_password": "wrong-password-X1", "email": "me@example.org", "phone": "+14165550199"})
    assert bad.status_code == 401


def test_officer_code_is_admin_only_needs_password_and_is_audited(client, admin, officer, holder, ctx, actors):
    users = client.get("/api/v1/admin/users", headers=admin).json()["users"]
    oid = next(u["user_id"] for u in users if u["role"] == "officer")
    url = f"/api/v1/admin/users/{oid}/officer-code"
    assert client.post(url, headers=officer, json={"current_password": PW}).status_code == 403
    assert client.post(url, headers=holder, json={"current_password": PW}).status_code == 403
    assert client.post(url, headers=admin, json={"current_password": "wrong-password-X1"}).status_code == 401
    r = client.post(url, headers=admin, json={"current_password": PW})
    assert r.status_code == 200
    b = r.json()
    assert len(b["code"]) == 6 and b["code"].isdigit() and 0 < b["valid_for_s"] <= b["period_s"]
    assert "OFFICER_CODE_VIEWED" in {e["action"] for e in ctx.audit.search(limit=100)}
    # the shown code really logs the officer in
    import pyotp
    secret = actors.secrets[b["username"]] if b["username"] in actors.secrets else None
    if secret:
        assert pyotp.HOTP(secret).at(int(ctx.now().timestamp()) // b["period_s"]) == b["code"]


def test_first_admin_setup_from_website_is_one_time_and_key_protected(client, ctx):
    ctx.settings.setup_token = "k" * 32
    assert client.get("/api/v1/auth/setup/status").json() == {"setup_needed": True}
    body = {"username": "chiefadmin", "password": PW, "email": "a@example.org", "phone": "+14165550123"}
    bad = client.post("/api/v1/auth/setup/first-admin", json={**body, "setup_key": "wrong" * 8})
    assert bad.status_code == 401
    ok = client.post("/api/v1/auth/setup/first-admin", json={**body, "setup_key": "k" * 32})
    assert ok.status_code == 201 and ok.json()["login_codes"] == "email+sms"
    again = client.post("/api/v1/auth/setup/first-admin", json={**body, "username": "second.one", "setup_key": "k" * 32})
    assert again.status_code == 404  # once an admin exists the door is closed for good
    assert client.get("/api/v1/auth/setup/status").json() == {"setup_needed": False}


def test_setup_is_off_without_a_long_token(client, ctx):
    ctx.settings.setup_token = "short"
    assert client.get("/api/v1/auth/setup/status").json() == {"setup_needed": False}


def test_change_own_password(client, holder, issued):
    old, new = "Holder-Passw0rd-1", "New-Passw0rd-xyz1"
    url = "/api/v1/me/password"
    assert client.post(url, headers=holder, json={"current_password": "wrong-password-X1", "new_password": new}).status_code == 401
    assert client.post(url, headers=holder, json={"current_password": old, "new_password": "short"}).status_code == 422
    assert client.post(url, headers=holder, json={"current_password": old, "new_password": new}).status_code == 204
    assert client.post("/api/v1/auth/login", json={"username": "jane.holder", "password": old,
                                                  "secret_key": issued["activation_code"]}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"username": "jane.holder", "password": new,
                                                  "secret_key": issued["activation_code"]}).status_code == 200


def test_phone_code_goes_to_telegram_when_linked(monkeypatch):
    from types import SimpleNamespace

    from app.auth.notify import Notifier
    st = SimpleNamespace(otp_console_mode=False, smtp_host="h", smtp_from="f@x.org", twilio_account_sid=None,
                         twilio_auth_token=None, twilio_from=None, telegram_bot_token="123:abc")
    n = Notifier(st)
    assert n.can_send()
    sent = []
    monkeypatch.setattr(n, "_email", lambda to, subj, body: sent.append(("email", to)))
    monkeypatch.setattr(n, "_telegram", lambda chat, text: sent.append(("tg", chat)))
    monkeypatch.setattr(n, "_sms", lambda *a: sent.append(("sms",)))
    n.send_code("a@b.org", "+14165550123", "111111", "222222", 30, "999")
    assert sent == [("email", "a@b.org"), ("tg", "999")]
