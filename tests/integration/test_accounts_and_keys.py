"""Admin account management, activation-code re-issue, issuing-key rotation and personal keys."""
from __future__ import annotations

import pyotp

PW = "Str0ng-Passw0rd!x"
RE = {"current_password": PW}  # step-up re-authentication body


def _mfa_login(client, clock, username, secret, password=PW):
    r = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    clock.advance(seconds=31)
    code = pyotp.TOTP(secret).at(clock())
    return client.post("/api/v1/auth/mfa/verify", json={"mfa_token": r.json()["mfa_token"], "code": code})


# ---------------------------------------------------------------- admin accounts
class TestUserAccounts:
    def test_admin_creates_admin_and_officer_who_can_log_in(self, client, admin, ctx, clock):
        for name, role in (("admin.second", "admin"), ("officer.new", "officer")):
            extra = {"email": "second.admin@example.org", "phone": "+14165550123"} if role == "admin" else {}
            r = client.post("/api/v1/admin/users", headers=admin,
                            json={"username": name, "password": PW, "role": role, "current_password": PW, **extra})
            assert r.status_code == 201, r.text
            body = r.json()
            assert body["role"] == role and len(body["totp_secret"]) >= 16
            assert body["totp_provisioning_uri"].startswith("otpauth://totp/")
            if role == "officer":  # admins sign in with codes sent to email + phone (see test_admin_otp.py)
                ok = _mfa_login(client, clock, name, body["totp_secret"])
                assert ok.status_code == 200 and ok.json()["role"] == role
        actions = {e["action"] for e in ctx.audit.search(limit=50)}
        assert {"ADMIN_CREATED", "OFFICER_CREATED"} <= actions

    def test_rejects_bad_input_and_duplicates(self, client, admin):
        h = {"headers": admin}
        assert client.post("/api/v1/admin/users", **h, json={"username": "x.y.z", "password": "short",
                                                            "role": "officer"}).status_code == 422
        assert client.post("/api/v1/admin/users", **h, json={"username": "x.y.z", "password": PW,
                                                            "role": "holder"}).status_code == 422
        assert client.post("/api/v1/admin/users", **h, json={"username": "x.y.z", "password": PW,
                                                            "role": "officer", "extra": 1}).status_code == 422
        ok = client.post("/api/v1/admin/users", **h, json={"username": "dup.user", "password": PW, "role": "officer"})
        assert ok.status_code == 201
        again = client.post("/api/v1/admin/users", **h, json={"username": "dup.user", "password": PW,
                                                             "role": "officer"})
        assert again.status_code == 422 and again.json()["code"] == "USERNAME_TAKEN"

    def test_only_admins_may_manage_users(self, client, officer, holder):
        for hdr in (officer, holder, {}):
            assert client.post("/api/v1/admin/users", headers=hdr, json={
                "username": "evil.admin", "password": PW, "role": "admin"}).status_code in (401, 403)
            assert client.get("/api/v1/admin/users", headers=hdr).status_code in (401, 403)

    def test_list_users_never_returns_secrets(self, client, admin, officer):
        r = client.get("/api/v1/admin/users", headers=admin)
        assert r.status_code == 200
        text = r.text.lower()
        assert "totp_secret" not in text and "password" not in text and "hash" not in text
        names = {u["username"] for u in r.json()["users"]}
        assert {"admin.root", "officer.smith"} <= names
        assert all(u["role"] in ("admin", "officer") for u in r.json()["users"])
        only_off = client.get("/api/v1/admin/users", headers=admin, params={"role": "officer"}).json()["users"]
        assert {u["role"] for u in only_off} == {"officer"}

    def test_reset_mfa_replaces_secret_and_ends_sessions(self, client, admin, actors, ctx, clock):
        made = actors.make_user("officer.lost", "officer")
        first = client.post("/api/v1/auth/login", json={"username": "officer.lost", "password": PW}).json()
        clock.advance(seconds=31)
        tokens = client.post("/api/v1/auth/mfa/verify", json={
            "mfa_token": first["mfa_token"], "code": pyotp.TOTP(made["totp_secret"]).at(clock())}).json()
        r = client.post(f"/api/v1/admin/users/{made['user_id']}/reset-mfa", headers=admin, json=RE)
        assert r.status_code == 200
        new_secret = r.json()["totp_secret"]
        assert new_secret != made["totp_secret"]
        # old refresh token no longer works
        assert client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 401
        # old secret fails, new secret works
        bad = _mfa_login(client, clock, "officer.lost", made["totp_secret"])
        assert bad.status_code == 401
        good = _mfa_login(client, clock, "officer.lost", new_secret)
        assert good.status_code == 200
        assert any(e["action"] == "USER_MFA_RESET" for e in ctx.audit.search(limit=50))

    def test_reset_mfa_unknown_or_holder_is_404(self, client, admin, issued, ctx):
        from sqlalchemy import select

        from app.db.models import User
        with ctx.session() as s:
            hid = s.execute(select(User).where(User.role == "holder")).scalars().first().id
        assert client.post(f"/api/v1/admin/users/{hid}/reset-mfa", headers=admin, json=RE).status_code == 404
        assert client.post("/api/v1/admin/users/nope/reset-mfa", headers=admin, json=RE).status_code == 404

    def test_deactivate_blocks_access_immediately_and_reactivate_restores(self, client, admin, actors, ctx):
        made = actors.make_user("officer.gone", "officer")
        hdr = actors.login("officer.gone")
        assert client.get("/api/v1/issuer/licences/00000000-0000-0000-0000-000000000000",
                          headers=hdr).status_code == 404  # token works (document just does not exist)
        r = client.post(f"/api/v1/admin/users/{made['user_id']}/deactivate", headers=admin, json=RE)
        assert r.status_code == 200 and r.json()["active"] is False
        assert client.get("/api/v1/issuer/licences/00000000-0000-0000-0000-000000000000",
                          headers=hdr).status_code == 401  # same token, now refused
        assert client.post("/api/v1/auth/login", json={"username": "officer.gone", "password": PW}
                           ).status_code == 401
        r = client.post(f"/api/v1/admin/users/{made['user_id']}/reactivate", headers=admin)
        assert r.status_code == 200 and r.json()["active"] is True
        assert client.post("/api/v1/auth/login", json={"username": "officer.gone", "password": PW}
                           ).status_code == 200
        acts = {e["action"] for e in ctx.audit.search(limit=100)}
        assert {"USER_DEACTIVATED", "USER_REACTIVATED"} <= acts

    def test_admin_cannot_deactivate_self(self, client, admin, actors):
        from sqlalchemy import select

        from app.db.models import User
        with actors.ctx.session() as s:
            me = s.execute(select(User).where(User.username == "admin.root")).scalar().id
        r = client.post(f"/api/v1/admin/users/{me}/deactivate", headers=admin, json=RE)
        assert r.status_code == 409 and r.json()["code"] == "SELF_DEACTIVATION"


# ---------------------------------------------------------------- activation code re-issue
class TestActivationCodeReissue:
    def test_new_code_works_and_old_code_stops(self, client, officer, issued, ctx):
        old = issued["activation_code"]
        r = client.post(f"/api/v1/issuer/licences/{issued['doc_id']}/activation-code", headers=officer)
        assert r.status_code == 200, r.text
        new = r.json()["activation_code"]
        assert new != old and len(new) == 14 and r.json()["expires_at"].endswith("Z")
        bad = client.post("/api/v1/auth/holder/activate", json={
            "activation_code": old, "username": "late.holder", "password": "Holder-Passw0rd-1"})
        assert bad.status_code == 401
        ok = client.post("/api/v1/auth/holder/activate", json={
            "activation_code": new, "username": "late.holder", "password": "Holder-Passw0rd-1"})
        assert ok.status_code == 201
        assert any(e["action"] == "ACTIVATION_CODE_REISSUED" and e["target"]["doc_id"] == issued["doc_id"]
                   for e in ctx.audit.search(limit=50))

    def test_expired_code_can_be_replaced(self, client, issued, actors, clock):
        clock.advance(days=15)
        expired = client.post("/api/v1/auth/holder/activate", json={
            "activation_code": issued["activation_code"], "username": "slow.holder", "password": "Holder-Passw0rd-1"})
        assert expired.status_code == 401
        hdr = actors.login("officer.smith")  # the old officer token expired on the fake clock too
        r = client.post(f"/api/v1/issuer/licences/{issued['doc_id']}/activation-code", headers=hdr)
        assert r.status_code == 200
        ok = client.post("/api/v1/auth/holder/activate", json={
            "activation_code": r.json()["activation_code"], "username": "slow.holder",
            "password": "Holder-Passw0rd-1"})
        assert ok.status_code == 201

    def test_refused_after_holder_activated_or_licence_revoked(self, client, officer, issued, holder):
        r = client.post(f"/api/v1/issuer/licences/{issued['doc_id']}/activation-code", headers=officer)
        assert r.status_code == 409 and r.json()["code"] == "ALREADY_ACTIVATED"

    def test_refused_for_revoked_licence(self, client, officer, issued):
        client.post(f"/api/v1/issuer/licences/{issued['doc_id']}/revoke", headers=officer, json={"reason": "LOST"})
        r = client.post(f"/api/v1/issuer/licences/{issued['doc_id']}/activation-code", headers=officer)
        assert r.status_code == 422 and r.json()["code"] == "DOCUMENT_REVOKED"

    def test_unknown_document_and_roles(self, client, officer, holder, admin, issued):
        url = "/api/v1/issuer/licences/00000000-0000-0000-0000-000000000000/activation-code"
        assert client.post(url, headers=officer).status_code == 404
        real = f"/api/v1/issuer/licences/{issued['doc_id']}/activation-code"
        for hdr in (holder, admin, {}):
            assert client.post(real, headers=hdr).status_code in (401, 403)


# ---------------------------------------------------------------- issuing key rotation
class TestKeyRotation:
    def _root(self, pki_dir):
        from app.crypto import pki
        return (pki.load_encrypted_key(pki_dir / "offline-root" / "root.key.pem", "test-passphrase-not-secret"),
                pki.load_cert(pki_dir / "root.pem"))

    def test_full_rotation_keeps_old_documents_valid(self, client, admin, officer, holder, issued, ctx, pki_dir,
                                                     actors):
        from app.crypto import bootstrap, pki
        from tests.conftest import get_pdf, issue
        old_kid = ctx.signer.kid
        req = client.post("/api/v1/admin/signing-keys/csr", headers=admin)
        assert req.status_code == 201, req.text
        req = req.json()
        assert "BEGIN CERTIFICATE REQUEST" in req["csr_pem"] and "PRIVATE" not in str(req)
        root_key, root_cert = self._root(pki_dir)
        cert = bootstrap.sign_issuing_csr(req["csr_pem"].encode(), root_key, root_cert)
        a = client.post("/api/v1/admin/signing-keys/activate", headers=admin,
                        json={"request_id": req["request_id"], "certificate_pem": pki.cert_to_pem(cert).decode(), **RE})
        assert a.status_code == 200, a.text
        new_kid = a.json()["kid"]
        assert new_kid != old_kid and a.json()["previous_kid"] == old_kid and ctx.signer.kid == new_kid
        listing = client.get("/api/v1/admin/signing-keys", headers=admin).json()
        assert listing["active_kid"] == new_kid and listing["pending"] == []
        assert {k["kid"] for k in listing["keys"]} >= {old_kid, new_kid}
        # the licence issued before rotation still verifies
        old_pdf = get_pdf(client, holder, issued["doc_id"])
        v = client.post("/api/v1/verify/pdf", files={"file": ("l.pdf", old_pdf, "application/pdf")}).json()
        assert v["result"] in ("VALID", "VALID_WITH_WARNINGS"), v
        # a new licence is signed with the new key and verifies too
        r = issue(client, officer)
        assert r.status_code == 201, r.text
        new = r.json()
        assert new["kid"] == new_kid
        act = client.post("/api/v1/auth/holder/activate", json={
            "activation_code": new["activation_code"], "username": "second.holder",
            "password": "Holder-Passw0rd-1"})
        assert act.status_code == 201, act.text
        h2 = actors.login("second.holder", "Holder-Passw0rd-1")
        v2 = client.post("/api/v1/verify/pdf", files={"file": ("l.pdf", get_pdf(client, h2, new["doc_id"]),
                                                              "application/pdf")}).json()
        assert v2["result"] in ("VALID", "VALID_WITH_WARNINGS"), v2
        assert v2["issuance"]["kid"] == new_kid
        assert any(e["action"] == "KEY_ROTATED" for e in ctx.audit.search(limit=50))

    def test_certificate_for_wrong_key_or_not_from_root_is_refused(self, client, admin, ctx, pki_dir):
        from app.crypto import pki
        req = client.post("/api/v1/admin/signing-keys/csr", headers=admin).json()
        # a self-made CA that is not the pinned root signs a different key
        evil_key = pki.generate_rsa(4096)
        evil_ca = pki.create_root_ca(evil_key)
        other = pki.generate_rsa(4096)
        bad = pki.create_issuing_cert(evil_key, evil_ca, other)
        r = client.post("/api/v1/admin/signing-keys/activate", headers=admin, json={
            "request_id": req["request_id"], "certificate_pem": pki.cert_to_pem(bad).decode(), **RE})
        assert r.status_code == 422 and r.json()["code"] == "NOT_FROM_ROOT"
        # real root, but a different public key than the pending one
        root_key, root_cert = self._root(pki_dir)
        mismatch = pki.create_issuing_cert(root_key, root_cert, other)
        r = client.post("/api/v1/admin/signing-keys/activate", headers=admin, json={
            "request_id": req["request_id"], "certificate_pem": pki.cert_to_pem(mismatch).decode(), **RE})
        assert r.status_code == 422 and r.json()["code"] == "KEY_MISMATCH"
        r = client.post("/api/v1/admin/signing-keys/activate", headers=admin, json={
            "request_id": req["request_id"], "certificate_pem": "not a cert", **RE})
        assert r.status_code == 422

    def test_bad_request_ids_and_cancel(self, client, admin):
        for rid in ("../../etc/passwd", "x" * 32, "0" * 32):
            r = client.post("/api/v1/admin/signing-keys/activate", headers=admin,
                            json={"request_id": rid, "certificate_pem": "x", **RE})
            assert r.status_code in (404, 422)
        req = client.post("/api/v1/admin/signing-keys/csr", headers=admin).json()
        assert client.delete(f"/api/v1/admin/signing-keys/requests/{req['request_id']}", headers=admin
                             ).status_code == 204
        assert client.get("/api/v1/admin/signing-keys", headers=admin).json()["pending"] == []

    def test_pending_limit(self, client, admin):
        ids = []
        for _ in range(3):
            r = client.post("/api/v1/admin/signing-keys/csr", headers=admin)
            assert r.status_code == 201
            ids.append(r.json()["request_id"])
        assert client.post("/api/v1/admin/signing-keys/csr", headers=admin).status_code == 409
        for i in ids:
            client.delete(f"/api/v1/admin/signing-keys/requests/{i}", headers=admin)

    def test_only_admin(self, client, officer, holder):
        for hdr in (officer, holder, {}):
            assert client.post("/api/v1/admin/signing-keys/csr", headers=hdr).status_code in (401, 403)
            assert client.get("/api/v1/admin/signing-keys", headers=hdr).status_code in (401, 403)
            assert client.post("/api/v1/admin/signing-keys/activate", headers=hdr,
                               json={"request_id": "0" * 32, "certificate_pem": "x"}).status_code in (401, 403)


# ---------------------------------------------------------------- personal key pairs
class TestPersonalKeys:
    PASS = "my-key-passphrase-123"

    def _gen(self, client, hdr, algo="ed25519", label="laptop"):
        return client.post("/api/v1/me/keys/generate", headers=hdr,
                           json={"algorithm": algo, "label": label, "passphrase": self.PASS})

    def test_generate_returns_encrypted_private_key_once_and_stores_public_only(self, client, officer, ctx):
        from cryptography.hazmat.primitives import serialization
        for algo in ("ed25519", "p256"):
            r = self._gen(client, officer, algo, label=f"k-{algo}")
            assert r.status_code == 201, r.text
            body = r.json()
            assert r.headers["cache-control"] == "no-store"
            assert "ENCRYPTED PRIVATE KEY" in body["private_key_encrypted_pem"]
            priv = serialization.load_pem_private_key(body["private_key_encrypted_pem"].encode(),
                                                      self.PASS.encode())
            assert priv.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            ).decode() == body["public_key_pem"]
        listing = client.get("/api/v1/me/keys", headers=officer)
        assert len(listing.json()["keys"]) == 2
        assert "PRIVATE" not in listing.text and self.PASS not in listing.text
        # audit has fingerprints but no key material
        entries = [e for e in ctx.audit.search(limit=50) if e["action"] == "USER_KEY_GENERATED"]
        assert len(entries) == 2 and "PRIVATE" not in str(entries) and self.PASS not in str(entries)

    def test_weak_passphrase_and_bad_algorithm_rejected(self, client, officer):
        r = client.post("/api/v1/me/keys/generate", headers=officer,
                        json={"algorithm": "ed25519", "label": "x", "passphrase": "short"})
        assert r.status_code == 422
        r = client.post("/api/v1/me/keys/generate", headers=officer,
                        json={"algorithm": "rsa512", "label": "x", "passphrase": self.PASS})
        assert r.status_code == 422

    def test_register_public_key_and_reject_private_weak_duplicate(self, client, holder):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

        def pub_pem(k):
            return k.public_key().public_bytes(serialization.Encoding.PEM,
                                               serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        good = ed25519.Ed25519PrivateKey.generate()
        r = client.post("/api/v1/me/keys", headers=holder, json={"label": "mine", "public_key_pem": pub_pem(good)})
        assert r.status_code == 201 and r.json()["origin"] == "registered"
        dup = client.post("/api/v1/me/keys", headers=holder, json={"label": "again", "public_key_pem": pub_pem(good)})
        assert dup.status_code == 409 and dup.json()["code"] == "KEY_EXISTS"
        private_pem = good.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()).decode()
        leak = client.post("/api/v1/me/keys", headers=holder, json={"label": "oops", "public_key_pem": private_pem})
        assert leak.status_code == 422 and leak.json()["code"] == "PRIVATE_KEY_REJECTED"
        weak = rsa.generate_private_key(65537, 2048)
        r = client.post("/api/v1/me/keys", headers=holder, json={"label": "weak", "public_key_pem": pub_pem(weak)})
        assert r.status_code == 422 and r.json()["code"] == "WEAK_KEY"
        p384 = ec.generate_private_key(ec.SECP384R1())
        r = client.post("/api/v1/me/keys", headers=holder, json={"label": "p384", "public_key_pem": pub_pem(p384)})
        assert r.status_code == 422
        r = client.post("/api/v1/me/keys", headers=holder, json={"label": "junk", "public_key_pem": "hello"})
        assert r.status_code == 422
        ok_rsa = rsa.generate_private_key(65537, 3072)
        assert client.post("/api/v1/me/keys", headers=holder,
                           json={"label": "rsa", "public_key_pem": pub_pem(ok_rsa)}).status_code == 201

    def test_users_cannot_see_or_revoke_each_others_keys(self, client, officer, admin, holder):
        mine = self._gen(client, officer).json()
        assert client.get("/api/v1/me/keys", headers=holder).json()["keys"] == []
        r = client.post(f"/api/v1/me/keys/{mine['key_id']}/revoke", headers=holder)
        assert r.status_code == 404
        r = client.post(f"/api/v1/me/keys/{mine['key_id']}/revoke", headers=officer)
        assert r.status_code == 200 and r.json()["revoked_at"]
        assert client.post(f"/api/v1/me/keys/{mine['key_id']}/revoke", headers=officer).status_code == 200  # idempotent

    def test_admin_can_list_and_revoke_a_users_key(self, client, admin, officer, ctx):
        from sqlalchemy import select

        from app.db.models import User
        k = self._gen(client, officer).json()
        with ctx.session() as s:
            uid = s.execute(select(User).where(User.username == "officer.smith")).scalar().id
        listed = client.get(f"/api/v1/admin/users/{uid}/keys", headers=admin)
        assert listed.status_code == 200 and listed.json()["keys"][0]["key_id"] == k["key_id"]
        r = client.post(f"/api/v1/admin/users/{uid}/keys/{k['key_id']}/revoke", headers=admin)
        assert r.status_code == 200 and r.json()["revoked_at"]
        assert client.post(f"/api/v1/admin/users/{uid}/keys/not-a-key/revoke", headers=admin).status_code == 404

    def test_active_key_limit(self, client, officer):
        for i in range(10):
            assert self._gen(client, officer, label=f"k{i}").status_code == 201
        assert self._gen(client, officer, label="k11").status_code == 409

    def test_requires_login(self, client):
        assert client.get("/api/v1/me/keys").status_code == 401
        assert client.post("/api/v1/me/keys/generate", json={}).status_code in (401, 422)


# ---------------------------------------------------------------- step-up re-authentication
class TestStepUpReauth:
    def test_risky_actions_refuse_without_or_with_wrong_password(self, client, admin, actors, ctx):
        made = actors.make_user("officer.target", "officer")
        uid = made["user_id"]
        calls = [
            ("post", "/api/v1/admin/users", {"username": "new.admin", "password": PW, "role": "admin"}),
            ("post", f"/api/v1/admin/users/{uid}/reset-mfa", {}),
            ("post", f"/api/v1/admin/users/{uid}/deactivate", {}),
            ("post", "/api/v1/admin/keys/whatever/revoke", {}),
            ("post", "/api/v1/admin/signing-keys/activate", {"request_id": "0" * 32, "certificate_pem": "x"}),
        ]
        for method, url, body in calls:
            missing = getattr(client, method)(url, headers=admin, json=body)
            assert missing.status_code in (401, 422), (url, missing.status_code, missing.text)
            wrong = getattr(client, method)(url, headers=admin, json={**body, "current_password": "Wrong-Passw0rd-9"})
            assert wrong.status_code == 401, (url, wrong.status_code, wrong.text)
        # nothing happened to the target account, and the failures are in the audit log without the password
        listed = client.get("/api/v1/admin/users", headers=admin).json()["users"]
        assert next(u for u in listed if u["user_id"] == uid)["active"] is True
        entries = [e for e in ctx.audit.search(limit=100) if e["action"] == "REAUTH_FAILURE"]
        assert len(entries) >= 4 and "Wrong-Passw0rd" not in str(entries)

    def test_repeated_wrong_passwords_lock_the_account(self, client, admin, actors):
        made = actors.make_user("officer.t2", "officer")
        url = f"/api/v1/admin/users/{made['user_id']}/reset-mfa"
        for _ in range(5):
            assert client.post(url, headers=admin, json={"current_password": "Nope-Passw0rd-1"}).status_code == 401
        # even the correct password is refused while locked, and so is a fresh login
        assert client.post(url, headers=admin, json=RE).status_code == 401
        assert client.post("/api/v1/auth/login", json={"username": "admin.root", "password": PW}).status_code == 401

    def test_creating_an_officer_does_not_need_it_but_an_admin_does(self, client, admin):
        ok = client.post("/api/v1/admin/users", headers=admin, json={"username": "o.nopw", "password": PW, "role": "officer"})
        assert ok.status_code == 201
        no = client.post("/api/v1/admin/users", headers=admin, json={"username": "a.nopw", "password": PW, "role": "admin"})
        assert no.status_code == 401


# ---------------------------------------------------------------- browser hardening
class TestConsoleCsp:
    def test_no_inline_script_and_strict_csp(self, client):
        page = client.get("/ui/")
        assert page.status_code == 200
        csp = page.headers["content-security-policy"]
        script_src = next(p for p in csp.split(";") if p.strip().startswith("script-src"))
        assert "unsafe-inline" not in script_src and "unsafe-eval" not in script_src
        assert "object-src 'none'" in csp and "base-uri 'none'" in csp and "frame-ancestors 'none'" in csp
        import re
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", page.text)  # every script tag has a src
        assert not re.search(r"\son[a-z]+\s*=", page.text)  # no inline event handlers
        js = client.get("/ui/app.js")
        assert js.status_code == 200 and js.headers["content-type"].startswith("text/javascript")
        assert js.headers["x-content-type-options"] == "nosniff"


class TestQrDownload:
    def test_holder_gets_a_scannable_qr_that_verifies(self, client, holder, issued):
        r = client.get(f"/api/v1/holder/documents/{issued['doc_id']}/qr", headers=holder)
        assert r.status_code == 200 and r.content.startswith(b"\x89PNG")
        v = client.post("/api/v1/verify/qr", files={"image": ("qr.png", r.content, "image/png")}).json()
        assert v["result"] in ("VALID", "VALID_WITH_WARNINGS"), v

    def test_other_users_and_anonymous_cannot_get_it(self, client, officer, issued):
        url = f"/api/v1/holder/documents/{issued['doc_id']}/qr"
        assert client.get(url, headers=officer).status_code == 403
        assert client.get(url).status_code == 401


class TestCameraScanner:
    def test_scanner_script_is_served_same_origin_and_camera_policy_is_ui_only(self, client):
        r = client.get("/ui/jsqr.js")
        assert r.status_code == 200 and "javascript" in r.headers["content-type"]
        assert "camera=(self)" in r.headers["permissions-policy"]
        assert "script-src 'self'" in r.headers["content-security-policy"]
        assert "unsafe-eval" not in r.headers["content-security-policy"]
        api = client.get("/api/v1/status-list")
        assert "camera=()" in api.headers["permissions-policy"]
