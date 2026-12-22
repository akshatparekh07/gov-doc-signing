"""Holder-consent flow: basic result for everyone, full details only after the holder's code."""
from __future__ import annotations

import logging
import re

import pytest

from tests.conftest import get_pdf, issue


@pytest.fixture
def consent_mode(ctx):
    old = ctx.settings.otp_console_mode
    object.__setattr__(ctx.settings, "disclosure_mode", "consent")
    object.__setattr__(ctx.settings, "otp_console_mode", True)
    yield
    object.__setattr__(ctx.settings, "disclosure_mode", "open")
    object.__setattr__(ctx.settings, "otp_console_mode", old)


def _with_phone(client, officer):
    r = issue(client, officer, {"holder_phone": "+14165550123"})
    assert r.status_code == 201, r.text
    return r.json()


def test_public_view_holds_back_private_fields(client, officer, actors, ctx, consent_mode):
    object.__setattr__(ctx.settings, "otp_console_mode", False)
    iss = _with_phone(client, officer)
    r = client.post("/api/v1/auth/holder/activate", json={
        "activation_code": iss["activation_code"], "username": "jane.h", "password": "Holder-Passw0rd-1"})
    h = actors.login("jane.h", "Holder-Passw0rd-1", iss["activation_code"])
    pdf = get_pdf(client, h, iss["doc_id"])
    assert r.status_code == 201
    v = client.post("/api/v1/verify/pdf", files={"file": ("l.pdf", pdf, "application/pdf")}).json()
    assert v["result"] in ("VALID", "VALID_WITH_WARNINGS")
    # on scan only the match-the-person fields are public; the rest waits for the holder's code
    assert v["disclosure"] == "basic"
    d = v["document"]
    assert d["family_name"] == "Doe" and "photo" in d and "licence_classes" in d and "expiry_date" in d
    for hidden in ("date_of_birth", "sex", "height_cm", "eye_colour", "address", "conditions"):
        assert hidden not in d


def test_full_details_need_the_holders_code(client, officer, caplog, consent_mode):
    iss = _with_phone(client, officer)
    caplog.set_level(logging.WARNING)
    r = client.post("/api/v1/issuer/consent/request", headers=officer, json={"doc_id": iss["doc_id"]})
    assert r.status_code == 200, r.text
    ch = r.json()
    assert ch["sent_to"].endswith("0123") and "4165" not in ch["sent_to"]
    code = re.search(r"CONSENT CODE .*code=(\d{6})", caplog.text).group(1)
    bad = client.post("/api/v1/issuer/consent/confirm", headers=officer,
                      json={"challenge_id": ch["challenge_id"], "code": "000000" if code != "000000" else "111111"})
    assert bad.status_code == 401
    ok = client.post("/api/v1/issuer/consent/confirm", headers=officer,
                     json={"challenge_id": ch["challenge_id"], "code": code})
    assert ok.status_code == 200, ok.text
    body = ok.json()
    assert body["disclosure"] == "full" and body["document"]["date_of_birth"] == "1998-04-12"
    assert "123 Example" in body["document"]["address"]["street"]  # home address is revealed only with consent
    again = client.post("/api/v1/issuer/consent/confirm", headers=officer,
                        json={"challenge_id": ch["challenge_id"], "code": code})
    assert again.status_code == 401  # one code, one look


def test_consent_needs_login_and_holder_phone(client, officer, consent_mode):
    assert client.post("/api/v1/issuer/consent/request", json={"doc_id": "x"}).status_code in (401, 403)
    r = issue(client, officer, {"holder_phone": "+14165550199"})
    assert r.status_code == 201


def test_public_qr_page_hides_private_fields_until_the_code(client, officer, ctx, consent_mode):
    """The /v/<token> page shows only the scan fields plus a consent step; DOB and home address are held
    back, and the raw PDF is never served from the public link."""
    from app.services import verifylink
    iss = _with_phone(client, officer)
    token = verifylink.make_token(ctx.settings.vault_key, iss["doc_id"])

    page = client.get(f"/v/{token}").text
    assert "1998-04-12" not in page      # DOB held back
    assert "123 Example" not in page     # home address held back
    assert "See all details" in page     # the consent step is offered
    assert "Open the signed PDF" not in page

    # the full signed PDF is still gated in consent mode
    assert client.get(f"/v/{token}/pdf").status_code == 403


def test_public_qr_reveal_shows_full_after_code(client, officer, ctx, caplog, consent_mode):
    """On the /v page: request a code, enter it, and the full details (incl. home address) appear once."""
    from app.services import verifylink
    object.__setattr__(ctx.settings, "otp_console_mode", True)
    iss = _with_phone(client, officer)
    token = verifylink.make_token(ctx.settings.vault_key, iss["doc_id"])
    caplog.set_level(logging.WARNING)
    req = client.post(f"/v/{token}/reveal/request")
    assert req.status_code == 200 and "Enter the holder" in req.text
    cid = re.search(r'name=challenge_id value="([0-9a-f]+)"', req.text).group(1)
    code = re.search(r"CONSENT CODE .*code=(\d{6})", caplog.text).group(1)
    ok = client.post(f"/v/{token}/reveal/confirm", data={"challenge_id": cid, "code": code})
    assert ok.status_code == 200
    assert "1998-04-12" in ok.text and "123 Example" in ok.text  # full details revealed once
    assert "All details shown" in ok.text


def _console(ctx):
    object.__setattr__(ctx.settings, "otp_console_mode", True)


def test_holder_flow_with_phone_codes_and_doc_login(client, officer, ctx, caplog, capsys, consent_mode):
    caplog.set_level(logging.WARNING)
    iss = _with_phone(client, officer)
    # the secret key is texted to the holder's phone like an OTP, and is NOT shown to the officer
    assert iss["activation_code"] is None and iss["secret_key_sent_to"].endswith("0123")
    code = re.search(r"SECRET KEY .*key=([0-9A-Z-]{19})", capsys.readouterr().err).group(1)
    assert code not in caplog.text  # the lifelong key never reaches the log files
    # username is free
    assert client.post("/api/v1/auth/username-status", json={"username": "jane.h"}).json() == {"exists": False}
    # activation needs the phone code as well
    st = client.post("/api/v1/auth/holder/activate/start", json={"activation_code": code}).json()
    assert st["otp_required"] and st["sent_to"]["phone"].endswith("0123")
    body = {"activation_code": code, "username": "jane.h", "password": "Holder-Passw0rd-1"}
    assert client.post("/api/v1/auth/holder/activate", json=body).status_code == 401  # no phone code
    otp = re.findall(r"code=(\d{6})", caplog.text)[-1]
    ok = client.post("/api/v1/auth/holder/activate", json={**body, "challenge_id": st["challenge_id"], "otp": otp})
    assert ok.status_code == 201, ok.text
    assert client.post("/api/v1/auth/username-status", json={"username": "jane.h"}).json() == {"exists": True}
    # password login needs the secret key too (missing or wrong key fails like a wrong password)
    assert client.post("/api/v1/auth/login", json={"username": "jane.h", "password": "Holder-Passw0rd-1"}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"username": "jane.h", "password": "Holder-Passw0rd-1",
                                                   "secret_key": "AAAA-AAAA-AAAA-AAAA"}).status_code == 401
    # password + secret key, then a phone code
    lg = client.post("/api/v1/auth/login", json={"username": "jane.h", "password": "Holder-Passw0rd-1",
                                                  "secret_key": code.lower()}).json()
    assert lg["mfa_required"] and lg["mfa_kind"] == "otp"
    otp = re.findall(r"code=(\d{6})", caplog.text)[-1]
    done = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": lg["mfa_token"], "phone_code": otp})
    assert done.status_code == 200 and done.json()["role"] == "holder"
    # document number + the same lifelong secret key + phone code
    bad = client.post("/api/v1/auth/holder/doc-login/start",
                      json={"document_number": iss["document_number"], "secret_key": "AAAA-AAAA-AAAA-AAAA"})
    assert bad.status_code == 401
    dl = client.post("/api/v1/auth/holder/doc-login/start",
                     json={"document_number": iss["document_number"], "secret_key": code}).json()
    otp = re.findall(r"code=(\d{6})", caplog.text)[-1]
    done = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": dl["mfa_token"], "phone_code": otp})
    assert done.status_code == 200 and done.json()["role"] == "holder"
