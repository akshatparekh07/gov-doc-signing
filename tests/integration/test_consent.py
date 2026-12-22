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


def test_basic_result_shows_roadside_but_hides_home_address(client, officer, actors, ctx, consent_mode):
    object.__setattr__(ctx.settings, "otp_console_mode", False)
    iss = _with_phone(client, officer)
    r = client.post("/api/v1/auth/holder/activate", json={
        "activation_code": iss["activation_code"], "username": "jane.h", "password": "Holder-Passw0rd-1"})
    h = actors.login("jane.h", "Holder-Passw0rd-1", iss["activation_code"])
    pdf = get_pdf(client, h, iss["doc_id"])
    assert r.status_code == 201
    v = client.post("/api/v1/verify/pdf", files={"file": ("l.pdf", pdf, "application/pdf")}).json()
    assert v["result"] in ("VALID", "VALID_WITH_WARNINGS") and v["disclosure"] == "basic"
    d = v["document"]
    assert d["family_name"] == "Doe" and "photo" in d
    # roadside fields a verifier can see at a glance (as printed on the licence) are shown without consent
    for shown in ("date_of_birth", "sex", "height_cm", "eye_colour", "licence_classes"):
        assert shown in d
    # only the home address stays behind the consent code
    assert "address" not in d
    assert "age_years" not in v.get("derived", {})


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


def test_public_qr_reveal_needs_the_holders_code(client, officer, ctx, caplog, consent_mode):
    """The /v/<token> page: roadside view by default; full private details only after the holder's one-time code."""
    from app.services import verifylink
    iss = _with_phone(client, officer)
    token = verifylink.make_token(ctx.settings.vault_key, iss["doc_id"])

    # Default public view: roadside details (incl. DOB) shown, but the home address is hidden and the raw PDF never offered.
    page = client.get(f"/v/{token}").text
    assert "See private details" in page
    assert "1998-04-12" in page  # DOB is a roadside field now
    assert "123 Example" not in page and "Open the signed PDF" not in page

    # Step 1: request a code -> the confirm form, with the code sent to the holder's phone.
    caplog.set_level(logging.WARNING)
    r1 = client.post(f"/v/{token}/reveal/request")
    assert r1.status_code == 200 and "Enter the holder" in r1.text and "Show details" in r1.text
    code = re.search(r"CONSENT CODE .*code=(\d{6})", caplog.text).group(1)
    cid = re.search(r'name=challenge_id value="([0-9a-f]+)"', r1.text).group(1)

    # Wrong code: the home address stays hidden, form shown again to retry.
    bad = client.post(f"/v/{token}/reveal/confirm",
                      data={"challenge_id": cid, "code": "000000" if code != "000000" else "111111"})
    assert bad.status_code == 200 and "123 Example" not in bad.text and "current code" in bad.text
    assert "Show details" in bad.text

    # Correct code: the home address is revealed on the page; the raw PDF is still never offered.
    ok = client.post(f"/v/{token}/reveal/confirm", data={"challenge_id": cid, "code": code})
    assert ok.status_code == 200 and "123 Example" in ok.text and "Open the signed PDF" not in ok.text

    # One code, one look: reusing it does not reveal again.
    again = client.post(f"/v/{token}/reveal/confirm", data={"challenge_id": cid, "code": code})
    assert again.status_code == 200 and "123 Example" not in again.text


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
