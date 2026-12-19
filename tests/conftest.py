from __future__ import annotations

import base64
import datetime as dt
import io
import os
import shutil
from pathlib import Path

import pyotp
import pytest
from fastapi.testclient import TestClient
from PIL import Image

from app.core.config import Settings
from app.core.context import AppContext
from app.crypto.bootstrap import init_pki
from app.main import create_app

PASSPHRASE = "test-passphrase-not-secret"
VAULT_KEY = base64.b64encode(b"\x07" * 32).decode()
JWT_SECRET = "j" * 48


class FakeClock:
    def __init__(self):
        self.offset = dt.timedelta(0)

    def __call__(self):
        return dt.datetime.now(dt.UTC) + self.offset

    def advance(self, **kw):
        self.offset += dt.timedelta(**kw)


@pytest.fixture(scope="session")
def pki_dir(tmp_path_factory) -> Path:
    d = tmp_path_factory.mktemp("pki")
    init_pki(d, PASSPHRASE, bits=4096, with_dev_tsa=True)
    return d


@pytest.fixture
def settings(tmp_path, pki_dir) -> Settings:
    keys = tmp_path / "keys"
    shutil.copytree(pki_dir, keys)  # per-test copy: key revocation must not leak between tests
    return Settings(
        data_dir=tmp_path / "data", keys_dir=keys, logs_dir=tmp_path / "logs",
        database_url=f"sqlite:///{tmp_path}/registry.db", signing_key_passphrase=PASSPHRASE,
        vault_key_b64=VAULT_KEY, jwt_secret=JWT_SECRET, tsa_urls=["dev-local:test"],
        rate_limit_enabled=False, audit_anchor_interval_s=0, officer_mfa_period_s=30, enable_test_ui=True, enable_docs=False, photo_checks="basic", disclosure_mode="open")


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def ctx(settings, clock) -> AppContext:
    c = AppContext(settings, clock=clock)
    return c


@pytest.fixture
def client(ctx) -> TestClient:
    return TestClient(create_app(ctx=ctx), raise_server_exceptions=False)


def jpeg_bytes(color=(120, 130, 140), size=(300, 400), fmt="JPEG") -> bytes:
    b = io.BytesIO()
    Image.new("RGB", size, color).save(b, fmt)
    return b.getvalue()


class Actors:
    """Helpers to log in users (officer MFA codes advance the fake clock to dodge TOTP replay protection)."""

    def __init__(self, ctx, client, clock):
        self.ctx, self.client, self.clock = ctx, client, clock
        self.secrets: dict[str, str] = {}

    def make_user(self, username, role="officer", password="Str0ng-Passw0rd!x"):
        res = self.ctx.auth.create_user(username, password, role)
        self.secrets[username] = res["totp_secret"]
        return res

    def login(self, username, password="Str0ng-Passw0rd!x", secret_key=None) -> dict:
        body = {"username": username, "password": password}
        if secret_key:
            body["secret_key"] = secret_key
        r = self.client.post("/api/v1/auth/login", json=body)
        assert r.status_code == 200, r.text
        body = r.json()
        if body.get("mfa_required"):
            self.clock.advance(seconds=31)
            code = pyotp.TOTP(self.secrets[username]).at(self.clock())
            r = self.client.post("/api/v1/auth/mfa/verify", json={"mfa_token": body["mfa_token"], "code": code})
            assert r.status_code == 200, r.text
            body = r.json()
        return {"Authorization": f"Bearer {body['access_token']}"}


@pytest.fixture
def actors(ctx, client, clock) -> Actors:
    return Actors(ctx, client, clock)


@pytest.fixture
def officer(actors):
    actors.make_user("officer.smith", "officer")
    return actors.login("officer.smith")


@pytest.fixture
def admin(actors):
    actors.make_user("admin.root", "admin")
    return actors.login("admin.root")


LICENCE = {
    "family_name": "Doe", "given_names": "Jane Marie", "date_of_birth": "1998-04-12",
    "address": {"street": "123 Example Street, Unit 4", "city": "Sampletown", "region": "Demo Province",
                "postal_code": "A1A 1A1", "country": "XX"},
    "licence_classes": ["G"], "sex": "F", "height_cm": 168, "eye_colour": "BRN",
    "conditions": ["CORRECTIVE_LENSES"],
}


def issue(client, officer_headers, overrides=None, photo=None):
    import json
    data = {**LICENCE, **(overrides or {})}
    return client.post("/api/v1/issuer/licences", headers=officer_headers,
                       data={"data": json.dumps(data)},
                       files={"photo": ("p.jpg", photo or jpeg_bytes(), "image/jpeg")})


@pytest.fixture
def issued(client, officer):
    r = issue(client, officer)
    assert r.status_code == 201, r.text
    return r.json()


@pytest.fixture
def holder(client, issued, actors):
    r = client.post("/api/v1/auth/holder/activate", json={
        "activation_code": issued["activation_code"], "username": "jane.holder", "password": "Holder-Passw0rd-1"})
    assert r.status_code == 201, r.text
    return actors.login("jane.holder", "Holder-Passw0rd-1", issued["activation_code"])


def get_pdf(client, holder_headers, doc_id) -> bytes:
    r = client.get(f"/api/v1/holder/documents/{doc_id}/pdf", headers=holder_headers)
    assert r.status_code == 200, r.text
    return r.content


os.environ.setdefault("RATE_LIMIT_ENABLED", "false")
