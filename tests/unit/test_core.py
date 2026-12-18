from __future__ import annotations

import datetime as dt

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from app.crypto import jws
from app.crypto.canonical import b64u_decode, b64u_encode, canonicalize
from app.crypto.signer import EncryptedFileSigner
from app.qr import codec
from app.schemas.payload import add_years, age_on
from app.services.issuance import check_digits, licence_number_ok, new_licence_number
from tests.conftest import PASSPHRASE


def test_jcs_is_deterministic_and_sorted():
    a = canonicalize({"b": 1, "a": [3, 2, {"z": None, "y": "é"}]})
    b = canonicalize({"a": [3, 2, {"y": "é", "z": None}], "b": 1})
    assert a == b == '{"a":[3,2,{"y":"é","z":null}],"b":1}'.encode()


def test_b64u_roundtrip_and_strictness():
    for n in range(0, 40):
        d = bytes(range(n))
        assert b64u_decode(b64u_encode(d)) == d
    with pytest.raises(ValueError):
        b64u_decode("ab$d")
    with pytest.raises(ValueError):
        b64u_decode("é")


def test_signer_uses_rsa4096_pss_sha512(pki_dir):
    s = EncryptedFileSigner(pki_dir / "issuing.key.pem", pki_dir / "issuing.pem", PASSPHRASE)
    pub = s.certificate.public_key()
    assert isinstance(pub, rsa.RSAPublicKey) and pub.key_size == 4096
    tok = jws.sign_jws({"x": 1}, s)
    p = jws.parse_jws(tok)
    assert p.header == {"alg": "PS512", "kid": s.kid, "typ": "gov-doc+jws", "v": 1}
    assert len(p.signature) == 512 and jws.verify_signature(p, pub)
    assert p.payload_bytes == b'{"x":1}'  # exact signed bytes travel with the document


def test_signer_rejects_wrong_passphrase_and_small_keys(pki_dir):
    with pytest.raises(Exception):  # noqa: B017
        EncryptedFileSigner(pki_dir / "issuing.key.pem", pki_dir / "issuing.pem", "nope")
    with pytest.raises(ValueError):
        EncryptedFileSigner(pki_dir / "issuing.key.pem", pki_dir / "issuing.pem", PASSPHRASE, min_bits=8192)


def test_kid_is_sha256_thumbprint(pki_dir):
    from app.crypto.pki import load_cert, thumbprint
    c = load_cert(pki_dir / "issuing.pem")
    assert len(b64u_decode(thumbprint(c))) == 32


def test_qr_codec_roundtrip_and_limits():
    tok = jws.sign_jws.__module__  # noqa: F841
    body = b64u_encode(b'{"a":"' + b"x" * 500 + b'"}')
    token = f"{b64u_encode(b'{}')}.{body}.{b64u_encode(b'S' * 512)}"
    assert codec.qr_bytes_to_jws(codec.jws_to_qr_bytes(token)) == token
    with pytest.raises(codec.QRFormatError):
        codec.qr_bytes_to_jws(b"XX\x01...")
    with pytest.raises(codec.QRFormatError):
        codec.qr_bytes_to_jws(b"GD\x01\x00\x01\x00\x05a" + b"\x00" * 4)
    import zlib
    bomb = zlib.compress(b"\0" * 10_000_000)
    hdr = b"{}"
    data = b"GD\x01" + len(hdr).to_bytes(2, "big") + len(bomb).to_bytes(2, "big") + hdr + bomb + b"s" * 10
    if len(bomb) < 65536:
        with pytest.raises(codec.QRFormatError):
            codec.qr_bytes_to_jws(data)


def test_licence_numbers_have_valid_check_digits():
    seen = set()
    for _ in range(200):
        n = new_licence_number()
        assert licence_number_ok(n) and n not in seen
        seen.add(n)
    assert not licence_number_ok("DL-0000-0000-" + ("99" if check_digits("00000000") != "99" else "98"))


def test_age_and_date_helpers():
    assert age_on(dt.date(2000, 2, 29), dt.date(2018, 2, 28)) == 17
    assert age_on(dt.date(2000, 2, 29), dt.date(2018, 3, 1)) == 18
    assert add_years(dt.date(2024, 2, 29), 1) == dt.date(2025, 2, 28)


def test_trust_store_rejects_small_or_foreign_keys(pki_dir, tmp_path):
    import shutil

    from app.crypto.trust import TrustStore
    d = tmp_path / "k"
    shutil.copytree(pki_dir, d)
    ts = TrustStore(d, min_key_bits=4096)
    cert = next(iter(ts.issuing.values()))
    assert ts.chains_to_root(cert)
    assert TrustStore(d, min_key_bits=8192).chains_to_root(cert) is False  # key too small for policy
    (d / "root.pem").unlink()
    assert TrustStore(d).chains_to_root(cert) is False  # no pinned root, no trust
