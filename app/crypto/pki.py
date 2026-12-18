"""PKI helpers: two-level hierarchy (offline Root CA -> issuing certificate)."""
from __future__ import annotations

import datetime as dt
import hashlib
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.crypto.canonical import b64u_encode


def generate_rsa(bits: int = 4096) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def thumbprint(cert: x509.Certificate) -> str:
    """kid: base64url(SHA-256(DER certificate))."""
    return b64u_encode(cert.fingerprint(hashes.SHA256()))


def _name(cn: str, org: str = "Demo Government Authority") -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "XX"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC).replace(microsecond=0)


def create_root_ca(key: rsa.RSAPrivateKey, years: int = 10, cn: str = "Demo Government Root CA"):
    now = _now()
    name = _name(cn)
    return (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=365 * years))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA512())
    )


def create_issuing_cert(
    issuer_key: rsa.RSAPrivateKey, issuer_cert: x509.Certificate, subject_key: rsa.RSAPrivateKey,
    years: int = 2, cn: str = "Demo Government Document Signer", not_before: dt.datetime | None = None,
):
    return create_issuing_cert_for_public_key(issuer_key, issuer_cert, subject_key.public_key(), years, cn,
                                              not_before)


def create_issuing_cert_for_public_key(
    issuer_key: rsa.RSAPrivateKey, issuer_cert: x509.Certificate, subject_public_key: rsa.RSAPublicKey,
    years: int = 2, cn: str = "Demo Government Document Signer", not_before: dt.datetime | None = None,
):
    """Root CA signs an issuing certificate for a public key (used by rotation: the root never sees the
    private key, only the CSR's public key)."""
    now = not_before or _now()
    return (
        x509.CertificateBuilder()
        .subject_name(_name(cn)).issuer_name(issuer_cert.subject)
        .public_key(subject_public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=365 * years))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=True, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
            encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(subject_public_key), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
                       critical=False)
        .sign(issuer_key, hashes.SHA512())
    )


def create_csr(key: rsa.RSAPrivateKey, cn: str = "Demo Government Document Signer") -> x509.CertificateSigningRequest:
    return x509.CertificateSigningRequestBuilder().subject_name(_name(cn)).sign(key, hashes.SHA512())


def spki_sha256(public_key) -> str:
    """Fingerprint of a public key: hex SHA-256 of its DER SubjectPublicKeyInfo."""
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def create_tsa_cert(
    issuer_key: rsa.RSAPrivateKey, issuer_cert: x509.Certificate, subject_key: rsa.RSAPrivateKey,
    years: int = 2, cn: str = "Dev Timestamp Authority",
):
    now = _now()
    return (
        x509.CertificateBuilder()
        .subject_name(_name(cn, "Dev TSA")).issuer_name(issuer_cert.subject)
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=365 * years))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=True, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
            encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(subject_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
                       critical=False)
        .sign(issuer_key, hashes.SHA512())
    )


# --- file helpers ---------------------------------------------------------

def key_to_encrypted_pem(key, passphrase: str) -> bytes:
    """Encrypted PKCS#8 (PBES2, AES-256-CBC, PBKDF2/scrypt as chosen by the library)."""
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase.encode("utf-8")),
    )


def write_secret_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(path, 0o600)


def cert_to_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def load_cert(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(Path(path).read_bytes())


def load_encrypted_key(path: Path, passphrase: str):
    return serialization.load_pem_private_key(Path(path).read_bytes(), passphrase.encode("utf-8"))
