"""Signer abstraction. The prototype uses an encrypted key file; a PKCS#11/HSM signer can replace it."""
from __future__ import annotations

import abc
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from app.crypto.pki import load_cert, load_encrypted_key, thumbprint

SALT_LEN = 64


def pss_padding() -> padding.PSS:
    return padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=SALT_LEN)


class Signer(abc.ABC):
    """All signing in the service goes through this interface."""

    @abc.abstractmethod
    def sign(self, data: bytes) -> bytes:
        """RSASSA-PSS (SHA-512, MGF1-SHA-512, 64-byte salt) over `data`."""

    @property
    @abc.abstractmethod
    def kid(self) -> str: ...

    @property
    @abc.abstractmethod
    def certificate(self) -> x509.Certificate: ...

    @property
    def chain(self) -> list[x509.Certificate]:
        """Certificates above the signing certificate (e.g. root), if available."""
        return []


class EncryptedFileSigner(Signer):
    """Decrypts the PKCS#8 key into memory once at start-up; never writes it back unencrypted."""

    def __init__(self, key_path: Path, cert_path: Path, passphrase: str,
                 chain_paths: list[Path] | None = None, min_bits: int = 4096):
        key = load_encrypted_key(Path(key_path), passphrase)  # raises on wrong passphrase
        if not isinstance(key, rsa.RSAPrivateKey):
            raise ValueError("signing key must be RSA")
        if key.key_size < min_bits:
            raise ValueError(f"signing key is {key.key_size} bits, minimum is {min_bits}")
        self._key = key
        self._cert = load_cert(Path(cert_path))
        self._chain = [load_cert(p) for p in (chain_paths or [])]
        pub_a = self._cert.public_key().public_numbers()
        if pub_a != key.public_key().public_numbers():
            raise ValueError("signing key does not match the issuing certificate")
        self._kid = thumbprint(self._cert)

    def sign(self, data: bytes) -> bytes:
        return self._key.sign(data, pss_padding(), hashes.SHA512())

    @property
    def kid(self) -> str:
        return self._kid

    @property
    def certificate(self) -> x509.Certificate:
        return self._cert

    @property
    def chain(self) -> list[x509.Certificate]:
        return list(self._chain)
