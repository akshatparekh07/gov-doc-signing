"""JSON canonicalization (JCS, RFC 8785) and base64url helpers."""
from __future__ import annotations

import base64
import hashlib

import rfc8785


def canonicalize(obj) -> bytes:
    """Deterministic UTF-8 bytes for a JSON-compatible object (RFC 8785)."""
    return rfc8785.dumps(obj)


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(s: str) -> bytes:
    if not isinstance(s, str) or not s.isascii():
        raise ValueError("not base64url")
    pad = "=" * (-len(s) % 4)
    return base64.b64decode(s + pad, altchars=b"-_", validate=True)


def sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def sha512_hex(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()
