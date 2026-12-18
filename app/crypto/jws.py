"""JWS Compact Serialization (RFC 7515) with PS512 only; payload canonicalized with JCS."""
from __future__ import annotations

import json
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa

from app.crypto.canonical import b64u_decode, b64u_encode, canonicalize
from app.crypto.signer import Signer, pss_padding

ALLOWED_ALG = "PS512"
TYP_DOC = "gov-doc+jws"
TYP_STATUS = "gov-doc-status+jws"
MAX_JWS_LEN = 8 * 1024


class JWSError(ValueError):
    """Structural problem with a JWS (maps to MALFORMED)."""


class AlgorithmNotAllowed(ValueError):
    """`alg` is not on the allow-list (maps to INVALID_SIGNATURE)."""


@dataclass(frozen=True)
class ParsedJWS:
    token: str
    header_b64: str
    payload_b64: str
    signature: bytes
    header: dict
    payload_bytes: bytes

    @property
    def signing_input(self) -> bytes:
        return f"{self.header_b64}.{self.payload_b64}".encode("ascii")

    @property
    def payload(self) -> dict:
        return json.loads(self.payload_bytes)


def sign_jws(payload: dict, signer: Signer, typ: str = TYP_DOC) -> str:
    header = {"alg": ALLOWED_ALG, "kid": signer.kid, "typ": typ, "v": 1}
    h = b64u_encode(canonicalize(header))
    p = b64u_encode(canonicalize(payload))  # exact signed bytes travel with the document
    sig = signer.sign(f"{h}.{p}".encode("ascii"))
    return f"{h}.{p}.{b64u_encode(sig)}"


def parse_jws(token: str) -> ParsedJWS:
    if not isinstance(token, str) or not token or len(token) > MAX_JWS_LEN:
        raise JWSError("JWS missing or too large")
    parts = token.split(".")
    if len(parts) != 3:
        raise JWSError("JWS must have three parts")
    try:
        header_raw = b64u_decode(parts[0])
        payload_raw = b64u_decode(parts[1])
        sig = b64u_decode(parts[2])
        header = json.loads(header_raw)
        json.loads(payload_raw)
    except Exception as e:  # noqa: BLE001
        raise JWSError("JWS is not valid base64url/JSON") from e
    if not isinstance(header, dict):
        raise JWSError("JWS header must be an object")
    return ParsedJWS(token, parts[0], parts[1], sig, header, payload_raw)


def check_alg(parsed: ParsedJWS) -> None:
    """Hard rule: only PS512, never trust the value on its own."""
    if parsed.header.get("alg") != ALLOWED_ALG:
        raise AlgorithmNotAllowed(f"algorithm {parsed.header.get('alg')!r} is not allowed")


def verify_signature(parsed: ParsedJWS, public_key: rsa.RSAPublicKey) -> bool:
    check_alg(parsed)
    try:
        public_key.verify(parsed.signature, parsed.signing_input, pss_padding(), hashes.SHA512())
        return True
    except InvalidSignature:
        return False
