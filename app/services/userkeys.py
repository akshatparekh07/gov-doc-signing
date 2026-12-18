"""Personal key pairs for admins, officers and holders.

The service stores ONLY public keys. A key pair generated here is returned once, with the private key
encrypted under a passphrase the user chose; the server keeps neither the private key nor the passphrase.
"""
from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from sqlalchemy import func, select

from app.core.errors import Conflict, NotFound, Unprocessable
from app.crypto import pki
from app.db.models import User, UserKey

MAX_ACTIVE_KEYS = 10
MAX_TOTAL_KEYS = 50  # revoked keys count too, so revoke/create loops cannot grow the table forever
MIN_RSA_BITS = 3072
MAX_PEM = 8192


def _iso(t) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _view(k: UserKey) -> dict:
    return {"key_id": k.id, "label": k.label, "algorithm": k.algorithm, "origin": k.origin,
            "fingerprint": k.fingerprint, "public_key_pem": k.public_key_pem,
            "created_at": _iso(k.created_at), "revoked_at": _iso(k.revoked_at) if k.revoked_at else None}


def _algorithm_of(pub) -> str:
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "ed25519"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        if not isinstance(pub.curve, ec.SECP256R1):
            raise Unprocessable("only the P-256 curve is accepted", "UNSUPPORTED_KEY")
        return "p256"
    if isinstance(pub, rsa.RSAPublicKey):
        if pub.key_size < MIN_RSA_BITS:
            raise Unprocessable(f"RSA keys must be at least {MIN_RSA_BITS} bits", "WEAK_KEY")
        return "rsa"
    raise Unprocessable("unsupported key type (use Ed25519, P-256 or RSA)", "UNSUPPORTED_KEY")


def _public_pem(pub) -> str:
    return pub.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo).decode()


class UserKeyService:
    def __init__(self, ctx):
        self.ctx = ctx

    def _active_count(self, s, user_id: str) -> int:
        return s.execute(select(func.count()).select_from(UserKey).where(
            UserKey.user_id == user_id, UserKey.revoked_at.is_(None))).scalar_one()

    def _store(self, user_id: str, label: str, pub, origin: str) -> dict:
        algo = _algorithm_of(pub)
        fp = pki.spki_sha256(pub)
        with self.ctx.session() as s:
            if s.get(User, user_id) is None:
                raise NotFound("user not found")
            total = s.execute(select(func.count()).select_from(UserKey).where(UserKey.user_id == user_id)).scalar_one()
            if total >= MAX_TOTAL_KEYS:
                raise Conflict("key history limit reached; ask an admin", "KEY_LIMIT")
            if self._active_count(s, user_id) >= MAX_ACTIVE_KEYS:
                raise Conflict(f"at most {MAX_ACTIVE_KEYS} active keys per user; revoke one first", "KEY_LIMIT")
            if s.execute(select(UserKey).where(UserKey.fingerprint == fp)).scalar() is not None:
                raise Conflict("this public key is already registered", "KEY_EXISTS")
            k = UserKey(user_id=user_id, label=label, algorithm=algo, origin=origin,
                        public_key_pem=_public_pem(pub), fingerprint=fp, created_at=self.ctx.now())
            s.add(k)
            s.commit()
            s.refresh(k)
            return _view(k)

    def generate(self, user_id: str, algorithm: str, label: str, passphrase: str) -> dict:
        if algorithm == "ed25519":
            priv = ed25519.Ed25519PrivateKey.generate()
        elif algorithm == "p256":
            priv = ec.generate_private_key(ec.SECP256R1())
        else:
            raise Unprocessable("algorithm must be ed25519 or p256", "UNSUPPORTED_KEY")
        view = self._store(user_id, label, priv.public_key(), "generated")
        enc = priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.BestAvailableEncryption(passphrase.encode()))
        return {**view, "private_key_encrypted_pem": enc.decode(),
                "warning": "This is the only time the private key is shown. The server does not keep it "
                           "and cannot recover it or its passphrase."}

    def register(self, user_id: str, label: str, public_key_pem: str) -> dict:
        if len(public_key_pem) > MAX_PEM:
            raise Unprocessable("key is too large", "BAD_KEY")
        if "PRIVATE" in public_key_pem.upper():
            raise Unprocessable("send the PUBLIC key only; never upload a private key", "PRIVATE_KEY_REJECTED")
        try:
            pub = serialization.load_pem_public_key(public_key_pem.encode())
        except (ValueError, TypeError) as e:
            raise Unprocessable("not a valid PEM public key", "BAD_KEY") from e
        return self._store(user_id, label, pub, "registered")

    def list(self, user_id: str) -> list[dict]:
        with self.ctx.session() as s:
            rows = s.execute(select(UserKey).where(UserKey.user_id == user_id)
                             .order_by(UserKey.created_at.desc())).scalars().all()
            return [_view(k) for k in rows]

    def revoke(self, user_id: str, key_id: str) -> dict:
        with self.ctx.session() as s:
            k = s.get(UserKey, key_id)
            if k is None or k.user_id != user_id:  # another user's key looks exactly like a missing one
                raise NotFound("key not found")
            if k.revoked_at is None:
                k.revoked_at = self.ctx.now()
                s.commit()
                s.refresh(k)
            return _view(k)
