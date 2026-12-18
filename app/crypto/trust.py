"""Trust stores: pinned Root CA, issuing certificates, TSA roots, revoked signing keys."""
from __future__ import annotations

import datetime as dt
import json
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from app.crypto.canonical import b64u_encode
from app.crypto.pki import cert_to_pem, thumbprint


def _iso(t: dt.datetime) -> str:
    return t.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class TrustStore:
    """File-backed trust store (directory layout under keys/).

    keys/root.pem                 pinned Root CA certificate (private key is NOT here)
    keys/issuing/<kid>.pem        issuing certificates (old ones stay so old documents verify)
    keys/tsa_roots/*.pem          TSA root certificates (separate store)
    keys/revoked_keys.json        {kid: "revoked-at ISO time"}
    """

    def __init__(self, keys_dir: Path, min_key_bits: int = 4096):
        self.dir = Path(keys_dir)
        self.min_key_bits = min_key_bits
        self._lock = threading.Lock()
        self.reload()

    # -- loading ------------------------------------------------------------
    def reload(self) -> None:
        root_path = self.dir / "root.pem"
        self.root: x509.Certificate | None = (
            x509.load_pem_x509_certificate(root_path.read_bytes()) if root_path.exists() else None)
        self.issuing: dict[str, x509.Certificate] = {}
        for p in sorted((self.dir / "issuing").glob("*.pem")):
            c = x509.load_pem_x509_certificate(p.read_bytes())
            self.issuing[thumbprint(c)] = c
        self.tsa_roots: list[x509.Certificate] = [
            x509.load_pem_x509_certificate(p.read_bytes())
            for p in sorted((self.dir / "tsa_roots").glob("*.pem"))]
        rk = self.dir / "revoked_keys.json"
        self.revoked: dict[str, dt.datetime] = {}
        if rk.exists():
            for kid, ts in json.loads(rk.read_text()).items():
                self.revoked[kid] = dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))

    # -- issuing certificates ------------------------------------------------
    def add_issuing_cert(self, cert: x509.Certificate) -> str:
        kid = thumbprint(cert)
        d = self.dir / "issuing"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{kid}.pem").write_bytes(cert_to_pem(cert))
        self.issuing[kid] = cert
        return kid

    def get_issuer_cert(self, kid: str) -> x509.Certificate | None:
        return self.issuing.get(kid)

    def chains_to_root(self, cert: x509.Certificate) -> bool:
        """The issuing certificate must be directly issued by the pinned Root CA (2-level PKI)."""
        if self.root is None:
            return False
        try:
            cert.verify_directly_issued_by(self.root)
        except Exception:  # noqa: BLE001
            return False
        pub = cert.public_key()
        if not isinstance(pub, rsa.RSAPublicKey) or pub.key_size < self.min_key_bits:
            return False
        return True

    @staticmethod
    def valid_at(cert: x509.Certificate, when: dt.datetime) -> bool:
        return cert.not_valid_before_utc <= when <= cert.not_valid_after_utc

    # -- revocation of signing keys -------------------------------------------
    def revoked_at(self, kid: str) -> dt.datetime | None:
        return self.revoked.get(kid)

    def revoke_key(self, kid: str, when: dt.datetime | None = None) -> dt.datetime:
        when = (when or dt.datetime.now(dt.UTC)).replace(microsecond=0)
        with self._lock:
            self.revoked[kid] = when
            (self.dir / "revoked_keys.json").write_text(
                json.dumps({k: _iso(v) for k, v in self.revoked.items()}, indent=2))
        return when

    # -- distribution -----------------------------------------------------------
    def bundle(self) -> dict:
        """Public trust bundle for `/.well-known/gov-doc-keys` (no secrets)."""
        keys = []
        for kid, c in self.issuing.items():
            pub = c.public_key()
            nums = pub.public_numbers()  # type: ignore[union-attr]
            n = nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")
            e = nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")
            keys.append({
                "kty": "RSA", "use": "sig", "alg": "PS512", "kid": kid,
                "n": b64u_encode(n), "e": b64u_encode(e),
                "x5c": [__import__("base64").b64encode(c.public_bytes(serialization.Encoding.DER)).decode()],
                "not_before": _iso(c.not_valid_before_utc), "not_after": _iso(c.not_valid_after_utc),
                "revoked_at": _iso(self.revoked[kid]) if kid in self.revoked else None,
            })
        return {
            "version": 1,
            "root_ca": {
                "pem": cert_to_pem(self.root).decode() if self.root else None,
                "sha256": b64u_encode(self.root.fingerprint(hashes.SHA256())) if self.root else None,
            },
            "issuing_certificates": {"jwks": {"keys": keys},
                                     "pem": {k: cert_to_pem(c).decode() for k, c in self.issuing.items()}},
            "tsa_roots": [cert_to_pem(c).decode() for c in self.tsa_roots],
        }


def verify_cert_signature(child: x509.Certificate, parent: x509.Certificate) -> bool:
    try:
        child.verify_directly_issued_by(parent)
        return True
    except Exception:  # noqa: BLE001
        return False


__all__ = ["TrustStore", "verify_cert_signature", "padding"]
