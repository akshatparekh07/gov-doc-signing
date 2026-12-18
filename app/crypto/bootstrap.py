"""PKI initialisation shared by scripts/init_pki.py and the tests."""
from __future__ import annotations

import datetime as dt
from pathlib import Path

from cryptography import x509

from app.crypto import pki
from app.crypto.trust import TrustStore


def init_pki(keys_dir: Path, passphrase: str, root_passphrase: str | None = None, bits: int = 4096,
             root_out_dir: Path | None = None, with_dev_tsa: bool = False,
             issuing_years: int = 2) -> dict:
    """Create Root CA + issuing key/cert (+ optional dev TSA).

    The Root CA private key is written to `root_out_dir` (default: <keys_dir>/offline-root/), which the
    operator must move OFF the server. Only the Root *certificate* stays in the trust store.
    """
    keys_dir = Path(keys_dir)
    root_out_dir = Path(root_out_dir or keys_dir / "offline-root")
    root_passphrase = root_passphrase or passphrase
    root_key = pki.generate_rsa(bits)
    root_cert = pki.create_root_ca(root_key)
    pki.write_secret_file(root_out_dir / "root.key.pem", pki.key_to_encrypted_pem(root_key, root_passphrase))
    keys_dir.mkdir(parents=True, exist_ok=True)
    (keys_dir / "root.pem").write_bytes(pki.cert_to_pem(root_cert))

    out = {"root_key_dir": str(root_out_dir)}
    out.update(issue_signing_cert(keys_dir, root_key, root_cert, passphrase, bits, issuing_years))

    if with_dev_tsa:
        tsa_root_key = pki.generate_rsa(2048)
        tsa_root = pki.create_root_ca(tsa_root_key, cn="Dev TSA Root")
        tsa_key = pki.generate_rsa(2048)
        tsa_cert = pki.create_tsa_cert(tsa_root_key, tsa_root, tsa_key)
        d = keys_dir / "dev_tsa"
        pki.write_secret_file(d / "tsa.key.pem", pki.key_to_encrypted_pem(tsa_key, passphrase))
        (d / "tsa.pem").write_bytes(pki.cert_to_pem(tsa_cert))
        (keys_dir / "tsa_roots").mkdir(parents=True, exist_ok=True)
        (keys_dir / "tsa_roots" / "dev-tsa-root.pem").write_bytes(pki.cert_to_pem(tsa_root))
        out["dev_tsa_dir"] = str(d)
    return out


def issue_signing_cert(keys_dir: Path, root_key, root_cert: x509.Certificate, passphrase: str,
                       bits: int = 4096, years: int = 2,
                       not_before: dt.datetime | None = None) -> dict:
    """Create a new issuing key + certificate signed by the Root CA (initial setup and rotation)."""
    keys_dir = Path(keys_dir)
    key = pki.generate_rsa(bits)
    cert = pki.create_issuing_cert(root_key, root_cert, key, years=years, not_before=not_before)
    kid = pki.thumbprint(cert)
    pki.write_secret_file(keys_dir / f"issuing-{kid}.key.pem", pki.key_to_encrypted_pem(key, passphrase))
    ts = TrustStore(keys_dir, min_key_bits=min(bits, 2048))
    ts.add_issuing_cert(cert)
    (keys_dir / "issuing.pem").write_bytes(pki.cert_to_pem(cert))  # current signer certificate
    pki.write_secret_file(keys_dir / "issuing.key.pem", pki.key_to_encrypted_pem(key, passphrase))
    return {"kid": kid, "issuing_key": str(keys_dir / "issuing.key.pem"),
            "issuing_cert": str(keys_dir / "issuing.pem")}


def sign_issuing_csr(csr_pem: bytes, root_key, root_cert: x509.Certificate, years: int = 2,
                     cn: str = "Demo Government Document Signer", min_bits: int = 4096) -> x509.Certificate:
    """Offline step of key rotation: the Root CA signs the public key from a CSR.

    The subject name is chosen by the operator (here), not taken from the CSR.
    """
    from cryptography.hazmat.primitives.asymmetric import rsa

    csr = x509.load_pem_x509_csr(csr_pem)
    if not csr.is_signature_valid:
        raise ValueError("CSR signature is invalid (the requester does not hold the private key)")
    pub = csr.public_key()
    if not isinstance(pub, rsa.RSAPublicKey) or pub.key_size < min_bits:
        raise ValueError(f"CSR key must be RSA of at least {min_bits} bits")
    return pki.create_issuing_cert_for_public_key(root_key, root_cert, pub, years=years, cn=cn)
