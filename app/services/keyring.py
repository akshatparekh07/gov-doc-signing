"""Issuing-key rotation without ever putting the Root CA key on the server.

1. request_csr()  : the service generates a NEW issuing key pair (encrypted at rest, never leaves the host)
                    and returns a certificate signing request (CSR, public data only).
2. (offline)      : the operator signs the CSR with the offline Root CA key (scripts/sign_csr.py).
3. activate()     : the service checks the certificate (right key, chains to the pinned root, valid now,
                    not a CA), installs it and starts signing with the new key. Old certificates stay in
                    the trust store so documents signed earlier keep verifying.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import threading
import uuid
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.core.errors import Conflict, NotFound, ServiceUnavailable, Unprocessable
from app.crypto import pki
from app.crypto.signer import EncryptedFileSigner

REQUEST_ID_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_PENDING = 3
MAX_CERT_PEM = 16 * 1024


def _iso(t: dt.datetime) -> str:
    return t.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class KeyringService:
    def __init__(self, ctx):
        self.ctx = ctx
        self._lock = threading.Lock()

    @property
    def _pending_dir(self) -> Path:
        return Path(self.ctx.settings.keys_dir) / "pending"

    def _require_passphrase(self) -> str:
        pw = self.ctx.settings.signing_key_passphrase
        if not pw:
            raise ServiceUnavailable("SIGNING_KEY_PASSPHRASE is not set", "KEY_NOT_AVAILABLE")
        return pw

    def _meta_path(self, request_id: str) -> Path:
        if not REQUEST_ID_RE.match(request_id or ""):
            raise NotFound("unknown key request")
        return self._pending_dir / f"{request_id}.json"

    def _read_meta(self, request_id: str) -> dict:
        p = self._meta_path(request_id)
        if not p.exists():
            raise NotFound("unknown key request")
        return json.loads(p.read_text())

    # ---- overview -------------------------------------------------------------------
    def overview(self) -> dict:
        t = self.ctx.trust
        active = self.ctx.signer.kid if self.ctx.signer else None
        keys = []
        for kid, c in t.issuing.items():
            r = t.revoked_at(kid)
            keys.append({"kid": kid, "not_before": _iso(c.not_valid_before_utc),
                         "not_after": _iso(c.not_valid_after_utc), "revoked_at": _iso(r) if r else None,
                         "active": kid == active})
        keys.sort(key=lambda k: k["not_before"], reverse=True)
        pending = []
        if self._pending_dir.exists():
            for p in sorted(self._pending_dir.glob("*.json")):
                pending.append(json.loads(p.read_text()))
        pending.sort(key=lambda m: m["created_at"], reverse=True)
        return {"active_kid": active, "keys": keys, "pending": pending}

    # ---- step 1 -----------------------------------------------------------------------
    def request_csr(self, admin: dict) -> dict:
        pw = self._require_passphrase()
        bits = self.ctx.settings.min_key_bits
        with self._lock:
            d = self._pending_dir
            d.mkdir(parents=True, exist_ok=True)
            if len(list(d.glob("*.json"))) >= MAX_PENDING:
                raise Conflict(f"{MAX_PENDING} key requests are already waiting; activate or cancel one first",
                               "TOO_MANY_PENDING")
        key = pki.generate_rsa(bits)  # slow (seconds); done outside the lock
        csr = pki.create_csr(key)
        request_id = uuid.uuid4().hex
        meta = {"request_id": request_id, "created_at": _iso(self.ctx.now()),
                "requested_by": admin["username"], "key_bits": bits,
                "spki_sha256": pki.spki_sha256(key.public_key())}
        with self._lock:
            pki.write_secret_file(d / f"{request_id}.key.pem", pki.key_to_encrypted_pem(key, pw))
            (d / f"{request_id}.csr.pem").write_bytes(csr.public_bytes(serialization.Encoding.PEM))
            (d / f"{request_id}.json").write_text(json.dumps(meta))
        return {**meta, "csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode(),
                "next_steps": ["Sign the CSR with the OFFLINE Root CA key: python scripts/sign_csr.py "
                               "--csr request.csr.pem --root-key <offline>/root.key.pem --out issuing.cert.pem",
                               "Send the resulting certificate to the activate endpoint for this request_id."]}

    def cancel(self, request_id: str) -> None:
        with self._lock:
            self._read_meta(request_id)
            for suffix in (".json", ".key.pem", ".csr.pem"):
                (self._pending_dir / f"{request_id}{suffix}").unlink(missing_ok=True)

    # ---- step 3 -----------------------------------------------------------------------
    def activate(self, request_id: str, certificate_pem: str) -> dict:
        ctx = self.ctx
        pw = self._require_passphrase()
        if len(certificate_pem) > MAX_CERT_PEM:
            raise Unprocessable("certificate is too large", "BAD_CERTIFICATE")
        try:
            cert = x509.load_pem_x509_certificate(certificate_pem.encode())
        except ValueError as e:
            raise Unprocessable("not a valid PEM certificate", "BAD_CERTIFICATE") from e
        with self._lock:
            self._read_meta(request_id)
            key_path = self._pending_dir / f"{request_id}.key.pem"
            if not key_path.exists():
                raise NotFound("unknown key request")
            self._check_certificate(cert)
            kid = pki.thumbprint(cert)
            keys_dir = Path(ctx.settings.keys_dir)
            tmp_cert = self._pending_dir / f"{request_id}.cert.tmp"
            tmp_cert.write_bytes(pki.cert_to_pem(cert))
            root = keys_dir / "root.pem"
            try:  # proves: key decrypts, key matches certificate, key is RSA >= min bits
                new_signer = EncryptedFileSigner(key_path, tmp_cert, pw, [root] if root.exists() else [],
                                                 ctx.settings.min_key_bits)
            except Exception as e:  # noqa: BLE001
                tmp_cert.unlink(missing_ok=True)
                raise Unprocessable("certificate does not match the pending private key", "KEY_MISMATCH") from e
            previous = ctx.signer.kid if ctx.signer else None
            # install: keep the encrypted key under its kid, make it the current signer, keep old certs
            ctx.trust.add_issuing_cert(cert)
            shutil.copyfile(key_path, keys_dir / f"issuing-{kid}.key.pem")
            os.chmod(keys_dir / f"issuing-{kid}.key.pem", 0o600)
            live_key, live_cert = keys_dir / "issuing.key.pem", keys_dir / "issuing.pem"
            tmp_key = keys_dir / "issuing.key.pem.new"
            shutil.copyfile(key_path, tmp_key)
            os.chmod(tmp_key, 0o600)
            os.replace(tmp_key, live_key)
            os.replace(tmp_cert, live_cert)
            ctx.signer = new_signer
            for suffix in (".json", ".key.pem", ".csr.pem"):
                (self._pending_dir / f"{request_id}{suffix}").unlink(missing_ok=True)
        ctx.status.invalidate()  # the next revocation list is signed with the new key
        return {"kid": kid, "previous_kid": previous, "not_before": _iso(cert.not_valid_before_utc),
                "not_after": _iso(cert.not_valid_after_utc)}

    def _check_certificate(self, cert: x509.Certificate) -> None:
        t = self.ctx.trust
        pub = cert.public_key()
        if not isinstance(pub, rsa.RSAPublicKey):
            raise Unprocessable("certificate key must be RSA", "BAD_CERTIFICATE")
        if not t.chains_to_root(cert):
            raise Unprocessable("certificate was not issued by the pinned Root CA (or the key is too small)",
                                "NOT_FROM_ROOT")
        if not t.valid_at(cert, self.ctx.now()):
            raise Unprocessable("certificate is not valid right now", "NOT_VALID_NOW")
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            if bc.ca:
                raise Unprocessable("a CA certificate cannot be used as an issuing certificate", "BAD_CERTIFICATE")
        except x509.ExtensionNotFound:
            pass
        try:
            ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
            if not ku.digital_signature:
                raise Unprocessable("certificate is not allowed to make digital signatures", "BAD_CERTIFICATE")
        except x509.ExtensionNotFound:
            raise Unprocessable("certificate has no key-usage extension", "BAD_CERTIFICATE") from None
        if t.revoked_at(pki.thumbprint(cert)) is not None:
            raise Unprocessable("this certificate's key is revoked", "KEY_REVOKED")
