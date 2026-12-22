"""Minimal RFC 3161 TSA for offline development and tests.

NOT independent of the issuer, so it must never be used for "real" demo issuance
(spec section 6.4). Real deployments use the public TSAs in TSA_URLS.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import secrets
from pathlib import Path

from asn1crypto import algos, cms, core, tsp
from asn1crypto import x509 as a1x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from app.crypto.pki import load_cert, load_encrypted_key

TSA_POLICY = "1.3.6.1.4.1.99999.1"


class LocalDevTSA:
    def __init__(self, key, cert: x509.Certificate, name: str = "Akshat TSA"):
        self.key = key
        self.cert = cert
        self.name = name
        self._a1cert = a1x509.Certificate.load(cert.public_bytes(serialization.Encoding.DER))
        self.fixed_time: dt.datetime | None = None  # tests can pin the clock

    @classmethod
    def from_files(cls, directory: Path, passphrase: str) -> LocalDevTSA:
        directory = Path(directory)
        return cls(load_encrypted_key(directory / "tsa.key.pem", passphrase),
                   load_cert(directory / "tsa.pem"))

    # request(DER TimeStampReq) -> DER TimeStampResp
    def request(self, req_der: bytes) -> bytes:
        req = tsp.TimeStampReq.load(req_der)
        mi = req["message_imprint"]
        now = self.fixed_time or dt.datetime.now(dt.UTC)
        info = tsp.TSTInfo({
            "version": "v1",
            "policy": TSA_POLICY,
            "message_imprint": mi,
            "serial_number": secrets.randbits(63) + 1,
            "gen_time": now.replace(microsecond=0),
            "nonce": req["nonce"] if req["nonce"].native is not None else None,
        })
        info_der = info.dump()
        digest = hashlib.sha256(info_der).digest()
        ess = tsp.SigningCertificateV2({"certs": [tsp.ESSCertIDv2({
            "hash_algorithm": {"algorithm": "sha256"},
            "cert_hash": hashlib.sha256(self._a1cert.dump()).digest(),
        })]})
        attrs = cms.CMSAttributes([
            cms.CMSAttribute({"type": "content_type", "values": ["tst_info"]}),
            cms.CMSAttribute({"type": "message_digest", "values": [digest]}),
            cms.CMSAttribute({"type": "signing_certificate_v2", "values": [ess]}),
        ])
        sig = self.key.sign(attrs.dump(), padding.PKCS1v15(), hashes.SHA256())
        si = cms.SignerInfo({
            "version": "v1",
            "sid": cms.SignerIdentifier({"issuer_and_serial_number": cms.IssuerAndSerialNumber({
                "issuer": self._a1cert.issuer, "serial_number": self._a1cert.serial_number})}),
            "digest_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}),
            "signed_attrs": attrs,
            "signature_algorithm": algos.SignedDigestAlgorithm({"algorithm": "sha256_rsa"}),
            "signature": sig,
        })
        sd = cms.SignedData({
            "version": "v3",
            "digest_algorithms": [algos.DigestAlgorithm({"algorithm": "sha256"})],
            "encap_content_info": {
                "content_type": "tst_info",
                "content": core.ParsableOctetString(info_der),
            },
            "certificates": [cms.CertificateChoices({"certificate": self._a1cert})],
            "signer_infos": [si],
        })
        token = cms.ContentInfo({"content_type": "signed_data", "content": sd})
        resp = tsp.TimeStampResp({
            "status": {"status": "granted"},
            "time_stamp_token": token,
        })
        return resp.dump()
