"""PAdES-B-T signing (pyHanko) with the service Signer and a trusted timestamp, plus validation."""
from __future__ import annotations

import io
import logging
from dataclasses import dataclass

from asn1crypto import algos, tsp
from asn1crypto import x509 as a1x509
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import fields, signers, timestamps
from pyhanko.sign.signers.pdf_cms import Signer as PHSigner
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext
from pyhanko_certvalidator.registry import SimpleCertificateStore

from app.crypto.signer import Signer

log = logging.getLogger("pades")


def _a1(cert: x509.Certificate) -> a1x509.Certificate:
    return a1x509.Certificate.load(cert.public_bytes(serialization.Encoding.DER))


class ServiceSigner(PHSigner):
    """Adapts the service `Signer` (key never leaves it) to pyHanko, using RSASSA-PSS/SHA-512."""

    def __init__(self, signer: Signer):
        registry = SimpleCertificateStore()
        for c in signer.chain:
            registry.register(_a1(c))
        # explicit PSS parameters: SHA-512, MGF1-SHA-512, 64-byte salt (same as the JWS signature)
        mech = algos.SignedDigestAlgorithm({
            "algorithm": "rsassa_pss",
            "parameters": algos.RSASSAPSSParams({
                "hash_algorithm": algos.DigestAlgorithm({"algorithm": "sha512"}),
                "mask_gen_algorithm": algos.MaskGenAlgorithm({
                    "algorithm": "mgf1",
                    "parameters": algos.DigestAlgorithm({"algorithm": "sha512"})}),
                "salt_length": 64,
            }),
        })
        super().__init__(prefer_pss=True, embed_roots=False, signing_cert=_a1(signer.certificate),
                         cert_registry=registry, signature_mechanism=mech)
        self._svc = signer

    async def async_sign_raw(self, data: bytes, digest_algorithm: str, dry_run: bool = False) -> bytes:
        if digest_algorithm != "sha512":
            raise ValueError("only sha512 is used for document signatures")
        if dry_run:
            return b"\x00" * (self._svc.certificate.public_key().key_size // 8)  # type: ignore[union-attr]
        return self._svc.sign(data)


class ServiceTimeStamper(timestamps.TimeStamper):
    """pyHanko timestamper that goes through the configured independent TSAs (with fallback)."""

    def __init__(self, clients):
        super().__init__()
        self.clients = clients

    async def async_request_tsa_response(self, req: tsp.TimeStampReq) -> tsp.TimeStampResp:
        last: Exception | None = None
        for c in self.clients:
            try:
                resp = tsp.TimeStampResp.load(c.request(req.dump()))
                if resp["status"]["status"].native in ("granted", "granted_with_mods"):
                    return resp
            except Exception as e:  # noqa: BLE001
                last = e
        raise OSError("no timestamp authority available") from last


def sign_pades_bt(pdf: bytes, signer: Signer, clients, field_name: str = "IssuerSignature") -> bytes:
    w = IncrementalPdfFileWriter(io.BytesIO(pdf))
    meta = signers.PdfSignatureMetadata(
        field_name=field_name, md_algorithm="sha512", subfilter=fields.SigSeedSubFilter.PADES,
        reason="Issued and digitally signed by the Demo Government Authority", embed_validation_info=False)
    pdf_signer = signers.PdfSigner(meta, signer=ServiceSigner(signer),
                                   timestamper=ServiceTimeStamper(clients))
    out = io.BytesIO()
    pdf_signer.sign_pdf(w, output=out)
    return out.getvalue()


@dataclass
class PadesResult:
    ok: bool
    detail: str
    tampered: bool = False      # the file no longer matches what the issuer signed
    facts: dict | None = None   # what was checked: signature present, digest intact, changes after signing...


def check_pades(pdf: bytes, root: x509.Certificate | None, issuing: list[x509.Certificate],
                tsa_roots: list[x509.Certificate]) -> PadesResult:
    """Validate the whole-PDF signature. Never raises: problems become warnings upstream."""
    try:
        r = PdfFileReader(io.BytesIO(pdf), strict=False)
        sigs = r.embedded_signatures
        if not sigs:
            return PadesResult(False, "the issuer's PDF signature is missing (the file was re-saved or edited)",
                               tampered=True, facts={"signature_present": False})
        if root is None:
            return PadesResult(False, "no pinned root")
        vc = ValidationContext(
            trust_roots=[_a1(root)], other_certs=[_a1(c) for c in issuing],
            allow_fetching=False, revocation_mode="soft-fail")
        ts_vc = ValidationContext(trust_roots=[_a1(c) for c in tsa_roots], allow_fetching=False,
                                  revocation_mode="soft-fail") if tsa_roots else None
        st = validate_pdf_signature(sigs[-1], signer_validation_context=vc, ts_validation_context=ts_vc)
        facts = {"signature_present": True, "digest_intact": bool(st.intact and st.valid),
                 "signer_trusted": bool(st.trusted)}
        if not st.intact or not st.valid:
            return PadesResult(False, "the bytes of the file no longer match the issuer's signature", True, facts)
        # The issuer signs the whole file. Anything less than full coverage means bytes were appended or an
        # incremental revision was added after signing (e.g. a "Save" in another PDF app) -- treat as changed.
        cov = getattr(st, "coverage", None)
        facts["coverage"] = getattr(cov, "name", None)
        if cov is not None and getattr(cov, "name", "") != "ENTIRE_FILE":
            return PadesResult(False, "data was added to the file after the issuer signed it", True, facts)
        mod = getattr(st, "modification_level", None)
        facts["changes_after_signing"] = getattr(mod, "name", "NONE") if mod is not None else "NONE"
        if mod is not None and getattr(mod, "name", "") not in ("NONE", "LTA_UPDATES"):
            return PadesResult(False, "the file was changed after the issuer signed it", True, facts)
        if not st.trusted:
            return PadesResult(False, "PDF signer is not trusted", False, facts)
        if st.timestamp_validity is None or not st.timestamp_validity.valid:
            return PadesResult(False, "PDF signature timestamp missing or invalid", False, facts)
        return PadesResult(True, "ok", False, facts)
    except Exception as e:  # noqa: BLE001
        log.info("PAdES validation error: %s", type(e).__name__)
        return PadesResult(False, "PDF signature could not be validated")
