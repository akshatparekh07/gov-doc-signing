"""Validation of RFC 3161 TimeStampTokens (CMS SignedData with TSTInfo)."""
from __future__ import annotations

import datetime as dt
import hashlib
from dataclasses import dataclass

from asn1crypto import cms, core, tsp
from asn1crypto import x509 as a1x509
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

_HASHES = {"sha1": hashes.SHA1, "sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}


class TimestampInvalid(ValueError):
    """The timestamp token is not acceptable (maps to TIMESTAMP_INVALID)."""


@dataclass(frozen=True)
class TSTInfo:
    gen_time: dt.datetime
    serial: int
    imprint_alg: str
    imprint: bytes
    tsa_name: str
    policy: str


def _to_crypto_cert(c: a1x509.Certificate) -> x509.Certificate:
    return x509.load_der_x509_certificate(c.dump())


def _hash_cls(name: str):
    try:
        return _HASHES[name]
    except KeyError as e:
        raise TimestampInvalid(f"unsupported digest {name}") from e


def parse_tst(token_der: bytes) -> tuple[cms.SignedData, tsp.TSTInfo]:
    try:
        ci = cms.ContentInfo.load(token_der)
        if ci["content_type"].native != "signed_data":
            raise TimestampInvalid("token is not CMS SignedData")
        sd = ci["content"]
        if sd["encap_content_info"]["content_type"].native != "tst_info":
            raise TimestampInvalid("token does not contain TSTInfo")
        info = sd["encap_content_info"]["content"].parsed
        if not isinstance(info, tsp.TSTInfo):
            info = tsp.TSTInfo.load(sd["encap_content_info"]["content"].contents)
        return sd, info
    except TimestampInvalid:
        raise
    except Exception as e:  # noqa: BLE001
        raise TimestampInvalid("timestamp token is not parseable") from e


def tst_imprint(token_der: bytes) -> tuple[str, bytes]:
    _, info = parse_tst(token_der)
    mi = info["message_imprint"]
    return mi["hash_algorithm"]["algorithm"].native, mi["hashed_message"].native


def _find_signer_cert(sd: cms.SignedData, token_certs: list[x509.Certificate]) -> x509.Certificate:
    si = sd["signer_infos"][0]
    sid = si["sid"]
    if sid.name == "issuer_and_serial_number":
        serial = sid.chosen["serial_number"].native
        issuer = sid.chosen["issuer"].dump()
        for c in token_certs:
            if c.serial_number == serial and c.issuer.public_bytes() == _der_name(issuer):
                return c
    else:
        ski = sid.chosen.native
        for c in token_certs:
            try:
                ext = c.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
                if ext.value.digest == ski:
                    return c
            except x509.ExtensionNotFound:
                continue
    raise TimestampInvalid("TSA signer certificate not present in token")


def _der_name(der: bytes) -> bytes:
    return der  # asn1crypto Name.dump() is DER; cryptography Name.public_bytes() is DER too


def _verify_cms_signature(si, content: bytes, cert: x509.Certificate) -> None:
    digest_name = si["digest_algorithm"]["algorithm"].native
    signed_attrs = si["signed_attrs"]
    if signed_attrs.native is None:
        raise TimestampInvalid("timestamp token has no signed attributes")
    attrs = {a["type"].native: a["values"][0] for a in signed_attrs}
    if attrs.get("content_type") is None or attrs["content_type"].native != "tst_info":
        raise TimestampInvalid("content-type attribute mismatch")
    md = attrs.get("message_digest")
    if md is None or md.native != hashlib.new(digest_name, content).digest():
        raise TimestampInvalid("message-digest attribute does not match TSTInfo")
    to_verify = signed_attrs.untag().dump()
    sig = si["signature"].native
    algo = si["signature_algorithm"]
    pub = cert.public_key()
    try:
        if algo.signature_algo == "rsassa_pss":
            params = algo["parameters"]
            salt = params["salt_length"].native
            mgf_hash = _hash_cls(params["mask_gen_algorithm"]["parameters"]["algorithm"].native)
            hash_name = params["hash_algorithm"]["algorithm"].native
            pub.verify(sig, to_verify, padding.PSS(padding.MGF1(mgf_hash()), salt),  # type: ignore[union-attr]
                       _hash_cls(hash_name)())
        elif isinstance(pub, rsa.RSAPublicKey):
            if algo.signature_algo != "rsassa_pkcs1v15":
                raise TimestampInvalid("unsupported RSA signature algorithm")
            pub.verify(sig, to_verify, padding.PKCS1v15(), _hash_cls(algo.hash_algo)())
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(sig, to_verify, ec.ECDSA(_hash_cls(algo.hash_algo)()))
        else:
            raise TimestampInvalid("unsupported TSA key type")
    except InvalidSignature as e:
        raise TimestampInvalid("TSA signature is invalid") from e


def _chain_to_trust(cert: x509.Certificate, extra: list[x509.Certificate],
                    roots: list[x509.Certificate], at: dt.datetime) -> None:
    """Walk issuer links (<=4 hops) until a pinned TSA root is reached."""
    current = cert
    pool = list(extra)
    for _ in range(5):
        if not (current.not_valid_before_utc <= at <= current.not_valid_after_utc):
            raise TimestampInvalid("TSA certificate not valid at the timestamp time")
        for r in roots:
            if r.subject == current.issuer:
                try:
                    current.verify_directly_issued_by(r)
                except Exception:  # noqa: BLE001
                    continue
                if not (r.not_valid_before_utc <= at <= r.not_valid_after_utc):
                    raise TimestampInvalid("TSA root not valid at the timestamp time")
                return
        nxt = None
        for p in pool:
            if p.subject == current.issuer and p != current:
                try:
                    current.verify_directly_issued_by(p)
                    nxt = p
                    break
                except Exception:  # noqa: BLE001
                    continue
        if nxt is None:
            break
        current = nxt
    raise TimestampInvalid("TSA certificate does not chain to the TSA trust store")


def validate_tst(token_der: bytes, expected_digest: bytes, tsa_roots: list[x509.Certificate],
                 expected_alg: str = "sha512") -> TSTInfo:
    """Check imprint, CMS signature, TSA EKU and the chain to the TSA trust store."""
    sd, info = parse_tst(token_der)
    mi = info["message_imprint"]
    alg = mi["hash_algorithm"]["algorithm"].native
    if alg != expected_alg or mi["hashed_message"].native != expected_digest:
        raise TimestampInvalid("timestamp imprint does not match the signed data")
    if len(sd["signer_infos"]) != 1:
        raise TimestampInvalid("exactly one TSA signer expected")
    certs = [_to_crypto_cert(c.chosen) for c in (sd["certificates"] or []) if c.name == "certificate"]
    signer_cert = _find_signer_cert(sd, certs)
    try:
        eku = signer_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        if ExtendedKeyUsageOID.TIME_STAMPING not in eku.value:
            raise TimestampInvalid("TSA certificate lacks the timeStamping EKU")
    except x509.ExtensionNotFound as e:
        raise TimestampInvalid("TSA certificate lacks the timeStamping EKU") from e
    content = sd["encap_content_info"]["content"].contents
    _verify_cms_signature(sd["signer_infos"][0], content, signer_cert)
    gen_time = info["gen_time"].native
    if gen_time.tzinfo is None:
        gen_time = gen_time.replace(tzinfo=dt.UTC)
    _chain_to_trust(signer_cert, certs, tsa_roots, gen_time)
    return TSTInfo(
        gen_time=gen_time, serial=info["serial_number"].native, imprint_alg=alg,
        imprint=mi["hashed_message"].native, tsa_name=signer_cert.subject.rfc4514_string(),
        policy=str(info["policy"].native),
    )


_unused = core  # keep import for type checkers
