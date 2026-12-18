"""RFC 3161 client: request tokens from independent TSAs (only a hash leaves the service)."""
from __future__ import annotations

import logging
import secrets
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlparse

import httpx
from asn1crypto import tsp
from cryptography import x509

from app.timestamp.tst_validate import TimestampInvalid, TSTInfo, validate_tst

log = logging.getLogger("tsa")


class TimestampUnavailable(RuntimeError):
    """No TSA could provide a valid timestamp (issuance fails with 503)."""


class TSAClient(Protocol):
    name: str

    def request(self, req_der: bytes) -> bytes: ...


def build_request(digest: bytes, hash_alg: str = "sha512") -> tuple[bytes, int]:
    nonce = secrets.randbits(63) + 1
    req = tsp.TimeStampReq({
        "version": "v1",
        "message_imprint": {"hash_algorithm": {"algorithm": hash_alg}, "hashed_message": digest},
        "nonce": nonce,
        "cert_req": True,
    })
    return req.dump(), nonce


class HTTPTSAClient:
    def __init__(self, url: str, timeout: float = 10.0, transport: httpx.BaseTransport | None = None):
        self.url = url
        self.name = urlparse(url).netloc or url
        self.timeout = timeout
        self._transport = transport

    def request(self, req_der: bytes) -> bytes:
        with httpx.Client(timeout=self.timeout, transport=self._transport) as c:
            r = c.post(self.url, content=req_der,
                       headers={"Content-Type": "application/timestamp-query",
                                "Accept": "application/timestamp-reply"})
        r.raise_for_status()
        return r.content


@dataclass(frozen=True)
class StampResult:
    token: bytes
    info: TSTInfo
    tsa: str


def _extract_token(resp_der: bytes, nonce: int) -> bytes:
    resp = tsp.TimeStampResp.load(resp_der)
    status = resp["status"]["status"].native
    if status not in ("granted", "granted_with_mods"):
        raise TimestampUnavailable(f"TSA refused request: {status}")
    token = resp["time_stamp_token"]
    sd = token["content"]
    info = sd["encap_content_info"]["content"].parsed
    if info["nonce"].native is not None and info["nonce"].native != nonce:
        raise TimestampInvalid("nonce mismatch")
    return token.dump()


class TimestampService:
    """Tries TSAs in order (fallback); optionally dual-stamps with every TSA."""

    def __init__(self, clients: list[TSAClient], tsa_roots_provider, retries: int = 2,
                 dual_stamp: bool = False):
        self.clients = clients
        self._roots = tsa_roots_provider  # callable -> list[x509.Certificate]
        self.retries = retries
        self.dual_stamp = dual_stamp

    def stamp_digest(self, digest: bytes, hash_alg: str = "sha512") -> list[StampResult]:
        """Return one result (or several with dual stamping). Raises TimestampUnavailable."""
        results: list[StampResult] = []
        for client in self.clients:
            res = self._try(client, digest, hash_alg)
            if res:
                results.append(res)
                if not self.dual_stamp:
                    break
        if not results or (self.dual_stamp and len(results) < len(self.clients)):
            raise TimestampUnavailable("no timestamp authority returned a valid timestamp")
        return results

    def _try(self, client: TSAClient, digest: bytes, hash_alg: str) -> StampResult | None:
        for attempt in range(self.retries + 1):
            try:
                req, nonce = build_request(digest, hash_alg)
                token = _extract_token(client.request(req), nonce)
                roots: list[x509.Certificate] = self._roots()
                info = validate_tst(token, digest, roots, expected_alg=hash_alg)
                return StampResult(token, info, client.name)
            except (TimestampInvalid, TimestampUnavailable) as e:
                log.warning("TSA %s rejected (attempt %d): %s", client.name, attempt + 1, e)
            except Exception as e:  # noqa: BLE001  network, HTTP, parse
                log.warning("TSA %s unreachable (attempt %d): %s", client.name, attempt + 1,
                            type(e).__name__)
        return None

    def reachable(self) -> bool:
        """Cheap readiness probe: any TSA answers to a throw-away hash."""
        try:
            self.stamp_digest(b"\x00" * 64)
            return True
        except TimestampUnavailable:
            return False


def build_clients(urls: list[str], timeout: float, dev_tsa=None,
                  transport: httpx.BaseTransport | None = None) -> list[TSAClient]:
    clients: list[TSAClient] = []
    for u in urls:
        if u.startswith("dev-local:"):
            if dev_tsa is None:
                log.error("dev-local TSA configured but its keys could not be loaded; skipping")
                continue
            clients.append(dev_tsa)
        else:
            clients.append(HTTPTSAClient(u, timeout, transport))
    return clients
