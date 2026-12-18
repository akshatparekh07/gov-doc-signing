"""Short verification links for the QR code: <base>/v/<doc_id>.<mac>.

The QR holds only this link (about 70 characters), so it scans easily from a phone. The MAC is an HMAC of the
document id under a key derived from the vault key, so a link cannot be guessed or made up for another document.
Opening the link makes the server check the stored signed PDF and show the result.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re

_TOKEN = re.compile(r"^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.([A-Za-z0-9_-]{22})$")
_URL_TOKEN = re.compile(r"/v/([0-9a-f-]{36}\.[A-Za-z0-9_-]{22})/?(?:pdf)?(?:[?#].*)?$")


def _key(vault_key: bytes) -> bytes:
    return hmac.new(vault_key, b"verify-link-v1", hashlib.sha256).digest()


def _mac(vault_key: bytes, doc_id: str) -> str:
    raw = hmac.new(_key(vault_key), doc_id.encode(), hashlib.sha256).digest()[:16]
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def make_token(vault_key: bytes, doc_id: str) -> str:
    return f"{doc_id}.{_mac(vault_key, doc_id)}"


def make_link(base_url: str, vault_key: bytes, doc_id: str) -> str:
    return f"{base_url.rstrip('/')}/v/{make_token(vault_key, doc_id)}"


def parse_token(vault_key: bytes, token: str) -> str | None:
    """Returns the doc_id if the token is genuine, else None (constant-time compare)."""
    m = _TOKEN.match(token or "")
    if not m:
        return None
    doc_id, mac = m.groups()
    return doc_id if hmac.compare_digest(mac, _mac(vault_key, doc_id)) else None


def token_from_url(text: str) -> str | None:
    """Pulls the token out of a scanned link such as http://host:8000/v/<token>."""
    m = _URL_TOKEN.search((text or "").strip())
    return m.group(1) if m else None
