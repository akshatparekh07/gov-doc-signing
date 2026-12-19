"""Request ID, security headers, privacy-preserving access log."""
from __future__ import annotations

import logging
import re
import time
import uuid

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from app.core.logging import request_id_var

log = logging.getLogger("access")
_RID = re.compile(r"^[A-Za-z0-9._\-]{1,64}$")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "X-Frame-Options": "DENY",
}
API_CSP = "default-src 'none'; frame-ancestors 'none'"
UI_CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
          "img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; frame-ancestors 'none'; "
          "base-uri 'none'; form-action 'self'; object-src 'none'")


SITE_CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; "
            "media-src 'self' blob:; connect-src 'self'; worker-src 'self'; manifest-src 'self'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
SITE_PATHS = ("/site/", "/sw.js", "/manifest.webmanifest", "/robots.txt")


def _is_site(path: str) -> bool:
    return path == "/" or path.startswith(SITE_PATHS)


class RequestContextMiddleware(BaseHTTPMiddleware):
    """Adds X-Request-ID + security headers. Logs only id, method, path-class, status, latency.

    For /api/v1/verify/* the log never contains the payload, doc_id or client IP (decision D12).
    """

    def __init__(self, app, docs_enabled: bool = False, lan_public_only: bool = False):
        super().__init__(app)
        self.docs_enabled = docs_enabled
        self.lan_public_only = lan_public_only

    async def dispatch(self, request: Request, call_next):
        rid = request.headers.get("X-Request-ID", "")
        if not _RID.match(rid):
            rid = uuid.uuid4().hex
        request.state.request_id = rid
        if self.lan_public_only and not request.url.path.startswith("/v/"):
            host = request.client.host if request.client else ""
            # a tunnel or proxy connects from this computer, so its forwarding headers also mark a request as remote
            forwarded = any(h in request.headers for h in ("x-forwarded-for", "cf-connecting-ip", "forwarded"))
            if forwarded or host not in ("127.0.0.1", "::1", "localhost", "testclient"):
                # shared Wi-Fi mode: other devices may only open QR verification links, never the console or the API
                return JSONResponse({"detail": "not found"}, status_code=404,
                                    headers={"X-Request-ID": rid, "Cache-Control": "no-store"})
        token = request_id_var.set(rid)
        start = time.perf_counter()
        try:
            response = await call_next(request)
        finally:
            request_id_var.reset(token)
        ms = (time.perf_counter() - start) * 1000
        response.headers["X-Request-ID"] = rid
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        path = request.url.path
        site = _is_site(path)
        if path.startswith("/ui") or site:  # the website and console may use the camera (QR scanning); nothing else may
            response.headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=()"
        is_ui = path.startswith("/ui")
        is_docs = self.docs_enabled and path in ("/docs", "/redoc")
        if not is_docs:
            response.headers.setdefault("Content-Security-Policy",
                                        SITE_CSP if site else UI_CSP if is_ui else API_CSP)
        if path.startswith("/site/") and response.status_code == 200:
            response.headers["Cache-Control"] = "no-cache"  # revalidate with the ETag: always current, cheap when unchanged
        if not path.startswith("/api/v1/status-list") and not path.startswith("/.well-known"):
            response.headers.setdefault("Cache-Control", "no-store")
        if path.startswith("/api/v1/verify/") or path.startswith("/v/"):
            log.info("verify request status=%s latency_ms=%.0f", response.status_code, ms,
                     extra={"request_id": rid})
        else:
            log.info("%s %s status=%s latency_ms=%.0f", request.method, path,
                     response.status_code, ms, extra={"request_id": rid})
        return response
