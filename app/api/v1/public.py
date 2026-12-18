"""Public, PII-free endpoints: status list, timestamp tokens, trust bundle, health."""
from __future__ import annotations

import base64
import re

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse

from app.api.deps import get_ctx
from app.core.errors import NotFound
from app.db.models import Document

router = APIRouter(tags=["public"])
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


@router.get("/api/v1/status-list")
def status_list(ctx=Depends(get_ctx)):
    sl = ctx.status.current()
    return JSONResponse(
        {"jws": sl.token, "issued_at": sl.iat.strftime("%Y-%m-%dT%H:%M:%SZ"),
         "expires_at": sl.exp.strftime("%Y-%m-%dT%H:%M:%SZ"), "count": len(sl.revoked)},
        headers={"Cache-Control": "public, max-age=3600"})


@router.get("/api/v1/timestamps/{doc_id}")
def timestamp_token(doc_id: str, ctx=Depends(get_ctx)):
    if not UUID_RE.match(doc_id):
        raise NotFound("timestamp not found")
    with ctx.session() as s:
        d = s.get(Document, doc_id)
        if d is None:
            raise NotFound("timestamp not found")
        return {"doc_id": d.doc_id, "tsa": d.tsa_name,
                "gen_time": d.tst_gen_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "tst": base64.b64encode(d.tst).decode()}


@router.get("/.well-known/gov-doc-keys")
def well_known(ctx=Depends(get_ctx)):
    return JSONResponse(ctx.trust.bundle(), headers={"Cache-Control": "public, max-age=3600"})


@router.get("/healthz")
def healthz():
    return {"status": "ok"}


@router.get("/readyz")
def readyz(ctx=Depends(get_ctx)):
    checks = {"database": ctx.db_ok(), "signing_key_loaded": ctx.signer is not None}
    checks["timestamp_authority"] = ctx.tsa_ok()
    ok = all(checks.values())
    body = {"status": "ready" if ok else "not_ready", "checks": checks}
    if ctx.key_error:
        body["key_error"] = ctx.key_error
    return JSONResponse(body, status_code=200 if ok else 503)
