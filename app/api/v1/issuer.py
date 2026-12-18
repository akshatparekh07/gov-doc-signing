from __future__ import annotations

import json

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, ValidationError

from app.api.deps import get_ctx, limiter, officer_only
from app.core.errors import Unprocessable
from app.schemas.payload import DOC_TYPES
from app.services.photo import MAX_PHOTO_BYTES

router = APIRouter(prefix="/api/v1/issuer", tags=["issuer"])


class RevokeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str


async def _issue(request: Request, doc_type: str, data: str, photo: UploadFile, officer, ctx):
    spec = DOC_TYPES.get(doc_type)
    if spec is None:
        raise Unprocessable(f"doc_type must be one of {sorted(DOC_TYPES)}", "UNKNOWN_DOC_TYPE")
    try:
        parsed = spec.input_model.model_validate(json.loads(data))
    except json.JSONDecodeError as e:
        raise Unprocessable("`data` must be valid JSON") from e
    except ValidationError as e:
        raise Unprocessable("; ".join(f"{'.'.join(map(str, x['loc']))}: {x['msg']}" for x in e.errors())) from e
    raw = await photo.read(MAX_PHOTO_BYTES + 1)
    res = await run_in_threadpool(ctx.issuance.issue, officer, parsed, raw, request.state.request_id, doc_type)
    return {
        "doc_id": res.doc_id, "doc_type": res.doc_type, "status": "ACTIVE", "holder_id": res.holder_id,
        "activation_code": res.activation_code,  # shown once; null when attached to an existing holder
        "document_number": res.licence_number, "licence_number": res.licence_number,
        "kid": res.kid, "timestamp_authority": res.tsa, "timestamped_at": res.tst_gen_time,
        "pdf_download_path": res.pdf_download_path, "qr_version": res.qr_version,
    }


@router.post("/licences", status_code=201)
async def issue_licence(request: Request, data: str = Form(..., description="LicenceInput as JSON"),
                        photo: UploadFile = File(...), officer=Depends(officer_only), ctx=Depends(get_ctx)):
    """Driver's licence (kept for compatibility; same as /documents with doc_type=DRIVERS_LICENCE)."""
    return await _issue(request, "DRIVERS_LICENCE", data, photo, officer, ctx)


@router.post("/documents", status_code=201)
async def issue_document(request: Request, doc_type: str = Form(...), data: str = Form(...),
                         photo: UploadFile = File(...), officer=Depends(officer_only), ctx=Depends(get_ctx)):
    """Issue any supported document: DRIVERS_LICENCE, PASSPORT, NATIONAL_ID or HEALTH_CARD.
    Send `holder_id` inside `data` to attach it to a holder who already has an account."""
    return await _issue(request, doc_type, data, photo, officer, ctx)


@router.get("/documents")
def my_issued_documents(limit: int = 25, officer=Depends(officer_only), ctx=Depends(get_ctx)):
    """The newest documents this officer issued (ids, type, status, dates; no personal data)."""
    from sqlalchemy import select

    from app.db.models import Document
    limit = max(1, min(limit, 100))
    with ctx.session() as s:
        rows = s.execute(select(Document).where(Document.issued_by == officer["user_id"])
                         .order_by(Document.iat.desc()).limit(limit)).scalars().all()
        return {"documents": [{"doc_id": d.doc_id, "doc_type": d.doc_type, "status": d.status,
                               "issued_at": d.iat.strftime("%Y-%m-%dT%H:%M:%SZ"),
                               "expires_at": d.exp.strftime("%Y-%m-%dT%H:%M:%SZ")} for d in rows]}


@router.get("/document-types")
def document_types(officer=Depends(officer_only)):
    return {"types": [{"doc_type": c, "title": sp.title, "input_schema": sp.input_model.model_json_schema()}
                      for c, sp in DOC_TYPES.items()]}


@router.get("/licences/{doc_id}")
def licence_metadata(doc_id: str, officer=Depends(officer_only), ctx=Depends(get_ctx)):
    return ctx.issuance.metadata(doc_id)


@router.post("/licences/{doc_id}/revoke")
def revoke(request: Request, doc_id: str, body: RevokeIn, officer=Depends(officer_only), ctx=Depends(get_ctx)):
    return ctx.issuance.revoke(officer, doc_id, body.reason, request.state.request_id)


@router.post("/licences/{doc_id}/activation-code")
@limiter.limit("20/minute")
def reissue_activation_code(request: Request, doc_id: str, officer=Depends(officer_only), ctx=Depends(get_ctx)):
    """New one-time activation code for a holder who lost or never used theirs. Shown once."""
    return ctx.issuance.reissue_activation_code(officer, doc_id, request.state.request_id)

