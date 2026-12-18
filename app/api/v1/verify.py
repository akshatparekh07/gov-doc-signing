from __future__ import annotations

from fastapi import APIRouter, Depends, File, Request, UploadFile
from fastapi.concurrency import run_in_threadpool

from app.api.deps import get_ctx, limiter
from app.core.errors import BadRequest
from app.services.verification import MAX_IMAGE, MAX_PDF

router = APIRouter(prefix="/api/v1/verify", tags=["verify"])

# Verifier uploads are processed in memory only and never stored. Verifications are not logged (D12).


@router.post("/pdf")
@limiter.limit("60/minute")
async def verify_pdf(request: Request, file: UploadFile = File(...), ctx=Depends(get_ctx)):
    data = await file.read(MAX_PDF + 1)
    if len(data) > MAX_PDF:
        return ctx.verification._response("MALFORMED", {"format": "fail"}, [], message="PDF too large")
    if data[:8].startswith((b"\x89PNG", b"\xff\xd8\xff")):  # an image went into the PDF box: read it as a QR picture
        return await run_in_threadpool(ctx.verification.verify_qr_image, data)
    return await run_in_threadpool(ctx.verification.verify_pdf, data)


@router.post("/qr")
@limiter.limit("60/minute")
async def verify_qr(request: Request, ctx=Depends(get_ctx)):
    """JSON `{"jws": "..."}` / `{"qr_base64": "..."}`  or multipart with an `image` file (QR photo)."""
    ctype = request.headers.get("content-type", "")
    if ctype.startswith("multipart/form-data"):
        form = await request.form()
        up = form.get("image")
        if up is None or not hasattr(up, "read"):
            raise BadRequest("multipart field `image` is required")
        data = await up.read(MAX_IMAGE + 1)
        if data[:5] == b"%PDF-":  # a PDF went into the QR box: verify it as a PDF
            return await run_in_threadpool(ctx.verification.verify_pdf, data)
        return await run_in_threadpool(ctx.verification.verify_qr_image, data)
    if ctype.startswith("application/json"):
        raw = await request.body()
        if len(raw) > 16 * 1024:
            return ctx.verification._response("MALFORMED", {"format": "fail"}, [], message="input too large")
        try:
            import json
            body = json.loads(raw)
        except ValueError:
            raise BadRequest("invalid JSON") from None
        if not isinstance(body, dict) or not (isinstance(body.get("jws"), str) or isinstance(
                body.get("qr_base64"), str)):
            raise BadRequest("provide `jws` or `qr_base64`")
        return await run_in_threadpool(ctx.verification.verify_qr_text, body.get("jws"), body.get("qr_base64"))
    raise BadRequest("send JSON or multipart/form-data")


_unused = UploadFile
