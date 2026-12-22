from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from sqlalchemy import select

from app.api.deps import get_ctx, holder_only
from app.core.errors import Forbidden, NotFound
from app.db.models import Document

router = APIRouter(prefix="/api/v1/holder", tags=["holder"])


def _iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


_NUMBER_KEYS = ("licence_number", "passport_number", "id_number", "card_number")


def _card_summary(ctx, vault_pdf: str) -> dict:
    """Name and document number for the wallet card, read from the holder's own signed PDF (never stored)."""
    from app.crypto.jws import parse_jws
    from app.pdf.extract import extract_credential
    try:
        subj = parse_jws(extract_credential(ctx.vault.get(vault_pdf)).jws).payload.get("subject") or {}
    except Exception:  # noqa: BLE001  a damaged file must not break the whole list
        return {"holder_name": None, "document_number": None}
    num = next((str(subj[k]) for k in _NUMBER_KEYS if subj.get(k)), "")
    return {"holder_name": f"{subj.get('given_names', '')} {subj.get('family_name', '')}".strip() or None,
            "document_number": num or None}


@router.get("/documents")
def list_documents(holder=Depends(holder_only), ctx=Depends(get_ctx)):
    with ctx.session() as s:
        rows = s.execute(select(Document).where(Document.holder_id == holder["user_id"])
                         .order_by(Document.iat.desc())).scalars().all()
        return {"documents": [{"doc_id": d.doc_id, "doc_type": d.doc_type, "status": d.status,
                               "revoke_reason": d.revoke_reason,
                               "issued_at": _iso(d.iat), "expires_at": _iso(d.exp),
                               **_card_summary(ctx, d.vault_pdf)} for d in rows]}


@router.get("/documents/{doc_id}/pdf")
def download_pdf(request: Request, doc_id: str, holder=Depends(holder_only), ctx=Depends(get_ctx)):
    with ctx.session() as s:
        d = s.get(Document, doc_id)
        # IDOR guard: another holder's document looks exactly like a missing one
        if d is None or d.holder_id != holder["user_id"]:
            raise NotFound("document not found")
        # A revoked licence can no longer be downloaded or shared (it is only verifiable via its QR).
        if d.status != "ACTIVE":
            raise Forbidden("this licence has been revoked and can no longer be downloaded or shared")
        name = d.vault_pdf
    pdf = ctx.vault.get(name)
    ctx.audit.log("DOCUMENT_DOWNLOADED", actor={"user_id": holder["user_id"], "username": holder["username"],
                                                "role": "holder"},
                  target={"doc_id": doc_id, "doc_type": "DRIVERS_LICENCE"}, request_id=request.state.request_id)
    return Response(pdf, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="licence-{doc_id}.pdf"', "Cache-Control": "no-store"})


@router.get("/documents/{doc_id}/qr")
def download_qr(request: Request, doc_id: str, kind: str = "link", holder=Depends(holder_only), ctx=Depends(get_ctx)):
    """The QR code as a PNG. Default: the short verification link (scan with a phone). `kind=offline` returns the
    dense QR that carries the whole signed credential (verifiable without the server)."""
    from app.pdf.extract import extract_credential
    from app.qr import codec
    from app.services import verifylink
    if kind not in ("link", "offline"):
        raise NotFound("unknown QR kind")
    with ctx.session() as s:
        d = s.get(Document, doc_id)
        if d is None or d.holder_id != holder["user_id"]:
            raise NotFound("document not found")
        name, dtype = d.vault_pdf, d.doc_type
    if kind == "offline":
        jws = extract_credential(ctx.vault.get(name)).jws
        png, _version = codec.qr_png(codec.jws_to_qr_bytes(jws), box_size=10)
    else:
        link = verifylink.make_link(ctx.settings.public_base_url, ctx.settings.vault_key, doc_id)
        png, _version = codec.qr_png(link.encode(), box_size=14)
    ctx.audit.log("DOCUMENT_DOWNLOADED", actor={"user_id": holder["user_id"], "username": holder["username"],
                                                "role": "holder"},
                  target={"doc_id": doc_id, "doc_type": dtype}, details={"kind": "qr-" + kind},
                  request_id=request.state.request_id)
    return Response(png, media_type="image/png", headers={
        "Content-Disposition": f'attachment; filename="document-{doc_id}-qr.png"', "Cache-Control": "no-store"})


@router.get("/documents/{doc_id}/photo")
def download_photo(doc_id: str, holder=Depends(holder_only), ctx=Depends(get_ctx)):
    """The signed photo, for the wallet card. Same ownership rule as the PDF."""
    with ctx.session() as s:
        d = s.get(Document, doc_id)
        if d is None or d.holder_id != holder["user_id"]:
            raise NotFound("document not found")
        name = d.vault_photo
    return Response(ctx.vault.get(name), media_type="image/jpeg", headers={
        "Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; sandbox"})
