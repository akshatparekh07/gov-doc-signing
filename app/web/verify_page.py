"""Public verification page opened by scanning the QR: GET /v/<token> shows the result, /v/<token>/pdf the PDF.

No script runs on this page (strict CSP). It shows the minimum needed to check a person against a document:
name, document type and number, expiry, photo and the result of every check. The full PDF is one tap away.
"""
# ruff: noqa: E501  (the inline stylesheet and logo are single long lines)
from __future__ import annotations

import html

from fastapi import APIRouter, Depends, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, Response

from app.api.deps import get_ctx, limiter
from app.core.errors import ApiError
from app.services import verifylink

router = APIRouter(include_in_schema=False)

PAGE_CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'self'")  # form-action 'self': the consent (holder-code) forms post here
HDR = {"Content-Security-Policy": PAGE_CSP, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
       "Referrer-Policy": "no-referrer"}
TITLES = {"DRIVERS_LICENCE": "Driver's licence", "PASSPORT": "Passport", "NATIONAL_ID": "National ID card",
          "HEALTH_CARD": "Health card"}
NUMBER_KEYS = ("licence_number", "passport_number", "id_number", "card_number")
CHECK_TEXT = {
    "format": "File is readable", "algorithm": "Approved signature type", "issuer": "Signed by the trusted issuer",
    "signature": "Data unchanged since signing", "timestamp": "Independent time stamp", "schema": "Fields well-formed",
    "validity_period": "Within issue and expiry dates", "photo": "Photo matches the signature",
    "revocation": "Not revoked", "pdf_signature": "PDF file signed and unchanged"}
# result -> (css class, title, explanation). Same wording as the website.
VERDICT = {
    "VALID": ("ok", "Genuine and unchanged", "Issued by the authority and not altered since. Safe to accept."),
    "VALID_WITH_WARNINGS": ("warn", "Genuine, with notes", "The document is genuine, but please read the notes below."),
    "EXPIRED": ("warn", "Expired", "This document is genuine but it is past its expiry date. Do not accept it as current."),
    "NOT_YET_VALID": ("warn", "Not valid yet", "This document is genuine but its start date has not arrived."),
    "REVOKED": ("bad", "Revoked: do not accept", "The authority has cancelled this document."),
    "INVALID_SIGNATURE": ("bad", "Not genuine", "The signature does not match. The document was changed or is a forgery."),
    "UNKNOWN_ISSUER": ("bad", "Unknown issuer", "This was not signed by a trusted issuing key."),
    "TIMESTAMP_INVALID": ("bad", "Time stamp problem", "The independent time stamp could not be confirmed."),
    "PHOTO_MISMATCH": ("bad", "Photo was changed", "The photo does not match what was signed."),
    "PDF_ALTERED": ("bad", "This PDF was altered: do not trust it",
                    "The file was changed after it was issued. The authentic signed record is shown below; compare it with the PDF."),
    "MALFORMED": ("bad", "We can't verify this", "We couldn't read a licence in this file. Please upload the original PDF from the Gov-Doc app."),
}
CSS = """
:root{color-scheme:light dark;--bg:#f6f7fb;--sf:#fff;--tx:#0a1628;--mu:#667085;--ln:#e7e9f2;--ok:#047857;--okb:#ecfdf5;--wn:#b45309;--wnb:#fffbeb;--bd:#dc2626;--bdb:#fef2f2;--br:#0f766e}
@media (prefers-color-scheme:dark){:root{--bg:#0a1628;--sf:#141a33;--tx:#eceefb;--mu:#a3a9c9;--ln:#262d52;--ok:#5fd39a;--okb:#0f2d24;--wn:#f1c35b;--wnb:#33280e;--bd:#ff8f87;--bdb:#3a1719;--br:#f2c14e}}
*{box-sizing:border-box}
body{font:16px/1.5 Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;margin:0;color:var(--tx);-webkit-font-smoothing:antialiased;background:radial-gradient(700px 300px at 90% -10%,rgba(212,160,23,.10),transparent 60%),radial-gradient(600px 300px at 0 0,rgba(15,118,110,.08),transparent 60%),var(--bg)}
main{max-width:520px;margin:0 auto;padding:16px 16px 28px}
.brand{display:flex;align-items:center;gap:.55rem;font-weight:800;letter-spacing:-.01em;margin:6px 0 16px}
.brand svg{width:30px;height:30px}
.card{background:var(--sf);border:1px solid var(--ln);border-radius:20px;padding:20px;box-shadow:0 1px 1px rgba(16,24,40,.03),0 16px 32px -16px rgba(16,24,40,.14);margin-bottom:14px;animation:rise .35s ease-out both}
.verdict{border-radius:20px;padding:20px;margin-bottom:14px;display:flex;gap:16px;align-items:center;animation:rise .3s ease-out both}
.verdict .ic{flex:none;width:52px;height:52px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:1.6rem;font-weight:800;color:#fff;background:currentColor;box-shadow:0 10px 24px -10px currentColor}
.verdict .ic span{color:#fff;line-height:1}.verdict.ok .ic{background:var(--ok)}.verdict.warn .ic{background:var(--wn)}.verdict.bad .ic{background:var(--bd)}
.verdict h1{margin:0;font-size:1.35rem}.verdict p{margin:.1rem 0 0}
.verdict.ok{background:var(--okb);color:var(--ok)}.verdict.warn{background:var(--wnb);color:var(--wn)}.verdict.bad{background:var(--bdb);color:var(--bd)}
.head{display:flex;gap:14px;align-items:center;margin-bottom:.9rem}
img{width:100px;height:130px;object-fit:cover;border-radius:14px;border:1px solid var(--ln);flex:none}
@keyframes rise{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
@media (prefers-reduced-motion:reduce){*{animation:none!important}}
.kind{color:var(--mu);font-weight:600}.nm{font-size:1.3rem;font-weight:800;line-height:1.2}.num{font-family:ui-monospace,Menlo,monospace;font-weight:700;word-break:break-all}
dl{margin:0;display:grid;grid-template-columns:auto 1fr;gap:.35rem .9rem}dt{color:var(--mu)}dd{margin:0;font-weight:600;word-break:break-word}
h2{font-size:1rem;margin:0 0 .4rem}
ul{list-style:none;padding:0;margin:0}li{padding:.45rem 0;border-bottom:1px solid var(--ln);display:flex;justify-content:space-between;gap:.6rem}li:last-child{border:0}
.p{color:var(--ok);font-weight:700}.f{color:var(--bd);font-weight:700}.n{color:var(--mu)}
details summary{cursor:pointer;font-weight:700;min-height:44px;display:flex;align-items:center;list-style:none;justify-content:space-between}
details summary::-webkit-details-marker{display:none}
details summary::after{content:"+";font-size:1.3rem;color:var(--mu)}details[open] summary::after{content:"\\2212"}
a.btn,button.btn{display:block;width:100%;text-align:center;background:linear-gradient(135deg,#0f766e,#0b3b5c);color:#fff;text-decoration:none;border:0;border-radius:14px;padding:15px;font-size:1rem;font-weight:700;margin-bottom:0;cursor:pointer;box-shadow:0 12px 24px -12px rgba(15,118,110,.8)}
a.btn.sec,button.btn.sec{background:transparent;color:var(--br);border:2px solid var(--br)}
a.btn{margin-bottom:12px}
input.code{display:block;width:100%;font:1.25rem/1 ui-monospace,Menlo,monospace;letter-spacing:.3em;text-align:center;padding:14px;margin:.2rem 0 .8rem;border:1px solid var(--ln);border-radius:12px;background:var(--bg);color:var(--tx)}
.err{color:var(--bd);font-weight:600;margin:.1rem 0 .6rem}
small{color:var(--mu)}
"""
LOGO = ('<svg viewBox="0 0 32 32" aria-hidden="true"><defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1">'
        '<stop offset="0" stop-color="#14958a"/><stop offset="1" stop-color="#0b3b5c"/></linearGradient></defs>'
        '<path d="M16 1.5 3.5 6.2v8.6c0 7.6 5.2 13.4 12.5 15.7 7.3-2.3 12.5-8.1 12.5-15.7V6.2z" fill="url(#lg)"/>'
        '<path d="M10.5 8.5h7.2l3.8 3.8v10.2h-11z" fill="#fff"/><path d="M17.7 8.5v3.8h3.8" fill="#ccfbf1"/>'
        '<path d="m12.9 16.4 2.2 2.2 4.1-4.3" fill="none" stroke="#0f766e" stroke-width="2" stroke-linecap="round" '
        'stroke-linejoin="round"/></svg>')


def _page(body: str, status: int = 200) -> HTMLResponse:
    head = ("<!doctype html><html lang=en><head><meta charset=utf-8>"
            "<meta name=viewport content='width=device-width,initial-scale=1'><meta name=color-scheme content='light dark'>"
            "<title>Document check</title>"
            "<link rel=icon type=image/svg+xml href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Cdefs%3E%3ClinearGradient id='g' x1='0' y1='0' x2='1' y2='1'%3E%3Cstop offset='0' stop-color='%2314958a'/%3E%3Cstop offset='1' stop-color='%230b3b5c'/%3E%3C/linearGradient%3E%3C/defs%3E%3Cpath d='M16 1.5 3.5 6.2v8.6c0 7.6 5.2 13.4 12.5 15.7 7.3-2.3 12.5-8.1 12.5-15.7V6.2z' fill='url%28%23g%29'/%3E%3Cpath d='M10.5 8.5h7.2l3.8 3.8v10.2h-11z' fill='%23fff'/%3E%3Cpath d='M17.7 8.5v3.8h3.8' fill='%23ccfbf1'/%3E%3Cpath d='m12.9 16.4 2.2 2.2 4.1-4.3' fill='none' stroke='%230f766e' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E\">")
    doc = (f"{head}<style>{CSS}</style></head><body><main><div class=brand>{LOGO}<span>Document Check</span></div>{body}"
           "<p><small>SPECIMEN / DEMO service. Demo Government Authority is fictional; these documents have no legal "
           "force. Checking a document does not store who checked it.</small></p></main></body></html>")
    return HTMLResponse(doc, status_code=status, headers=HDR)


def _e(x) -> str:
    return html.escape(str(x if x is not None else ""))


def _date(v) -> str:
    return _e(str(v or "")[:10])


def _consent_card(token: str, consent=None) -> str:
    """The holder-consent area shown under the redacted (basic) view: offer -> enter code -> (full details)."""
    t = _e(token)
    state = consent[0] if consent else "offer"
    if state in ("sent", "codeerr"):
        cid = _e(consent[1])
        sent_to = _e(consent[2]) if len(consent) > 2 and consent[2] else ""
        err = f'<p class=err>{_e(consent[3])}</p>' if state == "codeerr" and len(consent) > 3 and consent[3] else ""
        where = f" ending {sent_to}" if sent_to else ""
        return (f'<form class=card method=post action="/v/{t}/reveal/confirm">'
                "<h2>Enter the holder&#39;s code</h2>"
                f"<p>A one-time code was sent to the holder&#39;s phone{where}. Ask them to read it to you.</p>"
                f'<input type=hidden name=challenge_id value="{cid}">'
                '<input class=code name=code inputmode=numeric autocomplete=one-time-code maxlength=6 '
                'pattern="[0-9]{6}" placeholder="6-digit code" aria-label="6-digit code" required>'
                f'{err}<button class=btn type=submit>Show details</button></form>')
    err = f'<p class=err>{_e(consent[1])}</p>' if state == "error" and len(consent) > 1 and consent[1] else ""
    return (f'<form class=card method=post action="/v/{t}/reveal/request">'
            "<h2>More details hidden</h2>"
            "<p>Date of birth, sex, height, eye colour, home address and conditions are shown only after the "
            f"holder agrees, with a one-time code sent to their phone.</p>{err}"
            "<button class=btn type=submit>See all details</button></form>")


def render_result(v: dict, token: str, home_link: bool = True, allow_pdf: bool = True, consent=None) -> str:
    res = v.get("result", "MALFORMED")
    cls, title, text = VERDICT.get(res, VERDICT["MALFORMED"])
    if res == "REVOKED" and v.get("message"):
        text = v["message"]  # includes the revocation reason
    if any(w.get("code") == "PDF_MODIFIED" for w in (v.get("warnings") or [])):
        cls, title, text = ("warn", "This PDF file was modified",
                            "The signed details below are genuine, but the PDF itself was changed after it was issued. "
                            "Trust only the details shown here, not what the pages of the PDF say.")
    icon = {"ok": "&#10003;", "warn": "!", "bad": "&#10007;"}[cls]
    d = v.get("document") or {}
    out = [f'<div class="verdict {cls}" role=status><div class=ic aria-hidden=true><span>{icon}</span></div>'
           f'<div><h1>{_e(title)}</h1><p>{_e(text)}</p></div></div>']
    if d and allow_pdf:
        # The raw PDF is offered only in legacy "open" disclosure mode. In consent mode the full file is never
        # served from the public link (allow_pdf is False): private details are revealed on this page, field by
        # field, only after the holder agrees with a one-time code.
        out.append(f'<a class=btn href="/v/{_e(token)}/pdf">Open the signed PDF</a>')
    if d:
        num = next((d[k] for k in NUMBER_KEYS if k in d), "")
        photo = d.get("photo") or ""
        img = f'<img alt="Photo on the document" src="{_e(photo)}">' if photo.startswith("data:image/") else ""
        rows = []
        if d.get("date_of_birth"):
            rows.append(("Date of birth", _date(d.get("date_of_birth"))))
        rows += [("Valid until", _date(d.get("expiry_date"))), ("Issued by", _e((v.get("issuance") or {}).get("issuer")))]
        for k, label in (("sex", "Sex"), ("height_cm", "Height"), ("eye_colour", "Eye colour"),
                         ("nationality", "Nationality"), ("place_of_birth", "Place of birth")):
            if d.get(k):
                rows.append((label, _e(d[k]) + (" cm" if k == "height_cm" else "")))
        if d.get("licence_classes"):
            rows.append(("Classes", _e(", ".join(d["licence_classes"]))))
        if d.get("conditions"):
            rows.append(("Conditions", _e(", ".join(d["conditions"]))))
        addr = d.get("address") or {}
        if addr:
            line2 = " ".join(x for x in (addr.get("region"), addr.get("postal_code")) if x)
            addr_str = ", ".join(_e(p) for p in (addr.get("street"), addr.get("city"), line2, addr.get("country")) if p)
            if addr_str:
                rows.append(("Address", addr_str))
        kind = _e(TITLES.get(d.get("doc_type"), "Document"))
        out.append(f'<div class=card><div class=head>{img}<div><div class=kind>{kind}'
                   f'</div><div class=nm>{_e(d.get("given_names"))} {_e(d.get("family_name"))}</div>'
                   f'<div class=num>{_e(num)}</div></div></div><dl>'
                   + "".join(f"<dt>{k}</dt><dd>{x}</dd>" for k, x in rows) + "</dl></div>")
    if (consent[0] if consent else None) == "granted" and d:
        out.append("<div class=card><h2>All details shown</h2><p><small>The holder agreed with a one-time "
                   "code. Their full details are shown above, this once.</small></p></div>")
    elif v.get("disclosure") == "basic" and d:
        out.append(_consent_card(token, consent))
    bad = [i for i in (v.get("integrity") or []) if i.get("status") == "changed"]
    if bad:
        items = []
        for i in bad:
            sub_ = "".join(f"<li>{_e(c.get('field') or 'Page text')}: signed <b>{_e(c.get('signed') or '(nothing)')}</b>, "
                           f"page shows <b>{_e(c.get('page_shows') or '(removed)')}</b></li>" for c in (i.get("changes") or []))
            items.append(f"<li><b>{_e(i.get('title'))}</b>: {_e(i.get('detail'))}" + (f"<ul>{sub_}</ul>" if sub_ else "") + "</li>")
        out.append("<div class=card><h2>What was changed</h2><ul>" + "".join(items) + "</ul></div>")
    if v.get("warnings"):
        out.append("<div class=card><h2>Notes</h2><ul>" + "".join(
            f"<li>{_e(w.get('message') or w.get('code'))}</li>" for w in v["warnings"]) + "</ul></div>")
    checks = v.get("checks") or {}
    out.append("<div class=card><details><summary>Technical checks</summary><ul>" + "".join(
        f"<li><span>{_e(CHECK_TEXT.get(k, k))}</span><span class={'p' if c == 'pass' else 'f' if c == 'fail' else 'n'}>"
        f"{_e(c.replace('_', ' ').upper())}</span></li>" for k, c in checks.items()) + "</ul></details></div>")
    if home_link:
        out.append('<a class="btn sec" href="/">Check another document</a>')
    return "".join(out)


@router.get("/v/{token}")
@limiter.limit("60/minute")
async def check_link(request: Request, token: str, ctx=Depends(get_ctx)):
    v = await run_in_threadpool(ctx.verification.verify_link_token, token)
    if v.get("message") == "this verification link is not valid":
        return _page("<div class=card><span class='badge bad'>NOT FOUND</span><p>This verification link is not "
                     "valid.</p></div>", 404)
    allow_pdf = ctx.settings.disclosure_mode != "consent"
    return _page(render_result(v, token, home_link=not ctx.settings.lan_public_only, allow_pdf=allow_pdf))


def _link_not_valid() -> HTMLResponse:
    return _page("<div class=card><span class='badge bad'>NOT FOUND</span><p>This verification link is not "
                 "valid.</p></div>", 404)


@router.post("/v/{token}/reveal/request")
@limiter.limit("10/minute")
async def reveal_request(request: Request, token: str, ctx=Depends(get_ctx)):
    """Holder-consent step 1 (from the public QR page): send a one-time code to the holder's phone."""
    v = await run_in_threadpool(ctx.verification.verify_link_token, token)
    if v.get("message") == "this verification link is not valid":
        return _link_not_valid()
    allow_pdf = ctx.settings.disclosure_mode != "consent"
    home = not ctx.settings.lan_public_only
    if v.get("disclosure") != "basic":  # nothing hidden to reveal (e.g. legacy open mode)
        return _page(render_result(v, token, home_link=home, allow_pdf=allow_pdf))
    doc_id = verifylink.parse_token(ctx.settings.vault_key, token)
    ip = request.client.host if request.client else None
    try:
        res = await run_in_threadpool(ctx.consent.request_public, doc_id, request.state.request_id, ip)
    except ApiError as e:
        msg = e.detail or "Could not send a code right now. Please try again."
        return _page(render_result(v, token, home_link=home, allow_pdf=allow_pdf, consent=("error", msg)))
    return _page(render_result(v, token, home_link=home, allow_pdf=allow_pdf,
                               consent=("sent", res["challenge_id"], res["sent_to"], None)))


@router.post("/v/{token}/reveal/confirm")
@limiter.limit("10/minute")
async def reveal_confirm(request: Request, token: str, ctx=Depends(get_ctx)):
    """Holder-consent step 2: check the holder's code and, on success, reveal the full details on the page."""
    form = await request.form()
    challenge_id = str(form.get("challenge_id") or "")
    code = str(form.get("code") or "").strip()
    v = await run_in_threadpool(ctx.verification.verify_link_token, token)
    if v.get("message") == "this verification link is not valid":
        return _link_not_valid()
    allow_pdf = ctx.settings.disclosure_mode != "consent"
    home = not ctx.settings.lan_public_only
    doc_id = verifylink.parse_token(ctx.settings.vault_key, token)
    ip = request.client.host if request.client else None
    try:
        full = await run_in_threadpool(ctx.consent.confirm_public, doc_id, challenge_id, code,
                                       request.state.request_id, ip)
    except ApiError as e:
        msg = ("That code isn't right, or it has expired. Ask the holder to read you the current code."
               if e.status == 401 else (e.detail or "Could not check that code. Please try again."))
        return _page(render_result(v, token, home_link=home, allow_pdf=allow_pdf,
                                   consent=("codeerr", challenge_id, "", msg)))
    return _page(render_result(full, token, home_link=home, allow_pdf=allow_pdf, consent=("granted",)))


@router.get("/v/{token}/pdf")
@limiter.limit("30/minute")
async def open_pdf(request: Request, token: str, ctx=Depends(get_ctx)):
    from app.db.models import Document
    if ctx.settings.disclosure_mode == "consent":
        # Privacy gate (closes the consent bypass): the stored PDF shows the holder's full details, and
        # anyone can hold this QR link, so the full file is never served from the public page. The full
        # document is reachable to the holder after they sign in (/api/v1/holder/documents/<id>/pdf), or
        # to an officer after the holder's one-time consent code (/api/v1/issuer/consent/*).
        return _page("<div class=card><h2>Full document not shown here</h2><p>This link shows the "
                     "verification result and the basic details only. The complete document, with the "
                     "holder's private details, is available to the holder after they sign in, or to an "
                     "officer after the holder agrees with a one-time code.</p></div>", 403)
    doc_id = verifylink.parse_token(ctx.settings.vault_key, token)
    name = None
    if doc_id:
        with ctx.session() as s:
            d = s.get(Document, doc_id)
            name = d.vault_pdf if d is not None else None
    if not name:
        return _page("<div class=card><span class='badge bad'>NOT FOUND</span></div>", 404)
    data = ctx.vault.get(name)
    return Response(data, media_type="application/pdf", headers={
        **HDR, "Content-Disposition": f'inline; filename="document-{doc_id}.pdf"',
        "Content-Security-Policy": "default-src 'none'; sandbox"})
