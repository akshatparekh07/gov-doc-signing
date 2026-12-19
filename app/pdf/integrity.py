"""Look inside an uploaded PDF and report exactly what differs from what the issuer signed.

The whole-file PAdES signature already makes any changed byte detectable. These checks add the *explanation*:
which printed field was edited, whether the photo or QR on the page was swapped, whether extra files or active
content were added. Everything here is read-only: the PDF is parsed, never rendered or executed.
"""
from __future__ import annotations

import difflib
import hashlib
import io
from collections.abc import Callable

from pypdf import PdfReader
from pypdf.generic import IndirectObject

from app.pdf import render
from app.pdf.embed import JWS_NAME, PHOTO_NAME, TSR_NAME

OK, CHANGED, NOTE = "ok", "changed", "note"
ACTIVE_KEYS = {"/JS", "/JavaScript", "/OpenAction", "/AA", "/Launch", "/URI", "/GoToR", "/SubmitForm",
               "/ImportData", "/RichMedia", "/XFA"}
A4_W, A4_H = 595.28, 841.89


def _item(check: str, title: str, status: str, detail: str, changes: list[dict] | None = None) -> dict:
    out = {"check": check, "title": title, "status": status, "detail": detail}
    if changes:
        out["changes"] = changes
    return out


def _norm(t: str) -> str:
    """Letters, digits and ordinary punctuation compare exactly; decorative symbols (bullets) are font-dependent."""
    return "".join(c if c.isalnum() or c in " .,-/:'@#()+&%" else "\u00b7" for c in t.strip())


def _fragments(page) -> list[str]:
    found: list[str] = []

    def visit(text, cm, tm, font_dict, font_size):  # noqa: ARG001
        t = text.strip()
        if t:
            found.append(t)
    page.extract_text(visitor_text=visit)
    return found


def _active_content(reader: PdfReader) -> list[str]:
    hits: list[str] = []
    size = int(reader.trailer.get("/Size", 0) or 0)
    for num in range(1, min(size, 5000)):
        try:
            obj = reader.get_object(IndirectObject(num, 0, reader))
        except Exception:  # noqa: BLE001
            continue
        if hasattr(obj, "keys"):
            for k in obj.keys():
                if k in ACTIVE_KEYS:
                    hits.append(f"{k} in object {num}")
            if obj.get("/S") in ("/JavaScript", "/Launch", "/URI", "/GoToR", "/SubmitForm"):
                hits.append(f"action {obj.get('/S')} in object {num}")
    return hits


def inspect_pdf(pdf: bytes, payload: dict, photo: bytes | None,
                qr_matches: Callable[[str], bool]) -> list[dict]:
    """Never raises: a file that cannot be parsed cleanly is itself reported as changed."""
    try:
        return _inspect(pdf, payload, photo, qr_matches)
    except Exception:  # noqa: BLE001  (pypdf can raise many types on damaged files)
        return [_item("structure", "PDF structure", CHANGED,
                      "The PDF's internal structure is damaged or was edited, so it cannot be read reliably.")]


def _inspect(pdf: bytes, payload: dict, photo: bytes | None,
             qr_matches: Callable[[str], bool]) -> list[dict]:
    """Return a list of check results. status is "ok", "changed" (differs from what was issued) or "note"."""
    items: list[dict] = []
    try:
        reader = PdfReader(io.BytesIO(pdf), strict=False)
    except Exception:  # noqa: BLE001
        return [_item("structure", "PDF structure", CHANGED, "The PDF could not be read.")]

    # 1. structure
    pages = len(reader.pages)
    mb = reader.pages[0].mediabox if pages else None
    size_ok = mb is not None and abs(float(mb.width) - A4_W) < 2 and abs(float(mb.height) - A4_H) < 2
    items.append(_item("structure", "One A4 page", OK if pages == 1 and size_ok else CHANGED,
                       "The file has the one page that was issued." if pages == 1 and size_ok
                       else f"Expected one A4 page; found {pages} page(s) or a different page size."))
    if pages < 1:
        return items

    # 2. attached files: exactly the three issued ones
    try:
        names = set(reader.attachments.keys())
    except Exception:  # noqa: BLE001
        names = set()
    expected = {JWS_NAME, TSR_NAME, PHOTO_NAME}
    extra, missing = sorted(names - expected), sorted(expected - names)
    items.append(_item("attachments", "Embedded files", OK if not extra and not missing else CHANGED,
                       "Only the issued credential files are embedded." if not extra and not missing
                       else "Unexpected embedded files: " + (", ".join(extra) or "none") +
                       "; missing: " + (", ".join(missing) or "none")))

    # 3. no scripts, launch actions, links or forms
    hits = _active_content(reader)
    items.append(_item("active_content", "No scripts or hidden actions", OK if not hits else CHANGED,
                       "No scripts, launch actions, links or form fields were found." if not hits
                       else "Found active content that was not issued: " + "; ".join(hits[:6])))

    page = reader.pages[0]
    # 4. printed text, field by field
    kw = ""
    try:
        kw = str((reader.metadata or {}).get("/Keywords", "") or "")
    except Exception:  # noqa: BLE001
        pass
    if f"layout={render.LAYOUT_VERSION}" not in kw:
        items.append(_item("page_text", "Printed text matches the signed data", NOTE,
                           "This PDF uses an older page design, so its printed text cannot be compared field by field."))
    else:
        want = [t.strip() for t in render.drawn_texts(payload) if t.strip()]
        got = _fragments(page)
        labels = {v: k for k, v in render.field_texts(payload).items()}
        changes: list[dict] = []
        sm = difflib.SequenceMatcher(a=[_norm(w) for w in want], b=[_norm(g) for g in got], autojunk=False)
        for op, a0, a1, b0, b1 in sm.get_opcodes():
            if op == "equal":
                continue
            exp, fnd = want[a0:a1], got[b0:b1]
            for i in range(max(len(exp), len(fnd))):
                e = exp[i] if i < len(exp) else None
                f = fnd[i] if i < len(fnd) else None
                what = labels.get(e or "", None)
                if e is not None and f is not None:
                    changes.append({"field": what, "signed": e, "page_shows": f})
                elif e is not None:
                    changes.append({"field": what, "signed": e, "page_shows": None})
                else:
                    changes.append({"field": None, "signed": None, "page_shows": f})
        items.append(_item("page_text", "Printed text matches the signed data", OK if not changes else CHANGED,
                           "Every printed word and number matches the signed data." if not changes
                           else f"{len(changes)} printed item(s) differ from the signed data.", changes))

    # 5. pictures on the page: the photo and the QR code
    try:
        imgs = list(page.images)
    except Exception:  # noqa: BLE001
        imgs = []
    photo_hash = hashlib.sha512(photo).digest() if photo else None
    photo_seen = qr_seen = False
    qr_bad = False
    for im in imgs:
        data = im.data
        if photo_hash and hashlib.sha512(data).digest() == photo_hash:
            photo_seen = True
            continue
        try:
            from app.qr import codec
            texts = [c.decode("utf-8", "ignore") for c in codec.decode_qr_image(data)]
        except Exception:  # noqa: BLE001
            texts = []
        if texts:
            if any(qr_matches(t) for t in texts):
                qr_seen = True
            else:
                qr_bad = True
    if photo is None:
        items.append(_item("page_photo", "Photo on the page", NOTE, "No embedded photo to compare with."))
    else:
        items.append(_item("page_photo", "Photo on the page is the signed photo", OK if photo_seen else CHANGED,
                           "The photo printed on the page is exactly the signed photo." if photo_seen
                           else "The photo shown on the page is not the signed photo: it was replaced."))
    items.append(_item("page_qr", "QR code on the page points to this document",
                       OK if qr_seen and not qr_bad else CHANGED,
                       "The printed QR code leads to this same document." if qr_seen and not qr_bad
                       else "The printed QR code is missing, unreadable or leads to a different document."))
    extra_imgs = len(imgs) - int(photo_seen) - int(qr_seen)
    if extra_imgs > 0 and photo_seen and qr_seen:
        items.append(_item("page_images", "No extra pictures", CHANGED,
                           f"{extra_imgs} additional picture(s) were added to the page."))
    return items
