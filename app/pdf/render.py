"""Visible licence page (a *rendering* of the signed payload; never trusted by verifiers)."""
from __future__ import annotations

import io

from reportlab.lib.colors import Color, HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm, mm
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas

WATERMARK = "SPECIMEN / DEMO, NOT A REAL DOCUMENT"


def _layout(payload: dict) -> tuple[str, list[tuple[str, str]], list[str], list[str]]:
    """Title, label/value rows, address lines and extra lines for each document type."""
    t, s = payload["doc_type"], payload["subject"]
    a = s.get("address")
    addr = [a["street"][:90], f"{a['city']}, {a['region']}  {a['postal_code']}  {a['country']}"[:90]] if a else []
    names = [("SURNAME", s["family_name"]), ("GIVEN NAMES", s["given_names"]), ("DATE OF BIRTH", s["date_of_birth"])]
    dates = [("ISSUED", s["issue_date"]), ("EXPIRES", s["expiry_date"])]
    extra: list[str] = []
    if t == "PASSPORT":
        rows = [*names, ("PASSPORT NO.", s["passport_number"]), ("NATIONALITY", s["nationality"]),
                ("PLACE OF BIRTH", s["place_of_birth"]), *dates]
        extra = [f"SEX: {s['sex']}"]
        return "PASSPORT", rows, addr, extra
    if t == "NATIONAL_ID":
        rows = [*names, ("ID NO.", s["id_number"]), *dates]
        if s.get("sex"):
            extra.append(f"SEX: {s['sex']}")
        return "NATIONAL ID CARD", rows, addr, extra
    if t == "HEALTH_CARD":
        rows = [*names, ("CARD NO.", s["card_number"]), ("REGION", s["region"]), *dates]
        return "HEALTH CARD", rows, addr, extra
    rows = [*names, ("LICENCE NO.", s["licence_number"]), ("CLASS", ", ".join(s["licence_classes"])), *dates]
    if s.get("sex"):
        extra.append(f"SEX: {s['sex']}")
    if s.get("height_cm"):
        extra.append(f"HEIGHT: {s['height_cm']} cm")
    if s.get("eye_colour"):
        extra.append(f"EYES: {s['eye_colour']}")
    if s.get("conditions"):
        extra.append("CONDITIONS: " + ", ".join(s["conditions"]))
    return "DRIVER'S LICENCE", rows, addr, extra


def render_document_pdf(payload: dict, photo_jpeg: bytes, qr_png: bytes) -> bytes:
    title, rows, addr, extra = _layout(payload)
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4, invariant=1)  # invariant: reproducible bytes
    c.setTitle(f"{title.title()} (SPECIMEN)")
    c.setAuthor(payload["issuer"]["name"])
    c.setSubject("Digitally signed document; the signed data is embedded as credential.jws")
    w, h = A4

    # header band
    c.setFillColor(HexColor("#12355b"))
    c.rect(0, h - 3.2 * cm, w, 3.2 * cm, stroke=0, fill=1)
    c.setFillColor(HexColor("#ffffff"))
    c.setFont("Helvetica-Bold", 20)
    c.drawString(2 * cm, h - 1.7 * cm, payload["issuer"]["name"].upper())
    c.setFont("Helvetica", 13)
    c.drawString(2 * cm, h - 2.5 * cm, title)

    # photo
    top = h - 4.2 * cm
    c.drawImage(ImageReader(io.BytesIO(photo_jpeg)), 2 * cm, top - 5.4 * cm, width=4.2 * cm,
                height=5.4 * cm, preserveAspectRatio=True, anchor="n", mask=None)
    c.setStrokeColor(HexColor("#12355b"))
    c.rect(2 * cm, top - 5.4 * cm, 4.2 * cm, 5.4 * cm, stroke=1, fill=0)

    # fields
    x = 7.2 * cm
    y = top - 0.3 * cm
    step = 1.05 * cm if len(rows) <= 7 else 0.95 * cm
    for label, value in rows:
        c.setFillColor(HexColor("#555555"))
        c.setFont("Helvetica", 7.5)
        c.drawString(x, y, label)
        c.setFillColor(HexColor("#000000"))
        c.setFont("Helvetica-Bold", 12)
        c.drawString(x, y - 0.5 * cm, str(value)[:60])
        y -= step

    # address + optional fields
    y = top - 8.0 * cm
    if addr:
        c.setFillColor(HexColor("#555555"))
        c.setFont("Helvetica", 7.5)
        c.drawString(2 * cm, y, "ADDRESS")
        c.setFillColor(HexColor("#000000"))
        c.setFont("Helvetica", 11)
        c.drawString(2 * cm, y - 0.5 * cm, addr[0])
        c.drawString(2 * cm, y - 1.05 * cm, addr[1])
        y -= 2.0 * cm
    else:
        y -= 0.2 * cm
    c.setFont("Helvetica", 10)
    for part in extra:
        c.drawString(2 * cm, y, part)
        y -= 0.5 * cm

    # QR (>= 5 x 5 cm)
    qr_size = 6.0 * cm
    c.drawImage(ImageReader(io.BytesIO(qr_png)), 2 * cm, 3.2 * cm, width=qr_size, height=qr_size,
                preserveAspectRatio=True, mask=None)
    c.setFont("Helvetica", 8)
    c.setFillColor(HexColor("#333333"))
    c.drawString(2 * cm + qr_size + 0.6 * cm, 8.2 * cm, "Scan the QR code, or upload this PDF, to verify.")
    c.drawString(2 * cm + qr_size + 0.6 * cm, 7.7 * cm, "Only the digitally signed data is authoritative;")
    c.drawString(2 * cm + qr_size + 0.6 * cm, 7.2 * cm, "this page is just a visual rendering of it.")
    c.drawString(2 * cm + qr_size + 0.6 * cm, 6.4 * cm, f"Document ID: {payload['doc_id']}")

    # watermark
    c.saveState()
    c.setFillColor(Color(0.8, 0.1, 0.1, alpha=0.18))
    c.setFont("Helvetica-Bold", 27)
    c.translate(w / 2, h / 2)
    c.rotate(35)
    c.drawCentredString(0, 0, WATERMARK)
    c.restoreState()
    c.setFillColor(HexColor("#a00000"))
    c.setFont("Helvetica-Bold", 9)
    c.drawCentredString(w / 2, 1.2 * cm, WATERMARK)
    c.showPage()
    c.save()
    return buf.getvalue()


_unused = mm

# kept so older imports keep working
render_licence_pdf = render_document_pdf
