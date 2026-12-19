"""Visible document page: a *rendering* of the signed payload, never trusted by verifiers.

Design: a card-style front (photo, bilingual English/French labels, ISO 8601 dates, guilloche background,
micro-text, colour-shifting band) and a back (QR code, bilingual verification notice). The issuer is fictional and
the page carries a SPECIMEN watermark; no real agency's logo, wording or layout is used.

The drawing is deterministic (no randomness, reproducible bytes), so `drawn_texts(payload)` can list every text
string the page must contain. The verifier compares that list with the text found in an uploaded PDF and reports
exactly which fields were changed, added or removed.
"""
from __future__ import annotations

import hashlib
import io
import math

from reportlab.lib.colors import Color, HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas

WATERMARK = "SPECIMEN / DEMO, NOT A REAL DOCUMENT"
LAYOUT_VERSION = "2"
NAVY, INK, MUTE = HexColor("#12355b"), HexColor("#101820"), HexColor("#59606b")

# (English label, French label) for every printed field
L = {
    "surname": ("SURNAME", "NOM"), "given": ("GIVEN NAMES", "PRÉNOMS"),
    "dob": ("DATE OF BIRTH", "DATE DE NAISSANCE"), "sex": ("SEX", "SEXE"), "height": ("HEIGHT", "TAILLE"),
    "eyes": ("EYES", "YEUX"), "class": ("CLASS", "CATÉGORIE"), "licence": ("LICENCE NO.", "N° DE PERMIS"),
    "passport": ("PASSPORT NO.", "N° DE PASSEPORT"), "idno": ("ID NO.", "N° D'IDENTITÉ"),
    "card": ("CARD NO.", "N° DE CARTE"), "issued": ("ISSUED", "DÉLIVRÉ LE"), "expires": ("EXPIRES", "EXPIRE LE"),
    "address": ("ADDRESS", "ADRESSE"), "conditions": ("CONDITIONS", "CONDITIONS"),
    "nationality": ("NATIONALITY", "NATIONALITÉ"), "pob": ("PLACE OF BIRTH", "LIEU DE NAISSANCE"),
    "region": ("PROVINCE / TERRITORY", "PROVINCE / TERRITOIRE"),
}
TITLES = {
    "DRIVERS_LICENCE": ("DRIVER'S LICENCE", "PERMIS DE CONDUIRE"),
    "PASSPORT": ("PASSPORT", "PASSEPORT"),
    "NATIONAL_ID": ("NATIONAL ID CARD", "CARTE D'IDENTITÉ NATIONALE"),
    "HEALTH_CARD": ("HEALTH CARD", "CARTE-SANTÉ"),
}
EYE_FR = {"BLK": "BLK", "BLU": "BLU", "BRN": "BRN", "GRY": "GRY", "GRN": "GRN", "HAZ": "HAZ", "MAR": "MAR",
          "PNK": "PNK", "DIC": "DIC", "UNK": "UNK"}


def _t(s: object) -> str:
    """Text exactly as the PDF will carry it (Helvetica = Windows-1252). Used on both sides of the comparison."""
    return str(s).encode("cp1252", "replace").decode("cp1252")


def _fields(p: dict) -> tuple[list[tuple[str, str]], list[tuple[str, str]], list[str], list[tuple[str, str]]]:
    """(grid items, address lines, strip items) as (label key, value)."""
    t, s = p["doc_type"], p["subject"]
    names = [("surname", s["family_name"]), ("given", s["given_names"]), ("dob", s["date_of_birth"])]
    dates = [("issued", s["issue_date"]), ("expires", s["expiry_date"])]
    a = s.get("address")
    addr = ([a["street"][:60], f"{a['city']}, {a['region']}  {a['postal_code']}  {a['country']}"[:60]]
            if a else [])
    strip: list[tuple[str, str]] = []
    if t == "PASSPORT":
        grid = [*names, ("passport", s["passport_number"]), ("nationality", s["nationality"]),
                ("pob", s["place_of_birth"]), *dates]
        strip = [("sex", s["sex"])]
    elif t == "NATIONAL_ID":
        grid = [*names, ("idno", s["id_number"]), *dates]
        if s.get("sex"):
            strip.append(("sex", s["sex"]))
    elif t == "HEALTH_CARD":
        grid = [*names, ("card", s["card_number"]), ("region", s["region"]), *dates]
    else:
        grid = [*names, ("sex", s.get("sex") or "-"), ("licence", s["licence_number"]),
                ("class", ", ".join(s["licence_classes"])), *dates]
        if s.get("height_cm"):
            strip.append(("height", f"{s['height_cm']} cm"))
        if s.get("eye_colour"):
            strip.append(("eyes", s["eye_colour"]))
        if s.get("conditions"):
            strip.append(("conditions", ", ".join(s["conditions"]).replace("_", " ")[:30]))
    return grid[:8], addr, strip


class _Rec:
    """Canvas wrapper that remembers every string it draws (the page's expected text)."""

    def __init__(self, c, sink: list[str]):
        self._c, self._sink = c, sink

    def __getattr__(self, name):
        return getattr(self._c, name)

    def drawString(self, x, y, text, *a, **k):  # noqa: N802
        self._sink.append(_t(text))
        return self._c.drawString(x, y, _t(text), *a, **k)

    def drawCentredString(self, x, y, text, *a, **k):  # noqa: N802
        self._sink.append(_t(text))
        return self._c.drawCentredString(x, y, _t(text), *a, **k)

    def drawRightString(self, x, y, text, *a, **k):  # noqa: N802
        self._sink.append(_t(text))
        return self._c.drawRightString(x, y, _t(text), *a, **k)


def _guilloche(c, x, y, w, h, seed: bytes) -> None:
    """Fine interlaced wave pattern whose phase depends on the document id (hard to forge by hand)."""
    ph = [b / 255 * math.tau for b in hashlib.sha256(seed).digest()[:6]]
    c.saveState()
    p = c.beginPath()
    p.roundRect(x, y, w, h, 0.5 * cm)
    c.clipPath(p, stroke=0, fill=0)
    c.setFillColor(HexColor("#eef3f9"))
    c.rect(x, y, w, h, stroke=0, fill=1)
    c.setLineWidth(0.25)
    for i in range(26):
        c.setStrokeColor(Color(0.07, 0.30, 0.55, alpha=0.16 if i % 2 else 0.10))
        path = c.beginPath()
        for k in range(0, 241):
            u = k / 240
            xx = x + u * w
            yy = y + h * (0.1 + 0.8 * (i / 25)) + 0.55 * cm * math.sin(u * 14 + ph[0] + i * 0.35) \
                + 0.3 * cm * math.sin(u * 31 + ph[1] - i * 0.2)
            path.moveTo(xx, yy) if k == 0 else path.lineTo(xx, yy)
        c.drawPath(path, stroke=1, fill=0)
    cx, cy = x + w * 0.72, y + h * 0.52   # rosette
    for i in range(36):
        a = i / 36 * math.pi
        c.saveState()
        c.translate(cx, cy)
        c.rotate(math.degrees(a) + ph[2])
        c.setStrokeColor(Color(0.07, 0.30, 0.55, alpha=0.10))
        c.ellipse(-2.3 * cm, -0.9 * cm, 2.3 * cm, 0.9 * cm, stroke=1, fill=0)
        c.restoreState()
    c.restoreState()


def _emblem(c, x, y, r) -> None:
    """Original, neutral emblem (not any real government's mark)."""
    c.saveState()
    c.setFillColor(HexColor("#ffffff"))
    c.circle(x, y, r, stroke=0, fill=1)
    c.setFillColor(NAVY)
    c.circle(x, y, r * 0.82, stroke=0, fill=1)
    c.setFillColor(HexColor("#ffffff"))
    pts = []
    for i in range(10):
        rad = r * (0.55 if i % 2 == 0 else 0.24)
        ang = math.pi / 2 + i * math.pi / 5
        pts.append((x + rad * math.cos(ang), y + rad * math.sin(ang)))
    p = c.beginPath()
    p.moveTo(*pts[0])
    for q in pts[1:]:
        p.lineTo(*q)
    p.close()
    c.drawPath(p, stroke=0, fill=1)
    c.restoreState()


def _band(c, x, y, w, h) -> None:
    """Colour-shifting security band (printed in thin strips)."""
    n = 120
    for i in range(n):
        u = i / n
        col = Color(0.15 + 0.7 * abs(math.sin(u * math.pi * 1.5)), 0.35 + 0.5 * abs(math.sin(u * math.pi + 1)),
                    0.8 - 0.5 * u)
        c.setFillColor(col)
        c.rect(x + u * w, y, w / n + 0.2, h, stroke=0, fill=1)


def _draw(rc, payload: dict, photo_jpeg: bytes, qr_png: bytes) -> None:
    c = rc._c
    s_title_en, s_title_fr = TITLES[payload["doc_type"]]
    grid, addr, strip = _fields(payload)
    w, h = A4
    doc_id = payload["doc_id"]
    c.setTitle(f"{s_title_en.title()} (SPECIMEN)")
    c.setAuthor(payload["issuer"]["name"])
    c.setSubject("Digitally signed document; the signed data is embedded as credential.jws")
    c.setKeywords(f"layout={LAYOUT_VERSION}")

    rc.setFillColor(MUTE)
    rc.setFont("Helvetica", 7)
    rc.drawString(2 * cm, h - 1.5 * cm, "DOCUMENT COPY / COPIE DU DOCUMENT")
    rc.drawRightString(w - 2 * cm, h - 1.5 * cm, "Bilingual English / français")

    # ---- front ---------------------------------------------------------------------------------
    cw, ch = 17 * cm, 10.7 * cm
    cx, cy = 2 * cm, h - 2.0 * cm - ch
    _guilloche(c, cx, cy, cw, ch, doc_id.encode())
    c.setStrokeColor(NAVY)
    c.setLineWidth(1)
    c.roundRect(cx, cy, cw, ch, 0.5 * cm, stroke=1, fill=0)
    c.saveState()
    p = c.beginPath()
    p.roundRect(cx, cy + ch - 1.8 * cm, cw, 1.8 * cm, 0.5 * cm)
    c.clipPath(p, stroke=0, fill=0)
    c.setFillColor(NAVY)
    c.rect(cx, cy + ch - 1.8 * cm, cw, 1.8 * cm, stroke=0, fill=1)
    c.restoreState()
    _emblem(c, cx + 1.05 * cm, cy + ch - 0.9 * cm, 0.62 * cm)
    rc.setFillColor(HexColor("#ffffff"))
    rc.setFont("Helvetica-Bold", 11)
    rc.drawString(cx + 2.0 * cm, cy + ch - 0.85 * cm, payload["issuer"]["name"].upper())
    rc.setFont("Helvetica", 7)
    rc.drawString(cx + 2.0 * cm, cy + ch - 1.3 * cm, "FICTIONAL ISSUER / ÉMETTEUR FICTIF")
    rc.setFont("Helvetica-Bold", 11)
    rc.drawRightString(cx + cw - 0.6 * cm, cy + ch - 0.8 * cm, s_title_en)
    rc.setFont("Helvetica-Oblique", 9)
    rc.drawRightString(cx + cw - 0.6 * cm, cy + ch - 1.3 * cm, s_title_fr)

    # photo
    px, py, pw, ph_ = cx + 0.6 * cm, cy + ch - 2.1 * cm - 4.6 * cm, 3.5 * cm, 4.6 * cm
    c.drawImage(ImageReader(io.BytesIO(photo_jpeg)), px, py, width=pw, height=ph_, preserveAspectRatio=True,
                anchor="c", mask=None)
    c.setStrokeColor(NAVY)
    c.rect(px, py, pw, ph_, stroke=1, fill=0)

    # field grid: 2 columns x up to 4 rows
    gx = [cx + 4.7 * cm, cx + 11.0 * cm]
    gy0 = cy + ch - 2.35 * cm
    for i, (key, val) in enumerate(grid):
        col, row = i % 2, i // 2
        x, y = gx[col], gy0 - row * 1.22 * cm
        en, fr = L[key]
        rc.setFillColor(MUTE)
        rc.setFont("Helvetica", 5.6)
        rc.drawString(x, y, f"{en} / {fr}")
        rc.setFillColor(INK)
        rc.setFont("Helvetica-Bold", 10.5)
        rc.drawString(x, y - 0.5 * cm, str(val)[:34])

    # bottom strip: address left, small items right
    sy = cy + 3.2 * cm
    if addr:
        en, fr = L["address"]
        rc.setFillColor(MUTE)
        rc.setFont("Helvetica", 5.6)
        rc.drawString(cx + 0.6 * cm, sy, f"{en} / {fr}")
        rc.setFillColor(INK)
        rc.setFont("Helvetica-Bold", 9)
        rc.drawString(cx + 0.6 * cm, sy - 0.45 * cm, addr[0])
        rc.drawString(cx + 0.6 * cm, sy - 0.9 * cm, addr[1])
    sx_by_key = {"height": 7.6, "eyes": 10.0, "sex": 7.6, "conditions": 11.8}
    for key, val in strip:
        sx = cx + sx_by_key[key] * cm
        en, fr = L[key]
        rc.setFillColor(MUTE)
        rc.setFont("Helvetica", 5.6)
        rc.drawString(sx, sy, f"{en} / {fr}")
        rc.setFillColor(INK)
        rc.setFont("Helvetica-Bold", 9)
        rc.drawString(sx, sy - 0.45 * cm, str(val))
    # micro-text and band along the bottom edge
    rc.setFillColor(NAVY)
    rc.setFont("Helvetica", 2.6)
    micro = ("DEMO GOVERNMENT AUTHORITY • SPECIMEN • " * 8)[:290]
    rc.drawString(cx + 0.5 * cm, cy + 1.35 * cm, micro)
    _band(c, cx + 0.5 * cm, cy + 0.65 * cm, cw - 1.0 * cm, 0.45 * cm)
    rc.setFont("Helvetica", 5.5)
    rc.setFillColor(MUTE)
    rc.drawString(cx + 0.6 * cm, cy + 0.3 * cm, "DOCUMENT ID / ID DU DOCUMENT: " + doc_id)

    # ---- back ----------------------------------------------------------------------------------
    by = cy - 0.9 * cm - 7.4 * cm
    _guilloche(c, cx, by, cw, 7.4 * cm, (doc_id + "back").encode())
    c.setStrokeColor(NAVY)
    c.roundRect(cx, by, cw, 7.4 * cm, 0.5 * cm, stroke=1, fill=0)
    qs = 5.6 * cm
    c.setFillColor(HexColor("#ffffff"))
    c.rect(cx + 0.6 * cm, by + 0.9 * cm, qs + 0.4 * cm, qs + 0.4 * cm, stroke=0, fill=1)
    c.drawImage(ImageReader(io.BytesIO(qr_png)), cx + 0.8 * cm, by + 1.1 * cm, width=qs, height=qs,
                preserveAspectRatio=True, mask=None)
    tx = cx + 7.0 * cm
    lines = [
        ("Helvetica-Bold", 10, "Scan the QR code, or upload this PDF, to verify."),
        ("Helvetica-Oblique", 9, "Balayez le code QR, ou téléversez ce PDF, pour vérifier."),
        ("Helvetica", 8, "Only the digitally signed data is authoritative;"),
        ("Helvetica", 8, "this page is only a visual copy of it."),
        ("Helvetica-Oblique", 8, "Seules les données signées numériquement font foi;"),
        ("Helvetica-Oblique", 8, "cette page n'en est qu'une copie visuelle."),
    ]
    yy = by + 6.0 * cm
    for font, size, txt in lines:
        rc.setFillColor(INK)
        rc.setFont(font, size)
        rc.drawString(tx, yy, txt)
        yy -= 0.55 * cm
    rc.setFont("Helvetica", 6.5)
    rc.setFillColor(MUTE)
    rc.drawString(tx, by + 2.1 * cm, "Signed / Signé: " + payload["iat"])
    rc.drawString(tx, by + 1.65 * cm, "Valid until / Valide jusqu'au: " + payload["exp"])
    rc.drawString(tx, by + 1.2 * cm, "Document ID / ID du document: " + doc_id)

    # ---- watermark ------------------------------------------------------------------------------
    c.saveState()
    c.setFillColor(Color(0.8, 0.1, 0.1, alpha=0.16))
    c.setFont("Helvetica-Bold", 27)
    c.translate(w / 2, h / 2)
    c.rotate(35)
    rc.drawCentredString(0, 0, WATERMARK)
    c.restoreState()
    rc.setFillColor(HexColor("#a00000"))
    rc.setFont("Helvetica-Bold", 9)
    rc.drawCentredString(w / 2, 1.2 * cm, WATERMARK)


def render_document_pdf(payload: dict, photo_jpeg: bytes, qr_png: bytes) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4, invariant=1)  # invariant: reproducible bytes
    _draw(_Rec(c, []), payload, photo_jpeg, qr_png)
    c.showPage()
    c.save()
    return buf.getvalue()


def drawn_texts(payload: dict) -> list[str]:
    """Every text string the page must carry for this payload, in drawing order."""
    from PIL import Image
    j, q = io.BytesIO(), io.BytesIO()
    Image.new("RGB", (4, 4), "white").save(j, "JPEG")
    Image.new("RGB", (21, 21), "white").save(q, "PNG")
    sink: list[str] = []
    c = canvas.Canvas(io.BytesIO(), pagesize=A4, invariant=1)
    _draw(_Rec(c, sink), payload, j.getvalue(), q.getvalue())
    return sink


def field_texts(payload: dict) -> dict[str, str]:
    """Printed values by field label, for human-readable change reports."""
    grid, addr, strip = _fields(payload)
    out = {L[k][0]: _t(v) for k, v in [*grid, *strip]}
    if addr:
        out["ADDRESS"] = _t(" | ".join(addr))
    return out


# kept so older imports keep working
render_licence_pdf = render_document_pdf
