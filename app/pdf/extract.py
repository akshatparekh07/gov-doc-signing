"""Extract embedded credential files from an uploaded PDF. The PDF is never rendered or executed."""
from __future__ import annotations

import io
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutTimeout
from dataclasses import dataclass

from pypdf import PdfReader

from app.pdf.embed import JWS_NAME, PHOTO_NAME, TSR_NAME

MAX_PDF = 10 * 1024 * 1024
MAX_PAGES = 20
LIMITS = {JWS_NAME: 8 * 1024, TSR_NAME: 64 * 1024, PHOTO_NAME: 3 * 1024 * 1024}
PARSE_TIMEOUT_S = 10.0
_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="pdf-parse")


class PDFFormatError(ValueError):
    pass


@dataclass
class ExtractedPDF:
    jws: str
    tsr: bytes | None
    photo: bytes | None


def _extract(pdf: bytes) -> ExtractedPDF:
    if not pdf.startswith(b"%PDF-"):
        raise PDFFormatError("not a PDF file")
    try:
        reader = PdfReader(io.BytesIO(pdf), strict=False)
        if reader.is_encrypted:
            raise PDFFormatError("encrypted PDFs are not accepted")
        if len(reader.pages) > MAX_PAGES:
            raise PDFFormatError("too many pages")
        atts = reader.attachments
    except PDFFormatError:
        raise
    except Exception as e:  # noqa: BLE001
        raise PDFFormatError("PDF could not be parsed") from e
    got: dict[str, bytes] = {}
    for name, limit in LIMITS.items():
        vals = atts.get(name)
        if vals:
            data = bytes(vals[0])
            if len(data) > limit:
                raise PDFFormatError(f"embedded {name} too large")
            got[name] = data
    if JWS_NAME not in got:
        raise PDFFormatError("PDF contains no credential.jws")
    try:
        jws = got[JWS_NAME].decode("ascii").strip()
    except UnicodeDecodeError as e:
        raise PDFFormatError("credential.jws is not ASCII") from e
    return ExtractedPDF(jws, got.get(TSR_NAME), got.get(PHOTO_NAME))


def extract_credential(pdf: bytes) -> ExtractedPDF:
    if len(pdf) > MAX_PDF:
        raise PDFFormatError("PDF too large")
    fut = _pool.submit(_extract, pdf)
    try:
        return fut.result(timeout=PARSE_TIMEOUT_S)
    except FutTimeout as e:
        raise PDFFormatError("PDF parsing timed out") from e
