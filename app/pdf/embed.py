"""Embed the credential files into the PDF (before the PAdES signature is applied)."""
from __future__ import annotations

import io

from pypdf import PdfReader, PdfWriter

JWS_NAME = "credential.jws"
TSR_NAME = "credential.tsr"
PHOTO_NAME = "photo.jpg"


def embed_files(pdf: bytes, files: dict[str, bytes]) -> bytes:
    reader = PdfReader(io.BytesIO(pdf))
    writer = PdfWriter(clone_from=reader)
    for name, data in files.items():
        writer.add_attachment(name, data)
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()
