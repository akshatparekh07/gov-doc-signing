"""QR payload codec and image encode/decode.

The QR carries the JWS in a compact binary form (header, zlib-compressed payload, raw signature) so the
code stays scannable; the exact signed bytes are reconstructed losslessly on decode.
"""
from __future__ import annotations

import io
import struct
import zlib

import qrcode
from PIL import Image
from qrcode.constants import ERROR_CORRECT_M

from app.crypto.canonical import b64u_decode, b64u_encode

MAGIC = b"GD"
FORMAT_V1 = 1
MAX_INFLATE = 64 * 1024


class QRFormatError(ValueError):
    pass


def jws_to_qr_bytes(jws: str) -> bytes:
    h, p, s = jws.split(".")
    header = b64u_decode(h)
    payload = zlib.compress(b64u_decode(p), 9)
    sig = b64u_decode(s)
    if len(header) > 65535 or len(payload) > 65535:
        raise QRFormatError("header or payload too large")
    return MAGIC + bytes([FORMAT_V1]) + struct.pack(">HH", len(header), len(payload)) + header + payload + sig


def qr_bytes_to_jws(data: bytes) -> str:
    if data[:2] != MAGIC or len(data) < 7 or data[2] != FORMAT_V1:
        raise QRFormatError("not a gov-doc QR code")
    hl, pl = struct.unpack(">HH", data[3:7])
    body = data[7:]
    if len(body) < hl + pl + 1:
        raise QRFormatError("truncated QR payload")
    header, comp, sig = body[:hl], body[hl:hl + pl], body[hl + pl:]
    d = zlib.decompressobj()
    try:
        payload = d.decompress(comp, MAX_INFLATE)
        if d.unconsumed_tail or not d.eof:
            raise QRFormatError("QR payload too large or corrupt")
    except zlib.error as e:
        raise QRFormatError("QR payload is not valid zlib data") from e
    return ".".join((b64u_encode(header), b64u_encode(payload), b64u_encode(sig)))


def make_qr_image(data: bytes, box_size: int = 6, border: int = 4) -> tuple[Image.Image, int]:
    qr = qrcode.QRCode(version=None, error_correction=ERROR_CORRECT_M, box_size=box_size, border=border)
    qr.add_data(data, optimize=0)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white").convert("RGB")
    return img, qr.version


def qr_png(data: bytes, **kw) -> tuple[bytes, int]:
    img, ver = make_qr_image(data, **kw)
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue(), ver


def _candidates(raw: bytes) -> list[bytes]:
    """ZBar re-encodes binary (ISO-8859-1) QR content as UTF-8; offer both interpretations."""
    out = [raw]
    try:
        out.insert(0, raw.decode("utf-8").encode("latin-1"))
    except (UnicodeDecodeError, UnicodeEncodeError):
        pass
    return out


def decode_qr_image(image_bytes: bytes) -> list[bytes]:
    """Decode a QR image upload; returns candidate byte strings (pyzbar first, OpenCV fallback)."""
    try:
        img = Image.open(io.BytesIO(image_bytes))
        img.load()
    except Exception as e:  # noqa: BLE001
        raise QRFormatError("not a readable image") from e
    if img.width * img.height > 40_000_000:
        raise QRFormatError("image too large")
    img = img.convert("L")
    try:
        from pyzbar.pyzbar import ZBarSymbol, decode
        for im in (img, img.resize((img.width * 2, img.height * 2))):
            res = decode(im, symbols=[ZBarSymbol.QRCODE])
            if res:
                return _candidates(bytes(res[0].data))
    except ImportError:
        pass
    import cv2
    import numpy as np
    arr = np.array(img)
    det = cv2.QRCodeDetector()
    val, _, _ = det.detectAndDecode(arr)
    if val:
        return [val.encode("latin-1", errors="ignore"), val.encode("utf-8")]
    raise QRFormatError("no QR code found in the image")
