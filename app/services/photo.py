"""Photo validation and normalisation: magic bytes, size limit, re-encode to JPEG, strip metadata."""
from __future__ import annotations

import hashlib
import io

from PIL import Image, ImageOps

MAX_PHOTO_BYTES = 2 * 1024 * 1024
MAX_PIXELS = 25_000_000
OUT_MAX = (600, 800)
Image.MAX_IMAGE_PIXELS = MAX_PIXELS


class PhotoError(ValueError):
    pass


def normalise_photo(raw: bytes) -> tuple[bytes, str]:
    if not raw:
        raise PhotoError("photo is required")
    if len(raw) > MAX_PHOTO_BYTES:
        raise PhotoError("photo larger than 2 MB")
    if not (raw.startswith(b"\xff\xd8\xff") or raw.startswith(b"\x89PNG\r\n\x1a\n")):
        raise PhotoError("photo must be a JPEG or PNG (checked by file signature)")
    try:
        img = Image.open(io.BytesIO(raw))
        img.load()
        if img.format not in ("JPEG", "PNG"):
            raise PhotoError("photo must be a JPEG or PNG")
        img = ImageOps.exif_transpose(img)
        if img.mode in ("RGBA", "LA", "P"):
            bg = Image.new("RGB", img.size, (255, 255, 255))
            rgba = img.convert("RGBA")
            bg.paste(rgba, mask=rgba.split()[-1])
            img = bg
        else:
            img = img.convert("RGB")
        clean = Image.new("RGB", img.size)  # new image object: no EXIF/ICC/XMP carried over
        clean.paste(img)
        clean.thumbnail(OUT_MAX)
    except PhotoError:
        raise
    except Exception as e:  # noqa: BLE001
        raise PhotoError("photo could not be decoded") from e
    out = io.BytesIO()
    clean.save(out, "JPEG", quality=88, optimize=True)
    data = out.getvalue()
    return data, hashlib.sha512(data).hexdigest()
