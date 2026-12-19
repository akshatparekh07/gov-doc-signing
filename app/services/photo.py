"""Photo validation and normalisation.

Always: magic bytes, size limit, re-encode to JPEG, strip metadata.
In "strict" mode (the default) the picture must also look like a real, usable identity photo:
exactly one clear, front-facing human face; not blurry, too dark or too bright; not a drawing, cartoon or
other flat-colour artwork. These are image-analysis heuristics (face detector + texture and colour statistics),
not a certified biometric or liveness check: a person should still compare the photo with the holder.
"""
from __future__ import annotations

import hashlib
import io
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import cv2
import numpy as np
from PIL import Image, ImageOps

MAX_PHOTO_BYTES = 2 * 1024 * 1024
MAX_PIXELS = 25_000_000
OUT_MAX = (600, 800)
MIN_SIDE = 240            # shortest side, pixels
Image.MAX_IMAGE_PIXELS = MAX_PIXELS
DATA = Path(__file__).resolve().parent.parent / "data"


class PhotoError(ValueError):
    def __init__(self, message: str, problems: list[str] | None = None):
        super().__init__(message)
        self.problems = problems or [message]


@dataclass
class PhotoReport:
    ok: bool
    problems: list[str] = field(default_factory=list)
    face: dict | None = None          # {x, y, w, h} as fractions of the image
    stats: dict = field(default_factory=dict)


@lru_cache(maxsize=1)
def _face_cascade() -> cv2.CascadeClassifier:
    if not hasattr(cv2, "CascadeClassifier"):
        from app.core.errors import ServiceUnavailable
        raise ServiceUnavailable("Photo checking needs OpenCV 4.x. Run: pip install 'opencv-python-headless<5'",
                                 "PHOTO_CHECK_UNAVAILABLE")
    c = cv2.CascadeClassifier(str(DATA / "haarcascade_frontalface_alt2.xml"))
    if c.empty():
        raise RuntimeError("face detector could not be loaded")
    return c


@lru_cache(maxsize=1)
def _eye_cascade() -> cv2.CascadeClassifier:
    _face_cascade()
    c = cv2.CascadeClassifier(str(DATA / "haarcascade_eye.xml"))
    if c.empty():
        raise RuntimeError("eye detector could not be loaded")
    return c


def detect_faces(gray: np.ndarray) -> list[tuple[int, int, int, int]]:
    """Frontal faces (x, y, w, h), largest first. Overridden in tests."""
    h, w = gray.shape
    eq = cv2.equalizeHist(gray)
    faces = _face_cascade().detectMultiScale(eq, scaleFactor=1.1, minNeighbors=5,
                                             minSize=(max(48, w // 10), max(48, h // 10)))
    return sorted((tuple(int(v) for v in f) for f in faces), key=lambda f: -f[2] * f[3])


def _skin_ratio(bgr: np.ndarray) -> float:
    ycc = cv2.cvtColor(bgr, cv2.COLOR_BGR2YCrCb)
    mask = cv2.inRange(ycc, (0, 133, 77), (255, 173, 127))
    return float(np.count_nonzero(mask)) / mask.size


def _flat_ratio(gray: np.ndarray, block: int = 4, thresh: float = 1.6) -> float:
    """Share of small blocks that are almost perfectly uniform (typical of drawings, rare in photographs)."""
    h, w = gray.shape
    h, w = h - h % block, w - w % block
    g = gray[:h, :w].astype(np.float32).reshape(h // block, block, w // block, block)
    std = g.std(axis=(1, 3))
    return float(np.mean(std < thresh))


def _colour_count(bgr: np.ndarray) -> int:
    q = (bgr >> 4).astype(np.uint16)                      # 4 bits per channel
    key = (q[..., 0] << 8) | (q[..., 1] << 4) | q[..., 2]
    return int(np.unique(key).size)


def analyse(img: Image.Image) -> PhotoReport:
    """Run the identity-photo checks on a decoded RGB image."""
    rgb = np.asarray(img.convert("RGB"))
    bgr = cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
    h, w = bgr.shape[:2]
    problems: list[str] = []
    if min(w, h) < MIN_SIDE:
        problems.append(f"photo is too small ({w}x{h}); the shortest side must be at least {MIN_SIDE} pixels")
    if not 0.5 <= w / h <= 1.05:
        problems.append("photo must be upright (portrait) so that the head and shoulders fill the frame")
    # shrink big images for speed (the checks do not need full resolution)
    scale = 640 / max(w, h)
    small = cv2.resize(bgr, (int(w * scale), int(h * scale))) if scale < 1 else bgr
    gray = cv2.cvtColor(small, cv2.COLOR_BGR2GRAY)
    sh, sw = gray.shape
    faces = detect_faces(gray)
    stats: dict = {"width": w, "height": h, "faces": len(faces)}
    face = None
    if not faces:
        problems.append("no clear human face found: use a front-facing photo of one real person, not a drawing")
    else:
        if len(faces) > 1 and faces[1][2] * faces[1][3] > 0.35 * faces[0][2] * faces[0][3]:
            problems.append("more than one face found: the photo must show only the holder")
        x, y, fw, fh = faces[0]
        face = {"x": round(x / sw, 3), "y": round(y / sh, 3), "w": round(fw / sw, 3), "h": round(fh / sh, 3)}
        ratio = fh / sh
        stats["face_height_ratio"] = round(ratio, 2)
        if ratio < 0.22:
            problems.append("face is too small in the photo: move closer so the head and shoulders fill the frame")
        elif ratio > 0.85:
            problems.append("face fills the whole photo: step back so the head and shoulders are visible")
        cx = (x + fw / 2) / sw
        if not 0.25 <= cx <= 0.75:
            problems.append("face is not centred in the photo")
        pad = int(0.1 * fw)
        roi_g = gray[max(0, y):y + fh, max(0, x):x + fw]
        roi_c = small[max(0, y - pad):y + fh + pad, max(0, x - pad):x + fw + pad]
        roi_in = small[y + fh // 6:y + fh - fh // 6, x + fw // 6:x + fw - fw // 6]  # inner face
        mean, std = float(roi_g.mean()), float(roi_g.std())
        stats.update(face_brightness=round(mean), face_contrast=round(std))
        if mean < 55:
            problems.append("photo is too dark: retake it in good, even light")
        elif mean > 215:
            problems.append("photo is too bright or washed out: retake it without strong glare")
        elif std < 18:
            problems.append("photo has too little contrast: retake it in good, even light")
        norm = cv2.resize(roi_g, (160, 160))
        sharp = float(cv2.Laplacian(norm, cv2.CV_64F).var())
        stats["sharpness"] = round(sharp)
        if sharp < 25:
            problems.append("photo is blurry: hold the camera steady and retake it")
        skin = _skin_ratio(roi_in) if roi_in.size else 0.0
        flat = _flat_ratio(cv2.cvtColor(roi_c, cv2.COLOR_BGR2GRAY)) if roi_c.size else 1.0
        colours = _colour_count(roi_c) if roi_c.size else 0
        stats.update(skin_ratio=round(skin, 2), flat_ratio=round(flat, 2), colours=colours)
        # a real face photographed in light has natural skin tones, texture and many shades
        if flat > 0.36 or colours < 40 or skin < 0.10:
            problems.append("this looks like a drawing, cartoon or artwork, not a photograph of a real person")
        elif skin < 0.20:
            problems.append("the face does not have natural skin tones: use an unfiltered colour photograph")
        eyes = _eye_cascade().detectMultiScale(roi_g[: int(fh * 0.62)], scaleFactor=1.1, minNeighbors=4,
                                               minSize=(max(12, fw // 10), max(12, fw // 10)))
        stats["eyes"] = int(len(eyes))
        if len(eyes) < 1:
            problems.append("eyes are not clearly visible: remove sunglasses, hair or anything covering the eyes")
    return PhotoReport(not problems, problems, face, stats)


def _decode(raw: bytes) -> Image.Image:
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
            return bg
        return img.convert("RGB")
    except PhotoError:
        raise
    except Exception as e:  # noqa: BLE001
        raise PhotoError("photo could not be decoded") from e


def check_photo(raw: bytes) -> PhotoReport:
    """Strict identity-photo analysis only (used by the live upload check). Raises PhotoError if unreadable."""
    return analyse(_decode(raw))


def normalise_photo(raw: bytes, mode: str = "strict") -> tuple[bytes, str]:
    img = _decode(raw)
    if mode == "strict":
        rep = analyse(img)
        if not rep.ok:
            raise PhotoError("photo rejected: " + "; ".join(rep.problems), rep.problems)
    clean = Image.new("RGB", img.size)  # new image object: no EXIF/ICC/XMP carried over
    clean.paste(img)
    clean.thumbnail(OUT_MAX)
    out = io.BytesIO()
    clean.save(out, "JPEG", quality=88, optimize=True)
    data = out.getvalue()
    return data, hashlib.sha512(data).hexdigest()
