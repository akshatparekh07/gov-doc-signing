"""Identity-photo checks. The face detector is replaced by a stub so the tests need no real person's photo."""
import io

import numpy as np
import pytest
from PIL import Image, ImageFilter

from app.services import photo
from app.services.photo import PhotoError, analyse, normalise_photo


def textured_skin(size=(450, 600), seed=1, noise=28):
    rng = np.random.default_rng(seed)
    base = np.zeros((size[1], size[0], 3), np.float32)
    base[...] = (205, 160, 130)
    base[:, :size[0] // 8] = (230, 230, 235)   # plain background strip
    arr = np.clip(base + rng.normal(0, noise, base.shape), 0, 255).astype(np.uint8)
    return Image.fromarray(arr)


class _Eyes:
    def __init__(self, n):
        self.n = n

    def detectMultiScale(self, *a, **k):  # noqa: N802
        return [(1, 1, 10, 10)] * self.n


@pytest.fixture
def one_face(monkeypatch):
    monkeypatch.setattr(photo, "detect_faces", lambda gray: [(int(gray.shape[1] * .25), int(gray.shape[0] * .2),
                                                              int(gray.shape[1] * .5), int(gray.shape[0] * .5))])
    monkeypatch.setattr(photo, "_eye_cascade", lambda: _Eyes(2))


def test_good_photo_passes(one_face):
    r = analyse(textured_skin())
    assert r.ok, r.problems


def test_no_face_is_rejected(monkeypatch):
    monkeypatch.setattr(photo, "detect_faces", lambda gray: [])
    r = analyse(textured_skin())
    assert not r.ok and "no clear human face" in r.problems[0]


def test_two_faces_rejected(monkeypatch, one_face):
    base = photo.detect_faces
    monkeypatch.setattr(photo, "detect_faces", lambda g: base(g) + [(5, 5, int(g.shape[1] * .45), int(g.shape[0] * .45))])
    assert any("more than one face" in p for p in analyse(textured_skin()).problems)


def test_too_small_and_landscape_rejected(one_face):
    assert any("too small" in p for p in analyse(textured_skin((100, 130))).problems)
    assert any("upright" in p for p in analyse(textured_skin((800, 400))).problems)


def test_dark_and_bright_rejected(one_face):
    dark = Image.fromarray((np.asarray(textured_skin()) * 0.15).astype(np.uint8))
    assert any("too dark" in p for p in analyse(dark).problems)
    bright = Image.fromarray(np.clip(np.asarray(textured_skin()).astype(int) + 90, 0, 255).astype(np.uint8))
    assert any("too bright" in p for p in analyse(bright).problems)


def test_blurry_rejected(one_face):
    assert any("blurry" in p for p in analyse(textured_skin().filter(ImageFilter.GaussianBlur(9))).problems)


def test_flat_colour_drawing_rejected(one_face):
    im = Image.new("RGB", (450, 600), (255, 224, 189))   # a flat skin-coloured cartoon face
    assert any("drawing, cartoon" in p for p in analyse(im).problems)


def test_grey_photo_and_no_eyes_rejected(monkeypatch, one_face):
    grey = textured_skin().convert("L").convert("RGB")
    assert not analyse(grey).ok
    monkeypatch.setattr(photo, "_eye_cascade", lambda: _Eyes(0))
    assert any("eyes are not clearly visible" in p for p in analyse(textured_skin()).problems)


def test_normalise_modes(one_face):
    buf = io.BytesIO()
    textured_skin().save(buf, "JPEG")
    data, h = normalise_photo(buf.getvalue(), "strict")
    assert data[:2] == b"\xff\xd8" and len(h) == 128
    flat = io.BytesIO()
    Image.new("RGB", (450, 600), (255, 224, 189)).save(flat, "JPEG")
    with pytest.raises(PhotoError) as e:
        normalise_photo(flat.getvalue(), "strict")
    assert e.value.problems
    normalise_photo(flat.getvalue(), "basic")   # basic mode only checks the file format
