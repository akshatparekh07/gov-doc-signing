"""The public website (served at /): verify a document, holder wallet, officer and admin portals.

A static single-page app: plain HTML/CSS and ES modules, no build step and no inline script, so a strict CSP
applies. It only calls the public REST API, with the same permissions as any other client.
"""
from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import FileResponse, PlainTextResponse

SITE_DIR = Path(__file__).parent / "site"
router = APIRouter(include_in_schema=False)
_HTML = {"Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff"}


@router.get("/")
def home():
    return FileResponse(SITE_DIR / "index.html", media_type="text/html; charset=utf-8", headers=_HTML)


@router.get("/sw.js")
def service_worker():
    """Served from the root so it can control the whole site. It caches only the static shell, never API data."""
    return FileResponse(SITE_DIR / "sw.js", media_type="text/javascript; charset=utf-8",
                        headers={**_HTML, "Service-Worker-Allowed": "/"})


@router.get("/manifest.webmanifest")
def manifest():
    return FileResponse(SITE_DIR / "manifest.webmanifest", media_type="application/manifest+json", headers=_HTML)


@router.get("/robots.txt")
def robots():
    return PlainTextResponse("User-agent: *\nDisallow: /api/\nDisallow: /v/\n", headers=_HTML)
