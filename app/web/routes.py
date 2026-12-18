"""OPTIONAL test UI (ENABLE_TEST_UI=true). Pages only call the public REST API; no privileged access."""
from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.templating import Jinja2Templates

router = APIRouter(prefix="/ui", include_in_schema=False)
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


@router.get("/", response_class=HTMLResponse)
def index(request: Request):
    return templates.TemplateResponse(request, "index.html", {})


_APP_JS = (Path(__file__).parent / "templates" / "app.js").read_bytes()


@router.get("/app.js")
def app_js():
    """The console's script is a separate same-origin file so the CSP can forbid inline scripts."""
    return Response(_APP_JS, media_type="text/javascript; charset=utf-8", headers={"X-Content-Type-Options": "nosniff"})


_JSQR = (Path(__file__).parent / "templates" / "jsqr.js").read_bytes()


@router.get("/jsqr.js")
def jsqr_js():
    """Vendored jsQR 1.4.0 (Apache-2.0): decodes QR codes from the camera in the browser. No network needed."""
    return Response(_JSQR, media_type="text/javascript; charset=utf-8",
                    headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "public, max-age=86400"})
