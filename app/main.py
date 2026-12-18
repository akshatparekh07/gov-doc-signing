"""App factory. API-first: every capability is a REST endpoint; the optional test UI only calls them."""
from __future__ import annotations

import asyncio
import contextlib
import logging

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi.errors import RateLimitExceeded

from app.api.deps import limiter
from app.api.v1 import admin, auth, holder, issuer, me, public, verify
from app.core.config import Settings
from app.core.context import AppContext
from app.core.errors import install_error_handlers, problem
from app.core.logging import setup_logging
from app.core.middleware import RequestContextMiddleware

log = logging.getLogger("app")


def create_app(settings: Settings | None = None, ctx: AppContext | None = None) -> FastAPI:
    settings = settings or (ctx.settings if ctx else Settings.from_env())
    setup_logging(settings.logs_dir)
    if ctx is None:
        ctx = AppContext(settings)

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        c: AppContext = app.state.ctx
        c.audit.log("SERVICE_STARTED", details={"env": c.settings.env})
        if c.signer is not None:
            c.audit.log("KEY_LOADED", details={"kid": c.signer.kid})
        task = None
        if c.settings.audit_anchor_interval_s > 0 and c.signer is not None:
            task = asyncio.create_task(_anchor_loop(c))
        yield
        if task:
            task.cancel()
        with contextlib.suppress(Exception):
            await asyncio.to_thread(c.audit.anchor_head, c.timestamps)  # on shutdown
        c.audit.log("SERVICE_STOPPED")

    app = FastAPI(
        title="Digitally Signed Government Documents API", version="0.2.0", lifespan=lifespan,
        openapi_url="/api/v1/openapi.json",
        docs_url="/docs" if settings.enable_docs else None, redoc_url=None,
        description="Prototype: signed driver's licences (SPECIMEN only). See APPROACH_AND_SPECIFICATION.md.")
    app.state.ctx = ctx
    limiter.enabled = settings.rate_limit_enabled
    app.state.limiter = limiter

    install_error_handlers(app)

    @app.exception_handler(RateLimitExceeded)
    async def _rl(request: Request, exc: RateLimitExceeded):
        r = problem(request, 429, "Too Many Requests",
                    "Too many attempts. Please wait a minute and try again.", "RATE_LIMITED")
        r.headers["Retry-After"] = "60"
        return r

    app.add_middleware(RequestContextMiddleware, docs_enabled=settings.enable_docs,
                       lan_public_only=settings.lan_public_only)
    if settings.cors_origins:
        app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_methods=["GET", "POST"],
                           allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
                           expose_headers=["X-Request-ID"], allow_credentials=False)
    for r in (auth.router, issuer.router, holder.router, verify.router, public.router, admin.router, me.router):
        app.include_router(r)
    from app.web.verify_page import router as verify_page_router
    app.include_router(verify_page_router)
    if settings.enable_site:
        from fastapi.staticfiles import StaticFiles

        from app.web.site import SITE_DIR
        from app.web.site import router as site_router
        app.include_router(site_router)
        app.mount("/site", StaticFiles(directory=str(SITE_DIR)), name="site")
    if settings.enable_test_ui:
        from app.web.routes import router as ui_router
        app.include_router(ui_router)
    if settings.enable_test_ui and not settings.enable_site:
        # The console is the one website: the front address leads straight to it.
        from fastapi.responses import RedirectResponse

        @app.get("/", include_in_schema=False)
        def _home() -> RedirectResponse:
            return RedirectResponse("/ui/", status_code=307)
    return app


async def _anchor_loop(c: AppContext) -> None:
    while True:
        await asyncio.sleep(c.settings.audit_anchor_interval_s)
        with contextlib.suppress(Exception):
            await asyncio.to_thread(c.audit.anchor_head, c.timestamps)


def app_factory() -> FastAPI:  # uvicorn --factory app.main:app_factory
    return create_app()
