"""RFC 9457 Problem Details errors."""
from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

PROBLEM = "application/problem+json"


class ApiError(Exception):
    def __init__(self, status: int, title: str, detail: str | None = None, code: str | None = None):
        self.status = status
        self.title = title
        self.detail = detail
        self.code = code or title.upper().replace(" ", "_")
        super().__init__(detail or title)


class NotFound(ApiError):
    def __init__(self, detail: str = "Resource not found"):
        super().__init__(404, "Not Found", detail, "NOT_FOUND")


class Unauthorized(ApiError):
    def __init__(self, detail: str = "Authentication required"):
        super().__init__(401, "Unauthorized", detail, "UNAUTHORIZED")


class Forbidden(ApiError):
    def __init__(self, detail: str = "Insufficient permissions"):
        super().__init__(403, "Forbidden", detail, "FORBIDDEN")


class BadRequest(ApiError):
    def __init__(self, detail: str, code: str = "BAD_REQUEST"):
        super().__init__(400, "Bad Request", detail, code)


class Unprocessable(ApiError):
    def __init__(self, detail: str, code: str = "VALIDATION_ERROR"):
        super().__init__(422, "Unprocessable Content", detail, code)


class Conflict(ApiError):
    def __init__(self, detail: str, code: str = "CONFLICT"):
        super().__init__(409, "Conflict", detail, code)


class ServiceUnavailable(ApiError):
    def __init__(self, detail: str, code: str = "SERVICE_UNAVAILABLE"):
        super().__init__(503, "Service Unavailable", detail, code)


class TooManyRequests(ApiError):
    def __init__(self, detail: str = "Too many requests"):
        super().__init__(429, "Too Many Requests", detail, "RATE_LIMITED")


def problem(request: Request, status: int, title: str, detail: str | None, code: str, extra=None):
    body = {
        "type": f"urn:gov-doc:error:{code.lower()}",
        "title": title,
        "status": status,
        "code": code,
        "instance": request.url.path,
        "request_id": getattr(request.state, "request_id", None),
    }
    if detail:
        body["detail"] = detail
    if extra:
        body.update(extra)
    return JSONResponse(body, status_code=status, media_type=PROBLEM)


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _api(request: Request, exc: ApiError):
        headers = {"WWW-Authenticate": "Bearer"} if exc.status == 401 else None
        resp = problem(request, exc.status, exc.title, exc.detail, exc.code)
        if headers:
            resp.headers.update(headers)
        return resp

    @app.exception_handler(RequestValidationError)
    async def _val(request: Request, exc: RequestValidationError):
        errs = [
            {"loc": [str(x) for x in e.get("loc", [])], "msg": e.get("msg", "invalid")}
            for e in exc.errors()
        ]
        return problem(request, 422, "Unprocessable Content", "Request validation failed",
                       "VALIDATION_ERROR", {"errors": errs})

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException):
        title = {404: "Not Found", 405: "Method Not Allowed", 413: "Content Too Large"}.get(
            exc.status_code, "Error")
        return problem(request, exc.status_code, title, str(exc.detail), title.upper().replace(" ", "_"))

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):  # never leak internals
        import logging
        logging.getLogger("app").exception("unhandled error", extra={"request_id": getattr(
            request.state, "request_id", None)})
        return problem(request, 500, "Internal Server Error", None, "INTERNAL_ERROR")
