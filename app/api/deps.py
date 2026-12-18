from __future__ import annotations

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from slowapi import Limiter
from slowapi.util import get_remote_address

from app.auth.service import require_role
from app.core.context import AppContext
from app.core.errors import Unauthorized

bearer = HTTPBearer(auto_error=False)
limiter = Limiter(key_func=get_remote_address, default_limits=[])


def get_ctx(request: Request) -> AppContext:
    return request.app.state.ctx


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def get_principal(request: Request, creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> dict:
    if creds is None or creds.scheme.lower() != "bearer":
        raise Unauthorized()
    return get_ctx(request).auth.principal_from_access(creds.credentials, client_ip(request))


def role_dep(*roles: str):
    def dep(p: dict = Depends(get_principal)) -> dict:
        require_role(p, *roles)
        return p
    return dep


officer_only = role_dep("officer")
admin_only = role_dep("admin")
holder_only = role_dep("holder")
