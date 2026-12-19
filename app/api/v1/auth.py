from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import client_ip, get_ctx, get_principal, limiter

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(max_length=100)
    password: str = Field(max_length=256)
    secret_key: str | None = Field(default=None, max_length=64)  # required for holders


class MfaIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mfa_token: str = Field(max_length=2048)
    code: str | None = Field(default=None, max_length=10)  # authenticator code (officers)
    email_code: str | None = Field(default=None, max_length=10)  # admin: code sent by email
    phone_code: str | None = Field(default=None, max_length=10)  # admin: code sent by SMS


class ResendIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mfa_token: str = Field(max_length=2048)


class RefreshIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    refresh_token: str = Field(max_length=256)


class ActivateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    activation_code: str = Field(max_length=64)
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)
    challenge_id: str | None = Field(default=None, max_length=64)  # from /holder/activate/start
    otp: str | None = Field(default=None, max_length=10)  # the code texted to the holder's phone


class ActivateStartIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    activation_code: str = Field(max_length=64)


class UsernameIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(max_length=100)


class DocLoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    document_number: str = Field(max_length=40)
    secret_key: str = Field(max_length=64)


@router.post("/login")
@limiter.limit("10/minute")
def login(request: Request, body: LoginIn, ctx=Depends(get_ctx)):
    return ctx.auth.login(body.username, body.password, request.state.request_id, client_ip(request), body.secret_key)


@router.post("/mfa/verify")
@limiter.limit("10/minute")
def mfa_verify(request: Request, body: MfaIn, ctx=Depends(get_ctx)):
    return ctx.auth.mfa_verify(body.mfa_token, body.code, request.state.request_id, client_ip(request),
                               body.email_code, body.phone_code)


@router.post("/mfa/resend")
@limiter.limit("8/10minutes")
def mfa_resend(request: Request, body: ResendIn, ctx=Depends(get_ctx)):
    """Send fresh login codes to the admin's email and phone (cancels the earlier ones)."""
    return ctx.auth.mfa_resend(body.mfa_token, request.state.request_id, client_ip(request))


@router.post("/refresh")
@limiter.limit("30/minute")
def refresh(request: Request, body: RefreshIn, ctx=Depends(get_ctx)):
    return ctx.auth.refresh(body.refresh_token, request.state.request_id)


@router.post("/logout", status_code=204)
def logout(request: Request, body: RefreshIn, p=Depends(get_principal), ctx=Depends(get_ctx)):
    ctx.auth.logout(p, body.refresh_token, request.state.request_id)


class FirstAdminIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    setup_key: str = Field(max_length=256)
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)
    email: str = Field(max_length=254)
    phone: str = Field(max_length=24)


@router.get("/setup/status")
@limiter.limit("30/minute")
def setup_status(request: Request, ctx=Depends(get_ctx)):
    """True only while first-time set-up is switched on (SETUP_TOKEN) and no admin exists yet."""
    s = ctx.settings.setup_token
    return {"setup_needed": bool(s and len(s) >= 24 and not ctx.auth.admin_exists())}


@router.post("/setup/first-admin", status_code=201)
@limiter.limit("5/minute")
def setup_first_admin(request: Request, body: FirstAdminIn, ctx=Depends(get_ctx)):
    """Create the very first admin from the website (no terminal). Disabled for good once any admin exists."""
    return ctx.auth.create_first_admin(body.setup_key, body.username, body.password, body.email, body.phone,
                                       request.state.request_id, client_ip(request))


@router.post("/holder/activate", status_code=201)
@limiter.limit("5/minute")
def activate(request: Request, body: ActivateIn, ctx=Depends(get_ctx)):
    return ctx.auth.activate_holder(body.activation_code, body.username, body.password, body.challenge_id, body.otp)


@router.post("/holder/activate/start")
@limiter.limit("5/minute")
def activate_start(request: Request, body: ActivateStartIn, ctx=Depends(get_ctx)):
    """Step 1 of activation: check the code and text a one-time code to the phone number on the document."""
    return ctx.auth.activation_start(body.activation_code, request.state.request_id, client_ip(request))


@router.post("/username-status")
@limiter.limit("20/minute")
def username_status(request: Request, body: UsernameIn, ctx=Depends(get_ctx)):
    """Does an account with this username exist? Lets the page say 'log in' or 'activate'."""
    return ctx.auth.username_status(body.username)


@router.post("/holder/doc-login/start")
@limiter.limit("5/minute")
def doc_login_start(request: Request, body: DocLoginIn, ctx=Depends(get_ctx)):
    """Holder login with the document number and secret key; a phone code then finishes it (/mfa/verify)."""
    return ctx.auth.doc_login_start(body.document_number, body.secret_key, request.state.request_id,
                                    client_ip(request))
