from __future__ import annotations

import datetime as dt
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import admin_only, client_ip, get_ctx, limiter
from app.core.errors import NotFound, Unauthorized, Unprocessable

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])


class OfficerIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


class UserIn(OfficerIn):
    role: Literal["admin", "officer"]
    current_password: str | None = Field(default=None, max_length=256,
                                         description="Your own password; required when creating an admin")
    email: str | None = Field(default=None, max_length=254, description="Required for admins: login codes go here")
    phone: str | None = Field(default=None, max_length=24, description="Required for admins, e.g. +14165550123")


class ReauthIn(BaseModel):
    """High-risk actions need the caller's password again (a stolen access token is not enough)."""
    model_config = ConfigDict(extra="forbid")
    current_password: str = Field(max_length=256)


def _reauth(request: Request, admin: dict, ctx, password: str | None) -> None:
    if not password:
        raise Unauthorized("re-authentication required: send current_password")
    ctx.auth.reauth(admin["user_id"], password, request.state.request_id, client_ip(request))


def _actor(admin: dict) -> dict:
    return {"user_id": admin["user_id"], "username": admin["username"], "role": "admin"}


@router.get("/audit")
def audit_search(actor: str | None = None, action: str | None = None, doc_id: str | None = None,
                 since: str | None = None, until: str | None = None,
                 limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                 admin=Depends(admin_only), ctx=Depends(get_ctx)):
    return {"entries": ctx.audit.search(actor=actor, action=action, doc_id=doc_id, since=since,
                                        until=until, limit=limit, offset=offset)}


@router.get("/audit/verify")
async def audit_verify(admin=Depends(admin_only), ctx=Depends(get_ctx)):
    rep = await run_in_threadpool(ctx.audit.verify_chain, ctx.trust.tsa_roots)
    return rep.as_dict()


@router.get("/audit/export")
def audit_export(admin=Depends(admin_only), ctx=Depends(get_ctx)):
    return StreamingResponse(ctx.audit.export_jsonl(), media_type="application/x-ndjson",
                             headers={"Content-Disposition": 'attachment; filename="audit.jsonl"'})


@router.post("/audit/anchor")
async def audit_anchor(admin=Depends(admin_only), ctx=Depends(get_ctx)):
    e = await run_in_threadpool(ctx.audit.anchor_head, ctx.timestamps,
                                actor={"user_id": admin["user_id"], "username": admin["username"],
                                       "role": "admin"})
    return {"anchored": e is not None, "seq": e["seq"] if e else None}


@router.post("/officers", status_code=201)
def create_officer(request: Request, body: OfficerIn, admin=Depends(admin_only), ctx=Depends(get_ctx)):
    res = ctx.auth.create_user(body.username, body.password, "officer")  # TOTP secret is shown once
    ctx.audit.log("OFFICER_CREATED", actor={"user_id": admin["user_id"], "username": admin["username"],
                                            "role": "admin"},
                  target={"user_id": res["user_id"]}, request_id=request.state.request_id)
    return res


@router.post("/users", status_code=201)
@limiter.limit("20/minute")
def create_user(request: Request, body: UserIn, admin=Depends(admin_only), ctx=Depends(get_ctx)):
    """Create a real admin or officer account. The authenticator secret is returned ONCE.
    Creating another admin needs your password again."""
    if body.role == "admin":
        _reauth(request, admin, ctx, body.current_password)
    if body.role == "admin" and not (body.email and body.phone):
        raise Unprocessable("an admin needs an email address and a phone number for login codes", "CONTACTS_REQUIRED")
    res = ctx.auth.create_user(body.username, body.password, body.role, body.email, body.phone)
    ctx.audit.log("ADMIN_CREATED" if body.role == "admin" else "OFFICER_CREATED", actor=_actor(admin),
                  target={"user_id": res["user_id"]}, details={"role": body.role},
                  request_id=request.state.request_id)
    return res


@router.get("/users")
def list_users(role: Literal["admin", "officer", "holder"] | None = None, active: bool | None = None,
               limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
               admin=Depends(admin_only), ctx=Depends(get_ctx)):
    return {"users": ctx.auth.list_users(role, active, limit, offset)}


@router.post("/users/{user_id}/reset-mfa")
@limiter.limit("20/minute")
def reset_mfa(request: Request, user_id: str, body: ReauthIn, admin=Depends(admin_only), ctx=Depends(get_ctx)):
    """Lost authenticator: issue a new secret (shown once), end all of the user's sessions."""
    _reauth(request, admin, ctx, body.current_password)
    res = ctx.auth.reset_mfa(user_id)
    ctx.audit.log("USER_MFA_RESET", actor=_actor(admin), target={"user_id": user_id},
                  request_id=request.state.request_id)
    return res


@router.post("/users/{user_id}/deactivate")
@limiter.limit("20/minute")
def deactivate_user(request: Request, user_id: str, body: ReauthIn, admin=Depends(admin_only), ctx=Depends(get_ctx)):
    _reauth(request, admin, ctx, body.current_password)
    res = ctx.auth.set_active(user_id, False, admin["user_id"])
    ctx.audit.log("USER_DEACTIVATED", actor=_actor(admin), target={"user_id": user_id},
                  request_id=request.state.request_id)
    return res


@router.post("/users/{user_id}/reactivate")
def reactivate_user(request: Request, user_id: str, admin=Depends(admin_only), ctx=Depends(get_ctx)):
    res = ctx.auth.set_active(user_id, True, admin["user_id"])
    ctx.audit.log("USER_REACTIVATED", actor=_actor(admin), target={"user_id": user_id},
                  request_id=request.state.request_id)
    return res


class ContactsIn(ReauthIn):
    email: str = Field(max_length=254)
    phone: str = Field(max_length=24)


@router.put("/me/contacts")
@limiter.limit("10/minute")
def set_my_contacts(request: Request, body: ContactsIn, admin=Depends(admin_only), ctx=Depends(get_ctx)):
    """Set the email and phone that receive YOUR login codes. Needs your password again.
    From your next login, codes are sent to both."""
    _reauth(request, admin, ctx, body.current_password)
    out = ctx.auth.set_contacts(admin["user_id"], body.email, body.phone)
    ctx.audit.log("ADMIN_CONTACTS_CHANGED", actor=_actor(admin), target={"user_id": admin["user_id"]},
                  request_id=request.state.request_id)
    return out


@router.post("/users/{user_id}/officer-code")
@limiter.limit("30/minute")
def officer_code(request: Request, user_id: str, body: ReauthIn, admin=Depends(admin_only), ctx=Depends(get_ctx)):
    """The officer's current hourly login code, readable by an admin only (needs your password; audited)."""
    _reauth(request, admin, ctx, body.current_password)
    out = ctx.auth.officer_code(user_id)
    ctx.audit.log("OFFICER_CODE_VIEWED", actor=_actor(admin), target={"user_id": user_id},
                  request_id=request.state.request_id)
    return out


@router.get("/users/{user_id}/keys")
def user_keys(user_id: str, admin=Depends(admin_only), ctx=Depends(get_ctx)):
    """Public keys registered by a user (never any private material)."""
    return {"keys": ctx.userkeys.list(user_id)}


@router.post("/users/{user_id}/keys/{key_id}/revoke")
def revoke_user_key(request: Request, user_id: str, key_id: str, admin=Depends(admin_only), ctx=Depends(get_ctx)):
    out = ctx.userkeys.revoke(user_id, key_id)
    ctx.audit.log("USER_KEY_REVOKED", actor=_actor(admin),
                  details={"key_id": key_id, "fingerprint": out["fingerprint"], "owner_id": user_id},
                  request_id=request.state.request_id)
    return out


class ActivateKeyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: str = Field(max_length=64)
    certificate_pem: str = Field(max_length=16384)
    current_password: str = Field(max_length=256)


@router.get("/signing-keys")
def signing_keys(admin=Depends(admin_only), ctx=Depends(get_ctx)):
    """Active signing key, every issuing certificate in the trust store, and pending key requests."""
    return ctx.keyring.overview()


@router.post("/signing-keys/csr", status_code=201)
@limiter.limit("5/minute")
async def signing_key_csr(request: Request, admin=Depends(admin_only), ctx=Depends(get_ctx)):
    """Step 1 of rotation: generate a new issuing key on the server and return a CSR for the offline Root CA."""
    out = await run_in_threadpool(ctx.keyring.request_csr, admin)
    ctx.audit.log("SIGNING_KEY_REQUESTED", actor=_actor(admin),
                  details={"request_id": out["request_id"], "spki_sha256": out["spki_sha256"]},
                  request_id=request.state.request_id)
    return out


@router.post("/signing-keys/activate")
@limiter.limit("10/minute")
def signing_key_activate(request: Request, body: ActivateKeyIn, admin=Depends(admin_only), ctx=Depends(get_ctx)):
    """Step 3 of rotation: install the Root-signed certificate and start signing with the new key."""
    _reauth(request, admin, ctx, body.current_password)
    out = ctx.keyring.activate(body.request_id, body.certificate_pem)
    ctx.audit.log("KEY_ROTATED", actor=_actor(admin),
                  details={"kid": out["kid"], "previous_kid": out["previous_kid"]},
                  request_id=request.state.request_id)
    return out


@router.delete("/signing-keys/requests/{request_id}", status_code=204)
def signing_key_cancel(request: Request, request_id: str, admin=Depends(admin_only), ctx=Depends(get_ctx)):
    ctx.keyring.cancel(request_id)


@router.post("/keys/{kid}/revoke")
@limiter.limit("10/minute")
def revoke_key(request: Request, kid: str, body: ReauthIn, admin=Depends(admin_only), ctx=Depends(get_ctx)):
    """Revoke an issuing certificate. Documents timestamped BEFORE this moment stay valid.
    Needs your password again."""
    _reauth(request, admin, ctx, body.current_password)
    if ctx.trust.get_issuer_cert(kid) is None:
        raise NotFound("unknown key id")
    when = ctx.trust.revoke_key(kid)
    ctx.audit.log("KEY_REVOKED", actor={"user_id": admin["user_id"], "username": admin["username"],
                                        "role": "admin"},
                  details={"kid": kid, "revoked_at": when.strftime("%Y-%m-%dT%H:%M:%SZ")},
                  request_id=request.state.request_id)
    return {"kid": kid, "revoked_at": when.strftime("%Y-%m-%dT%H:%M:%SZ")}


_unused = dt
