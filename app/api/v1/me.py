"""Personal key pairs: any signed-in user (admin, officer, holder) manages their own public keys."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import get_ctx, get_principal, limiter

router = APIRouter(prefix="/api/v1/me", tags=["me"])


class GenerateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    algorithm: Literal["ed25519", "p256"] = "ed25519"
    label: str = Field(min_length=1, max_length=64)
    passphrase: str = Field(min_length=12, max_length=256, description="Encrypts the private key you receive")


class RegisterIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    label: str = Field(min_length=1, max_length=64)
    public_key_pem: str = Field(max_length=8192)


class PasswordIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


@router.post("/password", status_code=204)
@limiter.limit("5/minute")
def change_password(request: Request, body: PasswordIn, p=Depends(get_principal), ctx=Depends(get_ctx)):
    """Change your own password. You are signed out everywhere and must log in again."""
    ctx.auth.change_password(p["user_id"], body.current_password, body.new_password, request.state.request_id,
                             request.client.host if request.client else None)


def _actor(p: dict) -> dict:
    return {"user_id": p["user_id"], "username": p["username"], "role": p["role"]}


@router.get("/keys")
def my_keys(me=Depends(get_principal), ctx=Depends(get_ctx)):
    return {"keys": ctx.userkeys.list(me["user_id"])}


@router.post("/keys/generate", status_code=201)
@limiter.limit("10/minute")
def generate_key(request: Request, response: Response, body: GenerateIn, me=Depends(get_principal),
                 ctx=Depends(get_ctx)):
    """Create a key pair. The encrypted private key is in this response only; it is never stored."""
    out = ctx.userkeys.generate(me["user_id"], body.algorithm, body.label, body.passphrase)
    response.headers["Cache-Control"] = "no-store"
    ctx.audit.log("USER_KEY_GENERATED", actor=_actor(me),
                  details={"key_id": out["key_id"], "algorithm": out["algorithm"],
                           "fingerprint": out["fingerprint"]}, request_id=request.state.request_id)
    return out


@router.post("/keys", status_code=201)
@limiter.limit("20/minute")
def register_key(request: Request, body: RegisterIn, me=Depends(get_principal), ctx=Depends(get_ctx)):
    """Register a public key you generated yourself (Ed25519, P-256 or RSA of 3072+ bits)."""
    out = ctx.userkeys.register(me["user_id"], body.label, body.public_key_pem)
    ctx.audit.log("USER_KEY_REGISTERED", actor=_actor(me),
                  details={"key_id": out["key_id"], "algorithm": out["algorithm"],
                           "fingerprint": out["fingerprint"]}, request_id=request.state.request_id)
    return out


@router.post("/keys/{key_id}/revoke")
def revoke_key(request: Request, key_id: str, me=Depends(get_principal), ctx=Depends(get_ctx)):
    out = ctx.userkeys.revoke(me["user_id"], key_id)
    ctx.audit.log("USER_KEY_REVOKED", actor=_actor(me),
                  details={"key_id": key_id, "fingerprint": out["fingerprint"]},
                  request_id=request.state.request_id)
    return out
