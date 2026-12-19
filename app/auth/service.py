"""Authentication: Argon2id, TOTP MFA, short-lived JWT access tokens, rotating refresh tokens."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import re
import secrets
import uuid

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select

from app.auth.notify import Notifier
from app.core.errors import BadRequest, Conflict, Forbidden, NotFound, ServiceUnavailable, Unauthorized, Unprocessable
from app.db.models import ActivationCode, Document, OtpChallenge, RefreshToken, User

_ph = PasswordHasher()  # Argon2id by default
_DUMMY_HASH = _ph.hash("dummy-password-for-timing")
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")
MAX_FAILS = 5
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
PHONE_RE = re.compile(r"^\+[1-9]\d{7,14}$")  # E.164, e.g. +14165550123


def clean_phone(phone: str | None) -> str:
    phone = re.sub(r"[ ()-]", "", (phone or "").strip())
    if not PHONE_RE.match(phone):
        raise Unprocessable("phone must be in international format, e.g. +14165550123", "INVALID_PHONE")
    return phone


def clean_contacts(email: str | None, phone: str | None) -> tuple[str, str]:
    email = (email or "").strip().lower()
    phone = re.sub(r"[ ()-]", "", (phone or "").strip())
    if not EMAIL_RE.match(email) or len(email) > 254:
        raise Unprocessable("enter a valid email address", "INVALID_EMAIL")
    if not PHONE_RE.match(phone):
        raise Unprocessable("phone must be in international format, e.g. +14165550123", "INVALID_PHONE")
    return email, phone


def mask_email(e: str) -> str:
    n, _, d = e.partition("@")
    return (n[:1] + "***@" + d) if n else "***"


def mask_phone(p: str) -> str:
    return "*" * max(0, len(p) - 4) + p[-4:]
ISS = "gov-doc-service"


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def check_password_policy(pw: str) -> None:
    if len(pw) < 12 or len(pw) > 256:
        raise Unprocessable("password must be 12-256 characters", "WEAK_PASSWORD")
    if pw.lower() == pw or not any(c.isdigit() for c in pw):
        raise Unprocessable("password needs upper-case letters and digits", "WEAK_PASSWORD")


class AuthService:
    def __init__(self, ctx):
        self.ctx = ctx
        s = ctx.settings
        if not s.jwt_secret or len(s.jwt_secret) < 32:
            raise RuntimeError("JWT_SECRET (>= 32 chars) is required; it must differ from the document key")
        self._jwt_key = s.jwt_secret
        self.notifier = Notifier(s)
        self._otp_key = hmac.new(self._jwt_key.encode(), b"otp-code-hash", hashlib.sha256).digest()
        self._totp_aes = AESGCM(hmac.new(s.vault_key, b"totp-secret-wrapping-key",
                                         hashlib.sha256).digest())

    def mfa_period(self, role: str) -> int:
        """Officer codes last officer_mfa_period_s (1 h by default); admin codes last 30 s."""
        return int(self.ctx.settings.officer_mfa_period_s) if role == "officer" else 30

    def _otp_uri(self, secret: str, username: str, role: str) -> str:
        uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="Demo Gov Doc Service")
        period = self.mfa_period(role)
        # pyotp's TOTP class refuses intervals over 120 s, so the period is added by hand (RFC 6238 'period' parameter)
        return uri if period == 30 else uri + f"&period={period}"

    # ---- TOTP secrets are stored encrypted ---------------------------------------
    def _enc_secret(self, secret: str) -> bytes:
        n = secrets.token_bytes(12)
        return n + self._totp_aes.encrypt(n, secret.encode(), b"totp")

    def _dec_secret(self, blob: bytes) -> str:
        return self._totp_aes.decrypt(blob[:12], blob[12:], b"totp").decode()

    # ---- user management -------------------------------------------------------------
    def create_user(self, username: str, password: str, role: str, email: str | None = None,
                    phone: str | None = None) -> dict:
        if role not in ("officer", "admin"):
            raise BadRequest("role must be officer or admin")
        username = username.strip().lower()
        if not USERNAME_RE.match(username):
            raise Unprocessable("username: 3-64 chars of a-z 0-9 . _ -", "INVALID_USERNAME")
        check_password_policy(password)
        if email or phone:
            email, phone = clean_contacts(email, phone)
        else:
            email = phone = None
        secret = pyotp.random_base32()
        with self.ctx.session() as s:
            if s.execute(select(User).where(User.username == username)).scalar():
                raise Unprocessable("username already exists", "USERNAME_TAKEN")
            u = User(username=username, role=role, password_hash=hash_password(password),
                     totp_secret_enc=self._enc_secret(secret), active=True, email=email, phone=phone)
            s.add(u)
            s.commit()
            uid = u.id
        uri = self._otp_uri(secret, username, role)
        return {"user_id": uid, "username": username, "role": role, "totp_secret": secret,
                "totp_provisioning_uri": uri, "login_codes": "email+sms" if email and phone else "authenticator"}

    def admin_exists(self) -> bool:
        with self.ctx.session() as s:
            return s.execute(select(User.id).where(User.role == "admin").limit(1)).first() is not None

    def create_first_admin(self, token: str, username: str, password: str, email: str, phone: str,
                           request_id: str | None, ip: str | None) -> dict:
        """One-time website set-up of the first admin. Needs SETUP_TOKEN (known only to whoever runs the server)
        and only works while no admin exists at all."""
        want = self.ctx.settings.setup_token
        if not want or len(want) < 24 or self.admin_exists():
            raise NotFound("not found")  # looks like no such page once set-up is over or was never enabled
        digest = lambda v: hashlib.sha256(v.encode()).digest()  # noqa: E731
        if not hmac.compare_digest(digest(token or ""), digest(want)):
            self.ctx.audit.log("LOGIN_FAILURE", "FAILURE", actor={"user_id": None, "username": "first-admin-setup",
                                                                   "role": None, "source_ip": ip}, request_id=request_id)
            raise Unauthorized("the set-up key is not right")
        res = self.create_user(username, password, "admin", email, phone)
        self.ctx.audit.log("ADMIN_CREATED", actor={"user_id": None, "username": "first-admin-setup", "role": "system"},
                           target={"user_id": res["user_id"]}, details={"role": "admin", "first": True},
                           request_id=request_id)
        return res

    def list_users(self, role: str | None = None, active: bool | None = None, limit: int = 100,
                   offset: int = 0) -> list[dict]:
        """Account overview for admins. Holders carry no personal data; secrets are never returned."""
        now = self.ctx.now()
        with self.ctx.session() as s:
            q = select(User).order_by(User.created_at.desc(), User.id)
            if role:
                q = q.where(User.role == role)
            else:
                q = q.where(User.role.in_(("admin", "officer")))
            if active is not None:
                q = q.where(User.active == active)
            rows = s.execute(q.limit(min(limit, 500)).offset(offset)).scalars().all()
            return [{"user_id": u.id, "username": u.username, "role": u.role, "active": u.active,
                     "locked": bool(u.locked_until and u.locked_until > now),
                     "mfa_enrolled": u.totp_secret_enc is not None,
                     "login_codes": "email+sms" if (u.role == "admin" and u.email and u.phone) else "authenticator",
                     "email": mask_email(u.email) if u.email else None,
                     "phone": mask_phone(u.phone) if u.phone else None,
                     "created_at": u.created_at.strftime("%Y-%m-%dT%H:%M:%SZ")} for u in rows]

    def _get_staff(self, s, user_id: str) -> User:
        u = s.get(User, user_id)
        if u is None or u.role not in ("admin", "officer"):
            raise NotFound("user not found")
        return u

    def _revoke_sessions(self, s, user_id: str) -> None:
        for t in s.execute(select(RefreshToken).where(RefreshToken.user_id == user_id,
                                                      RefreshToken.revoked.is_(False))).scalars():
            t.revoked = True

    def reset_mfa(self, user_id: str) -> dict:
        """New authenticator secret (shown once). Old secret stops working and all sessions end."""
        secret = pyotp.random_base32()
        with self.ctx.session() as s:
            u = self._get_staff(s, user_id)
            u.totp_secret_enc = self._enc_secret(secret)
            u.last_totp_step = None
            u.failed_attempts = 0
            u.locked_until = None
            self._revoke_sessions(s, u.id)
            s.commit()
            username, role = u.username, u.role
        uri = self._otp_uri(secret, username, role)
        return {"user_id": user_id, "username": username, "role": role, "totp_secret": secret,
                "totp_provisioning_uri": uri}

    def set_active(self, user_id: str, active: bool, acting_admin_id: str) -> dict:
        with self.ctx.session() as s:
            u = self._get_staff(s, user_id)
            if not active:
                if u.id == acting_admin_id:
                    raise Conflict("you cannot deactivate your own account", "SELF_DEACTIVATION")
                self._revoke_sessions(s, u.id)
            u.active = active
            s.commit()
            return {"user_id": u.id, "username": u.username, "role": u.role, "active": u.active}

    def _find_code(self, s, code: str):
        h = hashlib.sha256((code or "").strip().upper().encode()).hexdigest()
        return s.execute(select(ActivationCode).where(ActivationCode.code_hash == h)).scalar()

    def activation_start(self, code: str, request_id: str | None, ip: str | None) -> dict:
        """Check the activation code and, when a phone number is on file, text a one-time code to it."""
        with self.ctx.session() as s:
            ac = self._find_code(s, code)
            if ac is None or ac.used or ac.revoked or ac.expires_at < self.ctx.now():
                raise Unauthorized("invalid activation code")
            u = s.get(User, ac.holder_id)
            uid, phone = u.id, u.phone
        if not phone or not self.notifier.can_send():
            return {"otp_required": False}
        return {"otp_required": True, **self._start_phone_otp(uid, phone, "activation", request_id, ip)}

    def activate_holder(self, code: str, username: str, password: str, challenge_id: str | None = None,
                        otp: str | None = None) -> dict:
        username = username.strip().lower()
        if not USERNAME_RE.match(username):
            raise Unprocessable("username: 3-64 chars of a-z 0-9 . _ -", "INVALID_USERNAME")
        check_password_policy(password)
        with self.ctx.session() as s:
            ac = self._find_code(s, code)
            if ac is None or ac.used or ac.revoked or ac.expires_at < self.ctx.now():
                raise Unauthorized("invalid activation code")
            if s.execute(select(User).where(User.username == username)).scalar():
                raise Unprocessable("username already exists", "USERNAME_TAKEN")
            u = s.get(User, ac.holder_id)
            if u.phone and self.notifier.can_send():  # the phone on the document must confirm it is really them
                self._consume_phone_otp(s, u.id, challenge_id, otp)
            u.username, u.password_hash, u.active = username, hash_password(password), True
            ac.used = True  # the code keeps working as the holder's secret key (document login)
            s.commit()
            hid = u.id
        self.ctx.audit.log("HOLDER_ACTIVATED", actor={"user_id": hid, "username": username, "role": "holder"})
        return {"holder_id": hid, "username": username}

    def username_status(self, username: str) -> dict:
        username = (username or "").strip().lower()
        with self.ctx.session() as s:
            u = s.execute(select(User).where(User.username == username)).scalar() if username else None
            return {"exists": bool(u and u.active)}

    # ---- one phone code (holders) ----------------------------------------------------------
    def _start_phone_otp(self, uid: str, phone: str, purpose: str, request_id: str | None, ip: str | None) -> dict:
        ttl = int(self.ctx.settings.otp_ttl_s)
        cid = uuid.uuid4().hex
        pc = f"{secrets.randbelow(10**6):06d}"
        with self.ctx.session() as s:
            for old in s.execute(select(OtpChallenge).where(OtpChallenge.user_id == uid,
                                                            OtpChallenge.used.is_(False))).scalars():
                old.used = True
            s.add(OtpChallenge(id=cid, user_id=uid, email_hash="", phone_hash=self._h(cid, "p", pc),
                               expires_at=self.ctx.now() + dt.timedelta(seconds=ttl)))
            tg = s.get(User, uid).telegram_chat_id
            s.commit()
        self.notifier.send_phone_code(phone, pc, ttl, tg, purpose=purpose)
        self.ctx.audit.log("OTP_SENT", actor={"user_id": uid, "role": "holder", "source_ip": None},
                           request_id=request_id, details={"purpose": purpose})
        return {"mfa_required": True, "mfa_kind": "otp", "mfa_period_s": ttl, "challenge_id": cid,
                "mfa_token": self._jwt(uid, "holder", "mfa", ttl + 60, cid=cid),
                "sent_to": {"phone": mask_phone(phone)}}

    def _consume_phone_otp(self, s, uid: str, cid: str | None, code: str | None) -> None:
        now = self.ctx.now()
        ch = s.get(OtpChallenge, cid) if cid else None
        if ch is None or ch.user_id != uid or ch.used or ch.expires_at < now or ch.attempts >= MAX_FAILS:
            raise Unauthorized("the phone code is wrong or has expired")
        ok = bool(re.fullmatch(r"\d{6}", code or "")) and hmac.compare_digest(self._h(ch.id, "p", code), ch.phone_hash)
        ch.attempts += 1
        if not ok:
            s.commit()
            raise Unauthorized("the phone code is wrong or has expired")
        ch.used = True

    def doc_login_start(self, document_number: str, secret_key: str, request_id: str | None, ip: str | None) -> dict:
        """Log in with the number printed on the document plus the holder's secret key, then a phone code."""
        number = re.sub(r"\s", "", (document_number or "")).upper()
        fail = Unauthorized("those details do not match an account")
        with self.ctx.session() as s:
            d = s.execute(select(Document).where(Document.licence_number_sha256 ==
                                                 hashlib.sha256(number.encode()).hexdigest())).scalar()
            ac = self._find_code(s, secret_key)
            u = s.get(User, d.holder_id) if d else None
            ok = bool(d and ac and u and ac.holder_id == u.id and not ac.revoked and u.active and u.password_hash)
            if ok and u.locked_until and u.locked_until > self.ctx.now():
                ok = False
            if not ok:
                self.ctx.audit.log("LOGIN_FAILURE", "FAILURE", actor={"user_id": None, "username": "doc:" + number[:4],
                                                                       "role": "holder", "source_ip": None},
                                   request_id=request_id)
                raise fail
            uid, phone = u.id, u.phone
        if not phone or not self.notifier.can_send():
            raise Conflict("This account has no phone number on file, so it cannot log in this way. "
                           "Use your username and password.", "HOLDER_PHONE_MISSING")
        return self._start_phone_otp(uid, phone, "sign-in", request_id, ip)

    # ---- login -----------------------------------------------------------------------
    def login(self, username: str, password: str, request_id: str | None, ip: str | None,
              secret_key: str | None = None) -> dict:
        """Password login. Holders must also give their secret key (the code from the office), then a phone code."""
        username = (username or "").strip().lower()
        now = self.ctx.now()
        with self.ctx.session() as s:
            u = s.execute(select(User).where(User.username == username)).scalar()
            hashed = u.password_hash if u and u.password_hash else _DUMMY_HASH
            try:
                ok = _ph.verify(hashed, password)
            except (VerificationError, InvalidHashError):
                ok = False
            if ok and u is not None and u.role == "holder":
                # Second factor the holder knows: a secret key of THEIR OWN that is not revoked. A wrong or missing
                # key fails exactly like a wrong password (same message, counts toward the lockout).
                ac = self._find_code(s, secret_key or "") if secret_key else None
                ok = bool(ac and ac.holder_id == u.id and not ac.revoked)
            locked = bool(u and u.locked_until and u.locked_until > now)
            if u is None or not u.active or not ok or locked:
                if u is not None:
                    if locked:
                        pass
                    else:
                        u.failed_attempts += 1
                        if u.failed_attempts >= MAX_FAILS:
                            back = min(900, 30 * 2 ** (u.failed_attempts - MAX_FAILS))
                            u.locked_until = now + dt.timedelta(seconds=back)
                            self.ctx.audit.log("ACCOUNT_LOCKED", "FAILURE", actor=self._actor(u, ip),
                                               request_id=request_id, details={"seconds": back})
                    s.commit()
                self.ctx.audit.log("LOGIN_FAILURE", "FAILURE", actor={
                    "user_id": u.id if u else None, "username": username[:64], "role": u.role if u else None,
                    "source_ip": ip}, request_id=request_id)
                raise Unauthorized("invalid credentials")
            u.failed_attempts = 0
            u.locked_until = None
            s.commit()
            role, uid = u.role, u.id
            contacts = (u.email, u.phone) if (u.email and u.phone) else None
            actor = self._actor(u, ip)
        self.ctx.audit.log("LOGIN_SUCCESS", actor=actor, request_id=request_id,
                           details={"mfa_pending": role in ("officer", "admin")})
        if role == "admin" and contacts:
            return self._start_otp(uid, contacts[0], contacts[1], request_id, ip)
        if role in ("officer", "admin"):
            return {"mfa_required": True, "mfa_token": self._jwt(uid, role, "mfa", 300),
                    "mfa_period_s": self.mfa_period(role), "mfa_kind": "totp"}
        if role == "holder":
            with self.ctx.session() as s2:
                hp = s2.get(User, uid).phone
            if hp and self.notifier.can_send():
                return self._start_phone_otp(uid, hp, "sign-in", request_id, ip)
        return self._issue_tokens(uid, role)

    # ---- admin login codes: one to the email, one to the phone -------------------------------
    def _h(self, cid: str, channel: str, code: str) -> str:
        return hmac.new(self._otp_key, f"{cid}|{channel}|{code}".encode(), hashlib.sha256).hexdigest()

    def _start_otp(self, uid: str, email: str, phone: str, request_id: str | None, ip: str | None) -> dict:
        if not self.notifier.can_send():
            raise ServiceUnavailable("Login codes cannot be sent: email/SMS delivery is not configured",
                                     "OTP_NOT_CONFIGURED")
        ttl = int(self.ctx.settings.otp_ttl_s)
        cid = uuid.uuid4().hex
        ec, pc = f"{secrets.randbelow(10**6):06d}", f"{secrets.randbelow(10**6):06d}"
        with self.ctx.session() as s:
            for old in s.execute(select(OtpChallenge).where(OtpChallenge.user_id == uid,
                                                            OtpChallenge.used.is_(False))).scalars():
                old.used = True  # a new login or resend cancels the older codes
            s.add(OtpChallenge(id=cid, user_id=uid, email_hash=self._h(cid, "e", ec), phone_hash=self._h(cid, "p", pc),
                               expires_at=self.ctx.now() + dt.timedelta(seconds=ttl)))
            s.commit()
        with self.ctx.session() as s:
            tg = s.get(User, uid).telegram_chat_id
        self.notifier.send_code(email, phone, ec, pc, ttl, tg)
        where = "your Telegram" if (tg and self.notifier.telegram_ready) else mask_phone(phone)
        self.ctx.audit.log("OTP_SENT", actor={"user_id": uid, "role": "admin", "source_ip": ip}, request_id=request_id)
        return {"mfa_required": True, "mfa_kind": "otp", "mfa_period_s": ttl,
                "mfa_token": self._jwt(uid, "admin", "mfa", ttl + 60, cid=cid),
                "sent_to": {"email": mask_email(email), "phone": where}}

    def mfa_resend(self, mfa_token: str, request_id: str | None, ip: str | None) -> dict:
        claims = self.decode(mfa_token, "mfa")
        if not claims.get("cid"):
            raise BadRequest("this login does not use sent codes")
        with self.ctx.session() as s:
            u = s.get(User, claims["sub"])
            if u is None or not u.active:
                raise Unauthorized("invalid token")
            if u.role == "holder" and u.phone:
                uid, phone = u.id, u.phone
                holder_resend = True
            elif not (u.email and u.phone):
                raise Unauthorized("invalid token")
            else:
                holder_resend = False
                uid, email, phone = u.id, u.email, u.phone
        if holder_resend:
            return self._start_phone_otp(uid, phone, "sign-in", request_id, ip)
        return self._start_otp(uid, email, phone, request_id, ip)

    def _otp_verify(self, claims: dict, email_code: str | None, phone_code: str | None, request_id: str | None,
                    ip: str | None) -> dict:
        now = self.ctx.now()
        cid = claims["cid"]
        with self.ctx.session() as s:
            u = s.get(User, claims["sub"])
            ch = s.get(OtpChallenge, cid)
            if u is None or not u.active or ch is None or ch.user_id != u.id:
                raise Unauthorized("invalid token")
            actor = self._actor(u, ip)
            if u.locked_until and u.locked_until > now:
                raise Unauthorized("invalid code")
            if ch.used or ch.expires_at < now or ch.attempts >= MAX_FAILS:
                raise Unauthorized("these codes have expired. Log in again to get new ones")
            ok_e = (ch.email_hash == "") or (bool(re.fullmatch(r"\d{6}", email_code or "")) and hmac.compare_digest(
                self._h(cid, "e", email_code), ch.email_hash))
            ok_p = bool(re.fullmatch(r"\d{6}", phone_code or "")) and hmac.compare_digest(
                self._h(cid, "p", phone_code), ch.phone_hash)
            if not (ok_e and ok_p):
                ch.attempts += 1
                u.failed_attempts += 1
                if u.failed_attempts >= MAX_FAILS:
                    u.locked_until = now + dt.timedelta(seconds=min(900, 30 * 2 ** (u.failed_attempts - MAX_FAILS)))
                    self.ctx.audit.log("ACCOUNT_LOCKED", "FAILURE", actor=actor, request_id=request_id)
                s.commit()
                self.ctx.audit.log("MFA_FAILURE", "FAILURE", actor=actor, request_id=request_id)
                raise Unauthorized("invalid code")
            ch.used = True
            u.failed_attempts = 0
            s.commit()
            uid, role = u.id, u.role
        self.ctx.audit.log("MFA_SUCCESS", actor={**actor, "mfa": True}, request_id=request_id)
        return self._issue_tokens(uid, role)

    def set_contacts(self, user_id: str, email: str, phone: str) -> dict:
        email, phone = clean_contacts(email, phone)
        with self.ctx.session() as s:
            u = self._get_staff(s, user_id)
            if u.role != "admin":
                raise BadRequest("only admins use email and phone codes")
            u.email, u.phone = email, phone
            s.commit()
        return {"email": mask_email(email), "phone": mask_phone(phone), "login_codes": "email+sms"}

    def officer_code(self, user_id: str) -> dict:
        """The officer's CURRENT login code, for an admin to read out or send. Never shown to anyone else."""
        with self.ctx.session() as s:
            u = self._get_staff(s, user_id)
            if u.role != "officer" or not u.totp_secret_enc or not u.active:
                raise BadRequest("this account has no officer login code")
            secret, username = self._dec_secret(u.totp_secret_enc), u.username
        period = self.mfa_period("officer")
        now = int(self.ctx.now().timestamp())
        step = now // period
        return {"username": username, "code": pyotp.HOTP(secret).at(step), "valid_for_s": (step + 1) * period - now,
                "period_s": period}

    def reauth(self, user_id: str, password: str, request_id: str | None, ip: str | None) -> None:
        """Step-up check for high-risk admin actions: the signed-in user must re-type their password.

        Failures count towards the same lockout as login, so a stolen access token cannot be used to
        guess the password.
        """
        now = self.ctx.now()
        with self.ctx.session() as s:
            u = s.get(User, user_id)
            hashed = u.password_hash if u and u.password_hash else _DUMMY_HASH
            try:
                ok = _ph.verify(hashed, password or "")
            except (VerificationError, InvalidHashError):
                ok = False
            locked = bool(u and u.locked_until and u.locked_until > now)
            if u is None or not u.active or not ok or locked:
                if u is not None and not locked:
                    u.failed_attempts += 1
                    if u.failed_attempts >= MAX_FAILS:
                        u.locked_until = now + dt.timedelta(seconds=min(900, 30 * 2 ** (u.failed_attempts - MAX_FAILS)))
                    s.commit()
                actor = {"user_id": user_id, "username": u.username if u else None, "role": u.role if u else None,
                         "source_ip": ip}
                self.ctx.audit.log("REAUTH_FAILURE", "FAILURE", actor=actor, request_id=request_id)
                raise Unauthorized("re-authentication failed: wrong password")
            u.failed_attempts = 0
            s.commit()

    def change_password(self, user_id: str, current: str, new: str, request_id: str | None, ip: str | None) -> None:
        """Own password change: needs the current password; ends every other session."""
        check_password_policy(new)
        if new == current:
            raise Unprocessable("choose a different password", "WEAK_PASSWORD")
        self.reauth(user_id, current, request_id, ip)
        with self.ctx.session() as s:
            u = s.get(User, user_id)
            u.password_hash = hash_password(new)
            self._revoke_sessions(s, u.id)
            s.commit()
            actor = self._actor(u, ip)
        self.ctx.audit.log("PASSWORD_CHANGED", actor=actor, request_id=request_id)

    def mfa_verify(self, mfa_token: str, code: str | None, request_id: str | None, ip: str | None,
                   email_code: str | None = None, phone_code: str | None = None) -> dict:
        claims = self.decode(mfa_token, "mfa")
        if claims.get("cid"):
            return self._otp_verify(claims, email_code, phone_code, request_id, ip)
        with self.ctx.session() as s:
            u = s.get(User, claims["sub"])
            if u is None or not u.active or not u.totp_secret_enc:
                raise Unauthorized("invalid token")
            period = self.mfa_period(u.role)
            hotp = pyotp.HOTP(self._dec_secret(u.totp_secret_enc))  # RFC 6238 = HOTP over (unix time // period)
            step = int(self.ctx.now().timestamp()) // period
            # hourly codes must be exactly this hour's code (no grace window); 30 s codes allow 1 step of clock skew
            steps = (step,) if period > 30 else (step - 1, step, step + 1)
            valid = bool(re.fullmatch(r"\d{6}", code or "")) and any(hmac.compare_digest(hotp.at(t), code) for t in steps)
            # replay protection: one use per 30 s step. An hourly code can be used again within its hour
            # (otherwise logging out and back in would lock the officer out); password, lockout and rate limits still apply.
            if valid and period <= 30 and u.last_totp_step is not None and step <= u.last_totp_step:
                valid = False
            actor = self._actor(u, ip)
            if not valid:
                u.failed_attempts += 1
                if u.failed_attempts >= MAX_FAILS:
                    u.locked_until = self.ctx.now() + dt.timedelta(seconds=min(
                        900, 30 * 2 ** (u.failed_attempts - MAX_FAILS)))
                    self.ctx.audit.log("ACCOUNT_LOCKED", "FAILURE", actor=actor, request_id=request_id)
                s.commit()
                self.ctx.audit.log("MFA_FAILURE", "FAILURE", actor=actor, request_id=request_id)
                raise Unauthorized("invalid code")
            u.last_totp_step = step
            u.failed_attempts = 0
            s.commit()
            uid, role = u.id, u.role
        self.ctx.audit.log("MFA_SUCCESS", actor={**actor, "mfa": True}, request_id=request_id)
        return self._issue_tokens(uid, role)

    # ---- tokens ------------------------------------------------------------------------
    def _actor(self, u: User, ip: str | None) -> dict:
        return {"user_id": u.id, "username": u.username, "role": u.role, "source_ip": ip
                if u.role in ("officer", "admin") else None}

    def _jwt(self, uid: str, role: str, typ: str, ttl: int, **extra) -> str:
        now = self.ctx.now()
        return jwt.encode({"iss": ISS, "sub": uid, "role": role, "typ": typ, "jti": uuid.uuid4().hex,
                           "iat": int(now.timestamp()), "exp": int(now.timestamp()) + ttl, **extra},
                          self._jwt_key, algorithm="HS256")

    def decode(self, token: str, typ: str) -> dict:
        try:
            c = jwt.decode(token, self._jwt_key, algorithms=["HS256"], issuer=ISS,
                           options={"require": ["exp", "iat", "sub", "iss"], "verify_exp": False,
                                    "verify_iat": False, "verify_nbf": False})  # time via ctx.now()
        except jwt.PyJWTError as e:
            raise Unauthorized("invalid token") from e
        if c.get("typ") != typ or c["exp"] < int(self.ctx.now().timestamp()):
            raise Unauthorized("invalid or expired token")
        return c

    def _issue_tokens(self, uid: str, role: str, family: str | None = None) -> dict:
        s_ = self.ctx.settings
        ttl = s_.refresh_ttl_holder_s if role == "holder" else s_.refresh_ttl_officer_s
        refresh = secrets.token_urlsafe(48)
        with self.ctx.session() as s:
            s.add(RefreshToken(user_id=uid, token_hash=hashlib.sha256(refresh.encode()).hexdigest(),
                               family=family or uuid.uuid4().hex,
                               expires_at=self.ctx.now() + dt.timedelta(seconds=ttl)))
            s.commit()
        return {"access_token": self._jwt(uid, role, "access", s_.access_ttl_s), "token_type": "Bearer",
                "expires_in": s_.access_ttl_s, "refresh_token": refresh, "role": role}

    def refresh(self, refresh_token: str, request_id: str | None) -> dict:
        h = hashlib.sha256((refresh_token or "").encode()).hexdigest()
        with self.ctx.session() as s:
            rt = s.execute(select(RefreshToken).where(RefreshToken.token_hash == h)).scalar()
            if rt is None:
                raise Unauthorized("invalid refresh token")
            if rt.revoked:  # reuse of a rotated token => assume theft, kill the whole family
                for t in s.execute(select(RefreshToken).where(RefreshToken.family == rt.family)).scalars():
                    t.revoked = True
                s.commit()
                raise Unauthorized("invalid refresh token")
            if rt.expires_at < self.ctx.now():
                raise Unauthorized("refresh token expired")
            u = s.get(User, rt.user_id)
            if u is None or not u.active:
                raise Unauthorized("invalid refresh token")
            rt.revoked = True
            s.commit()
            uid, role, fam = u.id, u.role, rt.family
            actor = self._actor(u, None)
        self.ctx.audit.log("TOKEN_REFRESHED", actor=actor, request_id=request_id)
        return self._issue_tokens(uid, role, fam)

    def logout(self, principal: dict, refresh_token: str, request_id: str | None) -> None:
        h = hashlib.sha256((refresh_token or "").encode()).hexdigest()
        with self.ctx.session() as s:
            rt = s.execute(select(RefreshToken).where(RefreshToken.token_hash == h)).scalar()
            if rt is not None and rt.user_id == principal["user_id"]:
                rt.revoked = True
                s.commit()
        self.ctx.audit.log("LOGOUT", actor={"user_id": principal["user_id"],
                                            "username": principal["username"], "role": principal["role"]},
                           request_id=request_id)

    def principal_from_access(self, token: str, ip: str | None = None) -> dict:
        c = self.decode(token, "access")
        with self.ctx.session() as s:
            u = s.get(User, c["sub"])
            if u is None or not u.active or u.role != c.get("role"):
                raise Unauthorized("invalid token")
            return {"user_id": u.id, "username": u.username, "role": u.role, "ip": ip}


def require_role(principal: dict, *roles: str) -> None:
    if principal["role"] not in roles:
        raise Forbidden()


_unused = (base64,)
