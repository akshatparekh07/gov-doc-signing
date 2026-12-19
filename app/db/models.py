"""Registry database models. The registry holds NO personal data about licence subjects."""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    TypeDecorator,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class UTCDateTime(TypeDecorator):
    """Store naive UTC, return aware UTC (SQLite drops tzinfo)."""
    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is not None:
            value = value.astimezone(dt.UTC).replace(tzinfo=None)
        return value

    def process_result_value(self, value, dialect):
        return value.replace(tzinfo=dt.UTC) if value is not None else None


def _uuid() -> str:
    return str(uuid.uuid4())


def now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


class Base(DeclarativeBase):
    pass


class User(Base):
    """Officers, admins and holders. Holder rows carry no personal data (random id + chosen username)."""
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    username: Mapped[str | None] = mapped_column(String(100), unique=True, nullable=True)
    role: Mapped[str] = mapped_column(String(16))  # officer | admin | holder
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    totp_secret_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[dt.datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_totp_step: Mapped[int | None] = mapped_column(Integer, nullable=True)
    email: Mapped[str | None] = mapped_column(String(254), nullable=True)  # admins: login codes are sent here
    telegram_chat_id: Mapped[str | None] = mapped_column(String(24), nullable=True)  # admins: phone code goes to Telegram
    phone: Mapped[str | None] = mapped_column(String(20), nullable=True)  # admins: E.164, login codes are sent here
    created_at: Mapped[dt.datetime] = mapped_column(UTCDateTime, default=now)


class OtpChallenge(Base):
    """One admin login: a code sent to the email and another to the phone. Only keyed hashes are stored."""
    __tablename__ = "otp_challenges"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    email_hash: Mapped[str] = mapped_column(String(64))
    phone_hash: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[dt.datetime] = mapped_column(UTCDateTime)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    used: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[dt.datetime] = mapped_column(UTCDateTime, default=now)


class ConsentChallenge(Base):
    """A police/officer request to see the full details of a document. A code goes to the holder's own phone;
    the officer sees the details only after the holder reads the code out. Only a keyed hash is stored."""
    __tablename__ = "consent_challenges"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    doc_id: Mapped[str] = mapped_column(String(36), index=True)
    officer_id: Mapped[str] = mapped_column(String(36), index=True)
    holder_id: Mapped[str] = mapped_column(String(36))
    code_hash: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[dt.datetime] = mapped_column(UTCDateTime)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    used: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[dt.datetime] = mapped_column(UTCDateTime, default=now)


class UserKey(Base):
    """A user's personal PUBLIC key. The service never stores a user's private key."""
    __tablename__ = "user_keys"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    label: Mapped[str] = mapped_column(String(64))
    algorithm: Mapped[str] = mapped_column(String(16))  # ed25519 | p256 | rsa
    origin: Mapped[str] = mapped_column(String(20))  # generated | registered
    public_key_pem: Mapped[str] = mapped_column(Text)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)  # SHA-256 of the SPKI DER, hex
    created_at: Mapped[dt.datetime] = mapped_column(UTCDateTime, default=now)
    revoked_at: Mapped[dt.datetime | None] = mapped_column(UTCDateTime, nullable=True)


class ActivationCode(Base):
    __tablename__ = "activation_codes"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    holder_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    code_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[dt.datetime] = mapped_column(UTCDateTime)
    used: Mapped[bool] = mapped_column(Boolean, default=False)
    # The code stays valid for life as the holder's secret key, until an officer replaces it (revoked)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    family: Mapped[str] = mapped_column(String(36), index=True)
    expires_at: Mapped[dt.datetime] = mapped_column(UTCDateTime)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class Document(Base):
    """Registry entry. No names, dates of birth, addresses or photos."""
    __tablename__ = "documents"
    doc_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    doc_type: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), default="ACTIVE")  # ACTIVE | REVOKED
    kid: Mapped[str] = mapped_column(String(64))
    jws_sha512: Mapped[str] = mapped_column(String(128))
    licence_number_sha256: Mapped[str] = mapped_column(String(64), unique=True)  # uniqueness only
    tst: Mapped[bytes] = mapped_column(LargeBinary)
    tsa_name: Mapped[str] = mapped_column(String(255))
    tst_gen_time: Mapped[dt.datetime] = mapped_column(UTCDateTime)
    iat: Mapped[dt.datetime] = mapped_column(UTCDateTime)
    exp: Mapped[dt.datetime] = mapped_column(UTCDateTime)
    holder_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    issued_by: Mapped[str] = mapped_column(String(36))  # officer user id
    revoked_at: Mapped[dt.datetime | None] = mapped_column(UTCDateTime, nullable=True)
    revoke_reason: Mapped[str | None] = mapped_column(String(16), nullable=True)
    vault_pdf: Mapped[str] = mapped_column(String(255))
    vault_photo: Mapped[str] = mapped_column(String(255))


class AuditEntry(Base):
    """Tamper-evident (hash-chained) audit log. IDs and hashes only, no PII."""
    __tablename__ = "audit_log"
    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    timestamp: Mapped[str] = mapped_column(String(32), index=True)
    action: Mapped[str] = mapped_column(String(48), index=True)
    outcome: Mapped[str] = mapped_column(String(16))
    actor_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    actor_username: Mapped[str | None] = mapped_column(String(100), nullable=True)
    doc_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    entry_json: Mapped[str] = mapped_column(Text)  # exact entry (without entry_hash) that was hashed
    prev_hash: Mapped[str] = mapped_column(String(128))
    entry_hash: Mapped[str] = mapped_column(String(128))
    anchor_tst: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)


Index("ix_audit_time", AuditEntry.timestamp)

_unused = (JSON,)
