"""Configuration from environment variables (12-factor)."""
from __future__ import annotations

import base64
import os
from pathlib import Path

from pydantic import BaseModel, Field

DEFAULT_CLASSES = ["A", "B", "C", "D", "E", "F", "G", "G1", "G2", "M", "M1", "M2"]


def _bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


def _list(name: str, default: list[str]) -> list[str]:
    v = os.environ.get(name)
    if not v:
        return default
    return [x.strip() for x in v.split(",") if x.strip()]


class Settings(BaseModel):
    env: str = "development"
    data_dir: Path = Path("data")
    keys_dir: Path = Path("keys")
    logs_dir: Path = Path("logs")
    database_url: str = "sqlite:///data/registry.db"
    auto_create_db: bool = True
    officer_mfa_period_s: int = 3600  # officer login codes last this long (admins: 30 s)

    # signing key material
    signing_key_passphrase: str | None = None
    vault_key_b64: str | None = None  # 32 bytes, base64
    jwt_secret: str | None = None  # service key for access tokens (NOT the document key)
    min_key_bits: int = 4096

    # trusted timestamps
    tsa_urls: list[str] = Field(default_factory=lambda: [
        "https://timestamp.sigstore.dev/api/v1/timestamp",
        "https://freetsa.org/tsr",
    ])
    tsa_dual_stamp: bool = False
    tsa_timeout_s: float = 10.0
    tsa_retries: int = 2

    # features
    enable_test_ui: bool = False
    # admin login codes (sent to the admin's email AND phone at every login)
    otp_ttl_s: int = 30  # admin login codes expire after this many seconds
    setup_token: str | None = None  # lets the FIRST admin be created from the website (one time, see /api/v1/auth/setup)
    otp_console_mode: bool = False  # DEV ONLY: print codes in the server log instead of sending them
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_user: str | None = None
    smtp_password: str | None = None
    smtp_from: str | None = None
    smtp_starttls: bool = True
    twilio_account_sid: str | None = None
    twilio_auth_token: str | None = None
    twilio_from: str | None = None
    disclosure_mode: str = "consent"  # consent: officers see the basic result; full details need the holder's code
    photo_checks: str = "strict"  # strict: face + quality + not-a-drawing checks; basic: format only (tests/demo)
    telegram_bot_token: str | None = None  # free alternative to SMS: the phone code arrives in Telegram
    enable_site: bool = True
    enable_age_derivation: bool = True
    enable_docs: bool = False  # Swagger UI (dev only)
    licence_classes: list[str] = Field(default_factory=lambda: list(DEFAULT_CLASSES))
    cors_origins: list[str] = Field(default_factory=list)
    rate_limit_enabled: bool = True
    audit_anchor_interval_s: int = 86400
    status_list_ttl_days: int = 7
    public_base_url: str = "http://localhost:8000"  # printed into QR links; phones need a reachable address
    lan_public_only: bool = False  # when True, non-local clients may only open /v/ verification links

    # token lifetimes
    access_ttl_s: int = 15 * 60
    refresh_ttl_officer_s: int = 8 * 3600
    refresh_ttl_holder_s: int = 7 * 24 * 3600
    activation_ttl_s: int = 14 * 24 * 3600

    @classmethod
    def from_env(cls) -> Settings:
        e = os.environ
        kw: dict = {
            "env": e.get("APP_ENV", "development"),
            "data_dir": Path(e.get("DATA_DIR", "data")),
            "keys_dir": Path(e.get("KEYS_DIR", "keys")),
            "logs_dir": Path(e.get("LOGS_DIR", "logs")),
            "database_url": e.get("DATABASE_URL", "sqlite:///data/registry.db"),
            "auto_create_db": _bool("AUTO_CREATE_DB", True),
            "signing_key_passphrase": e.get("SIGNING_KEY_PASSPHRASE")
            or _read_secret_file(e.get("SIGNING_KEY_PASSPHRASE_FILE")),
            "vault_key_b64": e.get("VAULT_KEY") or _read_secret_file(e.get("VAULT_KEY_FILE")),
            "jwt_secret": e.get("JWT_SECRET") or _read_secret_file(e.get("JWT_SECRET_FILE")),
            "min_key_bits": int(e.get("MIN_KEY_BITS", "4096")),
            "tsa_dual_stamp": _bool("TSA_DUAL_STAMP", False),
            "tsa_timeout_s": float(e.get("TSA_TIMEOUT_S", "10")),
            "tsa_retries": int(e.get("TSA_RETRIES", "2")),
            "enable_test_ui": _bool("ENABLE_TEST_UI", False),
            "otp_ttl_s": int(e.get("OTP_TTL_S", "30")),
            "setup_token": e.get("SETUP_TOKEN") or _read_secret_file(e.get("SETUP_TOKEN_FILE")),
            "otp_console_mode": _bool("OTP_CONSOLE_MODE", False),
            "smtp_host": e.get("SMTP_HOST") or None,
            "smtp_port": int(e.get("SMTP_PORT", "587")),
            "smtp_user": e.get("SMTP_USER") or None,
            "smtp_password": e.get("SMTP_PASSWORD") or _read_secret_file(e.get("SMTP_PASSWORD_FILE")),
            "smtp_from": e.get("SMTP_FROM") or None,
            "smtp_starttls": _bool("SMTP_STARTTLS", True),
            "twilio_account_sid": e.get("TWILIO_ACCOUNT_SID") or None,
            "twilio_auth_token": e.get("TWILIO_AUTH_TOKEN") or _read_secret_file(e.get("TWILIO_AUTH_TOKEN_FILE")),
            "twilio_from": e.get("TWILIO_FROM") or None,
            "disclosure_mode": e.get("DISCLOSURE_MODE", "consent"),
            "photo_checks": e.get("PHOTO_CHECKS", "strict"),
            "telegram_bot_token": e.get("TELEGRAM_BOT_TOKEN") or _read_secret_file(e.get("TELEGRAM_BOT_TOKEN_FILE")),
            "enable_site": _bool("ENABLE_SITE", True),
            "enable_age_derivation": _bool("ENABLE_AGE_DERIVATION", True),
            "enable_docs": _bool("ENABLE_DOCS", False),
            "cors_origins": _list("CORS_ORIGINS", []),
            "rate_limit_enabled": _bool("RATE_LIMIT_ENABLED", True),
            "audit_anchor_interval_s": int(e.get("AUDIT_ANCHOR_INTERVAL_S", "86400")),
            "officer_mfa_period_s": int(e.get("OFFICER_MFA_PERIOD_S", "3600")),
            "public_base_url": e.get("PUBLIC_BASE_URL", "http://localhost:8000").rstrip("/"),
            "lan_public_only": _bool("LAN_PUBLIC_ONLY", False),
        }
        if e.get("TSA_URLS"):
            kw["tsa_urls"] = _list("TSA_URLS", [])
        if e.get("LICENCE_CLASSES"):
            kw["licence_classes"] = _list("LICENCE_CLASSES", DEFAULT_CLASSES)
        st = cls(**kw)
        if st.env == "production":
            problems = []
            if st.otp_console_mode:
                problems.append("OTP_CONSOLE_MODE must be off")
            if not st.public_base_url.startswith("https://"):
                problems.append("PUBLIC_BASE_URL must be an https:// address")
            if any(u.startswith("dev-local") for u in st.tsa_urls):
                problems.append("TSA_URLS must name a real timestamp authority, not dev-local")
            if problems:
                raise ValueError("Unsafe production settings: " + "; ".join(problems))
        return st

    # -- derived helpers -------------------------------------------------
    @property
    def vault_key(self) -> bytes:
        if not self.vault_key_b64:
            raise RuntimeError("VAULT_KEY is not configured")
        key = base64.b64decode(self.vault_key_b64)
        if len(key) != 32:
            raise RuntimeError("VAULT_KEY must decode to exactly 32 bytes (AES-256)")
        return key

    @property
    def vault_dir(self) -> Path:
        return self.data_dir / "vault"


def _read_secret_file(path: str | None) -> str | None:
    if not path:
        return None
    return Path(path).read_text().strip()
