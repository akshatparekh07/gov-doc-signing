"""Application context: wires settings, DB, keys, trust stores, TSA clients and services."""
from __future__ import annotations

import datetime as dt
import logging
import time
from collections.abc import Callable
from pathlib import Path

import httpx
from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.crypto.signer import EncryptedFileSigner, Signer
from app.crypto.trust import TrustStore
from app.db.session import create_all, make_engine, make_session_factory
from app.services.audit import AuditService
from app.services.issuance import IssuanceService
from app.services.status import StatusService
from app.services.vault import Vault
from app.services.verification import VerificationService
from app.timestamp.dev_tsa import LocalDevTSA
from app.timestamp.tsa_client import TimestampService, build_clients

log = logging.getLogger("context")


class AppContext:
    settings: Settings
    engine: Engine
    session_factory: sessionmaker[Session]
    trust: TrustStore
    signer: Signer | None
    key_error: str | None
    tsa_clients: list
    timestamps: TimestampService
    vault: Vault
    audit: AuditService
    keyring: object
    userkeys: object
    status: StatusService
    issuance: IssuanceService
    verification: VerificationService

    def __init__(self, settings: Settings, clock: Callable[[], dt.datetime] | None = None,
                 tsa_transport: httpx.BaseTransport | None = None, tsa_clients: list | None = None):
        self.settings = settings
        self.clock = clock or (lambda: dt.datetime.now(dt.UTC))
        for d in (settings.data_dir, settings.logs_dir, settings.keys_dir):
            Path(d).mkdir(parents=True, exist_ok=True)
        self.engine = make_engine(settings.database_url)
        self.session_factory = make_session_factory(self.engine)
        if settings.auto_create_db:
            create_all(self.engine)
        self.trust = TrustStore(settings.keys_dir, settings.min_key_bits)

        # signing key: loaded into memory once; a wrong passphrase leaves the service un-ready
        self.signer = None
        self.key_error = None
        try:
            if not settings.signing_key_passphrase:
                raise RuntimeError("SIGNING_KEY_PASSPHRASE is not set")
            chain = [settings.keys_dir / "root.pem"] if (settings.keys_dir / "root.pem").exists() else []
            self.signer = EncryptedFileSigner(
                settings.keys_dir / "issuing.key.pem", settings.keys_dir / "issuing.pem",
                settings.signing_key_passphrase, chain, settings.min_key_bits)
            if self.signer.kid not in self.trust.issuing:
                self.trust.add_issuing_cert(self.signer.certificate)
        except Exception as e:  # noqa: BLE001  (never log the passphrase or the exception detail)
            self.key_error = type(e).__name__
            log.error("signing key could not be loaded: %s", self.key_error)

        # timestamp authorities
        dev = None
        if any(u.startswith("dev-local:") for u in settings.tsa_urls) and settings.signing_key_passphrase:
            try:
                dev = LocalDevTSA.from_files(settings.keys_dir / "dev_tsa", settings.signing_key_passphrase)
            except Exception as e:  # noqa: BLE001
                log.error("dev TSA could not be loaded: %s", type(e).__name__)
        self.dev_tsa = dev
        self.tsa_clients = tsa_clients if tsa_clients is not None else build_clients(
            settings.tsa_urls, settings.tsa_timeout_s, dev, tsa_transport)
        self.timestamps = TimestampService(self.tsa_clients, lambda: self.trust.tsa_roots,
                                           settings.tsa_retries, settings.tsa_dual_stamp)
        self._tsa_probe: tuple[float, bool] = (0.0, False)

        self.vault = Vault(settings.vault_dir, settings.vault_key)
        self.audit = AuditService(self.session_factory, settings.logs_dir)
        self.status = StatusService(self.session_factory, lambda: self.signer, settings.status_list_ttl_days,
                                    self.now)
        self.issuance = IssuanceService(self)
        self.verification = VerificationService(self)
        from app.services.keyring import KeyringService
        self.keyring = KeyringService(self)
        from app.services.userkeys import UserKeyService
        self.userkeys = UserKeyService(self)
        from app.auth.service import AuthService  # late import: needs ctx.settings
        self.auth = AuthService(self)
        from app.services.consent import ConsentService
        self.consent = ConsentService(self)

    # -- helpers --------------------------------------------------------------------
    def now(self) -> dt.datetime:
        return self.clock()

    def session(self) -> Session:
        return self.session_factory()

    def db_ok(self) -> bool:
        try:
            with self.engine.connect() as c:
                c.execute(text("SELECT 1"))
            return True
        except Exception:  # noqa: BLE001
            return False

    def tsa_ok(self, max_age: float = 60.0) -> bool:
        t, v = self._tsa_probe
        if time.monotonic() - t < max_age and t:
            return v
        v = self.timestamps.reachable()
        self._tsa_probe = (time.monotonic(), v)
        return v
