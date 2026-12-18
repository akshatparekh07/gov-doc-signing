#!/usr/bin/env python3
"""Verify the audit-log hash chain, the JSONL copy and the TSA anchors. Exit code 0 = intact.

    python scripts/verify_audit.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.core.config import Settings  # noqa: E402
from app.crypto.trust import TrustStore  # noqa: E402
from app.db.session import make_engine, make_session_factory  # noqa: E402
from app.services.audit import AuditService  # noqa: E402


def main() -> int:
    s = Settings.from_env()
    sf = make_session_factory(make_engine(s.database_url))
    rep = AuditService(sf, s.logs_dir).verify_chain(TrustStore(s.keys_dir, s.min_key_bits).tsa_roots)
    print(json.dumps(rep.as_dict(), indent=2))
    return 0 if rep.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
