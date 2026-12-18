#!/usr/bin/env python3
"""Create the first admin (the API can only create officers). Prints the TOTP secret once.

    python scripts/create_admin.py --username admin.root
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.core.config import Settings  # noqa: E402
from app.core.context import AppContext  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--username", required=True)
    ap.add_argument("--email", default=os.environ.get("ADMIN_EMAIL"), help="login codes are sent here")
    ap.add_argument("--phone", default=os.environ.get("ADMIN_PHONE"), help="international format, e.g. +14165550123")
    a = ap.parse_args()
    if not a.email:
        a.email = input("Admin email (login codes are sent here): ").strip()
    if not a.phone:
        a.phone = input("Admin phone, international format e.g. +14165550123: ").strip()
    pw = os.environ.get("ADMIN_PASSWORD") or getpass.getpass("Admin password (min 12 chars, mixed case + digit): ")
    ctx = AppContext(Settings.from_env())
    res = ctx.auth.create_user(a.username, pw, "admin", a.email, a.phone)
    ctx.audit.log("OFFICER_CREATED", actor={"user_id": None, "username": "create_admin.py", "role": "system"},
                  target={"user_id": res["user_id"]}, details={"role": "admin"})
    print(f"Admin '{res['username']}' created (login codes: {res['login_codes']}).\n"
          f"\nTOTP secret (scan/store now, shown once): {res['totp_secret']}")
    print(res["totp_provisioning_uri"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
