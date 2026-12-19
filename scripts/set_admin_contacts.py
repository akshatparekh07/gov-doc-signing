#!/usr/bin/env python3
"""Operator recovery: set the email and phone that receive an admin's login codes.

    python scripts/set_admin_contacts.py --username chiefadmin --email you@example.org --phone +14165550123

Run it on the server (it needs the same .env.local as the service). From the admin's next login, one code goes to the
email and another to the phone. Admins can also change their own contacts in the website (Admin -> My login contacts).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import select  # noqa: E402

from app.core.config import Settings  # noqa: E402
from app.core.context import AppContext  # noqa: E402
from app.db.models import User  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--username", required=True)
    ap.add_argument("--email", required=True)
    ap.add_argument("--phone", required=True, help="international format, e.g. +14165550123")
    a = ap.parse_args()
    ctx = AppContext(Settings.from_env())
    with ctx.session() as s:
        u = s.execute(select(User).where(User.username == a.username.strip().lower(), User.role == "admin")).scalar()
        if u is None:
            print("No admin with that username.")
            return 1
        uid = u.id
    out = ctx.auth.set_contacts(uid, a.email, a.phone)
    ctx.audit.log("ADMIN_CONTACTS_CHANGED", actor={"user_id": None, "username": "set_admin_contacts.py", "role": "system"},
                  target={"user_id": uid})
    print(f"Saved. Login codes for '{a.username}' now go to {out['email']} and {out['phone']}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
