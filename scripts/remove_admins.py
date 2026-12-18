#!/usr/bin/env python3
"""Operator tool: remove ALL admin accounts so the website's "First-time set-up" box appears again.

Officers, holders and documents are kept. Admin sessions, login codes and personal public keys are deleted with them.
The audit log is kept (it only records the admin's id and name). Shows what it would do; add --yes to do it.

    python scripts/remove_admins.py          # preview
    python scripts/remove_admins.py --yes    # do it
"""
from __future__ import annotations

import argparse
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sqlalchemy import delete, select  # noqa: E402

from app.core.config import Settings  # noqa: E402
from app.core.context import AppContext  # noqa: E402
from app.db.models import OtpChallenge, RefreshToken, User, UserKey  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--yes", action="store_true", help="really delete (without it this only shows what would happen)")
    a = ap.parse_args()
    ctx = AppContext(Settings.from_env())
    with ctx.session() as s:
        admins = s.execute(select(User).where(User.role == "admin")).scalars().all()
        names = [u.username for u in admins]
        ids = [u.id for u in admins]
    if not ids:
        print("There is no admin. The first-time set-up box should already be showing.")
        return 0
    print("Admin accounts found: " + ", ".join(names))
    if not a.yes:
        print("Nothing changed. Run again with --yes to remove them.")
        return 0
    with ctx.session() as s:
        for model in (RefreshToken, OtpChallenge, UserKey):
            s.execute(delete(model).where(model.user_id.in_(ids)))
        s.execute(delete(User).where(User.id.in_(ids)))
        s.commit()
    ctx.audit.log("USER_DEACTIVATED", actor={"user_id": None, "username": "remove_admins.py", "role": "system"},
                  details={"removed_admins": names})
    env = ROOT / ".env.local"
    token = None
    if env.exists() and "SETUP_TOKEN=" not in env.read_text():
        token = secrets.token_urlsafe(40)
        with env.open("a") as f:
            f.write(f"\nSETUP_TOKEN='{token}'\n")
    print("Removed. Restart the server (Ctrl+C, then: bash start.sh) and open the website.")
    print("The First-time set-up box will appear.")
    if token:
        print(f"Set-up key (also saved in .env.local; keep it private): {token}")
    else:
        print("Your set-up key is the SETUP_TOKEN line in .env.local.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
