#!/usr/bin/env python3
"""Called by start.sh: while NO admin exists, make sure a set-up key exists and show it.

Prints nothing once an admin exists. Adds SETUP_TOKEN to .env.local if it is missing.
"""
from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.core.config import Settings  # noqa: E402
from app.core.context import AppContext  # noqa: E402


def main() -> int:
    ctx = AppContext(Settings.from_env())
    if ctx.auth.admin_exists():
        return 0
    token = os.environ.get("SETUP_TOKEN")
    env = ROOT / ".env.local"
    if not token or len(token) < 24:
        token = secrets.token_urlsafe(40)
        if env.exists():
            with env.open("a") as f:
                f.write(f"\nSETUP_TOKEN='{token}'\n")
    print("")
    print("FIRST-TIME SET-UP: no admin exists yet. Open the website and fill in the 'First-time set-up' box.")
    print(f"Set-up key: {token}")
    print("(also saved in .env.local; the box disappears for good once the first admin exists)")
    print("")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
