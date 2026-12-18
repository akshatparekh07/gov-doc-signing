#!/usr/bin/env python3
"""Link an admin's Telegram chat so the phone login code arrives in Telegram (free) instead of SMS.

1. In Telegram, talk to @BotFather, send /newbot, copy the token into .env.local as TELEGRAM_BOT_TOKEN='...'.
2. Open your new bot in Telegram and send it any message (for example "hi").
3. Run:  python scripts/telegram_link.py --username <admin>
The script finds your chat, saves it on the admin account and sends a test message.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import select  # noqa: E402

from app.core.config import Settings  # noqa: E402
from app.core.context import AppContext  # noqa: E402
from app.db.models import User  # noqa: E402


def _api(token: str, method: str, **data: str) -> dict:
    url = f"https://api.telegram.org/bot{token}/{method}"
    body = urllib.parse.urlencode(data).encode() if data else None
    with urllib.request.urlopen(urllib.request.Request(url, data=body), timeout=20) as r:  # nosec B310
        return json.loads(r.read())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--username", required=True)
    a = ap.parse_args()
    st = Settings.from_env()
    if not st.telegram_bot_token:
        print("TELEGRAM_BOT_TOKEN is not set in .env.local.")
        return 1
    ups = _api(st.telegram_bot_token, "getUpdates").get("result", [])
    chats = [u["message"]["chat"] for u in ups if "message" in u and u["message"]["chat"].get("type") == "private"]
    if not chats:
        print("No messages found. Open your bot in Telegram, send it 'hi', then run this again.")
        return 1
    chat_id = str(chats[-1]["id"])
    ctx = AppContext(st)
    with ctx.session() as s:
        u = s.execute(select(User).where(User.username == a.username.strip().lower(), User.role == "admin")).scalar()
        if u is None:
            print("No admin with that username.")
            return 1
        u.telegram_chat_id = chat_id
        uid = u.id
        s.commit()
    ctx.audit.log("ADMIN_CONTACTS_CHANGED", actor={"user_id": None, "username": "telegram_link.py", "role": "system"},
                  target={"user_id": uid})
    _api(st.telegram_bot_token, "sendMessage", chat_id=chat_id,
         text="Gov-Doc: this chat is linked. Login codes will arrive here.")
    print(f"Linked. Login codes for '{a.username}' now go to Telegram chat {chat_id} (a test message was sent).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
