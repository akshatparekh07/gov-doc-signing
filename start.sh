#!/usr/bin/env bash
# Starts the demo server. Keeps its secrets in .env.local so a new Terminal window never loses them.
#   bash start.sh            start the server (first run creates .env.local and the keys, and prints a one-time set-up key for the first admin)
#   bash start.sh --reset    wipe the DEMO data (database, stored PDFs, logs, secrets) and start fresh
#   bash start.sh --public https://your-tunnel-address   QR links work from anywhere (needs a tunnel, see README)
#   bash start.sh --lan      let a phone on the same Wi-Fi open the QR verification links (only those links)
set -euo pipefail
cd "$(dirname "$0")"
[ -f .venv/bin/activate ] && source .venv/bin/activate
PORT="${PORT:-8000}"
rand_b64() { python -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"; }
rand_url() { python -c "import secrets;print(secrets.token_urlsafe(48))"; }
NEW=0

RESET=0; LAN=0; PUBLIC=""
while [ $# -gt 0 ]; do
  case "$1" in
    --reset) RESET=1 ;;
    --lan) LAN=1 ;;
    --public) shift; PUBLIC="${1:-}" ;;
  esac
  shift || true
done

if [ "$RESET" = "1" ]; then
  echo "Resetting DEMO data: database, stored PDFs, logs and secrets."
  rm -f data/registry.db data/registry.db-shm data/registry.db-wal .env.local logs/*.jsonl
  rm -rf data/vault
fi
mkdir -p data/vault logs keys

if [ ! -f .env.local ]; then
  if [ -f data/registry.db ]; then
    echo "Found old demo data, but the secrets it was made with were not saved, so it cannot be read."
    echo "Run:  bash start.sh --reset   (this only wipes demo data)"
    exit 1
  fi
  umask 077
  # New installs get a random passphrase. Keys made earlier with the old default keep working.
  if [ -f keys/issuing.pem ]; then SKP='pick-a-long-passphrase-123'; else SKP="$(rand_url)"; fi
  cat > .env.local <<ENV
SIGNING_KEY_PASSPHRASE='$SKP'
VAULT_KEY='$(rand_b64)'
JWT_SECRET='$(rand_url)'
TSA_URLS='dev-local:dev'
ENABLE_TEST_UI='true'
ENABLE_SITE='false'
OTP_CONSOLE_MODE='true'
SETUP_TOKEN='$(rand_url)'
# Admin login codes go to the admin's email and phone. OTP_CONSOLE_MODE prints them in this terminal (TESTING ONLY).
# For real sending, remove OTP_CONSOLE_MODE and fill in the lines below (keep this file private):
# SMTP_HOST=  SMTP_PORT=587  SMTP_USER=  SMTP_PASSWORD=  SMTP_FROM=
# TWILIO_ACCOUNT_SID=  TWILIO_AUTH_TOKEN=  TWILIO_FROM=
ENV
  NEW=1
fi

set -a; source .env.local; set +a
[ -f keys/issuing.pem ] || python scripts/init_pki.py --with-dev-tsa
# While no admin exists, show (and if needed create) the one-time set-up key for the website's first-time box.
SETUP_OUT="$(python scripts/ensure_setup.py 2>/dev/null || true)"
if [ -n "$SETUP_OUT" ]; then echo "$SETUP_OUT"; set -a; source .env.local; set +a; fi
HOST=127.0.0.1
if [ "$LAN" = "1" ]; then
  IP="$( (ipconfig getifaddr en0 || ipconfig getifaddr en1 || hostname -I | cut -d' ' -f1) 2>/dev/null | head -n1 )"
  if [ -z "$IP" ]; then echo "Could not find this computer's Wi-Fi address; run without --lan."; exit 1; fi
  export PUBLIC_BASE_URL="http://$IP:$PORT" LAN_PUBLIC_ONLY=true
  HOST=0.0.0.0
  echo "Shared Wi-Fi mode: QR codes will point to $PUBLIC_BASE_URL"
  echo "Other devices on this Wi-Fi can ONLY open the /v/ verification links. The console and the API stay"
  echo "reachable from this computer only. Use this on a network you trust, and stop it when you are done."
fi
if [ -n "$PUBLIC" ]; then
  case "$PUBLIC" in https://*) ;; *) echo "--public needs an https:// address, e.g. --public https://abc.trycloudflare.com"; exit 1 ;; esac
  export PUBLIC_BASE_URL="${PUBLIC%/}" LAN_PUBLIC_ONLY=true
  echo "Public mode: QR codes will point to $PUBLIC_BASE_URL"
  echo "Through your tunnel the internet can ONLY open the /v/ verification links. The console and API stay on this computer."
fi
if [ "$LAN" != "1" ] && [ -z "$PUBLIC" ] && [ -z "${PUBLIC_BASE_URL:-}" ]; then
  echo "NOTE: QR codes will point to http://localhost:$PORT, which a phone cannot open."
  echo "      To scan QR codes with a phone on the same Wi-Fi, stop this (Ctrl+C) and run:  bash start.sh --lan"
fi
echo "Website:        http://localhost:$PORT/        (opens the console; check documents, sign in)"
echo "(Ctrl+C to stop)"
exec python -m uvicorn app.main:app_factory --factory --host "$HOST" --port "$PORT"
