# Digitally Signed Government Documents: driver's licence prototype

A standalone **REST/JSON microservice** (FastAPI) that issues, revokes and verifies **digitally signed
driver's licences** (fictional issuer, `SPECIMEN / DEMO` watermark). Implements
[`APPROACH_AND_SPECIFICATION.md`](APPROACH_AND_SPECIFICATION.md) v0.2.

* Trusted data = a **PS512 (RSA-PSS 4096 / SHA-512) JWS** over a JCS-canonical payload, embedded in the PDF and
  in the QR code. The PDF page is only a rendering; verifiers get data from the verified payload.
* **RFC 3161 trusted timestamp** on every signature (no timestamp, no issuance), **PAdES-B-T** over the whole PDF.
* **Hash-chained audit log** (DB + JSONL) with periodic TSA anchoring. Registry and audit log hold **no PII**.
* Two-level PKI (offline Root CA, pinned) → issuing certificate; `Signer` interface for a future HSM.

## Quick start (offline development, no internet needed)

```bash
pip install -e ".[dev]"           # Python 3.12+; needs libzbar0 for QR image decoding (apt install libzbar0)
cp .env.example .env              # then fill in VAULT_KEY and JWT_SECRET (see comments in the file)
export $(grep -v '^#' .env | xargs)
export TSA_URLS=dev-local:dev     # local dev TSA, NOT independent of the issuer; dev only

python scripts/init_pki.py --with-dev-tsa      # Root CA + issuing cert; move keys/offline-root/root.key.pem OFF the host
python scripts/create_admin.py --username admin.root
uvicorn app.main:app_factory --factory --port 8000
python scripts/demo.py --admin admin.root --admin-password '…' --admin-totp '<secret printed above>'
```

`ENABLE_TEST_UI=true` mounts a minimal Jinja2 page at `/ui/` (calls the same public API; off by default).
`ENABLE_DOCS=true` enables Swagger UI at `/docs`. The OpenAPI document is always at `/api/v1/openapi.json`.

### With the real, independent TSAs (spec §6.4 / D13)

Default `TSA_URLS` is Sigstore (primary) then FreeTSA (fallback). Their **root certificates must be pinned
in `keys/tsa_roots/`** (a separate store from the document Root CA):

```bash
python scripts/check_tsa.py                    # sends a SHA-512 request to each TSA, prints the chain, says if it is trusted
python scripts/check_tsa.py --save-roots /tmp/tsa-candidates
# compare fingerprints with the TSA's published certificates (out of band), then copy the roots to keys/tsa_roots/
```

> **Not yet verified:** the build environment had no access to either public TSA, so the spec's "check both
> accept SHA-512 and are reachable" step still has to be run on your machine (`check_tsa.py`). The validator
> handles RSA PKCS#1 v1.5, RSA-PSS and ECDSA TSA signatures and intermediates carried in the token, but it has
> only been exercised against the bundled dev TSA.

### Docker

```bash
python scripts/init_pki.py          # on the host, then mount ./keys
docker compose up --build           # app + PostgreSQL; run `alembic upgrade head` first (AUTO_CREATE_DB=false)
```

## API (all under `/api/v1`, RFC 9457 errors, `X-Request-ID` echoed)

| Method | Path | Role |
|---|---|---|
| POST | `/auth/login`, `/auth/mfa/verify`, `/auth/refresh`, `/auth/logout`, `/auth/holder/activate` | various |
| POST | `/issuer/licences` (multipart: `data` JSON + `photo`) | officer |
| POST | `/issuer/documents` (multipart: `doc_type` + `data` JSON + `photo`; put `holder_id` in `data` to attach to an existing holder) | officer |
| GET | `/issuer/document-types` (DRIVERS_LICENCE, PASSPORT, NATIONAL_ID, HEALTH_CARD) | officer |
| GET | `/issuer/licences/{doc_id}` | officer |
| POST | `/issuer/licences/{doc_id}/revoke` `{"reason": "LOST\|STOLEN\|SUSPENDED\|DATA_ERROR\|SUPERSEDED"}` | officer |
| GET | `/holder/documents`, `/holder/documents/{doc_id}/pdf` | holder |
| POST | `/verify/pdf` (multipart `file`) | public |
| POST | `/verify/qr` (JSON `{"jws"}` / `{"qr_base64"}`, or multipart `image`) | public |
| GET | `/timestamps/{doc_id}`, `/status-list`, `/.well-known/gov-doc-keys`, `/healthz`, `/readyz` | public |
| GET | `/admin/audit`, `/admin/audit/verify`, `/admin/audit/export` | admin |
| POST | `/admin/officers`, `/admin/audit/anchor`, `/admin/keys/{kid}/revoke` | admin |
| POST/GET | `/admin/users` (create admin or officer, list) | admin |
| POST | `/admin/users/{id}/reset-mfa`, `/deactivate`, `/reactivate` | admin |
| GET/POST | `/admin/users/{id}/keys`, `/admin/users/{id}/keys/{key_id}/revoke` | admin |
| GET/POST/DELETE | `/admin/signing-keys`, `/signing-keys/csr`, `/signing-keys/activate`, `/signing-keys/requests/{id}` | admin |
| POST | `/issuer/licences/{doc_id}/activation-code` (new one-time code, holder not yet activated) | officer |
| GET/POST | `/me/keys`, `/me/keys/generate`, `/me/keys/{key_id}/revoke` | any signed-in user |

Verification results: `VALID`, `VALID_WITH_WARNINGS`, `EXPIRED`, `NOT_YET_VALID`, `REVOKED`, `INVALID_SIGNATURE`,
`UNKNOWN_ISSUER`, `TIMESTAMP_INVALID`, `PHOTO_MISMATCH`, `MALFORMED`. The 10 checks run in the order of spec §8.3.

## Accounts, key rotation and personal keys

* **Accounts.** `POST /admin/users {username, password, role: admin|officer}` returns the authenticator secret once.
  `reset-mfa` issues a new secret and ends the user's sessions; `deactivate` ends sessions at once. An admin cannot
  switch themselves off and the last active admin cannot be switched off.
* **Issuing-key rotation (Root CA stays offline).** `POST /admin/signing-keys/csr` makes a new 4096-bit key on the
  server (encrypted at rest) and returns a CSR. On the offline machine run
  `python scripts/sign_csr.py --csr request.csr.pem --root-cert keys/root.pem --root-key <root.key.pem> --out issuing.cert.pem`.
  `POST /admin/signing-keys/activate {request_id, certificate_pem}` checks the certificate (right key, issued by the pinned
  root, valid now, not a CA) and switches signing to it without a restart. Old certificates stay trusted, so older
  documents keep verifying. The old key is **not** revoked automatically; do that with `/admin/keys/{kid}/revoke` if it
  was compromised.
* **Activation codes.** An officer can issue a fresh one-time code for a holder who has not activated yet; older unused
  codes stop working. A holder who already activated and forgot the password is not covered.
* **Personal keys.** Any signed-in user can generate an Ed25519 or P-256 pair (the encrypted private key is returned once
  and never stored) or register a public key (Ed25519, P-256, RSA 3072+; private keys are rejected). Only public keys
  are stored. Nothing in the service uses these keys yet; they are the building block for signed requests or
  holder-side signing.

## Security hardening added with the account and key features

* **Step-up re-authentication.** Creating an admin, resetting someone's authenticator, switching an account off,
  activating a new signing key and revoking an issuing key all need `current_password` in the request. Wrong
  attempts count towards the account lockout and are audited (`REAUTH_FAILURE`, never the password).
* **Strict browser policy for the console.** No inline scripts or `unsafe-eval` (the script is `/ui/app.js`),
  plus `base-uri 'none'`, `object-src 'none'`, `form-action 'self'`, `frame-ancestors 'none'`.
* **Rate limits** on account, key and activation-code endpoints; a cap on keys per user (10 active, 50 in total).
* **No secrets in responses that are cached or logged.** Every API response is `Cache-Control: no-store`; audit
  entries hold fingerprints and ids only.
* `bandit` (medium and above) and `pip-audit` are clean.

Known gaps: the console keeps `style-src 'unsafe-inline'` (inline style attributes); the offline Root CA key lives
beside the server in this dev setup (move it off the machine for real use); activation replaces the signing key
and certificate files one after the other, so a crash in that instant needs a manual fix.

## Tests and checks

```bash
pytest                                           # 72 tests: crypto, §16 attack cases, audit tamper, RBAC/IDOR, e2e, fuzzing
ruff check app scripts tests && bandit -r app scripts -ll && pip-audit
python scripts/verify_audit.py                   # offline audit-chain check
```

Every case in spec §16 has a test (`tests/security/`). The M8 flow (issue → download → verify PDF + QR → revoke →
verify fails → audit trail) is `tests/integration/test_e2e.py` and `scripts/demo.py` (against a live server).

## Where the implementation chose something the spec left open

* **QR content** is a compact binary form (`GD` + header + zlib-compressed payload + raw signature) that
  reconstructs the exact JWS losslessly. Measured: **QR version 27–28 at level M** (target ≤ 30). Raw JWS strings
  from any scanner are also accepted. Print size ≥ 5 × 5 cm (rendered at 6 cm); a real print/scan test is still to do.
* **Uniqueness of licence numbers** is enforced with a SHA-256 column in the registry (no plaintext number stored).
* **Holder accounts** hold only a random id plus the username/password hash the holder chooses at activation.
* **Dual stamping** (`TSA_DUAL_STAMP=true`) requires *every* TSA to answer; the registry/PDF keep the first token,
  the second is kept in the audit entry.
* **Wrong key passphrase**: the process starts but `/readyz` returns 503 and issuance returns 503 (nothing is
  signed). Orchestrators should treat `/readyz` as the gate.
* The issuing key is also refused for issuance once revoked via `/admin/keys/{kid}/revoke`.

## Known limitations (prototype)

* The audit chain is serialised with an in-process lock + DB transaction: correct for **one writer process**. Running
  several API replicas needs a DB-level serialisation point (e.g. a PostgreSQL advisory lock) before enabling it.
* `slowapi` rate limits are per process (in-memory); use a shared store (Redis) behind multiple replicas.
* PDF parsing runs in a worker thread with a timeout; a pathological file can still consume that thread's CPU until
  it finishes. Use a process-level limit (container CPU/memory limits) in production. Keep `pypdf` ≥ 6.21.4 (CVE fixes).
* The dev TSA, the in-repo root-key location (`keys/offline-root/`) and SQLite are for development only.
* Deferred per spec §3.2: mobile scanner, holder-consent disclosure, registered verifiers, HSM, dual-officer
  approval, device binding, post-quantum signatures, other document types.

## Layout

```
app/{core,auth,crypto,timestamp,pdf,qr,services,api/v1,schemas,db,web}   scripts/   alembic/   tests/{unit,integration,security}
```


## Camera scanning and tamper test (console)
- **Verify tab -> Start camera**: decodes the QR in the browser using the vendored jsQR 1.4.0 (Apache-2.0, `app/web/templates/jsqr.js`); only the signed data is sent to `/api/v1/verify/qr`. Camera works on `http://localhost` or HTTPS only; Permissions-Policy allows the camera for `/ui` only.
- **Holder tab**: each document shows its own QR; **Tamper test** flips one bit of your QR and verifies it - the result must not be VALID.

## Officer login codes (1 hour)
Officer logins need a 6-digit code from the officer's secret that changes **every hour** (admins: every 30 s). Set `OFFICER_MFA_PERIOD_S` to change it (default 3600). The Code helper on the Log in tab shows both codes. Many phone authenticator apps ignore the 1-hour period and show 30-second codes; use the Code helper (or an app that supports custom periods). An hourly code can be reused within its hour (so logging out and in works); password, lockout and rate limits still apply.

## QR codes are short links (scan with a phone)
The QR printed on the PDF and shown to the holder holds only a short link, `<PUBLIC_BASE_URL>/v/<doc_id>.<mac>` (about 70 characters, easy to scan). Opening it shows a phone-friendly page: the result of all 10 checks, the name, number, expiry and photo, and a button for the signed PDF. The `<mac>` is an HMAC of the document id under a key derived from `VAULT_KEY`, so links cannot be guessed or made for other documents. The page runs no script (CSP `default-src 'none'`), and visits are not written to the access log. The PDF and the pasted/uploaded checks on the Verify tab still verify offline-style, from the signature inside the file; the holder's **Offline QR** (`/qr?kind=offline`) holds the whole credential.
- `PUBLIC_BASE_URL` (default `http://localhost:8000`) is what gets printed in new QR codes. A phone cannot reach `localhost`.
- `bash start.sh --lan` sets it to this computer's Wi-Fi address and lets other devices open **only** `/v/...` links (`LAN_PUBLIC_ONLY=true`; the console and API stay local). Documents issued earlier keep the address they were printed with; the holder's on-screen QR always uses the current one.

## The website (served at `/`)

A real, mobile-first website on top of the same REST API (no build step, no inline scripts; strict CSP):

| Who | Where | What |
|---|---|---|
| Anyone, no account | `/` | Scan a QR with the camera, upload a PDF or a QR picture, or paste the link. Plain-language result (green / amber / red) with the photo and details. |
| Holder | `#/wallet` | Documents as cards (name, number, photo, expiry), full-screen QR, share / copy link, QR image, signed PDF, "check my own copy". |
| Officer | `#/staff` | Step-by-step issuing (type, details, photo from the phone camera, review), printable handover slip with the activation code, find by scanning a QR, revoke, new activation code. |
| Admin | `#/staff` | People (authenticator QR for new staff), audit trail and chain check, signing-key rotation. |

Also: installable on a phone (PWA), light and dark mode, keyboard and screen-reader friendly, friendly error messages,
automatic sign-out after inactivity (staff 15 min, holders 30 min), refresh token kept per tab only.
The service worker caches only the static site files, never API data. `ENABLE_SITE=false` turns the site off;
`ENABLE_TEST_UI=true` adds the developer console at `/ui/`.

Production notes: set `PUBLIC_BASE_URL=https://your.domain` (it is printed into every QR), serve over HTTPS (phones only
allow the camera on HTTPS or localhost), keep `ENABLE_TEST_UI=false`, and use PostgreSQL, a KMS/HSM for the issuing key
and a public RFC 3161 TSA.

## Admin login codes (email + SMS) and officer codes

* **Admins** sign in with password, then two different 6-digit codes: one sent to the admin's email, one by SMS
  (valid 30 seconds by default, `OTP_TTL_S`, one use, 5 wrong tries kills them; "Send new codes" cancels the old ones). New admins must have an
  email and a phone (`+14165550123` format). An admin created before this feature keeps the authenticator code until they
  save contacts under Admin → My login contacts (needs their password). If sending is not configured, admin login
  with contacts fails closed (nothing is sent, nobody gets in).
* **Sending:** set `SMTP_*` (email) and `TWILIO_*` (SMS) in `.env.local` (see `.env.example`). `OTP_CONSOLE_MODE=true`
  prints the codes in the server terminal instead: **testing only**.
* **Officers** use their hourly code. Only an admin can read the current code (Admin → Accounts → Show login code;
  needs the admin's password and is written to the audit log as `OFFICER_CODE_VIEWED`).

### Running it for real (no terminal for admins)

Run the service as a background service (Docker or systemd) on a server with HTTPS. Admins and officers only use the website.
First admin: set `SETUP_TOKEN` (24+ random characters) before the first start, open the website, and use the
"First-time set-up" box (set-up key, name, password, email, phone). It only works while no admin exists, then closes for good.
Everything after that (officers, codes, keys, audit) is done in the website.


### Free phone codes with Telegram (instead of SMS)
Create a bot with @BotFather, put `TELEGRAM_BOT_TOKEN='...'` in `.env.local`, send your bot a message, then run `python scripts/telegram_link.py --username <admin>`. The admin's phone code then arrives in Telegram; email still uses SMTP (for example Brevo).


### QR codes that work on any network (not only your Wi-Fi)
The QR holds `PUBLIC_BASE_URL`, so it must be an address the whole internet can reach.
- **Try it from your Mac:** install Cloudflare's free tunnel (`brew install cloudflared`), run `cloudflared tunnel --url http://localhost:8000`, copy the `https://....trycloudflare.com` address it prints, then `bash start.sh --public https://....trycloudflare.com`. Only `/v/` links are reachable from outside. That address changes each time you restart the tunnel, so QRs made earlier stop working: use a named tunnel with your own domain for anything lasting.
- **Real use:** deploy the app on a server with HTTPS and your own domain, set `PUBLIC_BASE_URL=https://your.domain`, PostgreSQL, a real TSA and a KMS/HSM key, and keep the QR address stable for the life of the documents.


## Photo checks, Canadian-style data, consent and tamper reports

* **Photo checks.** Each issued photo must contain one clear, front-facing, well-lit face (OpenCV). Drawings, cartoons,
  blank, dark, blurry, group and tiny photos are refused with a plain reason. These are heuristics, not biometric
  liveness checks. `PHOTO_CHECKS=basic` relaxes them for demos and tests.
* **Canadian-style data.** Driver's licences need sex, height and eye colour; Canadian addresses need a province code
  and an `A1A 1A1` postal code that matches the province; dates are ISO 8601; the PDF is bilingual (EN/FR). It is
  modelled on the AAMVA / ISO 18013-1 data elements but is **not certified** and copies no real provincial layout.
* **Holder consent.** By default (`DISCLOSURE_MODE=consent`) a verification shows only the basic result: names, class,
  dates, photo, number and the age-over flags. Date of birth, address, height and the rest are shown to an officer
  only after the holder reads out a one-time code sent to the phone number on the document. Every request is audited.
* **PDF tamper report.** Verifying a PDF checks the issuer's signature over every byte, then compares the page with
  the signed data: each printed value, the photo, the QR code, embedded files and any scripts. A changed file gives
  `PDF_ALTERED` and lists exactly what differs; the authentic signed record is shown next to it.
