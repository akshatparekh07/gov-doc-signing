# Digitally Signed Government Documents: Approach & Specification

| | |
|---|---|
| **Status** | DRAFT v0.2, awaiting final sign-off (no development until approved) |
| **Date** | 2026-12-14 |
| **Course** | Advanced Software Engineering |
| **Prototype scope** | Driver's licence only, as a standalone REST backend microservice |

---

## 1. Problem Statement

1. **Fraudulent documents:** paper and scanned documents are easy to forge or alter, and the people who receive them (bars, banks, police) have no reliable way to check them.
2. **Document management overload:** citizens and institutions handle large numbers of physical documents that get lost, copied, and checked by hand.

## 2. Proposed Solution (Summary)

When a government authority issues a document, it also issues a **digitally signed PDF** to the citizen (the *holder*). The holder can present the PDF, or the QR code printed on it, to any *verifier*. The verifier uses a **verification API** to confirm that the document:

- was issued by the legitimate authority (**authenticity**),
- has not been modified (**integrity**),
- cannot later be denied by the issuer, and when it was signed is provable (**non-repudiation**, using trusted timestamps and an audit log),
- is still valid, meaning not expired or revoked.

The **trusted data is a signed, structured payload** embedded in the PDF and in a QR code. The visible PDF page is only a *rendering* of that payload. Verifiers always use the data **from the verified payload**, never from what the PDF page shows.

## 3. Scope

### 3.1 In scope (prototype)
- **A standalone backend microservice** with a versioned **REST/JSON API** (OpenAPI documented) that any frontend or backend can integrate with.
- **Issuer API:** officers issue and revoke **driver's licences**.
- **Holder API:** citizens activate an account and download their signed licence.
- **Verifier API:** verify by **PDF upload** or **QR content** (a JWS string, or a QR image upload).
- **Trusted timestamps (RFC 3161)** on every issued document.
- A **complete, tamper-evident audit log** (who did what, when).
- Public key and trust distribution, and a revocation status list.
- **Optional:** derived age proof (`age_over_18/19/21`) in the verification response.
- **Testing UI only:** minimal Jinja2 pages that call the same REST API. They are switched off with a configuration flag and are **not part of the production service**.

### 3.2 Deferred (future work)
| Item | Note |
|---|---|
| Mobile scanner app | Will use the same verify API |
| Holder-consent selective disclosure | When a document is scanned, the holder gets an email or notification and chooses which fields the verifier may see |
| Registered / authenticated verifiers | Needed for online photo retrieval in QR-only mode |
| SoftHSM2 / real HSM | The keystore is designed behind an interface so this can be dropped in |
| Dual (two-officer) approval for issuance | |
| Device-key holder binding | Challenge-response with the holder's phone |
| Post-quantum signatures (ML-DSA) | Possible later because the algorithm is named in each document's header |
| Other document types | The schema is generic over `doc_type` |

### 3.3 Safety note (academic project)
All generated documents use a fictional issuer ("**Demo Government Authority**"), a fictional licence-number format, and a visible **"SPECIMEN / DEMO, NOT A REAL DOCUMENT"** watermark. No real agency names, logos, or licence layouts are reproduced.

---

## 4. Actors & Roles

| Actor | Description | Authentication |
|---|---|---|
| **Issuer Officer** | Government staff who issue and revoke licences | Username + password (Argon2id) + TOTP MFA |
| **Admin** | Manages officers and keys, reads the audit log | Same as officer, plus the admin role |
| **Holder (Citizen)** | Receives the licence and presents it | Account activated with a one-time code given at issuance |
| **Verifier** | Bar, bank, police, etc. | **Public, no login** in the prototype |

---

## 5. Security Requirements (CIA + Authenticity + Non-repudiation)

| Requirement | Mechanism | Section |
|---|---|---|
| **Confidentiality** | TLS 1.3; document vault encrypted at rest (AES-256-GCM); no PII in the registry or audit log; verifier uploads processed in memory and never stored; signing key file encrypted | §6.2, §8, §11 |
| **Integrity** | RSA-PSS signature over the payload; photo bound by SHA-512 hash; whole-PDF PAdES signature; hash-chained audit log | §6, §7, §10 |
| **Availability** | Offline verification with pinned trust anchors; cached signed revocation list; QR fallback; stateless API that can scale horizontally; health endpoints | §8.3, §9 |
| **Authenticity** | Two-level PKI (offline Root CA → Issuing certificate); pinned Root CA; `kid` in every signature | §6.2 |
| **Non-repudiation** | Issuer key used only by the signing service; **RFC 3161 trusted timestamp** from an independent Timestamp Authority on every signature; **hash-chained audit log** recording the officer, time, document and key for every issuance, with the log head regularly timestamped by the TSA | §6.4, §10 |

---

## 6. Cryptographic Specification

### 6.1 Algorithm choice ✅ Confirmed

| Item | Decision |
|---|---|
| Signature algorithm | **RSA-PSS** (RFC 8017) |
| Key size | **4096 bits** |
| Hash | **SHA-512** |
| PSS parameters | MGF1 with SHA-512, salt length = 64 bytes |
| JWS algorithm identifier | `PS512` |

**Why:** RSA-4096 is the strongest RSA size that is still practical. It gives roughly 140+ bits of classical security, and its signatures still fit in a printable QR code. PSS is the padding scheme with a security proof. Libraries, PAdES, and X.509 tools all support it.

**Hard rule:** the verifier accepts **only** `PS512`. It never trusts the `alg` value from a document on its own, which prevents algorithm-confusion attacks.

### 6.2 Key management ✅ Encrypted local key file

```
Root CA (RSA-4096, offline, 10-year validity)
   └── Issuing Certificate (RSA-4096, 2-year validity, signs licences)
```

- **Root CA:** generated once by `scripts/init_pki.py`. Its private key is kept **off the server** (an encrypted file the operator stores separately). Its certificate is **pinned** in the verifier trust store.
- **Issuing key:** an **encrypted PKCS#8 file** (PBES2, AES-256, strong KDF) with file permissions `0600`.
  - The passphrase comes from the `SIGNING_KEY_PASSPHRASE` environment variable or a mounted secret file, and is **never** in the repository or in logs.
  - The key is decrypted **into memory once at startup** and never written to disk unencrypted.
- **`Signer` interface:** all signing goes through an abstract `Signer` (`sign(data) -> bytes`, `kid`, `certificate`). The prototype uses an `EncryptedFileSigner`. A `PKCS11Signer` (SoftHSM or a real HSM) can replace it later without changing the rest of the code.
- **`kid`:** the SHA-256 thumbprint of the issuing certificate (base64url).
- **Rotation:** a new issuing certificate is created before the old one expires. Old certificates stay in the trust store so documents they signed keep verifying.
- **Compromise:** the issuing certificate is revoked. The trusted timestamps (§6.4) show which documents were signed **before** the compromise time, so those can stay valid.
- **Audit:** key creation, loading, rotation, and revocation are all audit-logged (§10).

### 6.3 Signed payload (JWS)

**Canonicalization:** the payload JSON is serialized with **JCS (RFC 8785)** so the bytes are deterministic, then wrapped in **JWS Compact Serialization** (RFC 7515). The exact signed bytes travel with the document, so verification never depends on re-serializing the JSON.

**Protected header**
```json
{ "alg": "PS512", "kid": "<cert-thumbprint>", "typ": "gov-doc+jws", "v": 1 }
```

**Payload (v1, `DRIVERS_LICENCE`)**
```json
{
  "v": 1,
  "doc_id": "c1f6c3c2-6a0e-4b8a-9d55-0f3d2c7e9a11",
  "doc_type": "DRIVERS_LICENCE",
  "issuer": { "id": "DEMO-GOV-AUTH", "name": "Demo Government Authority" },
  "subject": {
    "licence_number": "DL-7K3P-9Q2M-41",
    "family_name": "Doe",
    "given_names": "Jane Marie",
    "date_of_birth": "1998-04-12",
    "address": {
      "street": "123 Example Street, Unit 4",
      "city": "Sampletown",
      "region": "Demo Province",
      "postal_code": "A1A 1A1",
      "country": "XX"
    },
    "licence_classes": ["G"],
    "issue_date": "2026-12-14",
    "expiry_date": "2031-12-14",
    "sex": "F",
    "height_cm": 168,
    "eye_colour": "BRN",
    "conditions": ["CORRECTIVE_LENSES"]
  },
  "photo_sha512": "<hex digest of the exact embedded photo bytes>",
  "iat": "2026-12-14T21:58:00Z",
  "nbf": "2026-12-14T21:58:00Z",
  "exp": "2031-12-14T23:59:59Z"
}
```

**Driver's licence fields**

| Field | Required | Validation |
|---|---|---|
| `licence_number` | ✅ | Generated by the system in a fictional format `DL-XXXX-XXXX-NN` (with a check digit), unique |
| `family_name`, `given_names` | ✅ | 1–100 characters, Unicode letters, spaces, `-` and `'` |
| `date_of_birth` | ✅ | ISO date; applicant must be at least 16 at issue |
| `address` (street, city, region, postal_code, country) | ✅ | Each part 1–100 characters; country is ISO 3166 alpha-2 |
| `licence_classes` | ✅ | One or more codes from a configurable list (default `A, B, C, D, E, F, G, G1, G2, M, M1, M2`) |
| `issue_date`, `expiry_date` | ✅ | Expiry is after issue; at most 10 years later |
| Photo | ✅ | JPEG/PNG upload ≤ 2 MB, re-encoded to JPEG and metadata stripped; hash stored in `photo_sha512` |
| `sex`, `height_cm`, `eye_colour`, `conditions` | Optional | Enumerations or ranges |

**Signature:** `RSASSA-PSS-SHA512( ASCII( base64url(header) + "." + base64url(payload) ) )`

**Token:** `base64url(header).base64url(payload).base64url(signature)`

### 6.4 Trusted timestamps (RFC 3161) ✅ Required

- At issuance, after the JWS is signed, the service sends **SHA-512(signature bytes)** to a **Timestamp Authority (TSA)** and receives a **TimeStampToken (TST)**. Only a hash leaves the service, never any personal data.
- The TST is an independent third party's proof that **this exact signature existed at time T**. The issuer cannot backdate or deny it, and a signature stays provably valid even after the signing certificate expires or is later revoked.
- **TSA selection policy (D13):** only free, non-commercial TSAs that are independent of the issuer and publish their policy and certificates. Open-source server software is preferred.

  | Priority | TSA | Endpoint | Why |
  |---|---|---|---|
  | Primary | **Sigstore Timestamp Authority** (Linux Foundation / OpenSSF community project) | `https://timestamp.sigstore.dev/api/v1/timestamp` | Server software is open source (`sigstore/timestamp-authority`, Apache-2.0); non-commercial public-good service; RFC 3161 with SHA-512 support; published TSA policy (RFC 3628) |
  | Fallback | **FreeTSA.org** | `https://freetsa.org/tsr` | Free, non-commercial, independent; publishes its Certification Practice Statement and certificates; standard RFC 3161 (OpenSSL-compatible). *Its server code is not published as an open-source project, so it is the fallback only.* |
  | Dev / offline only | Self-hosted `sigstore/timestamp-authority` (Docker) | `http://localhost:3004` | Same open-source software for offline development. **Not independent of the issuer, so never used for "real" demo issuance.** |

  - Commercial TSAs (DigiCert, Sectigo, etc.) are **excluded**.
  - Endpoints are configured through `TSA_URLS` (ordered list). Each TSA's root certificate is pinned in a separate **TSA trust store**, and its certificate chain is checked on every response.
  - *Optional:* `TSA_DUAL_STAMP=true` gets tokens from **both** public TSAs, so no single TSA has to be trusted. Off by default.
  - Before Milestone 3, check that both public endpoints accept SHA-512 requests and are reachable.
- **No timestamp, no issuance:** if no TSA answers after retries, the issuance fails with `503` and no unstamped document is ever released. The failure is audit-logged.
- The TST is stored in the registry, embedded in the PDF as `credential.tsr`, and **also applied to the PAdES signature (PAdES-B-T)**.
- **The audit log is anchored too:** the hash of the latest audit entry is timestamped by the TSA periodically (default: daily, and on shutdown), so even an administrator cannot rewrite history unnoticed.

---

## 7. Signed PDF Format

Each issued PDF contains:

1. **A visible page:** photo, name, address, date of birth, licence number, licence class(es), issue and expiry dates, optional fields, the QR code, and the SPECIMEN watermark.
2. **An embedded file `credential.jws`:** the JWS token from §6.3.
3. **An embedded file `credential.tsr`:** the RFC 3161 timestamp token from §6.4.
4. **An embedded file `photo.jpg`:** the exact photo bytes whose hash is in the payload.
5. **A QR code** containing the JWS token. With the full address it comes to roughly 1.6–1.9 KB, so the payload is **zlib-compressed before encoding** to keep the QR code scannable. The target is QR version ≤ 30 at error-correction level M, printed at ≥ 5 × 5 cm. *To be validated in Milestone 3.*
6. **A PAdES-B-T signature** over the whole PDF with the same issuing certificate and a TSA timestamp, so Adobe and other readers show it as signed.

**Trust hierarchy:**
- The **JWS payload is authoritative.**
- The PAdES signature is an extra check. If the JWS is valid but the PAdES signature is broken (for example, the PDF was re-saved), the result keeps the verified data and adds a warning: "The PDF file was modified after issuance. Only the returned data is trustworthy."

---

## 8. System Architecture

The service is **API-first**. Every capability is a REST endpoint. The optional test UI only calls those endpoints and has no privileged access.

```
          Any frontend / backend / mobile app (future)        Test UI (Jinja2, dev only)
                              │  HTTPS + JSON                           │
                              ▼                                         ▼
┌────────────────────────────────── Document Signing Microservice (FastAPI) ──────────────────────────────────┐
│  /api/v1/auth  │ /api/v1/issuer │ /api/v1/holder │ /api/v1/verify │ /api/v1/status-list │ /.well-known/... │
├──────────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│  Auth & RBAC │ Issuance Svc │ PDF Svc │ Timestamp Svc │ Verification Svc │ Status Svc │ Vault │ Audit Svc   │
└──────┬─────────────┬────────────────────┬─────────────────────┬──────────────────┬────────────────┬──────────┘
       ▼             ▼                    ▼                     ▼                  ▼                ▼
 ┌──────────┐ ┌─────────────┐   ┌────────────────────┐ ┌─────────────────┐ ┌──────────────┐ ┌───────────────────┐
 │ Signer   │ │ Registry DB │   │ External TSA       │ │ Encrypted vault │ │ Trust stores │ │ Audit log         │
 │ (enc.    │ │ (no PII)    │   │ (RFC 3161, hash    │ │ (PDFs, photos)  │ │ (Root, TSA)  │ │ DB + JSONL file,  │
 │ key file)│ │             │   │  only)             │ │                 │ │              │ │ hash-chained      │
 └──────────┘ └─────────────┘   └────────────────────┘ └─────────────────┘ └──────────────┘ └───────────────────┘
```

**Microservice characteristics**
- Stateless application layer; all state lives in the DB, vault, and key file, so it can scale horizontally.
- Configured with **environment variables** (12-factor); `.env.example` provided.
- **Bearer-token auth** (no cookies needed by integrators); **CORS allow-list** is configurable.
- **Errors** use RFC 9457 Problem Details (`application/problem+json`).
- **OpenAPI 3** spec at `/api/v1/openapi.json`, and Swagger UI in dev only.
- **Health:** `/healthz` (liveness) and `/readyz` (DB, key loaded, TSA reachable).
- **Correlation:** an `X-Request-ID` header is accepted or generated, and written to every log line.
- **Packaged** as a Docker image (non-root user, read-only filesystem except data volumes).
- `ENABLE_TEST_UI=false` by default; when enabled, the Jinja2 routes are mounted under `/ui`.

### 8.1 Issuance flow
1. The officer authenticates (password + TOTP) and gets a short-lived access token.
2. `POST /api/v1/issuer/licences` with the fields and a photo (multipart).
3. Validate the input (§6.3 rules) and normalize the photo; generate `doc_id` and `licence_number`.
4. Build the payload, canonicalize it with JCS, and sign it to get the JWS (PS512).
5. **Get an RFC 3161 timestamp** on the signature (fail with 503 if no TSA responds).
6. Render the PDF, embed the JWS, TST, and photo, add the QR code, and sign it with **PAdES-B-T**.
7. Store:
   - **Registry:** `doc_id`, `doc_type`, `status`, `kid`, `jws_sha512`, `tst`, `tst_gen_time`, `iat`, `exp`, `holder_id`. **No PII.**
   - **Vault:** the PDF and photo, encrypted with AES-256-GCM.
8. **Audit:** `DOCUMENT_ISSUED` (§10), with officer, time, document, key, and timestamp details.
9. Respond with `doc_id`, the holder activation code (shown once), and a PDF download link.

### 8.2 Revocation flow
`POST /api/v1/issuer/licences/{doc_id}/revoke` with a reason code (`LOST`, `STOLEN`, `SUSPENDED`, `DATA_ERROR`, `SUPERSEDED`). The registry is updated, the signed status list is regenerated, and a `DOCUMENT_REVOKED` audit entry is written.

### 8.3 Verification flow
**Input:** a PDF upload, a QR image upload, or the raw JWS string (from any scanner).

Checks, **in this order**:

| # | Check | Failure result |
|---|---|---|
| 1 | Input within limits (PDF ≤ 10 MB, image ≤ 5 MB, JWS ≤ 8 KB), parseable; JWS extracted | `MALFORMED` |
| 2 | `alg` is on the allow-list | `INVALID_SIGNATURE` |
| 3 | `kid` exists in the trust store and its certificate chains to the pinned Root CA | `UNKNOWN_ISSUER` |
| 4 | RSA-PSS signature verifies | `INVALID_SIGNATURE` |
| 5 | **Timestamp:** TST imprint = SHA-512(signature); TSA chains to the TSA trust store; issuing certificate was valid **and not revoked at the TST time** | `TIMESTAMP_INVALID` |
| 6 | Payload matches the schema for `v` and `doc_type` | `MALFORMED` |
| 7 | `nbf ≤ now < exp` | `NOT_YET_VALID` / `EXPIRED` |
| 8 | (PDF input) SHA-512 of the embedded photo = `photo_sha512` | `PHOTO_MISMATCH` |
| 9 | Revocation status | `REVOKED` |
| 10 | (PDF input) PAdES signature valid | Warning only |

**Where the TST comes from:** in PDF mode it is the embedded `credential.tsr`. In QR mode it is fetched from `GET /api/v1/timestamps/{doc_id}`, a public endpoint that returns no PII. If that is unreachable, the result gets the warning `TIMESTAMP_NOT_CHECKED`.

**Photo in QR mode:** the QR code can't hold the photo, so QR-only results carry the warning `PHOTO_NOT_VERIFIED`. (Online photo retrieval for registered verifiers is deferred.)

**Results:** `VALID`, `VALID_WITH_WARNINGS`, `EXPIRED`, `NOT_YET_VALID`, `REVOKED`, `INVALID_SIGNATURE`, `UNKNOWN_ISSUER`, `TIMESTAMP_INVALID`, `PHOTO_MISMATCH`, `MALFORMED`.

**Response example** (`POST /api/v1/verify/pdf`)
```json
{
  "result": "VALID",
  "checked_at": "2026-12-15T02:10:44Z",
  "checks": {
    "format": "pass", "algorithm": "pass", "issuer": "pass", "signature": "pass",
    "timestamp": "pass", "validity_period": "pass", "photo": "pass",
    "revocation": "pass", "pdf_signature": "pass"
  },
  "warnings": [],
  "document": {
    "doc_id": "c1f6c3c2-6a0e-4b8a-9d55-0f3d2c7e9a11",
    "doc_type": "DRIVERS_LICENCE",
    "licence_number": "DL-7K3P-9Q2M-41",
    "family_name": "Doe",
    "given_names": "Jane Marie",
    "date_of_birth": "1998-04-12",
    "address": { "street": "...", "city": "...", "region": "...", "postal_code": "...", "country": "XX" },
    "licence_classes": ["G"],
    "issue_date": "2026-12-14",
    "expiry_date": "2031-12-14",
    "photo": "data:image/jpeg;base64,..."
  },
  "derived": { "age_years": 28, "age_over_18": true, "age_over_19": true, "age_over_21": true },
  "issuance": {
    "issuer": "Demo Government Authority",
    "kid": "…",
    "signed_at": "2026-12-14T21:58:00Z",
    "timestamp_authority": "Sigstore TSA",
    "timestamped_at": "2026-12-14T21:58:01Z"
  }
}
```
The `derived` age-proof block is **optional** (`ENABLE_AGE_DERIVATION`, on by default). Ages are computed from the **verified** date of birth at verification time.

**Verifier privacy:** uploads are processed **in memory only** and never stored. Revocation is checked against the **bulk signed status list**, not a per-document query, so verifiers' checks aren't tracked document by document. **Verifications are not logged** (D12): no audit entry, and request logs on `/api/v1/verify/*` record only the request ID, status code and latency, never the payload, `doc_id` or client IP.

---

## 9. API Specification (v1)

All endpoints are JSON unless marked otherwise. Auth is `Authorization: Bearer <access-token>`.

| Method | Path | Role | Purpose |
|---|---|---|---|
| POST | `/api/v1/auth/login` | officer/admin/holder | Password login. Returns an MFA challenge for officers and admins |
| POST | `/api/v1/auth/mfa/verify` | officer/admin | TOTP step, returns tokens |
| POST | `/api/v1/auth/refresh` | any authenticated | Rotating refresh token |
| POST | `/api/v1/auth/logout` | any authenticated | Revoke the refresh token |
| POST | `/api/v1/auth/holder/activate` | holder | Activate an account with a one-time code and set a password |
| POST | `/api/v1/issuer/licences` | officer | Issue a driver's licence (multipart: JSON fields + photo) |
| GET | `/api/v1/issuer/licences/{doc_id}` | officer | Issuance metadata and status |
| POST | `/api/v1/issuer/licences/{doc_id}/revoke` | officer | Revoke with a reason code |
| GET | `/api/v1/holder/documents` | holder | List own documents |
| GET | `/api/v1/holder/documents/{doc_id}/pdf` | holder | Download own signed PDF (`application/pdf`) |
| POST | `/api/v1/verify/pdf` | public | Verify an uploaded PDF (multipart) |
| POST | `/api/v1/verify/qr` | public | Verify a JWS string (JSON) or a QR image (multipart) |
| GET | `/api/v1/timestamps/{doc_id}` | public | Timestamp token for QR-mode verification (no PII) |
| GET | `/api/v1/status-list` | public | Signed list of revoked `doc_id`s (`Cache-Control: max-age=3600`) |
| GET | `/.well-known/gov-doc-keys` | public | Trust bundle: Root CA, issuing certificates (JWKS + PEM), TSA roots |
| GET | `/api/v1/admin/audit` | admin | Search and filter the audit log (actor, action, doc_id, time range) |
| GET | `/api/v1/admin/audit/verify` | admin | Verify the hash chain and TSA anchors; reports the first broken link |
| GET | `/api/v1/admin/audit/export` | admin | Export the audit log as JSON Lines |
| POST | `/api/v1/admin/officers` | admin | Create an officer account |
| GET | `/healthz`, `/readyz` | public | Liveness and readiness |

**Token settings:** access tokens are JWTs signed with a **separate** service key (never the document-signing key) and last 15 minutes. Refresh tokens are opaque, rotating, stored hashed, and last 8 hours for officers and 7 days for holders.

---

## 10. Audit Log ✅ Complete & tamper-evident

### 10.1 Events recorded
| Category | Events |
|---|---|
| Authentication | `LOGIN_SUCCESS`, `LOGIN_FAILURE`, `MFA_SUCCESS`, `MFA_FAILURE`, `ACCOUNT_LOCKED`, `LOGOUT`, `TOKEN_REFRESHED`, `HOLDER_ACTIVATED` |
| Documents | `DOCUMENT_ISSUED`, `DOCUMENT_ISSUE_FAILED`, `DOCUMENT_REVOKED`, `DOCUMENT_DOWNLOADED` |
| Timestamps | `TIMESTAMP_OBTAINED`, `TIMESTAMP_FAILED`, `AUDIT_ANCHOR_TIMESTAMPED` |
| Keys | `KEY_GENERATED`, `KEY_LOADED`, `KEY_ROTATED`, `KEY_REVOKED` |
| Admin | `OFFICER_CREATED`, `OFFICER_DISABLED`, `ROLE_CHANGED`, `CONFIG_CHANGED` |
| Service | `SERVICE_STARTED`, `SERVICE_STOPPED` |

### 10.2 Entry format (example: who signed which document, and when)
```json
{
  "seq": 1042,
  "event_id": "0f9e…",
  "timestamp": "2026-12-14T21:58:01.214Z",
  "action": "DOCUMENT_ISSUED",
  "outcome": "SUCCESS",
  "actor": { "user_id": "u-17", "username": "officer.smith", "role": "officer", "mfa": true, "source_ip": "10.0.0.12" },
  "target": { "doc_id": "c1f6c3c2-…", "doc_type": "DRIVERS_LICENCE" },
  "details": {
    "kid": "…",
    "jws_sha512": "…",
    "pdf_sha512": "…",
    "tsa": "Sigstore TSA",
    "tst_serial": "…",
    "tst_gen_time": "2026-12-14T21:58:01Z"
  },
  "request_id": "req-8c1…",
  "prev_hash": "<entry_hash of seq 1041>",
  "entry_hash": "SHA-512(prev_hash || JCS(entry without entry_hash))"
}
```

### 10.3 Integrity & storage
- **Hash chain:** each entry includes the previous entry's hash, so any edit, deletion, or reordering breaks the chain.
- **TSA anchoring:** the head of the chain is timestamped periodically (§6.4), which proves the log existed in that state at that time.
- **Two copies:** an `audit_log` DB table (for queries) and an **append-only JSON Lines file** `logs/audit.jsonl` (rotated daily, with each file's final hash carried into the next).
- **No PII** in the audit log: no names, DOB, addresses, or photos, only IDs and hashes. Officer IP addresses are recorded because they are internal staff accountability data.
- **Access:** admins only, read-only through the API. The application code has no update or delete path for audit entries.
- **Verification tool:** `scripts/verify_audit.py` and `GET /api/v1/admin/audit/verify`.

The **application log** (operational errors and debugging) is kept separate from the audit log and also contains no PII.

---

## 11. Application Security Controls

- **Transport:** TLS 1.3 at the reverse proxy; HSTS.
- **Authentication:** Argon2id; TOTP MFA for officers and admins; lockout after 5 failures with back-off; short-lived JWTs.
- **Authorization:** role-based access control checked on every endpoint. Holders reach only their own documents (IDOR tests).
- **Input:** strict Pydantic models; upload size limits; magic-byte type checks; photos re-encoded; PDFs parsed only to extract embedded files, never rendered or executed; parse timeouts.
- **Rate limiting:** login, MFA, verify, and activation endpoints.
- **Headers:** CSP, `X-Content-Type-Options`, `frame-ancestors 'none'`, `Referrer-Policy`, no-store on sensitive responses.
- **Secrets:** environment variables or mounted secret files only. `.env` and `keys/` are git-ignored.
- **Data at rest:** vault encrypted with AES-256-GCM (vault key from the environment, separate from the signing key passphrase).
- **Supply chain:** pinned dependencies (lock file), with `pip-audit` and `bandit` in CI.

---

## 12. Threat Model (summary)

| Threat | Mitigation |
|---|---|
| Edit values in the PDF | Payload signature fails, or only the signed values are returned |
| Swap the photo | `PHOTO_MISMATCH` |
| Overlay or hidden PDF content | Irrelevant: data comes from the signed payload |
| Forged licence signed with an attacker's key | `UNKNOWN_ISSUER` (doesn't chain to the pinned root) |
| Algorithm confusion | `PS512` allow-list |
| Backdating a document after key compromise | The RFC 3161 TST from an independent TSA proves the real signing time |
| Issuer denies issuing a document | Signature + TST + audit entry naming the officer |
| Insider tampering with the audit log | Hash chain + TSA anchors + file and DB copies |
| Stolen signing-key file | Encrypted PKCS#8, passphrase kept separately, `0600` permissions, rotation and revocation |
| Stolen or cancelled licence | Revocation list + expiry |
| Someone else presents a copied PDF | Photo binding + visual check (device binding deferred) |
| Brute-force login | Argon2id, lockout, rate limiting, MFA |
| Tracking where people use their licence | Bulk status list; verifications are never logged |

---

## 13. Technology Stack

| Layer | Choice |
|---|---|
| Language | Python 3.12+ |
| Framework | **FastAPI** + Pydantic v2, Uvicorn |
| Database | SQLite (development) / PostgreSQL (production) via SQLAlchemy 2 + Alembic |
| Crypto | `cryptography` (RSA-PSS, AES-GCM, X.509, encrypted PKCS#8) |
| JCS canonicalization | `rfc8785` |
| Trusted timestamps | `pyHanko` / `pyhanko-certvalidator` (RFC 3161 client + validation), `asn1crypto` |
| PDF | `reportlab` (render), `pyHanko` (PAdES-B-T), `pypdf` (extract) |
| QR | `qrcode` (generate), `pyzbar` / OpenCV (decode uploads) |
| Auth | `argon2-cffi`, `pyotp`, `PyJWT` |
| Rate limiting | `slowapi` |
| Test UI | Jinja2 (dev only, behind `ENABLE_TEST_UI`) |
| Testing / quality | `pytest`, `httpx`, `hypothesis`, `ruff`, `mypy`, `bandit`, `pip-audit` |
| Packaging | Docker + docker-compose (app + PostgreSQL) |

---

## 14. Project Structure

```
Project/
├── APPROACH_AND_SPECIFICATION.md
├── README.md
├── pyproject.toml
├── .env.example
├── Dockerfile
├── docker-compose.yml
├── app/
│   ├── main.py                 # app factory; mounts API (+ /ui if enabled)
│   ├── core/                   # config, logging, security headers, errors (RFC 9457)
│   ├── auth/                   # login, MFA, JWT, RBAC dependencies
│   ├── crypto/                 # canonical.py, jws.py, signer.py (Signer interface), pki.py, trust.py
│   ├── timestamp/              # tsa_client.py, tst_validate.py
│   ├── pdf/                    # render.py, embed.py, pades.py, extract.py
│   ├── qr/                     # encode.py, decode.py
│   ├── services/               # issuance, verification, revocation, vault, audit
│   ├── api/v1/                 # auth, issuer, holder, verify, status, keys, admin, health
│   ├── schemas/                # payload v1, driver's licence, API request/response models
│   ├── db/                     # models, session, alembic migrations
│   └── web/                    # OPTIONAL test UI: templates/, static/, routes.py
├── scripts/
│   ├── init_pki.py             # create Root CA + issuing cert (encrypted key files)
│   ├── create_admin.py
│   └── verify_audit.py
├── keys/                       # git-ignored: encrypted keys + certs
├── logs/                       # git-ignored: audit.jsonl, app.log
└── tests/
    ├── unit/
    ├── integration/
    └── security/
```
*(The empty `app.py` at the root will be replaced by `app/main.py`.)*

---

## 15. Milestones & Acceptance Criteria

| # | Milestone | Done when… |
|---|---|---|
| M1 | **Project skeleton**: config, Docker, DB, health checks, error format, logging | `docker compose up` serves `/healthz`; CI runs lint and tests |
| M2 | **Crypto core**: PKI init, encrypted key file, `Signer`, JCS, JWS sign/verify, trust store | Unit tests pass, including the tamper cases in §16 |
| M3 | **Timestamps + issuance**: TSA client, licence schema, PDF render, embedding, QR, PAdES-B-T | Issued PDF shows as signed in Adobe; TST validates; QR decodes back to the JWS |
| M4 | **Verification API**: PDF and QR modes, all result states, age derivation | Each result state in §8.3 is reproduced by a test fixture |
| M5 | **Audit log**: events, hash chain, JSONL file, TSA anchoring, verification tool | Tampering with any entry is detected; "who issued doc X, when" can be answered |
| M6 | **Auth, RBAC, holder API, revocation, vault** | Officer MFA works; IDOR tests pass; revoked document returns `REVOKED`; vault encrypted |
| M7 | **Hardening + test UI**: rate limits, headers, scans; Jinja2 test pages | Clean `bandit` / `pip-audit`; OWASP API Top 10 checklist reviewed |
| M8 | **Demo & documentation** | End-to-end: issue → download → verify (PDF + QR) → revoke → verify fails → audit trail shown |

---

## 16. Test Plan (key security cases)

- Change one payload character → `INVALID_SIGNATURE`
- Change one signature byte → `INVALID_SIGNATURE`
- Licence signed by a self-made RSA-4096 key and certificate → `UNKNOWN_ISSUER`
- `alg` set to `none`, `RS256`, or `HS512` → rejected
- TST from a different document, altered TST, or TST from an untrusted TSA → `TIMESTAMP_INVALID`
- Certificate revoked at time T: document timestamped before T → valid; after T → invalid
- Replace the embedded photo → `PHOTO_MISMATCH`
- Edit only the visible PDF text → signed values returned + PAdES warning
- Re-save the PDF in another tool → `VALID_WITH_WARNINGS`
- Expired, not-yet-valid, and revoked → the matching states
- Oversized, corrupt, or non-PDF upload, or a malicious QR string → `MALFORMED`, no crash (fuzzed with `hypothesis`)
- Holder A requests holder B's PDF → 404
- TSA unavailable → issuance returns 503, nothing issued, `TIMESTAMP_FAILED` logged
- Edit, delete, or reorder an audit row → chain verification fails at that `seq`
- Wrong key passphrase at startup → service refuses to start (readiness fails)

---

## 17. Decision Log

| # | Decision | Status |
|---|---|---|
| D1 | Sign a canonical JSON payload (JWS), not a hash of extracted PDF text | ✅ Agreed |
| D2 | RSA-PSS 4096 / SHA-512 (`PS512`) | ✅ Agreed |
| D3 | FastAPI, standalone REST microservice, API-first; Jinja2 for testing only | ✅ Agreed |
| D4 | Prototype document type: driver's licence only, with all basic details including photo | ✅ Agreed |
| D5 | Age proof: optional derived `age_over_*` flags | ✅ Agreed (optional) |
| D6 | Holder-consent selective disclosure (email on scan) | 🔜 Future |
| D7 | Registered verifiers | 🔜 Future |
| D8 | Signing key in an encrypted local file; SoftHSM later behind the `Signer` interface | ✅ Agreed |
| D9 | No dual-officer approval for now | ✅ Agreed (future option) |
| D10 | RFC 3161 trusted timestamps required; complete hash-chained audit log | ✅ Agreed |
| D11 | Mobile scanner app | 🔜 Future |
| D12 | Verification events are **not** logged (holder privacy) | ✅ Agreed |
| D13 | TSAs: free, non-commercial, independent, open-source preferred. Sigstore TSA primary, FreeTSA fallback; no commercial TSAs (§6.4) | ✅ Agreed |

### Remaining points to confirm
None. All decisions are recorded.

---

## 18. Sign-off

| Item | Status |
|---|---|
| Decisions D1–D13 | ✅ Recorded |
| **Green signal to start development** | ⏳ **Pending** |
