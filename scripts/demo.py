#!/usr/bin/env python3
"""Milestone M8 demo, driven purely through the REST API:
issue -> holder download -> verify (PDF + QR + JWS) -> revoke -> verify fails -> audit trail.

    python scripts/demo.py --base http://localhost:8000 --admin admin.root --admin-password '...' --admin-totp <secret>
"""
from __future__ import annotations

import argparse
import io
import json
import secrets
import sys
import time
from pathlib import Path

import httpx
import pyotp
from PIL import Image, ImageDraw

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.pdf.extract import extract_credential  # noqa: E402
from app.qr import codec  # noqa: E402


def step(n, text):
    print(f"\n[{n}] {text}")


def photo() -> bytes:
    im = Image.new("RGB", (300, 400), (200, 210, 225))
    d = ImageDraw.Draw(im)
    d.ellipse((90, 70, 210, 210), fill=(150, 120, 100))
    d.rectangle((60, 230, 240, 400), fill=(60, 80, 120))
    d.text((70, 20), "SPECIMEN PHOTO", fill=(120, 0, 0))
    b = io.BytesIO()
    im.save(b, "JPEG")
    return b.getvalue()


def login_mfa(c, user, pw, secret):
    r = c.post("/api/v1/auth/login", json={"username": user, "password": pw}).json()
    # TOTP codes are single-use per 30 s step; wait for the next step if we just used this one
    period = r.get("mfa_period_s", 30)
    code = pyotp.HOTP(secret).at(int(time.time()) // period)
    r = c.post("/api/v1/auth/mfa/verify", json={"mfa_token": r["mfa_token"], "code": code})
    r.raise_for_status()
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://localhost:8000")
    ap.add_argument("--admin", required=True)
    ap.add_argument("--admin-password", required=True)
    ap.add_argument("--admin-totp", required=True)
    ap.add_argument("--out", default="demo-output")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(exist_ok=True)
    c = httpx.Client(base_url=a.base, timeout=60)

    step(1, "Admin logs in (password + TOTP) and creates an officer")
    admin = login_mfa(c, a.admin, a.admin_password, a.admin_totp)
    suffix = secrets.token_hex(3)
    o = c.post("/api/v1/admin/officers", headers=admin,
               json={"username": f"officer.{suffix}", "password": "Officer-Passw0rd-1"})
    o.raise_for_status()
    ocfg = o.json()
    time.sleep(1)
    officer = login_mfa(c, ocfg["username"], "Officer-Passw0rd-1", ocfg["totp_secret"])

    step(2, "Officer issues a driver's licence (photo + data, multipart)")
    data = {"family_name": "Doe", "given_names": "Jane Marie", "date_of_birth": "1998-04-12",
            "address": {"street": "123 Example Street, Unit 4", "city": "Sampletown", "region": "Demo Province",
                        "postal_code": "A1A 1A1", "country": "XX"},
            "licence_classes": ["G"], "sex": "F", "height_cm": 168, "eye_colour": "BRN",
            "conditions": ["CORRECTIVE_LENSES"]}
    r = c.post("/api/v1/issuer/licences", headers=officer,
               data={"data": json.dumps(data)}, files={"photo": ("p.jpg", photo(), "image/jpeg")})
    r.raise_for_status()
    iss = r.json()
    print(f"    doc_id={iss['doc_id']} licence_number={iss['licence_number']} "
          f"timestamped_by={iss['timestamp_authority']} at {iss['timestamped_at']} (QR v{iss['qr_version']})")

    step(3, "Holder activates the account with the one-time code and downloads the signed PDF")
    hu, hp = f"jane.{suffix}", "Holder-Passw0rd-1"
    c.post("/api/v1/auth/holder/activate", json={"activation_code": iss["activation_code"], "username": hu,
                                                 "password": hp}).raise_for_status()
    tok = c.post("/api/v1/auth/login", json={"username": hu, "password": hp}).json()["access_token"]
    holder = {"Authorization": f"Bearer {tok}"}
    pdf = c.get(iss["pdf_download_path"], headers=holder).content
    (out / "licence-SPECIMEN.pdf").write_bytes(pdf)
    print(f"    saved {out / 'licence-SPECIMEN.pdf'} ({len(pdf)//1024} KiB)")

    def show(label, resp):
        b = resp.json()
        print(f"    {label}: {b['result']}  checks={b['checks']}  warnings={[w['code'] for w in b['warnings']]}")
        return b

    step(4, "A verifier (no login) checks the PDF, the QR image and the raw JWS")
    v = show("PDF ", c.post("/api/v1/verify/pdf", files={"file": ("l.pdf", pdf, "application/pdf")}))
    print(f"    verified data -> {v['document']['given_names']} {v['document']['family_name']}, "
          f"age_over_21={v['derived']['age_over_21']}")
    jws = extract_credential(pdf).jws
    png, ver = codec.qr_png(codec.jws_to_qr_bytes(jws))
    (out / "licence-qr.png").write_bytes(png)
    show("QR  ", c.post("/api/v1/verify/qr", files={"image": ("qr.png", png, "image/png")}))
    show("JWS ", c.post("/api/v1/verify/qr", json={"jws": jws}))

    step(5, "Officer revokes the licence; the same PDF now fails")
    c.post(f"/api/v1/issuer/licences/{iss['doc_id']}/revoke", headers=officer, json={"reason": "LOST"}).raise_for_status()
    v = show("PDF ", c.post("/api/v1/verify/pdf", files={"file": ("l.pdf", pdf, "application/pdf")}))
    assert v["result"] == "REVOKED"

    step(6, "Admin reads the audit trail for this document and verifies the hash chain")
    e = c.get("/api/v1/admin/audit", headers=admin, params={"doc_id": iss["doc_id"]}).json()["entries"]
    for x in reversed(e):
        who = (x["actor"] or {}).get("username")
        print(f"    #{x['seq']:<4} {x['timestamp']}  {x['action']:<22} by {who}")
    rep = c.get("/api/v1/admin/audit/verify", headers=admin).json()
    print(f"    chain ok={rep['ok']} entries={rep['entries']} anchors={rep['anchors_checked']}")
    assert rep["ok"]
    print("\nDemo complete.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
