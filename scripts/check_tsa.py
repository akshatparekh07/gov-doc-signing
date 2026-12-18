#!/usr/bin/env python3
"""Pre-flight check for the public TSAs (spec 6.4: "check that both endpoints accept SHA-512 and are reachable").

    python scripts/check_tsa.py [url ...]            # defaults to TSA_URLS / the two public TSAs
    python scripts/check_tsa.py --save-roots keys/tsa_roots   # write the certs found in each token as candidates

For every endpoint it sends a SHA-512 request, prints the TSA status, signature algorithm, certificate chain
in the token and whether it chains to a root already pinned in keys/tsa_roots/. It does NOT pin anything
automatically: compare the root fingerprints with the TSA's published certificates (out of band) before
copying a root into keys/tsa_roots/.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx  # noqa: E402
from asn1crypto import tsp  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402

from app.crypto.trust import TrustStore  # noqa: E402
from app.timestamp.tsa_client import build_request  # noqa: E402
from app.timestamp.tst_validate import TimestampInvalid, validate_tst  # noqa: E402

DEFAULTS = ["https://timestamp.sigstore.dev/api/v1/timestamp", "https://freetsa.org/tsr"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("urls", nargs="*")
    ap.add_argument("--keys-dir", default=os.environ.get("KEYS_DIR", "keys"))
    ap.add_argument("--save-roots", help="directory to write the CA-looking certs seen in the tokens to")
    a = ap.parse_args()
    urls = a.urls or [u for u in os.environ.get("TSA_URLS", "").split(",") if u.startswith("http")] or DEFAULTS
    roots = TrustStore(Path(a.keys_dir)).tsa_roots
    bad = 0
    for url in urls:
        digest = hashlib.sha512(b"gov-doc tsa pre-flight").digest()
        req, _ = build_request(digest, "sha512")
        print(f"\n== {url}")
        try:
            r = httpx.post(url, content=req, headers={"Content-Type": "application/timestamp-query"}, timeout=20)
            r.raise_for_status()
            resp = tsp.TimeStampResp.load(r.content)
            status = resp["status"]["status"].native
            print(f"  HTTP {r.status_code}; TSA status: {status}")
            if status not in ("granted", "granted_with_mods"):
                bad += 1
                continue
            token = resp["time_stamp_token"].dump()
            sd = resp["time_stamp_token"]["content"]
            certs = [x509.load_der_x509_certificate(c.chosen.dump()) for c in sd["certificates"]]
            si = sd["signer_infos"][0]
            print(f"  signature algorithm: {si['signature_algorithm'].signature_algo} / "
                  f"digest {si['digest_algorithm']['algorithm'].native}")
            for c in certs:
                print(f"  cert: {c.subject.rfc4514_string()}  sha256={c.fingerprint(hashes.SHA256()).hex()}")
            try:
                info = validate_tst(token, digest, roots)
                print(f"  OK: chains to a pinned TSA root; gen_time={info.gen_time.isoformat()}")
            except TimestampInvalid as e:
                print(f"  NOT TRUSTED YET: {e}\n  -> verify a root out-of-band, then copy it to {a.keys_dir}/tsa_roots/")
                bad += 1
            if a.save_roots:
                d = Path(a.save_roots)
                d.mkdir(parents=True, exist_ok=True)
                for c in certs:
                    p = d / f"candidate-{c.fingerprint(hashes.SHA256()).hex()[:16]}.pem"
                    p.write_bytes(c.public_bytes(serialization.Encoding.PEM))
        except Exception as e:  # noqa: BLE001
            print(f"  FAILED: {type(e).__name__}: {e}")
            bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
