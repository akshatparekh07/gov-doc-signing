#!/usr/bin/env python3
"""OFFLINE step of issuing-key rotation: sign a CSR with the Root CA key.

Run this on the machine that holds the Root CA private key (not the server).

    python scripts/sign_csr.py --csr request.csr.pem --root-cert keys/root.pem \
        --root-key /secure/root.key.pem --out issuing.cert.pem

The Root key passphrase is read from ROOT_KEY_PASSPHRASE or asked for interactively.
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.crypto import bootstrap, pki  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csr", required=True, type=Path)
    ap.add_argument("--root-cert", required=True, type=Path)
    ap.add_argument("--root-key", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--years", type=int, default=2)
    ap.add_argument("--min-bits", type=int, default=4096)
    a = ap.parse_args()
    if a.years < 1 or a.years > 5:
        print("--years must be between 1 and 5", file=sys.stderr)
        return 2
    pw = os.environ.get("ROOT_KEY_PASSPHRASE") or getpass.getpass("Root CA key passphrase: ")
    root_key = pki.load_encrypted_key(a.root_key, pw)
    root_cert = pki.load_cert(a.root_cert)
    try:
        cert = bootstrap.sign_issuing_csr(a.csr.read_bytes(), root_key, root_cert, years=a.years,
                                          min_bits=a.min_bits)
    except ValueError as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    a.out.write_bytes(pki.cert_to_pem(cert))
    print(f"wrote {a.out}  (valid until {cert.not_valid_after_utc:%Y-%m-%d}, kid {pki.thumbprint(cert)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
