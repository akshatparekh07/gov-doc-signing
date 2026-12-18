#!/usr/bin/env python3
"""Create the PKI: offline Root CA + issuing certificate (encrypted key files).

    SIGNING_KEY_PASSPHRASE=... python scripts/init_pki.py [--keys-dir keys] [--with-dev-tsa]
    python scripts/init_pki.py --rotate --root-key /safe/place/root.key.pem   # new issuing cert

The Root CA private key is written to <keys-dir>/offline-root/ -- MOVE IT OFF THE SERVER and keep it
separate. Only the Root *certificate* (keys/root.pem) is pinned in the trust store.
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.crypto import pki  # noqa: E402
from app.crypto.bootstrap import init_pki, issue_signing_cert  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--keys-dir", default=os.environ.get("KEYS_DIR", "keys"))
    ap.add_argument("--bits", type=int, default=4096)
    ap.add_argument("--with-dev-tsa", action="store_true",
                    help="also create a local dev TSA (offline development only; not independent)")
    ap.add_argument("--rotate", action="store_true", help="issue a new signing certificate under the existing Root")
    ap.add_argument("--root-key", help="path to the offline Root CA key (needed for --rotate)")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()

    keys = Path(a.keys_dir)
    pw = os.environ.get("SIGNING_KEY_PASSPHRASE") or getpass.getpass("Signing-key passphrase: ")
    if len(pw) < 12:
        print("passphrase must be at least 12 characters", file=sys.stderr)
        return 2
    if a.rotate:
        if not a.root_key:
            print("--rotate needs --root-key", file=sys.stderr)
            return 2
        rpw = os.environ.get("ROOT_KEY_PASSPHRASE") or getpass.getpass("Root key passphrase: ")
        root_key = pki.load_encrypted_key(Path(a.root_key), rpw)
        root_cert = pki.load_cert(keys / "root.pem")
        out = issue_signing_cert(keys, root_key, root_cert, pw, a.bits)
        print(f"New issuing certificate kid={out['kid']}. Restart the service; the previous certificate "
              f"stays in {keys}/issuing/ so old documents keep verifying.")
        return 0
    if (keys / "root.pem").exists() and not a.force:
        print(f"{keys}/root.pem already exists; use --force to overwrite (this orphans issued documents)",
              file=sys.stderr)
        return 1
    out = init_pki(keys, pw, root_passphrase=os.environ.get("ROOT_KEY_PASSPHRASE"), bits=a.bits,
                   with_dev_tsa=a.with_dev_tsa)
    print("PKI created:")
    for k, v in out.items():
        print(f"  {k}: {v}")
    print(f"\nIMPORTANT: move {out['root_key_dir']}/root.key.pem to offline storage and delete it from this host.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
