#!/usr/bin/env python3
"""Tiny RFC 3161 HTTP server around the local dev TSA (offline development only).

    python scripts/dev_tsa_server.py --port 3004     # then TSA_URLS=http://localhost:3004/timestamp
(For a more realistic dev setup run the open-source sigstore/timestamp-authority container instead.)
Never used for "real" demo issuance: it is NOT independent of the issuer.
"""
from __future__ import annotations

import argparse
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.timestamp.dev_tsa import LocalDevTSA  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=3004)
    ap.add_argument("--keys-dir", default=os.environ.get("KEYS_DIR", "keys"))
    a = ap.parse_args()
    tsa = LocalDevTSA.from_files(Path(a.keys_dir) / "dev_tsa", os.environ["SIGNING_KEY_PASSPHRASE"])

    class H(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            out = tsa.request(body)
            self.send_response(200)
            self.send_header("Content-Type", "application/timestamp-reply")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    print(f"dev TSA on http://127.0.0.1:{a.port}/timestamp")
    HTTPServer(("127.0.0.1", a.port), H).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
