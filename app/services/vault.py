"""Document vault: PDFs and photos encrypted at rest with AES-256-GCM."""
from __future__ import annotations

import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class Vault:
    def __init__(self, directory: Path, key: bytes):
        if len(key) != 32:
            raise ValueError("vault key must be 32 bytes")
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self._aes = AESGCM(key)

    def _path(self, name: str) -> Path:
        if "/" in name or "\\" in name or name.startswith("."):
            raise ValueError("bad vault name")
        return self.dir / name

    def put(self, name: str, data: bytes) -> None:
        nonce = os.urandom(12)
        blob = nonce + self._aes.encrypt(nonce, data, name.encode())  # name bound as AAD
        p = self._path(name)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(blob)

    def get(self, name: str) -> bytes:
        blob = self._path(name).read_bytes()
        return self._aes.decrypt(blob[:12], blob[12:], name.encode())

    def delete(self, name: str) -> None:
        self._path(name).unlink(missing_ok=True)
