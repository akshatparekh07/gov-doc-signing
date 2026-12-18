"""Application logging (no PII). Request ID is attached to every line."""
from __future__ import annotations

import contextvars
import logging
import sys
from pathlib import Path

request_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="-")


class _RequestIdFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = request_id_var.get()
        return True


def setup_logging(logs_dir: Path | None = None, level: int = logging.INFO) -> None:
    root = logging.getLogger()
    root.setLevel(level)
    fmt = logging.Formatter("%(asctime)s %(levelname)s [%(request_id)s] %(name)s: %(message)s")
    for h in list(root.handlers):
        if getattr(h, "_gdoc", False):
            root.removeHandler(h)
    sh = logging.StreamHandler(sys.stderr)
    sh._gdoc = True  # type: ignore[attr-defined]
    sh.setFormatter(fmt)
    sh.addFilter(_RequestIdFilter())
    root.addHandler(sh)
    if logs_dir:
        logs_dir.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(logs_dir / "app.log")
        fh._gdoc = True  # type: ignore[attr-defined]
        fh.setFormatter(fmt)
        fh.addFilter(_RequestIdFilter())
        root.addHandler(fh)
    # never log request bodies / client addresses from the access logger on verify
    logging.getLogger("uvicorn.access").disabled = True
