"""Logging setup with redaction of raw byte arguments and secrets."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Any

from .secret import SecretBytes


def _redact(value: Any) -> Any:
    if isinstance(value, SecretBytes):
        return "<redacted>"
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"<bytes:{len(value)}>"
    return value


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, (bytes, bytearray, memoryview, SecretBytes)):
            record.msg = _redact(record.msg)
        if isinstance(record.args, dict):
            record.args = {k: _redact(v) for k, v in record.args.items()}
        elif record.args:
            record.args = tuple(_redact(a) for a in record.args)
        return True


def setup_logging(component: str, log_dir: Path | None = None, level: int = logging.INFO) -> logging.Logger:
    root = logging.getLogger()
    root.setLevel(level)
    for handler in list(root.handlers):
        root.removeHandler(handler)
    formatter = logging.Formatter(f"%(asctime)s %(levelname)s [{component}] %(name)s: %(message)s")
    redactor = RedactingFilter()
    # A supervised child's stderr is already a capture file (crash output only); echoing there duplicates the log.
    if log_dir is None or sys.stderr.isatty():
        stream = logging.StreamHandler(sys.stderr)
        stream.setFormatter(formatter)
        stream.addFilter(redactor)
        root.addHandler(stream)
    if log_dir is not None:
        log_dir.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_dir / f"{component}.log")
        file_handler.setFormatter(formatter)
        file_handler.addFilter(redactor)
        root.addHandler(file_handler)
    for noisy in ("aiohttp.access", "uvicorn.access"):
        logging.getLogger(noisy).disabled = True
    logging.getLogger("uvicorn.error").setLevel(logging.WARNING)
    return logging.getLogger(component)
