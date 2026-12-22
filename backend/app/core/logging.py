"""Structured JSON logging configuration with automatic sensitive data masking."""

import json
import logging
import re
import sys
from datetime import datetime, timezone
from typing import Any, Dict

_UTR_RE = re.compile(r"\b(\d{8,14})(\d{4})\b")
_PHONE_RE = re.compile(r"(\+91[\-\s]?)?[6-9]\d{5}(\d{4})\b")
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)


def mask_sensitive_log_text(text: str) -> str:
    """Mask UTRs, Indian mobile numbers, and Bearer tokens in log messages."""
    masked = _BEARER_RE.sub(r"\1***REDACTED***", text)
    masked = _PHONE_RE.sub(r"******\2", masked)
    masked = _UTR_RE.sub(r"********\2", masked)
    return masked


class StructuredJsonFormatter(logging.Formatter):
    """Formats log records as single-line JSON with PII/secret masking."""

    def format(self, record: logging.LogRecord) -> str:
        payload: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": mask_sensitive_log_text(record.getMessage()),
        }
        if hasattr(record, "extra_fields") and isinstance(record.extra_fields, dict):
            payload.update(record.extra_fields)
        if record.exc_info:
            payload["exception"] = mask_sensitive_log_text(
                self.formatException(record.exc_info)
            )
        return json.dumps(payload, default=str)


def setup_logging(level: str = "INFO") -> None:
    """Configure root and uvicorn loggers with structured JSON formatting."""
    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, level.upper(), logging.INFO))

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(StructuredJsonFormatter())

    root_logger.handlers.clear()
    root_logger.addHandler(handler)


def get_logger(name: str) -> logging.Logger:
    """Return a module-scoped logger."""
    return logging.getLogger(name)
