import json
import logging
import re
import sys
from contextvars import ContextVar
from datetime import datetime, timezone

request_id_ctx: ContextVar[str] = ContextVar("request_id", default="-")

_LOG_SECRET_PATTERNS = [
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"\blg_(?:live|rt)_[A-Za-z0-9_-]{6,}"), "[REDACTED_LG_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{12,}"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bxkeysib-[A-Za-z0-9_-]{12,}"), "[REDACTED_BREVO_KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "[REDACTED_JWT]"),
]


def _redact_log_text(msg: str) -> str:
    out = msg
    for rx, repl in _LOG_SECRET_PATTERNS:
        out = rx.sub(repl, out)
    return out


class JsonFormatter(logging.Formatter):
    """Structured JSON logger that redacts secrets and never logs unredacted payloads."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "request_id": request_id_ctx.get("-"),
            "message": _redact_log_text(record.getMessage()),
        }
        if record.exc_info:
            payload["exception"] = _redact_log_text(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root.handlers = [handler]
    # Prevent third-party HTTP libraries from logging request URLs/headers at INFO
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
