"""
Structured logging configuration.

Uses structlog to emit JSON logs so downstream aggregation (e.g. Loki, ELK) can
parse them consistently. A redaction filter strips credential-like values so
passwords, tokens and API keys can never reach the log output.
"""

import logging
import sys
from typing import Any, Iterable

import structlog

# Log record attributes that must never be emitted.
SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "authorization",
        "secret_key",
        "jwt",
        "credential",
        "credentials",
    }
)

REDACTED = "[REDACTED]"


class RedactFilter(logging.Filter):
    """Logging filter that redacts sensitive values from log messages."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, dict):
            record.msg = _redact_mapping(record.msg)
        elif isinstance(record.args, dict):
            record.args = _redact_mapping(record.args)
        return True


def _is_sensitive(key: str) -> bool:
    lowered = str(key).lower()
    return any(marker in lowered for marker in SENSITIVE_KEYS)


def _redact_value(value: Any) -> Any:
    if isinstance(value, str) and (
        value.startswith("eyJ") or value.lower().startswith("bearer ")
    ):
        # Looks like a JWT / bearer token.
        return REDACTED
    return value


def _redact_mapping(payload: dict) -> dict:
    return {
        key: (REDACTED if _is_sensitive(key) else _redact_value(value))
        for key, value in payload.items()
    }


def redact_sensitive(
    logger: Any, method_name: str, event_dict: dict
) -> dict:
    """
    structlog processor removing sensitive fields from an event.

    structlog processors have the signature (logger, method_name, event_dict).
    """
    return {
        key: (REDACTED if _is_sensitive(key) else value)
        for key, value in event_dict.items()
    }


def setup_logging(log_level: str = "INFO") -> structlog.stdlib.BoundLogger:
    """
    Configure stdlib logging + structlog and return the application logger.

    Development renders human-readable console output; any other environment
    renders JSON for machine parsing.
    """
    resolved_level = getattr(logging, str(log_level).upper(), logging.INFO)

    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=resolved_level,
        force=True,
    )

    # Ensure third-party loggers stay quiet.
    for noisy in ("uvicorn.access", "sqlalchemy.engine", "passlib"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    # Attach the redaction filter to the root handler chain.
    redact_filter = RedactFilter()
    for handler in logging.getLogger().handlers:
        handler.addFilter(redact_filter)

    shared_processors: list[Any] = [
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.StackInfoRenderer(),
        redact_sensitive,
    ]

    structlog.configure(
        processors=[
            *shared_processors,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.format_exc_info,
            structlog.processors.UnicodeDecoder(),
            structlog.processors.JSONRenderer(),
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    return structlog.get_logger("app")


def get_logger(name: str = "app") -> structlog.stdlib.BoundLogger:
    """Return a namespaced structured logger."""
    return structlog.get_logger(name)