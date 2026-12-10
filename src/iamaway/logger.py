"""Logging configuration for IamAway."""

import logging
import re
from logging.handlers import RotatingFileHandler

from iamaway.paths import get_log_path, ensure_app_directories

MAX_LOG_SIZE = 1_000_000
BACKUP_COUNT = 5

SECRET_PATTERNS = [
    re.compile(
        r"(?i)(password|token|secret|api_key)\s*[:=]\s*['\"]?[^'\"\s,;]+"
    ),
]


def redact_secrets(message: str) -> str:
    """Redact common secret values before logging."""
    for pattern in SECRET_PATTERNS:
        message = pattern.sub(r"\1=[REDACTED]", message)
    return message


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = redact_secrets(record.getMessage())
            record.args = ()
        except Exception:
            record.msg = "[LOG MESSAGE REDACTED]"
            record.args = ()
        return True


def setup_logging(
    level: int = logging.INFO,
    log_to_console: bool = True
) -> logging.Logger:
    ensure_app_directories()

    logger = logging.getLogger("iamaway")
    logger.setLevel(level)
    logger.propagate = False

    if logger.handlers:
        return logger

    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )

    file_handler = RotatingFileHandler(
        get_log_path(),
        maxBytes=MAX_LOG_SIZE,
        backupCount=BACKUP_COUNT,
        encoding="utf-8"
    )
    file_handler.setFormatter(formatter)
    file_handler.addFilter(RedactingFilter())
    logger.addHandler(file_handler)

    if log_to_console:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        console_handler.addFilter(RedactingFilter())
        logger.addHandler(console_handler)

    return logger


def get_logger(name: str = "iamaway") -> logging.Logger:
    if not logging.getLogger("iamaway").handlers:
        setup_logging()

    if name == "iamaway":
        return logging.getLogger("iamaway")

    if name.startswith("iamaway."):
        return logging.getLogger(name)

    return logging.getLogger(f"iamaway.{name}")
