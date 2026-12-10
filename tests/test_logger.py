import logging

from iamaway.logger import (
    get_logger,
    redact_secrets,
    setup_logging,
)


def test_secret_redaction():
    message = "password=hello123 token=abc123"
    result = redact_secrets(message)

    assert "hello123" not in result
    assert "abc123" not in result
    assert "[REDACTED]" in result


def test_setup_logging(tmp_path, monkeypatch):
    from iamaway import logger as logger_module

    log_path = tmp_path / "iamaway.log"
    monkeypatch.setattr(logger_module, "get_log_path", lambda: log_path)
    monkeypatch.setattr(
        logger_module,
        "ensure_app_directories",
        lambda: None
    )

    logger = logging.getLogger("iamaway")
    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
        handler.close()

    logger = setup_logging(log_to_console=False)
    logger.info("Test log message")

    for handler in logger.handlers:
        handler.flush()

    assert log_path.exists()
    assert "Test log message" in log_path.read_text(encoding="utf-8")


def test_get_logger():
    logger = get_logger("test")
    assert logger.name == "iamaway.test"
