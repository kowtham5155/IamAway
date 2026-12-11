import pytest

from iamaway.utils.validation import (
    ValidationError,
    validate_existing_file,
    validate_pin,
    validate_recovery_code,
)


@pytest.mark.parametrize("pin", ["1234", "12345", "123456"])
def test_validate_pin_accepts_four_to_six_ascii_digits(pin):
    assert validate_pin(pin) == pin


@pytest.mark.parametrize("pin", ["", "123", "1234567", "12a456", "１２３４"])
def test_validate_pin_rejects_invalid_values(pin):
    with pytest.raises(ValidationError):
        validate_pin(pin)


def test_validate_recovery_code():
    assert validate_recovery_code("one-time-code") == "one-time-code"


@pytest.mark.parametrize("code", ["", "  ", " padded ", "x" * 257, None])
def test_validate_recovery_code_rejects_invalid_values(code):
    with pytest.raises(ValidationError):
        validate_recovery_code(code)


def test_validate_existing_file(tmp_path):
    target = tmp_path / "sample.txt"
    target.write_text("hello", encoding="utf-8")

    assert validate_existing_file(target, max_bytes=5) == target.resolve()


def test_validate_existing_file_rejects_missing_and_oversized(tmp_path):
    with pytest.raises(ValidationError):
        validate_existing_file(tmp_path / "missing.txt")

    target = tmp_path / "large.txt"
    target.write_text("too large", encoding="utf-8")
    with pytest.raises(ValidationError):
        validate_existing_file(target, max_bytes=2)
