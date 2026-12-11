"""Small input-validation helpers shared by IamAway."""
import re
from pathlib import Path

_PIN_PATTERN = re.compile(r"^[0-9]{4,6}$")


class ValidationError(ValueError):
    """Raised when an input does not meet IamAway validation rules."""


def validate_pin(value: str) -> str:
    """Return a valid 4-6 digit ASCII owner PIN or raise ValidationError."""
    if not isinstance(value, str) or not _PIN_PATTERN.fullmatch(value):
        raise ValidationError("PIN must contain 4 to 6 digits.")
    return value


def validate_recovery_code(value: str) -> str:
    """Validate recovery-code input without exposing its value."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("Recovery code must not be empty.")
    if len(value) > 256 or value != value.strip():
        raise ValidationError("Recovery code has an invalid format.")
    return value


def validate_existing_file(
    value: str | Path, *, max_bytes: int | None = None
) -> Path:
    """Resolve an existing regular file and optionally enforce a size limit."""
    try:
        path = Path(value).expanduser().resolve(strict=True)
    except (TypeError, OSError) as exc:
        raise ValidationError(
            "File does not exist or cannot be accessed."
        ) from exc
    if not path.is_file():
        raise ValidationError("Path must refer to a regular file.")
    if max_bytes is not None:
        if type(max_bytes) is not int or max_bytes < 0:
            raise ValidationError(
                "Maximum file size must be a non-negative integer."
            )
        try:
            if path.stat().st_size > max_bytes:
                raise ValidationError("File exceeds the permitted size.")
        except OSError as exc:
            raise ValidationError("Unable to inspect file.") from exc
    return path


__all__ = [
    "ValidationError", "validate_pin", "validate_recovery_code",
    "validate_existing_file",
]
