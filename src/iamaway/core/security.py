"""Owner authentication with DPAPI-protected credential storage."""

import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

from iamaway.paths import get_app_data_dir
from iamaway.monitoring.events import record_event
from iamaway.utils.encryption import encrypt, decrypt

AUTH_FILE = get_app_data_dir() / "owner_auth.json"
ITERATIONS = 600_000
SALT_SIZE = 16
MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 30
AUTH_MAGIC = b"IAMAWAY-DPAPI-V1\n"


class AuthenticationError(Exception):
    """Raised when owner authentication fails."""


def _hash_secret(secret: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", secret.encode("utf-8"), salt, ITERATIONS
    )


def _validate_pin(pin: str) -> None:
    if (
        not isinstance(pin, str)
        or not pin.isascii()
        or not pin.isdigit()
        or not 4 <= len(pin) <= 6
    ):
        raise AuthenticationError("PIN must contain 4 to 6 digits.")


def _validate_auth_record(record: dict) -> None:
    if not isinstance(record, dict):
        raise AuthenticationError("Authentication data is invalid.")

    iterations = record.get("iterations")

    if (
        record.get("algorithm") != "pbkdf2_sha256"
        or type(iterations) is not int
        or not 100_000 <= iterations <= 2_000_000
    ):
        raise AuthenticationError("Authentication data is invalid.")

    try:
        salt = bytes.fromhex(record["salt"])
        password_hash = bytes.fromhex(record["password_hash"])
    except (KeyError, TypeError, ValueError) as exc:
        raise AuthenticationError("Authentication data is invalid.") from exc

    if len(salt) != SALT_SIZE or len(password_hash) != 32:
        raise AuthenticationError("Authentication data is invalid.")

    has_recovery_salt = "recovery_salt" in record
    has_recovery_hash = "recovery_hash" in record

    if has_recovery_salt != has_recovery_hash:
        raise AuthenticationError("Authentication data is invalid.")

    if has_recovery_salt:
        try:
            recovery_salt = bytes.fromhex(record["recovery_salt"])
            recovery_hash = bytes.fromhex(record["recovery_hash"])
        except (TypeError, ValueError) as exc:
            raise AuthenticationError(
                "Authentication data is invalid."
            ) from exc

        if len(recovery_salt) != SALT_SIZE or len(recovery_hash) != 32:
            raise AuthenticationError("Authentication data is invalid.")


def _save_auth_record(
    path: Path, record: dict, exclusive: bool = False
) -> None:
    _validate_auth_record(record)

    try:
        encrypted = AUTH_MAGIC + encrypt(
            json.dumps(record, separators=(",", ":")).encode("utf-8")
        )
    except Exception as exc:
        raise AuthenticationError(
            "Unable to protect authentication data with Windows DPAPI."
        ) from exc

    temp_path = path.with_name(
        path.name + "." + secrets.token_hex(8) + ".tmp"
    )

    try:
        path.parent.mkdir(parents=True, exist_ok=True)

        if exclusive and path.exists():
            raise AuthenticationError("Owner PIN is already configured.")

        with temp_path.open("xb") as file:
            file.write(encrypted)
            file.flush()
            os.fsync(file.fileno())

        if exclusive and path.exists():
            raise AuthenticationError("Owner PIN is already configured.")

        os.replace(temp_path, path)

    except AuthenticationError:
        temp_path.unlink(missing_ok=True)
        raise
    except OSError as exc:
        temp_path.unlink(missing_ok=True)
        raise AuthenticationError("Unable to save security data.") from exc


def _load_auth_record(path: Path) -> dict:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise AuthenticationError("Authentication data is unavailable.") from exc

    if raw.startswith(AUTH_MAGIC):
        try:
            plaintext = decrypt(raw[len(AUTH_MAGIC):])
            record = json.loads(plaintext.decode("utf-8"))
        except Exception as exc:
            raise AuthenticationError(
                "Encrypted authentication data cannot be read."
            ) from exc

        _validate_auth_record(record)
        return record

    # Legacy JSON migration: validate first, encrypt second, replace last.
    try:
        record = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise AuthenticationError("Authentication data is invalid.") from exc

    _validate_auth_record(record)
    _save_auth_record(path, record)
    return record


def _attempts_path(auth_path: Path) -> Path:
    return auth_path.with_name("owner_auth_attempts.json")


def _recovery_attempts_path(auth_path: Path) -> Path:
    return auth_path.with_name("owner_recovery_attempts.json")


def _save_json(path: Path, record: dict, exclusive: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_name(path.name + ".tmp")

    try:
        with temp_path.open("x" if exclusive else "w", encoding="utf-8") as file:
            json.dump(record, file, indent=4)
            file.flush()

        temp_path.replace(path)

    except OSError as exc:
        temp_path.unlink(missing_ok=True)
        raise AuthenticationError("Unable to save security data.") from exc


def _load_attempts(path: Path) -> dict:
    if not path.exists():
        return {"failed_attempts": 0, "locked_until": 0}

    try:
        record = json.loads(path.read_text(encoding="utf-8"))
        attempts = record["failed_attempts"]
        locked_until = record["locked_until"]

        if (
            type(attempts) is not int
            or not 0 <= attempts <= MAX_ATTEMPTS
            or type(locked_until) not in (int, float)
        ):
            raise ValueError("Invalid attempt record.")

        if locked_until > 0 and locked_until <= time.time():
            return {"failed_attempts": 0, "locked_until": 0}

        return record

    except (OSError, ValueError, KeyError, TypeError):
        raise AuthenticationError("Authentication security record is damaged.")


def _is_locked(path: Path) -> bool:
    return _load_attempts(path)["locked_until"] > time.time()


def _record_failed_attempt(path: Path) -> None:
    record = _load_attempts(path)
    failed_attempts = record["failed_attempts"] + 1

    locked_until = (
        time.time() + LOCKOUT_SECONDS
        if failed_attempts >= MAX_ATTEMPTS
        else 0
    )

    _save_json(path, {
        "failed_attempts": failed_attempts,
        "locked_until": locked_until,
    })


def _clear_attempts(path: Path) -> None:
    path.unlink(missing_ok=True)


def setup_owner_credentials(
    pin: str,
    path: Path | None = None
) -> tuple[Path, str]:
    """Create owner PIN and one-time recovery code."""
    _validate_pin(pin)

    auth_path = path or AUTH_FILE

    if auth_path.exists():
        raise AuthenticationError("Owner PIN is already configured.")

    pin_salt = secrets.token_bytes(SALT_SIZE)
    recovery_code = secrets.token_urlsafe(24)
    recovery_salt = secrets.token_bytes(SALT_SIZE)

    record = {
        "algorithm": "pbkdf2_sha256",
        "iterations": ITERATIONS,
        "salt": pin_salt.hex(),
        "password_hash": _hash_secret(pin, pin_salt).hex(),
        "recovery_salt": recovery_salt.hex(),
        "recovery_hash": _hash_secret(recovery_code, recovery_salt).hex(),
    }

    _save_auth_record(auth_path, record, exclusive=True)
    return auth_path, recovery_code


def setup_owner_password(
    password: str,
    path: Path | None = None
) -> Path:
    """Compatibility wrapper for existing setup calls."""
    auth_path, _ = setup_owner_credentials(password, path)
    return auth_path


def verify_owner_password(
    password: str,
    path: Path | None = None
) -> bool:
    """Verify PIN with persistent attempt limits."""
    try:
        _validate_pin(password)
    except AuthenticationError:
        return False

    auth_path = path or AUTH_FILE
    attempts_path = _attempts_path(auth_path)

    try:
        record = _load_auth_record(auth_path)
        attempt_record = _load_attempts(attempts_path)

        if attempt_record["locked_until"] > time.time():
            return False

        salt = bytes.fromhex(record["salt"])
        expected_hash = bytes.fromhex(record["password_hash"])

        actual_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, record["iterations"]
        )

        if hmac.compare_digest(actual_hash, expected_hash):
            _clear_attempts(attempts_path)
            return True

        _record_failed_attempt(attempts_path)
        record_event("pin_authentication_failed", "failure")
        return False

    except (OSError, ValueError, KeyError, TypeError, AuthenticationError):
        return False


def recover_owner_pin(
    recovery_code: str,
    new_pin: str,
    path: Path | None = None
) -> str:
    """Reset PIN and rotate the one-time recovery code."""
    if (
        not isinstance(recovery_code, str)
        or not recovery_code
        or len(recovery_code) > 128
    ):
        raise AuthenticationError("Invalid recovery code.")

    _validate_pin(new_pin)

    auth_path = path or AUTH_FILE
    recovery_attempts = _recovery_attempts_path(auth_path)

    if _is_locked(recovery_attempts):
        raise AuthenticationError(
            "Recovery is temporarily locked. Try again later."
        )

    try:
        record = _load_auth_record(auth_path)

        if "recovery_salt" not in record or "recovery_hash" not in record:
            raise AuthenticationError(
                "No recovery code is configured for this legacy account. "
                "Authenticate with your PIN and configure recovery separately."
            )

        recovery_salt = bytes.fromhex(record["recovery_salt"])
        expected_hash = bytes.fromhex(record["recovery_hash"])

        actual_hash = hashlib.pbkdf2_hmac(
            "sha256",
            recovery_code.encode("utf-8"),
            recovery_salt,
            record["iterations"],
        )

        if not hmac.compare_digest(actual_hash, expected_hash):
            _record_failed_attempt(recovery_attempts)
            raise AuthenticationError("Recovery code is incorrect.")

        new_recovery_code = secrets.token_urlsafe(24)
        new_pin_salt = secrets.token_bytes(SALT_SIZE)
        new_recovery_salt = secrets.token_bytes(SALT_SIZE)

        updated_record = {
            "algorithm": "pbkdf2_sha256",
            "iterations": ITERATIONS,
            "salt": new_pin_salt.hex(),
            "password_hash": _hash_secret(new_pin, new_pin_salt).hex(),
            "recovery_salt": new_recovery_salt.hex(),
            "recovery_hash": _hash_secret(
                new_recovery_code, new_recovery_salt
            ).hex(),
        }

        _save_auth_record(auth_path, updated_record)

        _clear_attempts(_attempts_path(auth_path))
        _clear_attempts(recovery_attempts)

        record_event("owner_pin_recovery")
        return new_recovery_code

    except AuthenticationError:
        raise
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise AuthenticationError(
            "Unable to complete PIN recovery."
        ) from exc
