import pytest

from iamaway.core import security
from iamaway.core.security import (
    AuthenticationError,
    setup_owner_password,
    setup_owner_credentials,
    verify_owner_password,
    recover_owner_pin,
)


def test_pin_setup_and_verification(tmp_path):
    path = tmp_path / "owner_auth.json"
    setup_owner_password("482619", path)

    assert verify_owner_password("482619", path)
    assert not verify_owner_password("123456", path)


def test_invalid_pin_rejected(tmp_path):
    with pytest.raises(AuthenticationError):
        setup_owner_password("123", tmp_path / "owner_auth.json")


def test_non_numeric_pin_rejected(tmp_path):
    with pytest.raises(AuthenticationError):
        setup_owner_password("hello", tmp_path / "owner_auth.json")


def test_duplicate_pin_setup_rejected(tmp_path):
    path = tmp_path / "owner_auth.json"
    setup_owner_password("482619", path)

    with pytest.raises(AuthenticationError):
        setup_owner_password("739205", path)


def test_missing_auth_file_rejected(tmp_path):
    assert not verify_owner_password("482619", tmp_path / "missing.json")


def test_lockout_after_five_failed_attempts(tmp_path, monkeypatch):
    path = tmp_path / "owner_auth.json"
    setup_owner_password("482619", path)
    monkeypatch.setattr(security.time, "time", lambda: 1000)

    for _ in range(5):
        assert not verify_owner_password("111111", path)

    assert not verify_owner_password("482619", path)


def test_pin_works_after_lockout_expires(tmp_path, monkeypatch):
    path = tmp_path / "owner_auth.json"
    setup_owner_password("482619", path)

    current_time = [1000]
    monkeypatch.setattr(security.time, "time", lambda: current_time[0])

    for _ in range(5):
        verify_owner_password("111111", path)

    current_time[0] = 1031
    assert verify_owner_password("482619", path)


def test_successful_pin_resets_attempts(tmp_path):
    path = tmp_path / "owner_auth.json"
    setup_owner_password("482619", path)

    for _ in range(3):
        verify_owner_password("111111", path)

    assert verify_owner_password("482619", path)
    assert not path.with_name("owner_auth_attempts.json").exists()


def test_recovery_resets_pin_and_rotates_code(tmp_path):
    path = tmp_path / "owner_auth.json"
    _, recovery_code = setup_owner_credentials("482619", path)

    new_code = recover_owner_pin(recovery_code, "739205", path)

    assert new_code != recovery_code
    assert verify_owner_password("739205", path)
    assert not verify_owner_password("482619", path)

    with pytest.raises(AuthenticationError):
        recover_owner_pin(recovery_code, "123456", path)


def test_wrong_recovery_code_rejected(tmp_path):
    path = tmp_path / "owner_auth.json"
    setup_owner_credentials("482619", path)

    with pytest.raises(AuthenticationError):
        recover_owner_pin("incorrect-recovery-code", "739205", path)


def test_recovery_rejects_invalid_new_pin(tmp_path):
    path = tmp_path / "owner_auth.json"
    _, recovery_code = setup_owner_credentials("482619", path)

    with pytest.raises(AuthenticationError):
        recover_owner_pin(recovery_code, "123", path)


def test_recovery_locks_after_five_failed_attempts(tmp_path, monkeypatch):
    path = tmp_path / "owner_auth.json"
    _, recovery_code = setup_owner_credentials("482619", path)

    monkeypatch.setattr(security.time, "time", lambda: 1000)

    for _ in range(5):
        with pytest.raises(AuthenticationError):
            recover_owner_pin("incorrect-recovery-code", "739205", path)

    # Even the correct recovery code must be blocked during lockout.
    with pytest.raises(AuthenticationError):
        recover_owner_pin(recovery_code, "739205", path)


def test_recovery_works_after_lockout_expires(tmp_path, monkeypatch):
    path = tmp_path / "owner_auth.json"
    _, recovery_code = setup_owner_credentials("482619", path)

    current_time = [1000]
    monkeypatch.setattr(security.time, "time", lambda: current_time[0])

    for _ in range(5):
        with pytest.raises(AuthenticationError):
            recover_owner_pin("incorrect-recovery-code", "739205", path)

    current_time[0] = 1031

    new_recovery_code = recover_owner_pin(
        recovery_code, "739205", path
    )

    assert new_recovery_code != recovery_code
    assert verify_owner_password("739205", path)


def test_recovery_locks_after_five_failed_attempts(tmp_path, monkeypatch):
    path = tmp_path / "owner_auth.json"
    _, recovery_code = setup_owner_credentials("482619", path)

    monkeypatch.setattr(security.time, "time", lambda: 1000)

    for _ in range(5):
        with pytest.raises(AuthenticationError):
            recover_owner_pin("incorrect-recovery-code", "739205", path)

    # Even the correct recovery code must be blocked during lockout.
    with pytest.raises(AuthenticationError):
        recover_owner_pin(recovery_code, "739205", path)


def test_recovery_works_after_lockout_expires(tmp_path, monkeypatch):
    path = tmp_path / "owner_auth.json"
    _, recovery_code = setup_owner_credentials("482619", path)

    current_time = [1000]
    monkeypatch.setattr(security.time, "time", lambda: current_time[0])

    for _ in range(5):
        with pytest.raises(AuthenticationError):
            recover_owner_pin("incorrect-recovery-code", "739205", path)

    current_time[0] = 1031

    new_recovery_code = recover_owner_pin(
        recovery_code, "739205", path
    )

    assert new_recovery_code != recovery_code
    assert verify_owner_password("739205", path)


def test_legacy_auth_file_migrates_without_losing_credentials(tmp_path):
    import json

    path = tmp_path / "owner_auth.json"
    pin = "482619"
    recovery_code = "test-recovery-code"

    pin_salt = security.secrets.token_bytes(security.SALT_SIZE)
    recovery_salt = security.secrets.token_bytes(security.SALT_SIZE)

    legacy_record = {
        "algorithm": "pbkdf2_sha256",
        "iterations": security.ITERATIONS,
        "salt": pin_salt.hex(),
        "password_hash": security._hash_secret(pin, pin_salt).hex(),
        "recovery_salt": recovery_salt.hex(),
        "recovery_hash": security._hash_secret(
            recovery_code, recovery_salt
        ).hex(),
    }

    path.write_text(json.dumps(legacy_record), encoding="utf-8")

    assert security.verify_owner_password(pin, path)
    assert path.read_bytes().startswith(security.AUTH_MAGIC)

    new_code = recover_owner_pin(recovery_code, "739205", path)
    assert new_code != recovery_code
    assert verify_owner_password("739205", path)


def test_failed_legacy_migration_preserves_original_file(tmp_path):
    path = tmp_path / "owner_auth.json"
    original_data = b"this is not valid authentication JSON"

    path.write_bytes(original_data)

    assert not verify_owner_password("482619", path)
    assert path.read_bytes() == original_data
