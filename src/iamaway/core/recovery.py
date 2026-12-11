"""Public recovery helpers backed by the owner-authentication module.

This module delegates credential storage and verification to core.security so
there is a single implementation of recovery policy.
"""
from pathlib import Path

from iamaway.core.security import (
    AuthenticationError,
    recover_owner_pin,
    setup_owner_credentials,
)


def create_owner_credentials(pin: str, path: Path | None = None):
    """Create owner credentials and return (path, one-time recovery code)."""
    return setup_owner_credentials(pin, path)


def recover_owner_credentials(
    recovery_code: str, new_pin: str, path: Path | None = None
) -> str:
    """Replace the owner PIN and rotate the one-time recovery code."""
    return recover_owner_pin(recovery_code, new_pin, path)


__all__ = [
    "AuthenticationError", "create_owner_credentials",
    "recover_owner_credentials", "setup_owner_credentials",
    "recover_owner_pin",
]
