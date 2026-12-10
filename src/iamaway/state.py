"""Persistent application state management."""

import json
import os
from pathlib import Path
from typing import Any

from iamaway.paths import get_state_path


DEFAULT_STATE: dict[str, Any] = {
    "initialized": False,
    "away_mode_active": False,
    "last_updated": None
}


class StateError(Exception):
    """Raised when application state cannot be read or saved."""


def validate_state(state: dict[str, Any]) -> None:
    if not isinstance(state, dict):
        raise StateError("State must be a JSON object.")

    for field in ("initialized", "away_mode_active"):
        if not isinstance(state.get(field), bool):
            raise StateError(f"State field '{field}' must be boolean.")

    updated = state.get("last_updated")
    if updated is not None and not isinstance(updated, str):
        raise StateError("last_updated must be a string or null.")


def save_state(
    state: dict[str, Any],
    path: Path | None = None
) -> Path:
    """Save state using an atomic replacement."""
    validate_state(state)

    state_path = path or get_state_path()
    state_path.parent.mkdir(parents=True, exist_ok=True)

    temp_path = state_path.with_name(state_path.name + ".tmp")

    try:
        with temp_path.open("w", encoding="utf-8") as file:
            json.dump(state, file, indent=4)
            file.flush()
            os.fsync(file.fileno())

        os.replace(temp_path, state_path)

    except OSError as exc:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise StateError(f"Unable to save state: {exc}") from exc

    return state_path


def load_state(path: Path | None = None) -> dict[str, Any]:
    """Load state or create a safe default state."""
    state_path = path or get_state_path()

    if not state_path.exists():
        state = DEFAULT_STATE.copy()
        save_state(state, state_path)
        return state

    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        raise StateError(f"Unable to load state: {exc}") from exc

    validate_state(state)
    return state


def update_state(
    updates: dict[str, Any],
    path: Path | None = None
) -> dict[str, Any]:
    """Update selected state fields and persist the result."""
    if not isinstance(updates, dict):
        raise StateError("Updates must be a dictionary.")

    state = load_state(path)

    allowed_fields = set(DEFAULT_STATE)
    unknown_fields = set(updates) - allowed_fields

    if unknown_fields:
        raise StateError(
            f"Unknown state fields: {', '.join(sorted(unknown_fields))}"
        )

    state.update(updates)
    save_state(state, path)

    return state
