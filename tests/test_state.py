import json
import pytest

from iamaway.state import (
    DEFAULT_STATE,
    StateError,
    load_state,
    save_state,
    update_state,
)


def test_load_creates_default_state(tmp_path):
    path = tmp_path / "state.json"

    state = load_state(path)

    assert state == DEFAULT_STATE
    assert path.exists()


def test_save_and_load_state(tmp_path):
    path = tmp_path / "state.json"
    state = DEFAULT_STATE.copy()
    state["initialized"] = True

    save_state(state, path)

    assert load_state(path) == state


def test_update_state(tmp_path):
    path = tmp_path / "state.json"

    state = update_state({"initialized": True}, path)

    assert state["initialized"] is True
    assert load_state(path)["initialized"] is True


def test_invalid_state_is_rejected(tmp_path):
    path = tmp_path / "state.json"
    path.write_text(
        json.dumps({"initialized": "yes", "away_mode_active": False,
                    "last_updated": None}),
        encoding="utf-8"
    )

    with pytest.raises(StateError):
        load_state(path)


def test_unknown_fields_are_rejected(tmp_path):
    path = tmp_path / "state.json"

    with pytest.raises(StateError):
        update_state({"unknown": True}, path)
