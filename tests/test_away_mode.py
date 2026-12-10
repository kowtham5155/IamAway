import pytest

from iamaway.core import away_mode
from iamaway.core.away_mode import (
    activate_away_mode,
    deactivate_away_mode,
    AwayModeError,
)
from iamaway.core.security import AuthenticationError


def test_activate_away_mode(monkeypatch):
    state = {
        "initialized": True,
        "away_mode_active": False,
        "last_updated": None
    }

    monkeypatch.setattr(away_mode, "load_state", lambda: state)
    monkeypatch.setattr(away_mode, "verify_owner_password", lambda password: True)
    monkeypatch.setattr(
        away_mode,
        "update_state",
        lambda updates: {**state, **updates}
    )

    result = activate_away_mode("CorrectPassword123!")

    assert result["away_mode_active"] is True


def test_deactivate_away_mode(monkeypatch):
    state = {
        "initialized": True,
        "away_mode_active": True,
        "last_updated": None
    }

    monkeypatch.setattr(away_mode, "load_state", lambda: state)
    monkeypatch.setattr(away_mode, "verify_owner_password", lambda password: True)
    monkeypatch.setattr(
        away_mode,
        "update_state",
        lambda updates: {**state, **updates}
    )

    result = deactivate_away_mode("CorrectPassword123!")

    assert result["away_mode_active"] is False


def test_activation_requires_initialization(monkeypatch):
    state = {
        "initialized": False,
        "away_mode_active": False,
        "last_updated": None
    }

    monkeypatch.setattr(away_mode, "load_state", lambda: state)

    with pytest.raises(AwayModeError):
        activate_away_mode("CorrectPassword123!")


def test_wrong_password_rejected(monkeypatch):
    state = {
        "initialized": True,
        "away_mode_active": False,
        "last_updated": None
    }

    monkeypatch.setattr(away_mode, "load_state", lambda: state)
    monkeypatch.setattr(away_mode, "verify_owner_password", lambda password: False)

    with pytest.raises(AuthenticationError):
        activate_away_mode("WrongPassword123!")
