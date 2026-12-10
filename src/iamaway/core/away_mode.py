"""Safe application-level Away Mode with owner authentication."""

from datetime import datetime, timezone

from iamaway.state import load_state, update_state
from iamaway.logger import get_logger
from iamaway.core.security import verify_owner_password, AuthenticationError
from iamaway.monitoring.events import record_event

logger = get_logger("away_mode")


class AwayModeError(Exception):
    """Raised when an Away Mode operation fails."""


def activate_away_mode(password: str) -> dict:
    state = load_state()

    if not state["initialized"]:
        raise AwayModeError("Initialize IamAway first.")

    if not verify_owner_password(password):
        raise AuthenticationError("Owner authentication failed.")

    if state["away_mode_active"]:
        return state

    updated = update_state({
        "away_mode_active": True,
        "last_updated": datetime.now(timezone.utc).isoformat()
    })

    record_event("away_mode_activated")
    logger.info("Away Mode activated.")
    return updated


def deactivate_away_mode(password: str) -> dict:
    state = load_state()

    if not verify_owner_password(password):
        raise AuthenticationError("Owner authentication failed.")

    if not state["away_mode_active"]:
        return state

    updated = update_state({
        "away_mode_active": False,
        "last_updated": datetime.now(timezone.utc).isoformat()
    })

    record_event("away_mode_deactivated")
    logger.info("Away Mode deactivated.")
    return updated
