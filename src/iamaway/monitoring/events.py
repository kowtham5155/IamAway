
"""Transparent local event recording for IamAway."""

import json
from datetime import datetime, timezone

from iamaway.paths import get_app_data_dir


EVENT_FILE = get_app_data_dir() / "events.jsonl"

ALLOWED_EVENTS = {
    "away_mode_activated",
    "away_mode_deactivated",
    "owner_pin_setup",
    "owner_pin_recovery",
    "pin_authentication_failed",
}

ALLOWED_OUTCOMES = {"success", "failure"}


class EventHistoryError(Exception):
    """Raised when the event history cannot be read safely."""


def record_event(event_type: str, outcome: str = "success") -> dict:
    """Append a safe, structured event without sensitive information."""

    if event_type not in ALLOWED_EVENTS:
        raise ValueError("Unsupported event type.")

    if outcome not in ALLOWED_OUTCOMES:
        raise ValueError("Unsupported event outcome.")

    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event_type,
        "outcome": outcome,
    }

    EVENT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with EVENT_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(event) + "\n")

    return event


def read_events() -> list[dict]:
    """Read recorded events and report corrupted entries clearly."""

    if not EVENT_FILE.exists():
        return []

    events = []

    try:
        with EVENT_FILE.open("r", encoding="utf-8") as file:
            for line_number, line in enumerate(file, start=1):
                if not line.strip():
                    continue

                try:
                    event = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise EventHistoryError(
                        f"Invalid event history at line {line_number}."
                    ) from exc

                if not isinstance(event, dict):
                    raise EventHistoryError(
                        f"Invalid event record at line {line_number}."
                    )

                events.append(event)

    except OSError as exc:
        raise EventHistoryError(
            "Unable to read event history."
        ) from exc

    return events
