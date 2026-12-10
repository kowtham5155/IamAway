"""Classify Windows events using metadata only."""

from datetime import datetime, timezone, timedelta


EVENT_RULES = {
    ("Security", 4624): {
        "name": "successful_login",
        "severity": "info",
        "description": "A user logon was recorded."
    },
    ("Security", 4625): {
        "name": "failed_login",
        "severity": "warning",
        "description": "A failed logon was recorded."
    },
    ("Security", 4740): {
        "name": "account_lockout",
        "severity": "warning",
        "description": "An account lockout was recorded."
    },
    ("Security", 4672): {
        "name": "special_privileges_assigned",
        "severity": "info",
        "description": "Special privileges were assigned to a logon."
    },
    ("Security", 4798): {
        "name": "local_group_membership_enumerated",
        "severity": "info",
        "description": "A user's local group membership was enumerated."
    },
    ("Security", 4799): {
        "name": "security_group_membership_enumerated",
        "severity": "info",
        "description": "A security-enabled local group was enumerated."
    },
    ("Security", 5379): {
        "name": "credential_manager_access",
        "severity": "review",
        "description": "Credential Manager credentials were accessed."
    },
    ("System", 7040): {
        "name": "service_configuration_changed",
        "severity": "review",
        "description": "A service startup configuration changed."
    },
    ("System", 7045): {
        "name": "service_installed",
        "severity": "review",
        "description": "A new service installation was recorded."
    },
    ("System", 6008): {
        "name": "unexpected_shutdown",
        "severity": "warning",
        "description": "An unexpected shutdown was recorded."
    },
    ("System", 41): {
        "name": "unexpected_restart",
        "severity": "warning",
        "description": "Windows recorded an unexpected restart."
    },
    ("System", 1074): {
        "name": "planned_shutdown",
        "severity": "info",
        "description": "A planned shutdown or restart was recorded."
    },
}


def classify_windows_event(log_name: str, event: dict) -> dict:
    """Classify one event using its log name and event ID."""

    if log_name not in {"System", "Security", "Application"}:
        raise ValueError("Unsupported Windows event log.")

    if not isinstance(event, dict):
        raise ValueError("Event must be a dictionary.")

    event_id = event.get("Id")

    if type(event_id) is not int:
        raise ValueError("Event ID must be an integer.")

    rule = EVENT_RULES.get((log_name, event_id))

    if rule is None:
        return {
            "event_id": event_id,
            "category": "unclassified",
            "severity": "info",
            "description": "No detection rule is configured for this event."
        }

    return {
        "event_id": event_id,
        "category": rule["name"],
        "severity": rule["severity"],
        "description": rule["description"]
    }


def classify_windows_events(log_name: str, events: list[dict]) -> list[dict]:
    """Classify a list of Windows events."""

    if not isinstance(events, list):
        raise ValueError("Events must be a list.")

    return [
        classify_windows_event(log_name, event)
        for event in events
    ]


def _parse_event_timestamp(value):
    """Parse an ISO 8601 event timestamp into UTC."""

    if not isinstance(value, str):
        return None

    try:
        timestamp = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except ValueError:
        return None

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    return timestamp.astimezone(timezone.utc)


def analyze_event_patterns(
    log_name: str,
    events: list[dict],
    failed_login_threshold: int = 5,
    window_minutes: int = 5
) -> dict:
    """Detect repeated failed logons within a time window."""

    if log_name not in {"System", "Security", "Application"}:
        raise ValueError("Unsupported Windows event log.")

    if not isinstance(events, list):
        raise ValueError("Events must be a list.")

    if type(failed_login_threshold) is not int or failed_login_threshold < 1:
        raise ValueError("Threshold must be a positive integer.")

    if type(window_minutes) is not int or window_minutes < 1:
        raise ValueError("Window must be a positive integer.")

    failed_timestamps = []
    all_timestamps = []

    if log_name == "Security":
        for event in events:
            if not isinstance(event, dict):
                continue

            timestamp = _parse_event_timestamp(
                event.get("TimeCreated")
            )

            if timestamp is None:
                continue

            all_timestamps.append(timestamp)

            if event.get("Id") == 4625:
                failed_timestamps.append(timestamp)

    failed_count = 0

    if all_timestamps:
        latest_timestamp = max(all_timestamps)
        window_start = latest_timestamp - timedelta(
            minutes=window_minutes
        )

        failed_count = sum(
            1 for timestamp in failed_timestamps
            if window_start <= timestamp <= latest_timestamp
        )

    detected = failed_count >= failed_login_threshold

    return {
        "failed_login_count": failed_count,
        "threshold": failed_login_threshold,
        "window_minutes": window_minutes,
        "repeated_failed_logins": detected,
        "severity": "warning" if detected else "info",
        "description": (
            "Repeated failed logons detected within the time window."
            if detected
            else "No repeated failed-logon threshold reached."
        )
    }
