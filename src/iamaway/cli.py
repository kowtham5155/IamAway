"""Command-line interface for IamAway.

The CLI keeps sensitive values out of command-line arguments and logs.
Owner PINs and recovery codes are requested interactively.
"""

import argparse
import getpass
import json
import sys
from pathlib import Path

from iamaway.config import (
    ConfigError,
    create_default_config,
    load_config,
)
from iamaway.core.away_mode import (
    AwayModeError,
    activate_away_mode,
    deactivate_away_mode,
)
from iamaway.core.security import (
    AuthenticationError,
    recover_owner_pin,
    setup_owner_credentials,
)
from iamaway.logger import setup_logging
from iamaway.monitoring.detection import (
    analyze_event_patterns,
    classify_windows_events,
)
from iamaway.monitoring.events import EventHistoryError, read_events
from iamaway.monitoring.windows_events import (
    WindowsEventError,
    read_windows_events,
)
from iamaway.paths import ensure_app_directories
from iamaway.state import StateError, load_state, update_state


def build_parser() -> argparse.ArgumentParser:
    """Build the IamAway command parser."""
    parser = argparse.ArgumentParser(
        prog="iamaway",
        description="Local-first Windows laptop security application.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("init", help="Initialize IamAway.")
    subparsers.add_parser("status", help="Show application status.")
    subparsers.add_parser("config-check", help="Validate configuration.")

    subparsers.add_parser("owner-setup", help="Set up the owner PIN.")
    subparsers.add_parser("owner-recover", help="Recover the owner PIN.")

    subparsers.add_parser("events", help="Show local application events.")

    windows_parser = subparsers.add_parser(
        "windows-events", help="Read recent Windows Event Log metadata."
    )
    windows_parser.add_argument(
        "--log", choices=("System", "Security", "Application"),
        default="System", help="Windows event log to read.",
    )
    windows_parser.add_argument(
        "--limit", type=int, default=20,
        help="Number of recent events (1-100)",
    )

    detect_parser = subparsers.add_parser(
        "detect", help="Classify Windows events and check failed-login patterns."
    )
    detect_parser.add_argument(
        "--log", choices=("System", "Security", "Application"),
        default="Security", help="Windows event log to analyze.",
    )
    detect_parser.add_argument(
        "--limit", type=int, default=50,
        help="Number of recent events to inspect (1-100).",
    )
    detect_parser.add_argument(
        "--threshold", type=int, default=5,
        help="Failed-login threshold within the selected time window.",
    )
    detect_parser.add_argument(
        "--window", type=int, default=5,
        help="Failed-login time window in minutes.",
    )

    subparsers.add_parser("away-on", help="Authenticate and activate Away Mode.")
    subparsers.add_parser("away-off", help="Authenticate and deactivate Away Mode.")

    camera_parser = subparsers.add_parser(
        "camera-capture", help="Capture one photo with explicit consent."
    )
    camera_parser.add_argument("destination", type=Path)
    camera_parser.add_argument(
        "--consent", action="store_true",
        help="Confirm that the camera user has explicitly consented.",
    )
    camera_parser.add_argument("--camera-index", type=int, default=0)

    subparsers.add_parser(
        "telegram-test",
        help="Send a test message using configured Telegram credentials.",
    )

    queue_add_parser = subparsers.add_parser(
        "queue-add", help="Add a photo to the protected notification retry queue."
    )
    queue_add_parser.add_argument("photo", type=Path)
    queue_add_parser.add_argument("--caption", default="")

    subparsers.add_parser("queue-status", help="Show notification queue status.")
    subparsers.add_parser("queue-retry", help="Retry pending notifications.")

    return parser


def run_init(_args: argparse.Namespace) -> int:
    ensure_app_directories()
    setup_logging()
    create_default_config()
    state = load_state()
    if not state.get("initialized", False):
        update_state({"initialized": True})
    print("IamAway initialized successfully.")
    return 0


def run_status(_args: argparse.Namespace) -> int:
    config = load_config()
    state = load_state()
    print("IamAway Status")
    print("==============")
    print(f"Initialized: {'YES' if state['initialized'] else 'NO'}")
    print(f"Away Mode: {'ACTIVE' if state['away_mode_active'] else 'INACTIVE'}")
    print(f"Monitoring: {'ENABLED' if config['monitoring']['enabled'] else 'DISABLED'}")
    print(f"Camera: {'ENABLED' if config['monitoring']['camera_enabled'] else 'DISABLED'}")
    return 0


def run_config_check(_args: argparse.Namespace) -> int:
    load_config()
    print("Configuration is valid.")
    return 0


def run_owner_setup(_args: argparse.Namespace) -> int:
    first = getpass.getpass("Create a 4-6 digit owner PIN: ")
    second = getpass.getpass("Confirm owner PIN: ")
    if first != second:
        raise AuthenticationError("PIN entries do not match.")
    _, recovery_code = setup_owner_credentials(first)
    print("Owner authentication configured.")
    print("Save this one-time recovery code somewhere secure:")
    print(recovery_code)
    print("It will not be displayed again.")
    return 0


def run_owner_recover(_args: argparse.Namespace) -> int:
    recovery_code = getpass.getpass("Recovery code: ")
    first = getpass.getpass("Enter a new 4-6 digit PIN: ")
    second = getpass.getpass("Confirm new PIN: ")
    if first != second:
        raise AuthenticationError("PIN entries do not match.")
    new_code = recover_owner_pin(recovery_code, first)
    print("Owner PIN reset successfully.")
    print("Your replacement one-time recovery code is:")
    print(new_code)
    return 0


def run_events(_args: argparse.Namespace) -> int:
    events = read_events()
    print(f"Application events: {len(events)}")
    if events:
        print(json.dumps(events, indent=2))
    else:
        print("No application events found.")
    return 0


def run_windows_events(args: argparse.Namespace) -> int:
    events = read_windows_events(args.log, args.limit)
    print(f"Windows Event Log: {args.log}")
    print(f"Events retrieved: {len(events)}")
    if events:
        print(json.dumps(events, indent=2))
    else:
        print("No events found.")
    return 0


def run_detect(args: argparse.Namespace) -> int:
    events = read_windows_events(args.log, args.limit)
    classified = classify_windows_events(args.log, events)
    analysis = analyze_event_patterns(
        args.log, events,
        failed_login_threshold=args.threshold,
        window_minutes=args.window,
    )
    print(f"Detection results for {args.log}:")
    print(json.dumps({
        "events_retrieved": len(events),
        "classified_events": classified,
        "pattern_analysis": analysis,
    }, indent=2))
    return 0


def _prompt_owner_pin() -> str:
    return getpass.getpass("Owner PIN: ")


def run_away_on(_args: argparse.Namespace) -> int:
    activate_away_mode(_prompt_owner_pin())
    print("Away Mode activated.")
    return 0


def run_away_off(_args: argparse.Namespace) -> int:
    deactivate_away_mode(_prompt_owner_pin())
    print("Away Mode deactivated.")
    return 0


def run_camera_capture(args: argparse.Namespace) -> int:
    from iamaway.monitoring.camera import CameraError, capture_photo

    if not args.consent:
        raise CameraError(
            "Explicit consent is required. Re-run with --consent after obtaining it."
        )
    output = capture_photo(
        args.destination, consent=True, camera_index=args.camera_index
    )
    print(f"Photo captured: {output}")
    return 0


def run_telegram_test(_args: argparse.Namespace) -> int:
    from iamaway.notifications.telegram import send_message

    send_message("IamAway test notification.")
    print("Test notification sent.")
    return 0


def run_queue_add(args: argparse.Namespace) -> int:
    from iamaway.notifications.retry_queue import enqueue

    count = enqueue(str(args.photo), args.caption)
    print(f"Photo added to retry queue. Pending items: {count}")
    return 0


def run_queue_status(_args: argparse.Namespace) -> int:
    from iamaway.notifications.retry_queue import queue_status

    print(json.dumps(queue_status(), indent=2))
    return 0


def run_queue_retry(_args: argparse.Namespace) -> int:
    from iamaway.notifications.retry_queue import retry_pending

    print(json.dumps(retry_pending(), indent=2))
    return 0


COMMANDS = {
    "init": run_init,
    "status": run_status,
    "config-check": run_config_check,
    "owner-setup": run_owner_setup,
    "owner-recover": run_owner_recover,
    "events": run_events,
    "windows-events": run_windows_events,
    "detect": run_detect,
    "away-on": run_away_on,
    "away-off": run_away_off,
    "camera-capture": run_camera_capture,
    "telegram-test": run_telegram_test,
    "queue-add": run_queue_add,
    "queue-status": run_queue_status,
    "queue-retry": run_queue_retry,
}


def main(argv: list[str] | None = None) -> int:
    """Run a CLI command and convert expected application errors to exit codes."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return COMMANDS[args.command](args)
    except (
        ConfigError,
        StateError,
        AuthenticationError,
        AwayModeError,
        EventHistoryError,
        WindowsEventError,
        OSError,
        ValueError,
        RuntimeError,
    ) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
