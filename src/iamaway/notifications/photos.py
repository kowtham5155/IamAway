"""Photo notification helper."""

from pathlib import Path

from iamaway.notifications.telegram import send_photo


def deliver_photo(photo_path: str | Path, caption: str = "") -> dict:
    return send_photo(photo_path, caption)
