"""DPAPI-protected notification retry and dead-letter queues."""

import json
from pathlib import Path

from iamaway.paths import get_app_data_dir
from iamaway.utils.encryption import encrypt, decrypt


QUEUE_FILE = get_app_data_dir() / "notification_queue.bin"
DEAD_LETTER_FILE = get_app_data_dir() / "notification_dead_letters.bin"

MAX_QUEUE_ITEMS = 100
MAX_ATTEMPTS = 5


class QueueError(Exception):
    """Raised when queue operations fail."""


def _read_protected(path: Path) -> list:
    if not path.exists():
        return []

    try:
        data = decrypt(path.read_bytes())
        items = json.loads(data.decode("utf-8"))

        if not isinstance(items, list):
            raise ValueError("Queue must contain a list.")

        for item in items:
            if not isinstance(item, dict):
                raise ValueError("Invalid queue entry.")

            if (
                not isinstance(item.get("photo_path"), str)
                or not isinstance(item.get("caption"), str)
                or type(item.get("attempts")) is not int
                or item["attempts"] < 0
            ):
                raise ValueError("Invalid queue entry fields.")

        return items

    except Exception as exc:
        raise QueueError(
            "Unable to read protected notification queue."
        ) from exc


def _write_protected(path: Path, items: list) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")

    try:
        protected = encrypt(
            json.dumps(items).encode("utf-8")
        )

        with temporary.open("wb") as file:
            file.write(protected)
            file.flush()

        temporary.replace(path)

    except Exception as exc:
        temporary.unlink(missing_ok=True)
        raise QueueError(
            "Unable to save protected notification queue."
        ) from exc


def _read_queue() -> list:
    return _read_protected(QUEUE_FILE)


def _write_queue(items: list) -> None:
    _write_protected(QUEUE_FILE, items)


def _read_dead_letters() -> list:
    return _read_protected(DEAD_LETTER_FILE)


def _write_dead_letters(items: list) -> None:
    _write_protected(DEAD_LETTER_FILE, items)


def enqueue(photo_path: str, caption: str = "") -> int:
    photo = Path(photo_path).expanduser().resolve()

    if not photo.is_file():
        raise QueueError("Photo does not exist.")

    if not isinstance(caption, str):
        raise QueueError("Caption must be text.")

    if photo.stat().st_size > 10 * 1024 * 1024:
        raise QueueError("Photo exceeds the 10 MB application limit.")

    items = _read_queue()

    if len(items) >= MAX_QUEUE_ITEMS:
        raise QueueError("Retry queue is full.")

    items.append({
        "photo_path": str(photo),
        "caption": caption[:900],
        "attempts": 0,
    })

    _write_queue(items)
    return len(items)


def queue_status() -> dict:
    items = _read_queue()
    dead_letters = _read_dead_letters()

    return {
        "pending": len(items),
        "dead_letters": len(dead_letters),
        "maximum": MAX_QUEUE_ITEMS,
        "total_attempts": sum(item["attempts"] for item in items),
    }


def retry_pending() -> dict:
    from iamaway.notifications.telegram import send_photo

    items = _read_queue()
    dead_letters = _read_dead_letters()

    remaining = []
    sent = 0
    failed = 0
    exhausted = 0

    for item in items:
        try:
            photo = Path(item["photo_path"])

            if not photo.is_file():
                raise QueueError("Queued photo no longer exists.")

            send_photo(item["photo_path"], item["caption"])
            sent += 1

        except Exception:
            item["attempts"] += 1
            failed += 1

            if item["attempts"] >= MAX_ATTEMPTS:
                dead_letters.append(item)
                exhausted += 1
            else:
                remaining.append(item)

    # Save both files before reporting the result.
    _write_dead_letters(dead_letters)
    _write_queue(remaining)

    return {
        "sent": sent,
        "failed": failed,
        "pending": len(remaining),
        "dead_letters": exhausted,
    }
