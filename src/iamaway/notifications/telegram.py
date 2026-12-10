"""Telegram notification delivery."""

import json
import os
import secrets
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


class TelegramError(Exception):
    """Raised when Telegram delivery fails."""


def _credentials():
    token = os.environ.get("IAMAWAY_TELEGRAM_BOT_TOKEN")
    chat_id = os.environ.get("IAMAWAY_TELEGRAM_CHAT_ID")

    if not token or not chat_id:
        raise TelegramError("Telegram credentials are not configured.")

    if any(char.isspace() for char in token):
        raise TelegramError("Telegram token format is invalid.")

    return token, chat_id


def _read_response(response, error_message):
    try:
        result = json.loads(response.read().decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise TelegramError(error_message) from exc

    if not isinstance(result, dict) or not result.get("ok"):
        raise TelegramError(error_message)

    return {"ok": True}


def send_message(message: str) -> dict:
    if not isinstance(message, str) or not message.strip():
        raise TelegramError("Message cannot be empty.")

    token, chat_id = _credentials()
    url = f"https://api.telegram.org/bot{token}/sendMessage"

    payload = urllib.parse.urlencode({
        "chat_id": chat_id,
        "text": message[:4000],
    }).encode()

    request = urllib.request.Request(url, data=payload, method="POST")

    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return _read_response(response, "Telegram message delivery failed.")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise TelegramError("Telegram message delivery failed.") from exc


def send_photo(photo_path: str | Path, caption: str = "") -> dict:
    photo = Path(photo_path)

    if not photo.is_file():
        raise TelegramError("Photo file does not exist.")

    if photo.stat().st_size > 10 * 1024 * 1024:
        raise TelegramError("Photo exceeds the 10 MB application limit.")

    if not isinstance(caption, str):
        raise TelegramError("Caption must be text.")

    token, chat_id = _credentials()

    # Random boundary prevents user-controlled text from predicting
    # multipart delimiters. The upload filename is always fixed.
    boundary = "IamAway-" + secrets.token_hex(16)

    fields = {
        "chat_id": chat_id,
        "caption": caption[:900],
    }

    body = bytearray()

    for name, value in fields.items():
        body.extend(f"--{boundary}\r\n".encode())
        body.extend(
            f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode()
        )
        body.extend(value.encode("utf-8"))
        body.extend(b"\r\n")

    body.extend(f"--{boundary}\r\n".encode())
    body.extend(
        b'Content-Disposition: form-data; name="photo"; '
        b'filename="iamaway-photo.jpg"\r\n'
    )
    body.extend(b"Content-Type: application/octet-stream\r\n\r\n")
    body.extend(photo.read_bytes())
    body.extend(b"\r\n")
    body.extend(f"--{boundary}--\r\n".encode())

    request = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendPhoto",
        data=bytes(body),
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return _read_response(response, "Telegram photo delivery failed.")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise TelegramError("Telegram photo delivery failed.") from exc
