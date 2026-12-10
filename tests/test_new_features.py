import json

import pytest

from iamaway.monitoring.camera import capture_photo, CameraError
from iamaway.notifications import telegram, retry_queue
from iamaway.utils.encryption import encrypt, decrypt


def test_dpapi_encryption_round_trip():
    original = b"IamAway protected test data"
    assert decrypt(encrypt(original)) == original


def test_encryption_rejects_non_bytes():
    with pytest.raises(TypeError):
        encrypt("not bytes")


def test_camera_requires_explicit_consent(tmp_path):
    destination = tmp_path / "capture.jpg"

    with pytest.raises(CameraError):
        capture_photo(destination, consent=False)

    assert not destination.exists()


def test_telegram_requires_credentials(monkeypatch):
    monkeypatch.delenv("IAMAWAY_TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.delenv("IAMAWAY_TELEGRAM_CHAT_ID", raising=False)

    with pytest.raises(telegram.TelegramError):
        telegram.send_message("Test")


def test_telegram_rejects_empty_message(monkeypatch):
    monkeypatch.setenv("IAMAWAY_TELEGRAM_BOT_TOKEN", "test-token")
    monkeypatch.setenv("IAMAWAY_TELEGRAM_CHAT_ID", "12345")

    with pytest.raises(telegram.TelegramError):
        telegram.send_message("   ")


def test_queue_add_and_status(tmp_path, monkeypatch):
    queue_file = tmp_path / "queue.bin"
    photo = tmp_path / "photo.jpg"
    photo.write_bytes(b"fake image")

    monkeypatch.setattr(retry_queue, "QUEUE_FILE", queue_file)
    monkeypatch.setattr(retry_queue, "encrypt", lambda data: data)
    monkeypatch.setattr(retry_queue, "decrypt", lambda data: data)

    count = retry_queue.enqueue(str(photo), "Test photo")

    assert count == 1
    assert retry_queue.queue_status()["pending"] == 1


def test_queue_successful_retry_clears_item(tmp_path, monkeypatch):
    queue_file = tmp_path / "queue.bin"
    photo = tmp_path / "photo.jpg"
    photo.write_bytes(b"fake image")

    monkeypatch.setattr(retry_queue, "QUEUE_FILE", queue_file)
    monkeypatch.setattr(retry_queue, "encrypt", lambda data: data)
    monkeypatch.setattr(retry_queue, "decrypt", lambda data: data)

    retry_queue.enqueue(str(photo), "Test")

    monkeypatch.setattr(
        telegram,
        "send_photo",
        lambda path, caption: {"ok": True},
    )

    result = retry_queue.retry_pending()

    assert result == {"sent": 1, "failed": 0, "pending": 0, "dead_letters": 0}


def test_queue_failed_retry_is_retained(tmp_path, monkeypatch):
    queue_file = tmp_path / "queue.bin"
    photo = tmp_path / "photo.jpg"
    photo.write_bytes(b"fake image")

    monkeypatch.setattr(retry_queue, "QUEUE_FILE", queue_file)
    monkeypatch.setattr(retry_queue, "encrypt", lambda data: data)
    monkeypatch.setattr(retry_queue, "decrypt", lambda data: data)

    retry_queue.enqueue(str(photo), "Test")

    def fail_delivery(path, caption):
        raise telegram.TelegramError("Simulated delivery failure")

    monkeypatch.setattr(telegram, "send_photo", fail_delivery)

    result = retry_queue.retry_pending()

    assert result == {"sent": 0, "failed": 1, "pending": 1, "dead_letters": 0}

    stored = json.loads(queue_file.read_bytes().decode("utf-8"))
    assert stored[0]["attempts"] == 1

def test_queue_moves_exhausted_item_to_dead_letters(tmp_path, monkeypatch):
    queue_file = tmp_path / "queue.bin"
    dead_file = tmp_path / "dead.bin"
    photo = tmp_path / "photo.jpg"
    photo.write_bytes(b"fake image")

    monkeypatch.setattr(retry_queue, "QUEUE_FILE", queue_file)
    monkeypatch.setattr(retry_queue, "DEAD_LETTER_FILE", dead_file)
    monkeypatch.setattr(retry_queue, "encrypt", lambda data: data)
    monkeypatch.setattr(retry_queue, "decrypt", lambda data: data)

    retry_queue.enqueue(str(photo), "Test")

    def fail_delivery(path, caption):
        raise telegram.TelegramError("Simulated failure")

    monkeypatch.setattr(telegram, "send_photo", fail_delivery)

    for _ in range(retry_queue.MAX_ATTEMPTS):
        result = retry_queue.retry_pending()

    assert result["pending"] == 0
    assert result["dead_letters"] == 1
    assert retry_queue.queue_status()["dead_letters"] == 1


def test_queue_rejects_missing_photo(tmp_path, monkeypatch):
    monkeypatch.setattr(
        retry_queue,
        "QUEUE_FILE",
        tmp_path / "queue.bin",
    )

    monkeypatch.setattr(retry_queue, "encrypt", lambda data: data)
    monkeypatch.setattr(retry_queue, "decrypt", lambda data: data)

    with pytest.raises(retry_queue.QueueError):
        retry_queue.enqueue(
            str(tmp_path / "missing.jpg"),
            "Test",
        )


def test_photo_upload_uses_safe_fixed_filename(tmp_path, monkeypatch):
    photo = tmp_path / "original-photo.jpg"
    photo.write_bytes(b"fake image")

    monkeypatch.setenv("IAMAWAY_TELEGRAM_BOT_TOKEN", "123:testtoken")
    monkeypatch.setenv("IAMAWAY_TELEGRAM_CHAT_ID", "12345")

    captured = {}

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return b'{"ok": true}'

    def fake_urlopen(request, timeout):
        captured["body"] = request.data
        captured["content_type"] = request.get_header("Content-type")
        return FakeResponse()

    monkeypatch.setattr(telegram.urllib.request, "urlopen", fake_urlopen)

    result = telegram.send_photo(photo, "Security test")

    assert result == {"ok": True}
    assert b'filename="iamaway-photo.jpg"' in captured["body"]
    assert b'original-photo.jpg' not in captured["body"]
    assert "IamAway-" in captured["content_type"]
