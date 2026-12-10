import json
import subprocess
import pytest

from iamaway.monitoring import windows_events


def test_rejects_unsupported_log():
    with pytest.raises(windows_events.WindowsEventError):
        windows_events.read_windows_events("Invalid")


def test_rejects_invalid_limit():
    with pytest.raises(windows_events.WindowsEventError):
        windows_events.read_windows_events("System", 500)


def test_reads_single_event(monkeypatch):
    fake_result = subprocess.CompletedProcess(
        args=[],
        returncode=0,
        stdout=json.dumps({"Id": 100, "ProviderName": "Test"}),
        stderr=""
    )

    monkeypatch.setattr(
        windows_events.subprocess,
        "run",
        lambda *args, **kwargs: fake_result
    )

    result = windows_events.read_windows_events()

    assert len(result) == 1
    assert result[0]["Id"] == 100


def test_reads_empty_log(monkeypatch):
    fake_result = subprocess.CompletedProcess(
        args=[],
        returncode=0,
        stdout="",
        stderr=""
    )

    monkeypatch.setattr(
        windows_events.subprocess,
        "run",
        lambda *args, **kwargs: fake_result
    )

    assert windows_events.read_windows_events() == []


def test_handles_query_failure(monkeypatch):
    fake_result = subprocess.CompletedProcess(
        args=[],
        returncode=1,
        stdout="",
        stderr="Access denied"
    )

    monkeypatch.setattr(
        windows_events.subprocess,
        "run",
        lambda *args, **kwargs: fake_result
    )

    with pytest.raises(windows_events.WindowsEventError):
        windows_events.read_windows_events()
