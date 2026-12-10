import json
import pytest

from iamaway.monitoring import events


def test_record_event(tmp_path, monkeypatch):
    event_file = tmp_path / "events.jsonl"
    monkeypatch.setattr(events, "EVENT_FILE", event_file)

    result = events.record_event("away_mode_activated")

    assert result["event"] == "away_mode_activated"
    assert result["outcome"] == "success"
    assert event_file.exists()


def test_read_events(tmp_path, monkeypatch):
    event_file = tmp_path / "events.jsonl"
    monkeypatch.setattr(events, "EVENT_FILE", event_file)

    events.record_event("away_mode_activated")
    events.record_event("away_mode_deactivated")

    results = events.read_events()

    assert len(results) == 2
    assert results[0]["event"] == "away_mode_activated"
    assert results[1]["event"] == "away_mode_deactivated"


def test_unsupported_event_rejected():
    with pytest.raises(ValueError):
        events.record_event("unknown_event")


def test_invalid_outcome_rejected():
    with pytest.raises(ValueError):
        events.record_event("away_mode_activated", "unknown")


def test_read_events_when_file_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(
        events, "EVENT_FILE", tmp_path / "missing.jsonl"
    )

    assert events.read_events() == []
