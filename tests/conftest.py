import pytest


@pytest.fixture(autouse=True)
def isolate_event_log(tmp_path, monkeypatch):
    from iamaway.monitoring import events

    monkeypatch.setattr(
        events,
        "EVENT_FILE",
        tmp_path / "test_events.jsonl"
    )
