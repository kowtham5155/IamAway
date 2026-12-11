import json

import pytest

from iamaway.monitoring import worker


def test_worker_baselines_then_records_new_security_events(tmp_path, monkeypatch):
    status_file = tmp_path / "monitoring.json"
    stop_file = tmp_path / "monitoring.stop"
    alert_file = tmp_path / "monitor_alerts.jsonl"
    monkeypatch.setattr(worker.os, "name", "nt")
    monkeypatch.setattr(worker, "STATUS_FILE", status_file)
    monkeypatch.setattr(worker, "STOP_FILE", stop_file)
    monkeypatch.setattr(worker, "ALERT_FILE", alert_file)
    monkeypatch.setattr(worker, "ensure_app_directories", lambda: None)
    monkeypatch.setattr(
        worker, "load_config",
        lambda: {"monitoring": {"enabled": True, "poll_interval_seconds": 5}},
    )
    monkeypatch.setattr(worker.time, "sleep", lambda _seconds: None)

    calls = {"System": 0}

    def fake_read(log_name, _limit):
        if log_name == "Security":
            return []
        calls["System"] += 1
        events = [
            {"RecordId": 10, "Id": 7045, "TimeCreated": "2026-12-11T00:00:00Z"},
        ]
        if calls["System"] > 1:
            events.append({
                "RecordId": 11,
                "Id": 7045,
                "TimeCreated": "2026-12-11T00:00:10Z",
                "ProviderName": "Service Control Manager",
            })
        return events

    monkeypatch.setattr(worker, "read_windows_events", fake_read)

    assert worker.run_monitor_worker(max_cycles=2) == 0

    alerts = [json.loads(line) for line in alert_file.read_text().splitlines()]
    assert len(alerts) == 1
    assert alerts[0]["record_id"] == 11
    assert alerts[0]["category"] == "service_installed"
    final_state = json.loads(status_file.read_text())
    assert final_state["pid"] is None
    assert final_state["cursors"]["System"] == 11


def test_worker_rejects_disabled_configuration(monkeypatch):
    monkeypatch.setattr(worker.os, "name", "nt")
    monkeypatch.setattr(
        worker, "load_config",
        lambda: {"monitoring": {"enabled": False}},
    )

    with pytest.raises(worker.MonitoringError, match="disabled"):
        worker.run_monitor_worker()


def test_poll_interval_must_be_between_five_and_three_hundred():
    with pytest.raises(worker.MonitoringError, match="poll_interval_seconds"):
        worker._validate_poll_interval(4)
