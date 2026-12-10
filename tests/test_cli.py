from iamaway import cli
from iamaway.config import DEFAULT_CONFIG
from iamaway.state import DEFAULT_STATE
from iamaway.monitoring.windows_events import WindowsEventError


def test_config_check(monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_config", lambda: DEFAULT_CONFIG)

    result = cli.main(["config-check"])

    assert result == 0
    assert "Configuration is valid." in capsys.readouterr().out


def test_status(monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_config", lambda: DEFAULT_CONFIG)
    monkeypatch.setattr(cli, "load_state", lambda: DEFAULT_STATE)

    result = cli.main(["status"])
    output = capsys.readouterr().out

    assert result == 0
    assert "IamAway Status" in output
    assert "Away Mode: INACTIVE" in output


def test_init(monkeypatch, capsys):
    monkeypatch.setattr(cli, "ensure_app_directories", lambda: None)
    monkeypatch.setattr(cli, "create_default_config", lambda: None)
    monkeypatch.setattr(cli, "load_state", lambda: DEFAULT_STATE)
    monkeypatch.setattr(cli, "update_state", lambda updates: updates)
    monkeypatch.setattr(cli, "setup_logging", lambda: None)

    result = cli.main(["init"])

    assert result == 0
    assert "initialized successfully" in capsys.readouterr().out


def test_config_check_error(monkeypatch, capsys):
    from iamaway.config import ConfigError

    def fail():
        raise ConfigError("Invalid configuration")

    monkeypatch.setattr(cli, "load_config", fail)

    result = cli.main(["config-check"])

    assert result == 1
    assert "Invalid configuration" in capsys.readouterr().err


def test_windows_events_default_arguments(monkeypatch, capsys):
    captured = {}

    def fake_reader(log_name, limit):
        captured["log_name"] = log_name
        captured["limit"] = limit
        return [{"Id": 100, "ProviderName": "Test"}]

    monkeypatch.setattr(cli, "read_windows_events", fake_reader)

    result = cli.main(["windows-events"])
    output = capsys.readouterr().out

    assert result == 0
    assert captured == {"log_name": "System", "limit": 20}
    assert "Events retrieved: 1" in output
    assert '"Id": 100' in output


def test_windows_events_custom_arguments(monkeypatch, capsys):
    captured = {}

    def fake_reader(log_name, limit):
        captured["log_name"] = log_name
        captured["limit"] = limit
        return []

    monkeypatch.setattr(cli, "read_windows_events", fake_reader)

    result = cli.main([
        "windows-events",
        "--log", "Application",
        "--limit", "5"
    ])

    output = capsys.readouterr().out

    assert result == 0
    assert captured == {"log_name": "Application", "limit": 5}
    assert "Windows Event Log: Application" in output
    assert "No events found." in output


def test_windows_events_invalid_limit(monkeypatch, capsys):
    def fake_reader(log_name, limit):
        raise WindowsEventError("Limit must be between 1 and 100.")

    monkeypatch.setattr(cli, "read_windows_events", fake_reader)

    result = cli.main(["windows-events", "--limit", "500"])

    assert result == 1
    assert "Limit must be between 1 and 100." in capsys.readouterr().err


def test_windows_events_query_error(monkeypatch, capsys):
    def fake_reader(log_name, limit):
        raise WindowsEventError("Access denied")

    monkeypatch.setattr(cli, "read_windows_events", fake_reader)

    result = cli.main(["windows-events", "--log", "Security"])

    assert result == 1
    assert "Access denied" in capsys.readouterr().err
