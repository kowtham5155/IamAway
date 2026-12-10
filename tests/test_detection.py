import pytest

from iamaway.monitoring.detection import (
    classify_windows_event,
    classify_windows_events,
    analyze_event_patterns,
)


def test_failed_login_classification():
    result = classify_windows_event("Security", {"Id": 4625})
    assert result["category"] == "failed_login"
    assert result["severity"] == "warning"


def test_successful_login_classification():
    result = classify_windows_event("Security", {"Id": 4624})
    assert result["category"] == "successful_login"
    assert result["severity"] == "info"


def test_account_lockout_classification():
    result = classify_windows_event("Security", {"Id": 4740})
    assert result["category"] == "account_lockout"
    assert result["severity"] == "warning"


def test_system_service_installation():
    result = classify_windows_event("System", {"Id": 7045})
    assert result["category"] == "service_installed"
    assert result["severity"] == "review"


def test_unknown_event_is_unclassified():
    result = classify_windows_event("System", {"Id": 99999})
    assert result["category"] == "unclassified"


def test_wrong_log_does_not_match_rule():
    result = classify_windows_event("Application", {"Id": 4625})
    assert result["category"] == "unclassified"


def test_rejects_invalid_log():
    with pytest.raises(ValueError):
        classify_windows_event("Invalid", {"Id": 4625})


def test_rejects_invalid_event():
    with pytest.raises(ValueError):
        classify_windows_event("System", "invalid")


def test_rejects_invalid_event_id():
    with pytest.raises(ValueError):
        classify_windows_event("System", {"Id": "41"})


def test_classifies_multiple_events():
    events = [{"Id": 4625}, {"Id": 4624}]
    results = classify_windows_events("Security", events)

    assert len(results) == 2
    assert results[0]["category"] == "failed_login"
    assert results[1]["category"] == "successful_login"


def test_special_privileges_classification():
    result = classify_windows_event("Security", {"Id": 4672})
    assert result["category"] == "special_privileges_assigned"
    assert result["severity"] == "info"


def test_local_group_enumeration_classification():
    result = classify_windows_event("Security", {"Id": 4798})
    assert result["category"] == "local_group_membership_enumerated"
    assert result["severity"] == "info"


def test_security_group_enumeration_classification():
    result = classify_windows_event("Security", {"Id": 4799})
    assert result["category"] == "security_group_membership_enumerated"
    assert result["severity"] == "info"


def test_credential_manager_access_classification():
    result = classify_windows_event("Security", {"Id": 5379})
    assert result["category"] == "credential_manager_access"
    assert result["severity"] == "review"


def test_repeated_failed_logins_within_window():
    events = [
        {"Id": 4625, "TimeCreated": "2026-12-10T10:00:00Z"},
        {"Id": 4625, "TimeCreated": "2026-12-10T10:01:00Z"},
        {"Id": 4625, "TimeCreated": "2026-12-10T10:02:00Z"},
        {"Id": 4625, "TimeCreated": "2026-12-10T10:03:00Z"},
        {"Id": 4625, "TimeCreated": "2026-12-10T10:04:00Z"},
    ]

    result = analyze_event_patterns("Security", events)

    assert result["failed_login_count"] == 5
    assert result["repeated_failed_logins"] is True
    assert result["severity"] == "warning"
    assert result["window_minutes"] == 5


def test_failed_logins_outside_window_are_excluded():
    events = [
        {"Id": 4625, "TimeCreated": "2026-12-10T09:50:00Z"},
        {"Id": 4625, "TimeCreated": "2026-12-10T09:51:00Z"},
        {"Id": 4625, "TimeCreated": "2026-12-10T10:00:00Z"},
        {"Id": 4625, "TimeCreated": "2026-12-10T10:01:00Z"},
        {"Id": 4625, "TimeCreated": "2026-12-10T10:02:00Z"},
    ]

    result = analyze_event_patterns("Security", events)

    assert result["failed_login_count"] == 3
    assert result["repeated_failed_logins"] is False


def test_successful_logins_not_counted_as_failures():
    events = [
        {"Id": 4624, "TimeCreated": "2026-12-10T10:00:00Z"}
        for _ in range(10)
    ]

    result = analyze_event_patterns("Security", events)
    assert result["failed_login_count"] == 0


def test_system_events_do_not_trigger_login_detection():
    events = [
        {"Id": 4625, "TimeCreated": "2026-12-10T10:00:00Z"}
        for _ in range(10)
    ]

    result = analyze_event_patterns("System", events)

    assert result["failed_login_count"] == 0
    assert result["repeated_failed_logins"] is False


def test_events_without_valid_timestamps_are_ignored():
    events = [
        {"Id": 4625},
        {"Id": 4625, "TimeCreated": "invalid"},
    ]

    result = analyze_event_patterns("Security", events)
    assert result["failed_login_count"] == 0


def test_invalid_threshold_rejected():
    with pytest.raises(ValueError):
        analyze_event_patterns("Security", [], 0)


def test_invalid_window_rejected():
    with pytest.raises(ValueError):
        analyze_event_patterns("Security", [], window_minutes=0)
