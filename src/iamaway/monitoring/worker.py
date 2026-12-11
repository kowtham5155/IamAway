"""Explicit, user-controlled Windows Event Log background monitoring."""

import ctypes
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from iamaway.config import load_config
from iamaway.paths import (
    ensure_app_directories,
    get_app_data_dir,
    get_data_dir,
    get_logs_dir,
)
from iamaway.monitoring.detection import classify_windows_event
from iamaway.monitoring.windows_events import (
    WindowsEventError,
    read_windows_events,
)

STATUS_FILE = get_data_dir() / "monitoring.json"
STOP_FILE = get_data_dir() / "monitoring.stop"
ALERT_FILE = get_app_data_dir() / "monitor_alerts.jsonl"
WORKER_LOG = get_logs_dir() / "monitor-worker.log"
LOG_NAMES = ("Security", "System")
DEFAULT_POLL_SECONDS = 15


class MonitoringError(Exception):
    """Raised when background monitoring cannot be controlled."""


def _validate_poll_interval(value: int) -> int:
    if type(value) is not int or not 5 <= value <= 300:
        raise MonitoringError("poll_interval_seconds must be between 5 and 300.")
    return value


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(json.dumps(value, indent=2), encoding="utf-8")
    os.replace(temp, path)


def _pid_is_running(pid: int) -> bool:
    """Check process liveness without sending a signal on Windows."""
    if type(pid) is not int or pid < 1:
        return False

    if os.name == "nt":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [
            ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32
        ]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.GetExitCodeProcess.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)
        ]
        kernel32.GetExitCodeProcess.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int

        handle = kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_uint32()
            return bool(
                kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
                and exit_code.value == 259
            )
        finally:
            kernel32.CloseHandle(handle)

    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def get_monitoring_status() -> dict:
    """Return the persisted worker state and whether its PID is alive."""
    state = _read_json(STATUS_FILE)
    pid = state.get("pid")
    running = _pid_is_running(pid) if pid else False
    return {
        "running": running,
        "pid": pid if running else None,
        "started_at": state.get("started_at"),
        "last_poll": state.get("last_poll"),
        "last_error": state.get("last_error"),
    }


def start_monitoring() -> int:
    """Launch one detached worker; no automatic logon persistence is installed."""
    if os.name != "nt":
        raise MonitoringError("Background monitoring is supported on Windows only.")

    config = load_config()
    if not config["monitoring"].get("enabled", False):
        raise MonitoringError(
            "Monitoring is disabled in config. Enable monitoring before starting."
        )

    ensure_app_directories()
    current = _read_json(STATUS_FILE)
    if _pid_is_running(current.get("pid")):
        raise MonitoringError("Background monitoring is already running.")

    STOP_FILE.unlink(missing_ok=True)
    WORKER_LOG.parent.mkdir(parents=True, exist_ok=True)
    log_handle = WORKER_LOG.open("a", encoding="utf-8")
    flags = getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
    flags |= getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
    try:
        process = subprocess.Popen(
            [sys.executable, "-m", "iamaway", "monitor-worker"],
            stdin=subprocess.DEVNULL,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            close_fds=True,
            creationflags=flags,
        )
    except OSError as exc:
        log_handle.close()
        raise MonitoringError(f"Unable to start monitoring worker: {exc}") from exc
    finally:
        if not log_handle.closed:
            log_handle.close()

    # The child process owns the status file after launch. Avoid a parent/child
    # write race that could overwrite the worker's initial cursor state.
    return process.pid


def stop_monitoring() -> bool:
    """Ask the worker to stop cleanly at its next one-second control check."""
    ensure_app_directories()
    state = _read_json(STATUS_FILE)
    pid = state.get("pid")
    if not _pid_is_running(pid):
        STOP_FILE.unlink(missing_ok=True)
        return False
    STOP_FILE.write_text("stop\n", encoding="ascii")
    return True


def _append_alert(log_name: str, event: dict, classification: dict) -> None:
    ALERT_FILE.parent.mkdir(parents=True, exist_ok=True)
    alert = {
        "observed_at": _utc_now(),
        "source": "windows_event_log",
        "log": log_name,
        "record_id": event.get("RecordId"),
        "event_id": classification["event_id"],
        "category": classification["category"],
        "severity": classification["severity"],
        "description": classification["description"],
        "event_time": event.get("TimeCreated"),
        "provider": event.get("ProviderName"),
    }
    with ALERT_FILE.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(alert, ensure_ascii=True) + "\n")


def run_monitor_worker(max_cycles: int | None = None) -> int:
    """Poll Security and System logs, storing only newly observed rule matches."""
    if os.name != "nt":
        raise MonitoringError("The monitoring worker requires Windows.")

    config = load_config()
    monitoring = config["monitoring"]
    if not monitoring.get("enabled", False):
        raise MonitoringError("Monitoring is disabled in configuration.")

    interval = _validate_poll_interval(
        monitoring.get("poll_interval_seconds", DEFAULT_POLL_SECONDS)
    )

    ensure_app_directories()
    state = _read_json(STATUS_FILE)
    state.update({
        "pid": os.getpid(),
        "started_at": state.get("started_at") or _utc_now(),
        "last_poll": None,
        "last_error": None,
        "cursors": state.get("cursors", {}),
    })
    _write_json(STATUS_FILE, state)

    cycles = 0
    try:
        while not STOP_FILE.exists():
            errors = []
            for log_name in LOG_NAMES:
                try:
                    events = read_windows_events(log_name, 100)
                    events = sorted(
                        (
                            event for event in events
                            if type(event.get("RecordId")) is int
                        ),
                        key=lambda event: event["RecordId"],
                    )
                    cursor = state["cursors"].get(log_name)
                    if cursor is None:
                        # Establish a baseline on first launch; do not flood alerts
                        # with old events already present before monitoring began.
                        if events:
                            state["cursors"][log_name] = events[-1]["RecordId"]
                        continue

                    for event in events:
                        record_id = event["RecordId"]
                        if record_id <= cursor:
                            continue
                        result = classify_windows_event(log_name, event)
                        if result["category"] != "unclassified" and result["severity"] in {
                            "warning", "review"
                        }:
                            _append_alert(log_name, event, result)
                        state["cursors"][log_name] = max(
                            state["cursors"].get(log_name, cursor), record_id
                        )
                except WindowsEventError as exc:
                    errors.append(f"{log_name}: {exc}")

            state["last_poll"] = _utc_now()
            state["last_error"] = "; ".join(errors) if errors else None
            _write_json(STATUS_FILE, state)
            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            for _ in range(interval):
                if STOP_FILE.exists():
                    break
                time.sleep(1)
    finally:
        STOP_FILE.unlink(missing_ok=True)
        state["pid"] = None
        state["stopped_at"] = _utc_now()
        _write_json(STATUS_FILE, state)
    return 0
