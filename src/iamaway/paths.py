"""Centralized application paths for IamAway."""

from pathlib import Path
import os

APP_NAME = "IamAway"


def get_app_data_dir() -> Path:
    """Return the Windows application data directory."""
    base_dir = os.getenv("LOCALAPPDATA")

    if base_dir:
        return Path(base_dir) / APP_NAME

    return Path.home() / f".{APP_NAME.lower()}"


def get_config_dir() -> Path:
    return get_app_data_dir() / "config"


def get_data_dir() -> Path:
    return get_app_data_dir() / "data"


def get_logs_dir() -> Path:
    return get_app_data_dir() / "logs"


def get_config_path() -> Path:
    return get_config_dir() / "config.json"


def get_state_path() -> Path:
    return get_data_dir() / "state.json"


def get_log_path() -> Path:
    return get_logs_dir() / "iamaway.log"


def ensure_app_directories() -> None:
    """Create required application directories if missing."""
    for directory in (
        get_config_dir(),
        get_data_dir(),
        get_logs_dir(),
    ):
        directory.mkdir(parents=True, exist_ok=True)
