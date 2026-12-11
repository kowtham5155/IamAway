"""Configuration management for IamAway."""

import json
from pathlib import Path
from typing import Any

from iamaway.paths import get_config_path, ensure_app_directories


DEFAULT_CONFIG: dict[str, Any] = {
    "app_name": "IamAway",
    "version": "0.1.0",
    "away_mode": {
        "enabled": False
    },
    "monitoring": {
        "enabled": False,
        "camera_enabled": False,
        "poll_interval_seconds": 15
    },
    "notifications": {
        "telegram_enabled": False
    },
    "security": {
        "require_owner_recovery": True
    }
}


class ConfigError(Exception):
    """Raised when configuration is invalid or cannot be loaded."""


def validate_config(config: dict[str, Any]) -> None:
    """Validate the basic configuration structure."""

    if not isinstance(config, dict):
        raise ConfigError("Configuration must be a JSON object.")

    required_sections = [
        "away_mode",
        "monitoring",
        "notifications",
        "security"
    ]

    for section in required_sections:
        if section not in config or not isinstance(config[section], dict):
            raise ConfigError(f"Missing or invalid section: {section}")

    boolean_fields = [
        ("away_mode", "enabled"),
        ("monitoring", "enabled"),
        ("monitoring", "camera_enabled"),
        ("notifications", "telegram_enabled"),
        ("security", "require_owner_recovery")
    ]

    for section, field in boolean_fields:
        value = config[section].get(field)

        if not isinstance(value, bool):
            raise ConfigError(
                f"{section}.{field} must be true or false."
            )

    poll_interval = config["monitoring"].get("poll_interval_seconds", 15)
    if type(poll_interval) is not int or not 5 <= poll_interval <= 300:
        raise ConfigError(
            "monitoring.poll_interval_seconds must be an integer from 5 to 300."
        )


def create_default_config(path: Path | None = None) -> Path:
    """Create a default configuration file."""
    ensure_app_directories()

    config_path = path or get_config_path()
    config_path.parent.mkdir(parents=True, exist_ok=True)

    if not config_path.exists():
        config_path.write_text(
            json.dumps(DEFAULT_CONFIG, indent=4),
            encoding="utf-8"
        )

    return config_path


def load_config(path: Path | None = None) -> dict[str, Any]:
    """Load and validate application configuration."""
    config_path = path or get_config_path()

    if not config_path.exists():
        create_default_config(config_path)

    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        raise ConfigError(f"Unable to load configuration: {exc}") from exc

    validate_config(config)
    return config


def save_config(
    config: dict[str, Any],
    path: Path | None = None
) -> Path:
    """Validate and save application configuration."""
    validate_config(config)

    config_path = path or get_config_path()
    config_path.parent.mkdir(parents=True, exist_ok=True)

    config_path.write_text(
        json.dumps(config, indent=4),
        encoding="utf-8"
    )

    return config_path
