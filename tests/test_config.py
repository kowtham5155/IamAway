import json
import pytest

from iamaway.config import (
    ConfigError,
    DEFAULT_CONFIG,
    create_default_config,
    load_config,
    save_config,
)


def test_create_and_load_default_config(tmp_path):
    path = tmp_path / "config.json"

    create_default_config(path)
    config = load_config(path)

    assert config == DEFAULT_CONFIG
    assert path.exists()


def test_save_config(tmp_path):
    path = tmp_path / "config.json"

    save_config(DEFAULT_CONFIG.copy(), path)

    assert json.loads(path.read_text(encoding="utf-8")) == DEFAULT_CONFIG


def test_invalid_config_is_rejected(tmp_path):
    path = tmp_path / "config.json"
    path.write_text('{"away_mode": {}}', encoding="utf-8")

    with pytest.raises(ConfigError):
        load_config(path)


def test_invalid_boolean_is_rejected():
    config = json.loads(json.dumps(DEFAULT_CONFIG))
    config["away_mode"]["enabled"] = "yes"

    with pytest.raises(ConfigError):
        save_config(config)
