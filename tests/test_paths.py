from iamaway.paths import (
    get_app_data_dir,
    get_config_path,
    get_state_path,
    get_log_path,
    ensure_app_directories,
)


def test_paths_are_inside_app_directory():
    base = get_app_data_dir()

    assert get_config_path() == base / "config" / "config.json"
    assert get_state_path() == base / "data" / "state.json"
    assert get_log_path() == base / "logs" / "iamaway.log"


def test_ensure_app_directories():
    ensure_app_directories()

    assert (get_app_data_dir() / "config").is_dir()
    assert (get_app_data_dir() / "data").is_dir()
    assert (get_app_data_dir() / "logs").is_dir()
