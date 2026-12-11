from iamaway.core.recovery import (
    create_owner_credentials,
    recover_owner_credentials,
)
from iamaway.core.security import verify_owner_password


def test_recovery_facade_delegates_to_security(tmp_path):
    auth_path = tmp_path / "owner_auth.json"
    returned_path, recovery_code = create_owner_credentials(
        "482619", auth_path
    )

    assert returned_path == auth_path
    replacement_code = recover_owner_credentials(
        recovery_code, "739205", auth_path
    )

    assert replacement_code != recovery_code
    assert verify_owner_password("739205", auth_path)
    assert not verify_owner_password("482619", auth_path)
