from main import required_identities


def test_required_identities_are_derived_from_enabled_test_cases():
    cfg = {"tests": {
        "bola": [{"owner": "user_b", "actor": "user_a"}],
        "bfla": [{"actor": "admin"}],
    }}
    assert required_identities(cfg) == {"user_a", "user_b", "admin"}
