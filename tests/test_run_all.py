import pytest

from tools.run_all import validate_config_target


def test_runner_requires_matching_authorization_target(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text('base_url: "http://127.0.0.1:3001/"\n')

    validate_config_target(config, "http://127.0.0.1:3001")
    with pytest.raises(ValueError, match="must match"):
        validate_config_target(config, "http://127.0.0.1:3002")


def test_runner_rejects_unsafe_or_ambiguous_target_urls(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text('base_url: "http://127.0.0.1:3001"\n')

    for target in ("https://example.com", "http://127.0.0.1:3001/path?token=x",
                   "http://user@127.0.0.1:3001"):
        with pytest.raises(ValueError):
            validate_config_target(config, target)
