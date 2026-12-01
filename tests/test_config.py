"""Tests for TensorGate configuration management."""

import json

from core import config


def test_default_config_has_expected_sections():
    expected_sections = {
        "telegram",
        "ntfy",
        "deauth_detector",
        "heatmap",
        "motion",
        "behavioral",
        "network",
        "mode",
        "verbose",
        "apis",
        "spiderfoot",
    }

    assert expected_sections.issubset(config.DEFAULT_CONFIG.keys())


def test_load_config_reads_valid_json(tmp_path, monkeypatch):
    config_path = tmp_path / "config.json"

    expected = {
        "mode": "aggressive",
        "verbose": True,
        "custom": {"enabled": True},
    }

    config_path.write_text(
        json.dumps(expected),
        encoding="utf-8",
    )

    monkeypatch.setattr(config, "CONFIG_PATH", config_path)

    result = config.load_config()

    assert result == expected


def test_load_config_creates_defaults_when_missing(tmp_path, monkeypatch):
    config_path = tmp_path / "missing" / "config.json"

    monkeypatch.setattr(config, "CONFIG_PATH", config_path)

    result = config.load_config()

    assert result == config.DEFAULT_CONFIG
    assert config_path.exists()

    saved = json.loads(config_path.read_text(encoding="utf-8"))

    assert saved == config.DEFAULT_CONFIG


def test_load_config_restores_defaults_when_empty(tmp_path, monkeypatch):
    config_path = tmp_path / "config.json"
    config_path.write_text("", encoding="utf-8")

    monkeypatch.setattr(config, "CONFIG_PATH", config_path)

    result = config.load_config()

    assert result == config.DEFAULT_CONFIG

    saved = json.loads(config_path.read_text(encoding="utf-8"))

    assert saved == config.DEFAULT_CONFIG


def test_load_config_restores_defaults_when_malformed(tmp_path, monkeypatch):
    config_path = tmp_path / "config.json"
    config_path.write_text("{ definitely not valid json", encoding="utf-8")

    monkeypatch.setattr(config, "CONFIG_PATH", config_path)

    result = config.load_config()

    assert result == config.DEFAULT_CONFIG

    saved = json.loads(config_path.read_text(encoding="utf-8"))

    assert saved == config.DEFAULT_CONFIG


def test_save_and_load_roundtrip(tmp_path, monkeypatch):
    config_path = tmp_path / "config.json"

    monkeypatch.setattr(config, "CONFIG_PATH", config_path)

    expected = {
        "telegram": {
            "enabled": True,
            "bot_token": "test-token",
            "chat_id": "123",
        },
        "mode": "safe",
        "verbose": True,
        "custom_value": 42,
    }

    config.save_config(expected)

    assert config_path.exists()
    assert json.loads(config_path.read_text(encoding="utf-8")) == expected
    assert config.load_config() == expected


def test_save_config_creates_parent_directory(tmp_path, monkeypatch):
    config_path = tmp_path / "nested" / "config" / "config.json"

    monkeypatch.setattr(config, "CONFIG_PATH", config_path)

    expected = {"mode": "safe"}

    config.save_config(expected)

    assert config_path.exists()
    assert json.loads(config_path.read_text(encoding="utf-8")) == expected
