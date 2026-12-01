"""TensorGate Phase 15 — secrets manager tests."""

import json
import os
import stat

import pytest

from core.paths import PROJECT_ROOT
from core.secrets import (
    REDACTION_PLACEHOLDER,
    ConfigSecretImporter,
    InvalidSecretError,
    MasterPassphraseError,
    SecretError,
    SecretManager,
    SecretNotFoundError,
    SecretRecord,
    mask,
)


TOKEN = "test-telegram-bot-token"
API_KEY = "test-virustotal-api-key"
MASTER = "correct horse battery staple"


@pytest.fixture
def store_path(tmp_path):
    return tmp_path / "secrets" / "secrets.json"


@pytest.fixture
def manager(store_path):
    return SecretManager(store_path)


@pytest.fixture
def encrypted_manager(store_path):
    return SecretManager(store_path, master=MASTER)


# ==============================================================
# SecretRecord model
# ==============================================================

def make_record(**overrides):
    data = {
        "name": "virustotal_api_key",
        "description": "VirusTotal lookup key.",
        "encrypted": False,
        "created_at": "2026-11-30T10:00:00Z",
        "updated_at": "2026-11-30T10:30:00Z",
        "fingerprint": "a" * 64,
    }

    data.update(overrides)
    return SecretRecord(**data)


def test_valid_secret_record():
    record = make_record()

    assert record.name == "virustotal_api_key"
    assert record.encrypted is False


@pytest.mark.parametrize(
    "field,value",
    [
        ("name", ""),
        ("name", "-leading-dash"),
        ("name", "bad name"),
        ("name", "a" * 65),
        ("name", 12),
        ("description", 12),
        ("encrypted", "yes"),
        ("created_at", "not-a-timestamp"),
        ("created_at", "2026-11-30T10:00:00"),
        ("fingerprint", "short"),
        ("fingerprint", "z" * 64),
    ],
)
def test_invalid_secret_record(field, value):
    with pytest.raises(InvalidSecretError):
        make_record(**{field: value})


def test_record_round_trip():
    record = make_record()

    assert SecretRecord.from_dict(record.to_dict()) == record


def test_record_to_dict_contains_no_value():
    record = make_record()

    assert "value" not in record.to_dict()


def test_from_dict_rejects_non_dictionary():
    with pytest.raises(InvalidSecretError):
        SecretRecord.from_dict(["not", "a", "dict"])


def test_from_dict_rejects_missing_name():
    with pytest.raises(InvalidSecretError):
        SecretRecord.from_dict({})


# ==============================================================
# Storage and retrieval
# ==============================================================

def test_set_and_get(manager):
    manager.set("telegram_bot_token", TOKEN)

    assert manager.get("telegram_bot_token") == TOKEN


def test_set_returns_metadata_without_the_value(manager):
    record = manager.set("telegram_bot_token", TOKEN, description="Bot.")

    assert record.name == "telegram_bot_token"
    assert record.description == "Bot."
    assert record.encrypted is False
    assert len(record.fingerprint) == 64
    assert "value" not in record.to_dict()


def test_set_overwrites_existing_secret(manager):
    manager.set("telegram_bot_token", TOKEN)
    manager.set("telegram_bot_token", "new-token-value")

    assert manager.get("telegram_bot_token") == "new-token-value"
    assert len(manager.list()) == 1


def test_rotate_replaces_value_and_keeps_metadata(manager):
    manager.set("telegram_bot_token", TOKEN, description="Bot.")

    rotated = manager.rotate("telegram_bot_token", "replacement-token")

    assert manager.get("telegram_bot_token") == "replacement-token"
    assert rotated.description == "Bot."


def test_rotate_creates_missing_secret_is_rejected(manager):
    with pytest.raises(SecretNotFoundError):
        manager.rotate("absent_key", "value")


def test_delete_removes_the_secret(manager):
    manager.set("telegram_bot_token", TOKEN)
    removed = manager.delete("telegram_bot_token")

    assert removed.name == "telegram_bot_token"
    assert manager.list() == []

    with pytest.raises(SecretNotFoundError):
        manager.get("telegram_bot_token")


def test_delete_rejects_unknown_name(manager):
    with pytest.raises(SecretNotFoundError):
        manager.delete("absent_key")


def test_exists(manager):
    assert manager.exists("telegram_bot_token") is False

    manager.set("telegram_bot_token", TOKEN)

    assert manager.exists("telegram_bot_token") is True


def test_get_rejects_unknown_name(manager):
    with pytest.raises(SecretNotFoundError):
        manager.get("absent_key")


def test_verify_compares_fingerprints(manager):
    manager.set("telegram_bot_token", TOKEN)

    assert manager.verify("telegram_bot_token", TOKEN) is True
    assert manager.verify("telegram_bot_token", "wrong") is False


def test_verify_rejects_unknown_name(manager):
    with pytest.raises(SecretNotFoundError):
        manager.verify("absent_key", TOKEN)


def test_read_does_not_create_the_store(manager, store_path):
    assert manager.list() == []
    assert manager.exists("telegram_bot_token") is False
    assert not store_path.exists()


def test_store_is_owner_only(manager, store_path):
    manager.set("telegram_bot_token", TOKEN)

    assert stat.S_IMODE(store_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(store_path.parent.stat().st_mode) == 0o700


def test_store_defaults_outside_the_project(tmp_path, monkeypatch):
    monkeypatch.setenv("TENSORGATE_SECRETS_PATH", str(tmp_path / "override.json"))

    manager = SecretManager()

    assert str(PROJECT_ROOT) not in str(manager.path)
    assert manager.path == tmp_path / "override.json"


def test_store_path_is_configurable_via_environment(tmp_path, monkeypatch):
    custom = tmp_path / "nested" / "keys.json"
    monkeypatch.setenv("TENSORGATE_SECRETS_PATH", str(custom))

    SecretManager().set("telegram_bot_token", TOKEN)

    assert custom.is_file()
    assert stat.S_IMODE(custom.stat().st_mode) == 0o600


def test_master_passphrase_is_configurable_via_environment(
    tmp_path, monkeypatch
):
    store = tmp_path / "keys.json"
    monkeypatch.setenv("TENSORGATE_SECRETS_MASTER", MASTER)

    SecretManager(store).set("telegram_bot_token", TOKEN)
    manager = SecretManager(store)

    assert manager.get("telegram_bot_token") == TOKEN


# ==============================================================
# Input validation
# ==============================================================

@pytest.mark.parametrize(
    "name",
    ["", "   ", "-bad", "bad name", "a" * 65, 12, [], {}, True],
)
def test_set_rejects_invalid_names(manager, name):
    with pytest.raises(InvalidSecretError):
        manager.set(name, TOKEN)


@pytest.mark.parametrize("value", ["", "   ", 12, [], {}, True, None])
def test_set_rejects_invalid_values(manager, value):
    with pytest.raises(InvalidSecretError):
        manager.set("telegram_bot_token", value)


def test_set_rejects_padded_values(manager):
    with pytest.raises(InvalidSecretError):
        manager.set("telegram_bot_token", "  padded  ")


def test_set_rejects_non_string_description(manager):
    with pytest.raises(InvalidSecretError):
        manager.set("telegram_bot_token", TOKEN, description=12)


@pytest.mark.parametrize("name", ["", "-bad", 12])
def test_list_and_delete_validate_names(manager, name):
    with pytest.raises(InvalidSecretError):
        manager.exists(name)

    with pytest.raises(InvalidSecretError):
        manager.delete(name)


def test_rejects_invalid_master_passphrase(store_path):
    for value in ("", 12, []):
        with pytest.raises(MasterPassphraseError):
            SecretManager(store_path, master=value)


# ==============================================================
# Encryption at rest
# ==============================================================

def test_encrypted_store_never_writes_plaintext(encrypted_manager, store_path):
    encrypted_manager.set("telegram_bot_token", TOKEN)

    contents = store_path.read_text(encoding="utf-8")

    assert TOKEN not in contents
    assert "8850253129" not in contents


def test_encrypted_store_round_trips(encrypted_manager):
    encrypted_manager.set("telegram_bot_token", TOKEN)

    assert encrypted_manager.get("telegram_bot_token") == TOKEN


def test_encrypted_metadata_does_not_leak_values(encrypted_manager):
    record = encrypted_manager.set("telegram_bot_token", TOKEN)

    assert record.encrypted is True
    assert TOKEN not in json.dumps(record.to_dict())


def test_wrong_master_passphrase_is_rejected(encrypted_manager, store_path):
    encrypted_manager.set("telegram_bot_token", TOKEN)

    intruder = SecretManager(store_path, master="not the master")

    with pytest.raises(MasterPassphraseError):
        intruder.get("telegram_bot_token")


def test_encryption_requires_a_master_passphrase(encrypted_manager, store_path):
    encrypted_manager.set("telegram_bot_token", TOKEN)

    with pytest.raises(MasterPassphraseError):
        SecretManager(store_path).get("telegram_bot_token")


def test_master_environment_is_ignored_for_explicit_none(
    tmp_path, monkeypatch
):
    store = tmp_path / "keys.json"
    monkeypatch.setenv("TENSORGATE_SECRETS_MASTER", MASTER)

    SecretManager(store, master=None).set("telegram_bot_token", TOKEN)

    # No passphrase supplied: an encrypted value must not be readable.
    monkeypatch.delenv("TENSORGATE_SECRETS_MASTER")

    with pytest.raises(MasterPassphraseError):
        SecretManager(store).get("telegram_bot_token")


def test_encrypted_store_rotates(encrypted_manager):
    encrypted_manager.set("telegram_bot_token", TOKEN)
    encrypted_manager.rotate("telegram_bot_token", "replacement-token")

    assert encrypted_manager.get("telegram_bot_token") == "replacement-token"


def test_encrypted_store_deletes(encrypted_manager, store_path):
    encrypted_manager.set("telegram_bot_token", TOKEN)
    encrypted_manager.delete("telegram_bot_token")

    data = json.loads(store_path.read_text(encoding="utf-8"))

    assert data["secrets"] == []
    assert TOKEN not in store_path.read_text(encoding="utf-8")


def test_encrypted_secrets_are_not_redacted_without_the_master(
    encrypted_manager,
):
    encrypted_manager.set("telegram_bot_token", TOKEN)

    # Without the passphrase the value is unknown, so no redaction occurs
    # and, critically, no value is revealed.
    text = f"bot={TOKEN}"
    result = SecretManager(encrypted_manager.path).redact(text)

    assert result == text


def test_encrypted_secrets_are_redacted_with_the_master(encrypted_manager):
    encrypted_manager.set("telegram_bot_token", TOKEN)

    assert encrypted_manager.redact(f"bot={TOKEN}") == (
        f"bot={REDACTION_PLACEHOLDER}"
    )


def test_encrypted_store_is_reported_in_describe(encrypted_manager):
    encrypted_manager.set("telegram_bot_token", TOKEN)
    described = encrypted_manager.describe()

    assert described["encrypted"] is True
    assert TOKEN not in json.dumps(described)


# ==============================================================
# Redaction
# ==============================================================

def test_redaction_replaces_secret_values(manager):
    manager.set("telegram_bot_token", TOKEN)
    manager.set("virustotal_api_key", API_KEY)

    text = (
        f"bot_token={TOKEN} and apikey={API_KEY} plus mode=safe"
    )
    result = manager.redact(text)

    assert result == (
        f"bot_token={REDACTION_PLACEHOLDER} and "
        f"apikey={REDACTION_PLACEHOLDER} plus mode=safe"
    )


def test_is_redacted(manager):
    manager.set("telegram_bot_token", TOKEN)

    clean = manager.redact(f"bot_token={TOKEN}")
    dirty = f"bot_token={TOKEN}"

    assert manager.is_redacted(clean) is True
    assert manager.is_redacted(dirty) is False


def test_redaction_handles_multiple_occurrences(manager):
    manager.set("telegram_bot_token", TOKEN)

    assert manager.redact(f"{TOKEN} / {TOKEN}") == (
        f"{REDACTION_PLACEHOLDER} / {REDACTION_PLACEHOLDER}"
    )


def test_redaction_leaves_clean_text_unchanged(manager):
    manager.set("telegram_bot_token", TOKEN)

    assert manager.redact("nothing to redact") == "nothing to redact"


def test_redaction_rejects_non_strings(manager):
    with pytest.raises(InvalidSecretError):
        manager.redact(12)

    with pytest.raises(InvalidSecretError):
        manager.is_redacted(12)


@pytest.mark.parametrize(
    "value,expected",
    [
        ("", REDACTION_PLACEHOLDER),
        ("abc", REDACTION_PLACEHOLDER),
        ("abcd", REDACTION_PLACEHOLDER),
        ("abcdefg", "abcd***"),
        (TOKEN, TOKEN[:4] + "*" * (len(TOKEN) - 4)),
        (12, REDACTION_PLACEHOLDER),
    ],
)
def test_mask(value, expected):
    assert mask(value) == expected


def test_mask_reveals_no_usable_secret():
    masked = mask(API_KEY)

    assert API_KEY not in masked
    assert API_KEY[5:] not in masked


# ==============================================================
# Diagnostics never expose values
# ==============================================================

def test_list_contains_no_values(manager):
    manager.set("telegram_bot_token", TOKEN)
    manager.set("virustotal_api_key", API_KEY)

    names = [record.name for record in manager.list()]

    assert sorted(names) == ["telegram_bot_token", "virustotal_api_key"]
    assert TOKEN not in json.dumps(names)
    assert API_KEY not in json.dumps(names)


def test_stats_contains_no_values(manager, store_path):
    manager.set("telegram_bot_token", TOKEN)
    stats = manager.stats()
    serialized = json.dumps(stats)

    assert stats["secrets"] == 1
    assert stats["store_exists"] is True
    assert TOKEN not in serialized


def test_describe_contains_no_values(manager):
    manager.set("telegram_bot_token", TOKEN)
    serialized = json.dumps(manager.describe())

    assert TOKEN not in serialized
    assert API_KEY not in serialized


def test_exceptions_never_include_values(manager):
    manager.set("telegram_bot_token", TOKEN)

    with pytest.raises(SecretNotFoundError) as error:
        manager.get("absent_key")

    assert TOKEN not in str(error.value)


def test_store_loading_does_not_create_files(manager):
    manager.stats()
    manager.describe()

    assert not manager.path.exists()


# ==============================================================
# Store integrity
# ==============================================================

def test_corrupt_store_is_distinguishable(manager):
    manager.set("telegram_bot_token", TOKEN)
    manager.path.write_text("{broken", encoding="utf-8")

    with pytest.raises(SecretError):
        manager.list()

    with pytest.raises(SecretError):
        manager.get("telegram_bot_token")


def _write_store(manager, text):
    manager.path.parent.mkdir(parents=True, exist_ok=True)
    manager.path.write_text(text, encoding="utf-8")


def test_corrupt_store_is_not_missing_secret(manager):
    _write_store(manager, "{broken")

    with pytest.raises(SecretError) as error:
        manager.list()

    assert not isinstance(error.value, SecretNotFoundError)


def test_non_object_store_is_rejected(manager):
    _write_store(manager, "[]")

    with pytest.raises(SecretError):
        manager.list()


def test_missing_secrets_list_is_rejected(manager):
    _write_store(manager, json.dumps({"version": 1}))

    with pytest.raises(SecretError):
        manager.list()


def test_duplicate_names_are_rejected(manager):
    manager.set("telegram_bot_token", TOKEN)
    data = json.loads(manager.path.read_text(encoding="utf-8"))
    data["secrets"].append(dict(data["secrets"][0]))
    manager.path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(SecretError):
        manager.exists("telegram_bot_token")

    with pytest.raises(SecretError):
        manager.list()


def test_invalid_entries_are_rejected(manager):
    _write_store(
        manager,
        json.dumps({"version": 1, "secrets": [{"name": "bad name"}]}),
    )

    with pytest.raises(SecretError):
        manager.list()


def test_write_failure_leaves_no_temporary_file(manager, monkeypatch):
    import core.secrets as secrets_module

    def exploding_replace(*args, **kwargs):
        raise OSError("simulated failure")

    monkeypatch.setattr(secrets_module.os, "replace", exploding_replace)

    with pytest.raises(SecretError):
        manager.set("telegram_bot_token", TOKEN)

    assert not manager.path.with_suffix(".json.tmp").exists()


def test_no_temporary_files_left_behind(manager):
    manager.set("telegram_bot_token", TOKEN)

    assert sorted(item.name for item in manager.path.parent.iterdir()) == [
        "secrets.json"
    ]


# ==============================================================
# Config import helper
# ==============================================================

@pytest.fixture
def config_file(tmp_path):
    def _write(payload):
        path = tmp_path / "config.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    return _write


def test_preview_masks_credentials(manager, config_file):
    path = config_file(
        {
            "telegram": {
                "bot_token": TOKEN,
                "chat_id": "9999999999",
                "enabled": True,
            },
            "mode": "safe",
            "network": {
                "interface_mitm": "wlan0",
                "gateway": "192.168.31.1",
            },
        }
    )

    preview = ConfigSecretImporter(manager, config_path=path).preview()

    assert set(preview) == {"telegram.bot_token", "telegram.chat_id"}
    assert TOKEN not in json.dumps(preview)
    assert all("*" in value for value in preview.values())


def test_import_all_stores_credentials(manager, config_file):
    path = config_file(
        {
            "telegram": {"bot_token": TOKEN, "chat_id": "9999999999"},
            "apis": {"virustotal": API_KEY, "ipinfo": "test-ipinfo-key"},
            "mode": "safe",
        }
    )

    importer = ConfigSecretImporter(manager, config_path=path)
    imported = importer.import_all()

    assert sorted(imported) == [
        "apis_ipinfo",
        "apis_virustotal",
        "telegram_bot_token",
        "telegram_chat_id",
    ]
    assert manager.get("telegram_bot_token") == TOKEN
    assert manager.get("apis_virustotal") == API_KEY
    assert manager.get("apis_ipinfo") == "test-ipinfo-key"


def test_import_all_never_modifies_config(manager, config_file):
    payload = {"telegram": {"bot_token": TOKEN}, "mode": "safe"}
    path = config_file(payload)

    ConfigSecretImporter(manager, config_path=path).import_all()

    assert json.loads(path.read_text(encoding="utf-8")) == payload


def test_import_all_rejects_missing_config(manager, tmp_path):
    importer = ConfigSecretImporter(
        manager, config_path=tmp_path / "absent.json"
    )

    with pytest.raises(SecretError):
        importer.import_all()


def test_import_rejects_invalid_config(manager, config_file):
    path = config_file(["not", "an", "object"])

    with pytest.raises(SecretError):
        ConfigSecretImporter(manager, config_path=path).import_all()


def test_imported_secrets_are_redactable(manager, config_file):
    path = config_file({"telegram": {"bot_token": TOKEN}})

    ConfigSecretImporter(manager, config_path=path).import_all()

    assert manager.redact(f"bot_token={TOKEN}") == (
        f"bot_token={REDACTION_PLACEHOLDER}"
    )


# ==============================================================
# Dependency discipline
# ==============================================================

def test_secrets_module_uses_only_standard_library():
    import ast
    import sys
    from pathlib import Path

    path = Path(__file__).resolve().parent.parent / "core" / "secrets.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))

    roots = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                roots.add(node.module.split(".")[0])

    third_party = roots - set(sys.stdlib_module_names) - {"core"}

    assert third_party == set(), sorted(third_party)

