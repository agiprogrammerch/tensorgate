"""TensorGate application secrets management.

Phase 15:
- Stores application secrets outside the repository, in a single
  operator-managed JSON store with owner-only permissions.
- Supports at-rest encryption with a master passphrase using PBKDF2
  key derivation and an HMAC-SHA256 keystream.
- Never writes secret values to logs, reports, exceptions, or manifests.
- Provides redaction helpers so stored credentials never leak into
  generated artifacts or diagnostics.
- Does not modify existing configuration files. Importing from
  `config.json` is explicit and opt-in.

Security notes and limits:
- The unencrypted store mode protects against accidental exposure in a
  repository, not against a local attacker. File permissions are the
  only boundary in that mode.
- The encrypted mode uses PBKDF2-HMAC-SHA256 with a per-store salt and
  an HMAC-SHA256 counter keystream with a stored authentication tag.
  This is a standard construction, but it has not been formally
  reviewed. Prefer an operating-system keyring or a vetted cryptography
  library for production deployments.
- Never log or commit the master passphrase.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets as _secrets
import stat
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.paths import PROJECT_ROOT


STORE_VERSION = 1
DEFAULT_STORE_DIR = Path.home() / ".config" / "tensorgate"
DEFAULT_STORE_NAME = "secrets.json"
STORE_ENV_VAR = "TENSORGATE_SECRETS_PATH"
MASTER_ENV_VAR = "TENSORGATE_SECRETS_MASTER"

_PBKDF2_ITERATIONS = 200_000
_SALT_BYTES = 16
_KEY_BYTES = 32

_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

REDACTION_PLACEHOLDER = "[REDACTED]"
_MASK_PREFIX = 4
CREDENTIAL_SECTIONS = frozenset({"apis", "spiderfoot"})


class SecretError(Exception):
    """Base exception for secret-management errors."""


class InvalidSecretError(SecretError):
    """Raised when secret names or values are invalid."""


class SecretNotFoundError(SecretError):
    """Raised when a stored secret cannot be located."""


class MasterPassphraseError(SecretError):
    """Raised when a master passphrase is missing or incorrect."""


def _utc_now() -> str:
    """Return the current UTC time in ISO-8601 form."""

    return datetime.now(timezone.utc).isoformat()


def _validate_timestamp(value: str, field_name: str) -> str:
    """Validate an ISO-8601 timestamp and return it trimmed."""

    if not isinstance(value, str) or not value.strip():
        raise InvalidSecretError(
            f"{field_name} must be a non-empty ISO-8601 timestamp."
        )

    timestamp = value.strip()

    if timestamp.endswith(("Z", "z")):
        timestamp = timestamp[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(timestamp)
    except ValueError as exc:
        raise InvalidSecretError(f"Invalid {field_name} timestamp.") from exc

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise InvalidSecretError(
            f"{field_name} must include timezone information."
        )

    return timestamp


def _validate_name(value: str) -> str:
    """Validate a secret name such as `virustotal_api_key`."""

    if not isinstance(value, str):
        raise InvalidSecretError("Secret name must be a string.")

    normalized = value.strip()

    if not _NAME_PATTERN.fullmatch(normalized):
        raise InvalidSecretError(f"Invalid secret name: {value!r}")

    return normalized


def _validate_secret_value(value: str) -> str:
    """Validate a secret value and return it unchanged."""

    if not isinstance(value, str):
        raise InvalidSecretError("Secret value must be a string.")

    if not value.strip():
        raise InvalidSecretError("Secret value must not be empty.")

    if value != value.strip():
        raise InvalidSecretError(
            "Secret value must not contain leading or trailing whitespace."
        )

    return value


def _validate_master(value: str | None) -> str | None:
    """Validate an optional master passphrase."""

    if value is None:
        return None

    if not isinstance(value, str):
        raise MasterPassphraseError("Master passphrase must be a string.")

    if not value:
        raise MasterPassphraseError(
            "Master passphrase must not be empty."
        )

    return value


def _derive_key(passphrase: str, salt: bytes, iterations: int) -> bytes:
    """Derive an encryption key from a master passphrase."""

    return hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt,
        iterations,
        dklen=_KEY_BYTES,
    )


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """Generate a deterministic keystream from an HMAC-SHA256 counter."""

    blocks = []
    counter = 0

    while sum(len(block) for block in blocks) < length:
        blocks.append(
            hmac.new(key, nonce + counter.to_bytes(8, "big"), "sha256").digest()
        )
        counter += 1

    return b"".join(blocks)[:length]


def _encrypt(value: str, *, passphrase: str) -> dict[str, Any]:
    """Encrypt a secret value with a passphrase-derived key."""

    salt = _secrets.token_bytes(_SALT_BYTES)
    key = _derive_key(passphrase, salt, _PBKDF2_ITERATIONS)
    nonce = _secrets.token_bytes(16)

    plaintext = value.encode("utf-8")
    ciphertext = bytes(
        left ^ right
        for left, right in zip(plaintext, _keystream(key, nonce, len(plaintext)))
    )

    tag = hmac.new(key, nonce + ciphertext, "sha256").digest()

    return {
        "algorithm": "pbkdf2_sha256_hmac_sha256_ctr",
        "iterations": _PBKDF2_ITERATIONS,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
    }


def _decrypt(payload: dict[str, Any], *, passphrase: str) -> str:
    """Decrypt a secret value, verifying its authentication tag."""

    try:
        salt = base64.b64decode(payload["salt"])
        nonce = base64.b64decode(payload["nonce"])
        ciphertext = base64.b64decode(payload["ciphertext"])
        tag = base64.b64decode(payload["tag"])
        iterations = int(payload["iterations"])
    except (KeyError, TypeError, ValueError) as exc:
        raise SecretError(
            "Stored secret is malformed and cannot be decrypted."
        ) from exc

    if iterations <= 0:
        raise MasterPassphraseError("Invalid key derivation parameters.")

    key = _derive_key(passphrase, salt, iterations)
    expected = hmac.new(key, nonce + ciphertext, "sha256").digest()

    if not hmac.compare_digest(expected, tag):
        raise MasterPassphraseError(
            "Master passphrase is incorrect or the secret was tampered with."
        )

    plaintext = bytes(
        left ^ right
        for left, right in zip(
            ciphertext, _keystream(key, nonce, len(ciphertext))
        )
    )

    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SecretError(
            "Decrypted secret value is not valid UTF-8."
        ) from exc


def mask(value: str) -> str:
    """Return a masked representation that reveals no usable secret."""

    if not isinstance(value, str) or not value:
        return REDACTION_PLACEHOLDER

    if len(value) <= _MASK_PREFIX:
        return REDACTION_PLACEHOLDER

    return f"{value[:_MASK_PREFIX]}{'*' * (len(value) - _MASK_PREFIX)}"


@dataclass
class SecretRecord:
    """Manifest metadata for one stored secret. Never holds the value."""

    name: str
    description: str = ""
    encrypted: bool = False
    created_at: str = ""
    updated_at: str = ""
    fingerprint: str = ""

    def __post_init__(self) -> None:
        self.name = _validate_name(self.name)

        if not isinstance(self.description, str):
            raise InvalidSecretError("description must be a string.")

        self.description = self.description.strip()

        if not isinstance(self.encrypted, bool):
            raise InvalidSecretError("encrypted must be a boolean.")

        self.created_at = _validate_timestamp(
            self.created_at if self.created_at else _utc_now(),
            "created_at",
        )
        self.updated_at = _validate_timestamp(
            self.updated_at if self.updated_at else self.created_at,
            "updated_at",
        )

        if not isinstance(self.fingerprint, str) or not re.fullmatch(
            r"[a-f0-9]{64}", self.fingerprint
        ):
            raise InvalidSecretError(
                "fingerprint must be a 64-character hexadecimal digest."
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation without any value."""

        return {
            "name": self.name,
            "description": self.description,
            "encrypted": self.encrypted,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "fingerprint": self.fingerprint,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SecretRecord:
        """Construct a secret record from serialized metadata."""

        if not isinstance(data, dict):
            raise InvalidSecretError(
                "Secret data must be a JSON object."
            )

        if "name" not in data:
            raise InvalidSecretError("Missing secret field: name")

        return cls(
            name=data["name"],
            description=data.get("description", ""),
            encrypted=bool(data.get("encrypted", False)),
            created_at=data.get("created_at", ""),
            updated_at=data.get("updated_at", ""),
            fingerprint=data.get("fingerprint", "0" * 64),
        )


class SecretManager:
    """Store, retrieve, and redact TensorGate application secrets."""

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        master: str | None = None,
    ) -> None:
        from_env = os.environ.get(STORE_ENV_VAR)
        from_master_env = os.environ.get(MASTER_ENV_VAR)

        self.path = (
            Path(path)
            if path is not None
            else (
                Path(from_env)
                if from_env
                else DEFAULT_STORE_DIR / DEFAULT_STORE_NAME
            )
        )
        self.master = _validate_master(
            master if master is not None else from_master_env
        )

    # --------------------------------------------------------------
    # Store handling
    # --------------------------------------------------------------

    def _empty_store(self) -> dict[str, Any]:
        return {
            "version": STORE_VERSION,
            "secrets": [],
        }

    def _load_store(self) -> dict[str, Any]:
        """Load the secret store without creating or modifying it."""

        if not self.path.is_file():
            return self._empty_store()

        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise SecretError(
                "Unable to read the secret store. It may be corrupted or "
                "owned by another user."
            ) from exc

        if not isinstance(data, dict):
            raise SecretError("Secret store must contain a JSON object.")

        if not isinstance(data.get("secrets"), list):
            raise SecretError(
                "Secret store must contain a 'secrets' list."
            )

        return data

    def _save_store(self, store: dict[str, Any]) -> None:
        """Persist the store with owner-only permissions, atomically."""

        if self.path.parent != Path(""):
            self.path.parent.mkdir(parents=True, exist_ok=True)

        os.chmod(self.path.parent, 0o700)

        temporary_path = self.path.with_suffix(".json.tmp")

        try:
            temporary_path.write_text(
                json.dumps(
                    store,
                    indent=2,
                    sort_keys=True,
                    allow_nan=False,
                ) + "\n",
                encoding="utf-8",
            )

            os.chmod(temporary_path, stat.S_IRUSR | stat.S_IWUSR)
            os.replace(temporary_path, self.path)

        except (OSError, TypeError, ValueError) as exc:
            temporary_path.unlink(missing_ok=True)
            raise SecretError(
                "Unable to save the secret store."
            ) from exc

    def _records(self, store: dict[str, Any]) -> dict[str, dict[str, Any]]:
        entries = {}

        for item in store["secrets"]:
            if not isinstance(item, dict):
                raise SecretError("Secret store entries must be objects.")

            name = item.get("name")

            if not isinstance(name, str):
                raise SecretError("Secret store entry is missing a name.")

            entries[_validate_name(name)] = item

        if len(entries) != len(store["secrets"]):
            raise SecretError("Secret store contains duplicate names.")

        return entries

    # --------------------------------------------------------------
    # Storage operations
    # --------------------------------------------------------------

    def set(
        self,
        name: str,
        value: str,
        *,
        description: str | None = None,
    ) -> SecretRecord:
        """Store a secret value and return its metadata."""

        normalized = _validate_name(name)
        validated_value = _validate_secret_value(value)

        if description is not None and not isinstance(description, str):
            raise InvalidSecretError("description must be a string.")

        store = self._load_store()
        entries = self._records(store)
        existing = entries.get(normalized)
        now = _utc_now()

        fingerprint = hashlib.sha256(
            validated_value.encode("utf-8")
        ).hexdigest()

        encrypt = self.master is not None

        stored_value: dict[str, Any]

        if encrypt:
            stored_value = _encrypt(validated_value, passphrase=self.master)
        else:
            stored_value = {
                "algorithm": "plaintext",
                "value": validated_value,
            }

        entry = {
            "name": normalized,
            "description": (
                description.strip()
                if description is not None
                else (
                    existing.get("description", "")
                    if existing
                    else ""
                )
            ),
            "encrypted": encrypt,
            "created_at": (
                existing.get("created_at", now) if existing else now
            ),
            "updated_at": now,
            "fingerprint": fingerprint,
            "value": stored_value,
        }

        store["secrets"] = [
            item
            for item in store["secrets"]
            if isinstance(item, dict)
            and _validate_name(item.get("name", "placeholder-name"))
            != normalized
        ]

        store["secrets"].append(entry)
        store["secrets"].sort(key=lambda item: str(item.get("name")))

        self._save_store(store)

        return SecretRecord(
            name=normalized,
            description=entry["description"],
            encrypted=encrypt,
            created_at=entry["created_at"],
            updated_at=now,
            fingerprint=fingerprint,
        )

    def get(self, name: str) -> str:
        """Return one secret value.

        The value is never logged, included in exceptions, or written to
        any manifest.
        """

        normalized = _validate_name(name)
        store = self._load_store()
        entries = self._records(store)
        entry = entries.get(normalized)

        if entry is None:
            raise SecretNotFoundError(f"Secret not found: {normalized}")

        payload = entry.get("value")

        if not isinstance(payload, dict):
            raise SecretError(
                f"Secret {normalized} has no stored value."
            )

        algorithm = payload.get("algorithm")

        if algorithm == "plaintext":
            value = payload.get("value")

            if not isinstance(value, str) or not value:
                raise SecretError(
                    f"Secret {normalized} has an invalid stored value."
                )

            return value

        if self.master is None:
            raise MasterPassphraseError(
                f"Secret {normalized} is encrypted. Provide a master "
                "passphrase to decrypt it."
            )

        return _decrypt(payload, passphrase=self.master)

    def list(self) -> list[SecretRecord]:
        """Return secret metadata without any secret values."""

        store = self._load_store()

        # Validating the whole store keeps duplicate or malformed names
        # detectable even when no value is read.
        self._records(store)

        return [SecretRecord.from_dict(entry) for entry in store["secrets"]]

    def delete(self, name: str) -> SecretRecord:
        """Remove a stored secret and return its metadata."""

        normalized = _validate_name(name)
        store = self._load_store()

        for index, entry in enumerate(store["secrets"]):
            if entry.get("name") != normalized:
                continue

            record = SecretRecord.from_dict(entry)
            store["secrets"].pop(index)
            self._save_store(store)

            return record

        raise SecretNotFoundError(f"Secret not found: {normalized}")

    def rotate(
        self,
        name: str,
        value: str,
    ) -> SecretRecord:
        """Replace a secret value, preserving its name and metadata."""

        normalized = _validate_name(name)

        store = self._load_store()
        entries = self._records(store)

        if normalized not in entries:
            raise SecretNotFoundError(f"Secret not found: {normalized}")

        description = entries[normalized].get("description", "")

        return self.set(
            normalized,
            value,
            description=description,
        )

    def exists(self, name: str) -> bool:
        """Return whether a secret is stored."""

        normalized = _validate_name(name)
        store = self._load_store()

        return normalized in self._records(store)

    def verify(self, name: str, value: str) -> bool:
        """Return whether a candidate value matches a stored secret.

        The comparison uses the stored SHA-256 fingerprint so the
        plaintext value never needs to be decrypted.
        """

        validated = _validate_secret_value(value)
        normalized = _validate_name(name)

        store = self._load_store()
        entries = self._records(store)
        entry = entries.get(normalized)

        if entry is None:
            raise SecretNotFoundError(f"Secret not found: {normalized}")

        stored = entry.get("fingerprint")

        if not isinstance(stored, str) or not stored:
            raise SecretError(
                f"Secret {normalized} has no stored fingerprint."
            )

        return hmac.compare_digest(
            _fingerprint(validated),
            stored,
        )

    # --------------------------------------------------------------
    # Redaction
    # --------------------------------------------------------------

    def redact(self, text: str) -> str:
        """Replace every stored secret value found in `text`."""

        if not isinstance(text, str):
            raise InvalidSecretError("redact() requires a string.")

        store = self._load_store()
        entries = self._records(store)
        result = text

        for name, entry in sorted(entries.items()):
            payload = entry.get("value")

            if not isinstance(payload, dict):
                continue

            value = None

            if payload.get("algorithm") == "plaintext":
                value = payload.get("value")
            else:
                try:
                    value = self.get(name)
                except (
                    SecretError,
                    MasterPassphraseError,
                ):
                    # Encrypted secrets cannot be redacted without the
                    # master passphrase; they are never revealed here.
                    continue

            if isinstance(value, str) and value:
                result = result.replace(value, REDACTION_PLACEHOLDER)

        return result

    def is_redacted(self, text: str) -> bool:
        """Return whether every stored secret is absent from `text`."""

        if not isinstance(text, str):
            raise InvalidSecretError("is_redacted() requires a string.")

        store = self._load_store()
        entries = self._records(store)

        for name in entries:
            payload = entries[name].get("value")

            if not isinstance(payload, dict):
                continue

            if payload.get("algorithm") == "plaintext":
                value = payload.get("value")

                if isinstance(value, str) and value and value in text:
                    return False
                continue

            try:
                value = self.get(name)
            except (SecretError, MasterPassphraseError):
                continue

            if value in text:
                return False

        return True

    # --------------------------------------------------------------
    # Diagnostics
    # --------------------------------------------------------------

    def stats(self) -> dict[str, Any]:
        """Return store statistics without revealing any value."""

        store = self._load_store()

        return {
            "store": str(self.path),
            "store_exists": self.path.is_file(),
            "secrets": len(store["secrets"]),
            "encrypted": sum(
                1 for item in store["secrets"] if item.get("encrypted")
            ),
        }

    def describe(self) -> dict[str, Any]:
        """Return store metadata and secret metadata, never values."""

        store = self._load_store()

        return {
            "store": str(self.path),
            "version": store.get("version"),
            "secrets": [
                record.to_dict() for record in self.list()
            ],
            "encrypted": any(
                item.get("encrypted") for item in store["secrets"]
            ),
        }


def _fingerprint(value: str) -> str:
    """Return the SHA-256 fingerprint of a secret value."""

    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class ConfigSecretImporter:
    """Opt-in helper that copies config.json credentials to the store."""

    def __init__(
        self,
        manager: SecretManager,
        *,
        config_path: str | Path | None = None,
    ) -> None:
        self.manager = manager
        self.config_path = Path(
            config_path if config_path is not None else PROJECT_ROOT / "config.json"
        )

    def preview(self) -> dict[str, str]:
        """Return credentials found in config.json, masked by default."""

        data = self._load_config()
        found: dict[str, str] = {}

        for section, values in data.items():
            if not isinstance(values, dict):
                continue

            for key, value in values.items():
                if not isinstance(value, str) or not value.strip():
                    continue

                if self._is_credential_entry(section, key):
                    found[f"{section}.{key}"] = mask(value.strip())

        return found

    def import_all(self) -> list[str]:
        """Store config.json credentials in the secret store.

        The config file itself is never modified or deleted.
        """

        data = self._load_config()
        imported: list[str] = []

        for section, values in data.items():
            if not isinstance(values, dict):
                continue

            for key, value in values.items():
                if not isinstance(value, str) or not value.strip():
                    continue

                if not self._is_credential_entry(section, key):
                    continue

                name = f"{section}_{key}"
                self.manager.set(
                    name,
                    value.strip(),
                    description=f"Imported from config.json ({section}.{key}).",
                )
                imported.append(name)

        return imported

    def _load_config(self) -> dict[str, Any]:
        if not self.config_path.is_file():
            raise SecretError(
                f"Configuration file not found: {self.config_path}"
            )

        try:
            data = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise SecretError(
                "Unable to read the configuration file."
            ) from exc

        if not isinstance(data, dict):
            raise SecretError("Configuration must contain a JSON object.")

        return data

    CREDENTIAL_SECTIONS = frozenset({"apis", "spiderfoot"})

    @staticmethod
    def _looks_like_secret(key: str) -> bool:
        normalized = key.lower()

        if any(
            marker in normalized
            for marker in (
                "token",
                "api_key",
                "apikey",
                "secret",
                "password",
                "passwd",
                "chat_id",
                "topic",
            )
        ):
            return True

        return False

    def _is_credential_entry(self, section: str, key: str) -> bool:
        """Return whether a config entry holds a credential.

        Detection matches credential-shaped key names as well as keys
        grouped under credential-bearing sections such as `apis` and
        `spiderfoot`. Non-credential sections such as `network` are not
        scanned.
        """
        if section.strip().lower() in CREDENTIAL_SECTIONS:
            return True

        return self._looks_like_secret(key)


__all__ = [
    "DEFAULT_STORE_DIR",
    "DEFAULT_STORE_NAME",
    "MASTER_ENV_VAR",
    "REDACTION_PLACEHOLDER",
    "STORE_ENV_VAR",
    "STORE_VERSION",
    "ConfigSecretImporter",
    "InvalidSecretError",
    "MasterPassphraseError",
    "SecretError",
    "SecretManager",
    "SecretNotFoundError",
    "SecretRecord",
    "mask",
]

