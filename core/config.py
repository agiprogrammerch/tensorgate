#!/usr/bin/env python3
"""
TensorGate configuration layer.

Phase 3 goals:
- Centralize configuration defaults.
- Centralize configuration loading.
- Preserve the existing TensorGate configuration format.
- Preserve existing behavior during this migration.

This module intentionally does not introduce a new schema system yet.
"""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any, Dict

from core.paths import CONFIG_PATH as CONFIG_PATH_STR

CONFIG_PATH = Path(CONFIG_PATH_STR)


# =============================================================================
# DEFAULT CONFIGURATION
# =============================================================================

DEFAULT_CONFIG: Dict[str, Any] = {
    "telegram": {
        "bot_token": "",
        "chat_id": "",
        "enabled": False,
    },
    "ntfy": {
        "enabled": False,
        "topic": "tensorgate-change-this-secret",
        "priority": "high",
    },
    "deauth_detector": {
        "enabled": True,
        "threshold": 10,
        "window_seconds": 30,
    },
    "heatmap": {
        "refresh_seconds": 2,
    },
    "motion": {
        "variance_threshold": 12,
        "window_seconds": 5,
    },
    "behavioral": {
        "alert_hour_deviation": True,
    },
    "network": {
        "interface_mitm": "wlan0",
        "interface_canary": "wlan1",
        "gateway": "192.168.31.1",
        "subnet": "192.168.31.0/24",
        "scan_interval": 60,
        "arp_rate": 1,
        "fixed_primary_ip": "",
        "fixed_primary_mac": "",
    },
    "mode": "safe",
    "verbose": False,
    "apis": {},
    "spiderfoot": {},
}


# =============================================================================
# CONFIGURATION LOADER
# =============================================================================

def load_config() -> Dict[str, Any]:
    """
    Load TensorGate configuration.

    This intentionally preserves the existing behavior:
    if the configuration is missing, empty, malformed, or unreadable,
    the default configuration is written and returned.
    """

    try:
        with CONFIG_PATH.open("r", encoding="utf-8") as handle:
            data = handle.read().strip()

        if not data:
            raise ValueError("Empty config file")

        return json.loads(data)

    except Exception:
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)

        with CONFIG_PATH.open("w", encoding="utf-8") as handle:
            json.dump(DEFAULT_CONFIG, handle, indent=4)

        return DEFAULT_CONFIG


# =============================================================================
# SUB-PROJECT CONFIGURATION
# =============================================================================

def load_subproject_config(
    section: str,
    defaults: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    """
    Load one sub-project's configuration from the shared TensorGate config.

    Sub-projects no longer keep their own config files. Their settings
    live under a top-level key in TensorGate's config.json, so there is a
    single place to edit and no duplicated credentials.

    Missing keys are backfilled from ``defaults`` without discarding the
    operator's existing values, and the merged result is written back so
    the file stays complete.

    Raises FileNotFoundError if the shared config cannot be located.
    """

    config = load_config()

    if not isinstance(config, dict):
        raise ValueError("Configuration must be a JSON object.")

    existing = config.get(section)

    if existing is None:
        existing = {}
    elif not isinstance(existing, dict):
        raise ValueError(
            f"Configuration section {section!r} must be an object."
        )

    merged: Dict[str, Any] = _deep_merge(defaults or {}, existing)

    if merged != existing:
        config[section] = merged
        save_config(config)

    return deepcopy(merged)


def _deep_merge(
    defaults: Dict[str, Any],
    overrides: Dict[str, Any],
) -> Dict[str, Any]:
    """Overlay operator values on top of defaults, recursing into dicts."""

    result = deepcopy(defaults)

    for key, value in overrides.items():
        if (
            key in result
            and isinstance(result[key], dict)
            and isinstance(value, dict)
        ):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = deepcopy(value)

    return result



# =============================================================================
# SAVE HELPER
# =============================================================================

def save_config(config: Dict[str, Any]) -> None:
    """Write a TensorGate configuration dictionary to disk."""

    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)

    with CONFIG_PATH.open("w", encoding="utf-8") as handle:
        json.dump(config, handle, indent=4)


__all__ = [
    "CONFIG_PATH",
    "DEFAULT_CONFIG",
    "load_config",
    "load_subproject_config",
    "save_config",
]
