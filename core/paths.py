#!/usr/bin/env python3
"""
TensorGate core filesystem paths.

Single source of truth for TensorGate filesystem locations.
This module does not create directories or modify files.
"""

from __future__ import annotations

from pathlib import Path


# =============================================================================
# PROJECT ROOT
# =============================================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PROJECT_ROOT_STR = str(PROJECT_ROOT)


# =============================================================================
# CORE FILES
# =============================================================================

CONFIG_PATH = str(PROJECT_ROOT / "config.json")
APIDATA_PATH = str(PROJECT_ROOT / "apidata.json")
ISDCODES_PATH = str(PROJECT_ROOT / "isdcodes.json")


# =============================================================================
# RUNTIME / DATA DIRECTORIES
# =============================================================================

LOGS_DIR = str(PROJECT_ROOT / "logs")
REPORTS_DIR = str(PROJECT_ROOT / "reports")
CASES_DIR = str(PROJECT_ROOT / "cases")
CACHE_DIR = str(PROJECT_ROOT / "cache")
TMP_DIR = str(PROJECT_ROOT / "tmp")
TESTS_DIR = str(PROJECT_ROOT / "tests")
VENDOR_DIR = str(PROJECT_ROOT / "vendor")


# =============================================================================
# EXISTING LOG / DATABASE FILES
# =============================================================================

DB_PATH = str(PROJECT_ROOT / "logs" / "tensorgate.db")
CANARY_LOG = str(PROJECT_ROOT / "logs" / "canary.log")


# =============================================================================
# MODULE PATHS
# =============================================================================

TBOMB_DIR = PROJECT_ROOT_STR

DARKVECTOR_DIR = str(PROJECT_ROOT / "darkvector")
DARKVECTOR_MAIN = str(PROJECT_ROOT / "darkvector" / "darkvector.py")

DROIDOVERWATCH_DIR = str(PROJECT_ROOT / "droidoverwatch")
DROIDOVERWATCH_MAIN = str(
    PROJECT_ROOT / "droidoverwatch" / "droidoverwatch.py"
)

QUISHSTRIKE_DIR = str(PROJECT_ROOT / "QuishStrike")
QUISHSTRIKE_MAIN = str(
    PROJECT_ROOT / "QuishStrike" / "quishstrike.py"
)

FORENSICWAVE_DIR = str(PROJECT_ROOT / "forensicwave")
FORENSICWAVE_MAIN = str(
    PROJECT_ROOT / "forensicwave" / "forensicwave.py"
)

NOVAMEND_DIR = str(PROJECT_ROOT / "NovaMend")
NOVAMEND_MAIN = str(
    PROJECT_ROOT / "NovaMend" / "novamend.py"
)

MEMQUARRY_DIR = str(PROJECT_ROOT / "MemQuarry")
MEMQUARRY_MAIN = str(
    PROJECT_ROOT / "MemQuarry" / "memquarry.py"
)

MYTH_DIR = str(PROJECT_ROOT / "MYTH")
MYTH_MAIN = str(
    PROJECT_ROOT / "MYTH" / "myth.py"
)

ENTITYSIEVE_DIR = str(PROJECT_ROOT / "EntitySieve")
ENTITYSIEVE_MAIN = str(
    PROJECT_ROOT / "EntitySieve" / "entitysieve.py"
)


# =============================================================================
# HELPERS
# =============================================================================

def project_path(*parts: str) -> Path:
    """Return an absolute path inside the TensorGate project."""
    return PROJECT_ROOT.joinpath(*parts)


def project_path_str(*parts: str) -> str:
    """Return an absolute TensorGate project path as a string."""
    return str(project_path(*parts))
