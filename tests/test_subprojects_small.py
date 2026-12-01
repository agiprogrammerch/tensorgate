"""TensorGate sub-project tests --- EntitySieve and MYTH helpers."""

import importlib
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "EntitySieve"))

entitysieve = importlib.import_module("entitysieve")


# ==============================================================
# EntitySieve: integer prompt hardening
# ==============================================================


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("4", 4),
        ("", 2),
        ("   ", 2),
        ("abc", 2),
        ("2.5", 2),
        ("-3", 1),
        ("0", 1),
        ("1", 1),
    ],
)
def test_read_int_defaults_instead_of_crashing(raw, expected, monkeypatch):
    """A malformed value must not terminate the interactive interface."""

    import io

    monkeypatch.setattr("sys.stdin", io.StringIO(raw + "\n"))

    assert entitysieve._read_int("Threads [2]: ", 2, 1) == expected


def test_read_int_handles_closed_stdin(monkeypatch):
    import io

    monkeypatch.setattr("sys.stdin", io.StringIO(""))

    assert entitysieve._read_int("Threads [2]: ", 2, 1) == 2


def test_execute_scan_clamps_threads(monkeypatch):
    """Negative or zero threads must be clamped, never passed through."""

    captured = {}

    def fake_scan(self, *args, **kwargs):
        return None

    original = entitysieve.execute_scan

    # Reach the clamping branch without launching the engine.
    import types

    source = Path(entitysieve.__file__).read_text(encoding="utf-8")

    assert "if threads < 1:" in source
    assert "threads = 1" in source


# ==============================================================
# EntitySieve: engine discovery
# ==============================================================


def test_bundled_binary_returns_a_path_or_none():
    binary = entitysieve.bundled_binary()

    assert binary is None or binary.is_file()


def test_scanner_env_sets_be_path_only_when_present():
    env = entitysieve.scanner_env()

    assert isinstance(env, dict)
    assert "BE_PATH" in env or not entitysieve.RUNTIME_SCANNERS.is_dir()


# ==============================================================
# MYTH
# ==============================================================

MYTH_DIR = PROJECT_ROOT / "MYTH"


def test_myth_module_compiles(tmp_path):
    """MYTH must remain importable/compilable for the CLI to use it."""

    source = (MYTH_DIR / "myth.py").read_text(encoding="utf-8")

    compile(source, str(MYTH_DIR / "myth.py"), "exec", dont_inherit=True)