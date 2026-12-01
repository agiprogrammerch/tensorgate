"""TensorGate sub-project tests --- DroidOverwatch (droidoverwatch).

These tests cover the sub-project's own helpers rather than its
interactive flows, which need a live `adb` bridge.
"""

import importlib
import os
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "droidoverwatch"))

droidoverwatch = importlib.import_module("droidoverwatch")


MARKER = "TENSORGATE_INJECTION_MARKER"


@pytest.fixture
def marker(tmp_path):
    return tmp_path / MARKER


# ==============================================================
# Command quoting
# ==============================================================


def test_quote_neutralises_shell_metacharacters():
    quoted = droidoverwatch._q("x; rm -rf /")

    assert ";" in quoted
    # The metacharacters must be inside a single quoted token, so the
    # shell cannot split the value into two commands.
    assert quoted.startswith("'")
    assert quoted.endswith("'")


def test_quote_handles_ordinary_values():
    assert droidoverwatch._q("192.168.1.10") == "192.168.1.10"
    assert droidoverwatch._q("com.example.app") == "com.example.app"
    assert droidoverwatch._q("./app.apk") == "./app.apk"


def test_quote_rejects_empty_string():
    assert droidoverwatch._q("") == "''"


# ==============================================================
# Injection is blocked
# ==============================================================


def test_ip_injection_is_not_executed():
    """User input must never become a second shell command."""

    payload = f"1.2.3.4; touch {MARKER}"

    command = f"adb connect {droidoverwatch._q(payload)}:5555"

    # The shell must see one argument, not two commands.
    assert f"adb connect '1.2.3.4; touch {MARKER}':5555" == command

    if Path(f"/tmp/{MARKER}").exists():  # pragma: no cover - safety
        Path(f"/tmp/{MARKER}").unlink()

    droidoverwatch.run_cmd(command, capture=True, timeout=5)

    assert not Path(f"/tmp/{MARKER}").exists()


def test_package_injection_is_not_executed(marker):
    payload = f"com.example; touch {marker}"

    command = (
        f"adb -s {droidoverwatch._q('device')} uninstall "
        f"{droidoverwatch._q(payload)}"
    )

    droidoverwatch.run_cmd(command, capture=True, timeout=5)

    assert not marker.exists()


def test_apk_path_injection_is_not_executed(marker):
    payload = f"/tmp/app.apk; touch {marker}"

    command = (
        f"adb -s {droidoverwatch._q('device')} install "
        f"{droidoverwatch._q(payload)}"
    )

    droidoverwatch.run_cmd(command, capture=True, timeout=5)

    assert not marker.exists()


def test_every_run_cmd_call_site_quotes_its_values():
    """No interpolated value may reach a shell unquoted."""

    source = (PROJECT_ROOT / "droidoverwatch" / "droidoverwatch.py").read_text(
        encoding="utf-8"
    )
    lines = source.splitlines()

    unquoted = []

    for number, line in enumerate(lines, start=1):
        if "run_cmd(f\"" not in line and "run_cmd(f'" not in line:
            continue

        # Extract the fields interpolated into this f-string.
        body = line[line.index("run_cmd(") :]

        for field in _f_string_fields(body):
            if not field.strip():
                continue

            if not field.strip().startswith("_q("):
                unquoted.append(f"line {number}: {{{field}}}")

    assert unquoted == [], "unquoted interpolations: " + "; ".join(unquoted)


def _f_string_fields(text: str) -> list[str]:
    """Return the expressions interpolated into an f-string literal."""

    fields = []
    depth = 0
    start = -1

    for index, character in enumerate(text):
        if character == "{" and depth == 0:
            if index + 1 < len(text) and text[index + 1] == "{":
                continue
            start = index + 1
            depth = 1
        elif character == "{" and depth > 0:
            depth += 1
        elif character == "}" and depth > 0:
            depth -= 1
            if depth == 0 and start > 0:
                fields.append(text[start:index])
                start = -1

    return fields


# ==============================================================
# Bounded execution
# ==============================================================


def test_run_cmd_honours_its_timeout():
    """A network command must not hang the interface."""

    started = subprocess.run(
        [sys.executable, "-c", "pass"], capture_output=True
    )  # noqa: F841 - keeps flake quiet

    # `sleep` is guaranteed to exist; a short timeout must cut it short.
    import time

    began = time.monotonic()
    result = droidoverwatch.run_cmd("sleep 30", timeout=1)
    elapsed = time.monotonic() - began

    assert elapsed < 10


def test_run_cmd_timeout_reports_failure(capsys):
    result = droidoverwatch.run_cmd("sleep 30", capture=True, timeout=1)

    stdout, stderr = result

    assert stdout == ""
    assert "timed out" in stderr


def test_run_cmd_returns_output_for_a_real_command():
    stdout, stderr = droidoverwatch.run_cmd(
        f"{sys.executable} -c \"print('hello')\"", capture=True, timeout=30
    )

    assert stdout == "hello"
    assert stderr == ""


def test_run_cmd_survives_a_missing_command():
    result = droidoverwatch.run_cmd(
        "definitely-not-a-real-command-xyz", capture=True, timeout=10
    )

    assert isinstance(result, tuple)


# ==============================================================
# Helpers
# ==============================================================


def test_check_dependency_reports_missing_tools():
    assert droidoverwatch.check_dependency("definitely-not-installed-xyz") is False


def test_clear_screen_does_not_raise():
    droidoverwatch.clear_screen()


def test_notification_failure_is_swallowed(monkeypatch):
    """A broken notifier must not break a device action."""

    def exploding(*args, **kwargs):
        raise RuntimeError("notifier is down")

    monkeypatch.setattr(droidoverwatch, "notify", exploding)

    assert droidoverwatch._notif("Test", "detail") is None

