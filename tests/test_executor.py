"""Tests for TensorGate's centralized process executor."""

import sys
import time
from subprocess import PIPE

import pytest

from core.executor import (
    ExecutionError,
    run,
    run_checked,
    start_process,
)


def test_run_success():
    result = run(
        [sys.executable, "-c", "print('hello')"]
    )

    assert result.success is True
    assert result.returncode == 0
    assert result.stdout.strip() == "hello"
    assert result.stderr == ""
    assert result.timed_out is False
    assert result.duration_seconds >= 0


def test_environment_override():
    result = run(
        [
            sys.executable,
            "-c",
            "import os; print(os.environ['TENSORGATE_TEST'])",
        ],
        env={"TENSORGATE_TEST": "works"},
    )

    assert result.success is True
    assert result.stdout.strip() == "works"


def test_timeout():
    result = run(
        [
            sys.executable,
            "-c",
            "import time; time.sleep(2)",
        ],
        timeout=0.1,
    )

    assert result.success is False
    assert result.timed_out is True
    assert result.returncode is not None


def test_run_checked_success():
    result = run_checked(
        [sys.executable, "-c", "print('checked')"]
    )

    assert result.success is True
    assert result.stdout.strip() == "checked"


def test_run_checked_failure():
    with pytest.raises(ExecutionError):
        run_checked(
            [sys.executable, "-c", "import sys; sys.exit(7)"]
        )


def test_start_process_and_communicate():
    process = start_process(
        [
            sys.executable,
            "-c",
            "print('process-ok')",
        ],
        stdout=PIPE,
        stderr=PIPE,
    )

    stdout, stderr = process.communicate()

    assert process.returncode == 0
    assert stdout.strip() == "process-ok"
    assert stderr == ""


def test_start_process_is_nonblocking():
    process = start_process(
        [
            sys.executable,
            "-c",
            "import time; time.sleep(0.05)",
        ],
        stdout=PIPE,
        stderr=PIPE,
    )

    assert process.poll() is None

    stdout, stderr = process.communicate(timeout=2)

    assert process.returncode == 0
    assert stdout == ""
    assert stderr == ""


# ==============================================================
# Spawn failures
# ==============================================================


def test_missing_executable_returns_a_result():
    """A process that cannot spawn must not raise a raw OSError."""

    result = run(["no-such-binary-xyz-abc"])

    assert result.success is False
    assert result.returncode == -1
    assert result.spawn_error is not None


def test_missing_executable_with_check_raises_execution_error():
    with pytest.raises(ExecutionError):
        run(["no-such-binary-xyz-abc"], check=True)


def test_successful_command_has_no_spawn_error():
    result = run(["python3", "-c", "print('ok')"])

    assert result.spawn_error is None
    assert result.success is True


def test_timeout_is_distinct_from_spawn_failure():
    result = run(
        ["python3", "-c", "import time; time.sleep(5)"],
        timeout=0.2,
    )

    assert result.timed_out is True
    assert result.spawn_error is None
