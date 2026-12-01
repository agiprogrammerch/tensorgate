#!/usr/bin/env python3
"""
TensorGate Process / Tool Executor.

Phase 5A:
- Centralizes subprocess execution behind one API.
- Uses argument lists by default; shell execution is never implicit.
- Supports timeouts, environment overrides, working directories,
  stdout/stderr capture, and optional checked execution.
- Provides a lightweight process-start helper for long-running tools.
- Integrates with TensorGate's logging layer without logging command
  arguments by default.
"""

from __future__ import annotations

import os
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence

from core.logging import get_application_logger


@dataclass(frozen=True)
class ExecutionResult:
    """Normalized result of a completed command.

    ``spawn_error`` is set when the process could not be started at all,
    for example because the executable does not exist or the argument
    list is too long. Those failures would otherwise escape as raw
    ``OSError`` values and leave callers with no result to record.
    """

    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    duration_seconds: float
    timed_out: bool = False
    spawn_error: str | None = None

    @property
    def success(self) -> bool:
        """Return True when the process completed successfully."""
        return (
            self.returncode == 0
            and not self.timed_out
            and self.spawn_error is None
        )


class ExecutionError(RuntimeError):
    """Raised when checked execution returns a non-zero result."""

    def __init__(self, result: ExecutionResult):
        self.result = result
        command = " ".join(result.argv)
        super().__init__(
            f"Command failed with return code "
            f"{result.returncode}: {command}"
        )


def _normalize_command(
    command: Sequence[str],
) -> tuple[str, ...]:
    """
    Validate and normalize a command argument sequence.

    Shell command strings are intentionally rejected so callers must
    explicitly construct argument boundaries.
    """
    if isinstance(command, (str, bytes)):
        raise TypeError(
            "command must be a sequence of arguments, not a shell string"
        )

    argv = tuple(str(part) for part in command)

    if not argv:
        raise ValueError("command cannot be empty")

    if not argv[0].strip():
        raise ValueError("executable cannot be empty")

    return argv


def _build_environment(
    env: Mapping[str, str] | None,
) -> dict[str, str] | None:
    """Return an inherited environment with optional overrides."""
    if env is None:
        return None

    merged = os.environ.copy()
    merged.update({str(key): str(value) for key, value in env.items()})
    return merged


def _text_or_empty(value) -> str:
    """Normalize subprocess output to text."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _log_start(
    logger,
    argv: tuple[str, ...],
) -> None:
    """
    Log only safe command metadata.

    Full arguments are deliberately not logged because future commands
    may contain credentials, tokens, paths, or other sensitive values.
    """
    if logger is not None:
        logger.debug(
            "Process starting: executable=%s argc=%d",
            argv[0],
            len(argv) - 1,
        )


def run(
    command: Sequence[str],
    *,
    cwd: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    timeout: float | None = None,
    input_text: str | None = None,
    capture_output: bool = True,
    check: bool = False,
    logger=None,
) -> ExecutionResult:
    """
    Execute a command synchronously.

    Parameters are intentionally explicit. Shell execution is not exposed
    through this API.

    Args:
        command: Sequence of executable + arguments.
        cwd: Optional working directory.
        env: Optional environment variable overrides.
        timeout: Optional timeout in seconds.
        input_text: Optional stdin text.
        capture_output: Capture stdout/stderr when True.
        check: Raise ExecutionError on non-zero exit.
        logger: Optional TensorGate logger.

    Returns:
        ExecutionResult.
    """
    argv = _normalize_command(command)
    logger = logger or get_application_logger()

    _log_start(logger, argv)

    started = time.monotonic()

    try:
        completed = subprocess.run(
            list(argv),
            cwd=str(cwd) if cwd is not None else None,
            env=_build_environment(env),
            input=input_text,
            capture_output=capture_output,
            text=True,
            timeout=timeout,
            shell=False,
            check=False,
        )

        result = ExecutionResult(
            argv=argv,
            returncode=completed.returncode,
            stdout=_text_or_empty(completed.stdout),
            stderr=_text_or_empty(completed.stderr),
            duration_seconds=time.monotonic() - started,
            timed_out=False,
        )

    except subprocess.TimeoutExpired as exc:
        result = ExecutionResult(
            argv=argv,
            returncode=-1,
            stdout=_text_or_empty(exc.stdout),
            stderr=_text_or_empty(exc.stderr),
            duration_seconds=time.monotonic() - started,
            timed_out=True,
        )
    except OSError as exc:
        # A process that cannot be spawned is a failed execution, not an
        # exception the caller has to translate. This covers a missing
        # executable, a forbidden executable, and an over-long argument
        # list.
        result = ExecutionResult(
            argv=argv,
            returncode=-1,
            stdout="",
            stderr=str(exc),
            duration_seconds=time.monotonic() - started,
            timed_out=False,
            spawn_error=str(exc),
        )

    if result.success:
        logger.debug(
            "Process completed: executable=%s returncode=%d duration=%.3fs",
            argv[0],
            result.returncode,
            result.duration_seconds,
        )
    elif result.timed_out:
        logger.warning(
            "Process timed out: executable=%s timeout=%s",
            argv[0],
            timeout,
        )
    elif result.spawn_error is not None:
        logger.warning(
            "Process could not start: executable=%s error=%s",
            argv[0],
            result.spawn_error,
        )
    else:
        logger.warning(
            "Process failed: executable=%s returncode=%d duration=%.3fs",
            argv[0],
            result.returncode,
            result.duration_seconds,
        )

    if check and not result.success:
        raise ExecutionError(result)

    return result


def run_checked(
    command: Sequence[str],
    **kwargs,
) -> ExecutionResult:
    """Execute a command and raise ExecutionError on failure."""
    kwargs["check"] = True
    return run(command, **kwargs)


def start_process(
    command: Sequence[str],
    *,
    cwd: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    stdin=None,
    stdout=None,
    stderr=None,
    logger=None,
) -> subprocess.Popen:
    """
    Start a long-running process.

    This is the future migration point for TensorGate components that
    currently use subprocess.Popen directly.
    """
    argv = _normalize_command(command)
    logger = logger or get_application_logger()

    _log_start(logger, argv)

    return subprocess.Popen(
        list(argv),
        cwd=str(cwd) if cwd is not None else None,
        env=_build_environment(env),
        stdin=stdin,
        stdout=stdout,
        stderr=stderr,
        text=True,
        shell=False,
    )


__all__ = [
    "ExecutionError",
    "ExecutionResult",
    "run",
    "run_checked",
    "start_process",
]
