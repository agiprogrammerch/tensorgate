#!/usr/bin/env python3
"""
TensorGate application logging layer.

Phase 4A:
- Uses Python's standard logging framework.
- Provides one consistent application-log format.
- Supports module/case/job/target context.
- Uses rotating file logs.
- Does not replace existing module-specific logs yet.
- Does not configure logging automatically on import.
"""

from __future__ import annotations

import logging
from logging import Logger, LoggerAdapter
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Mapping

from core.paths import LOGS_DIR


DEFAULT_LOG_FILE = Path(LOGS_DIR) / "tensorgate.log"

DEFAULT_MAX_BYTES = 5 * 1024 * 1024
DEFAULT_BACKUP_COUNT = 3
DEFAULT_LOGGER_NAME = "tensorgate"


class TensorGateContextFilter(logging.Filter):
    """Ensure contextual fields always exist for the formatter."""

    def filter(self, record: logging.LogRecord) -> bool:
        if not hasattr(record, "module_ctx"):
            record.module_ctx = "-"
        if not hasattr(record, "case_id"):
            record.case_id = "-"
        if not hasattr(record, "job_id"):
            record.job_id = "-"
        if not hasattr(record, "target"):
            record.target = "-"
        return True


class TensorGateLoggerAdapter(LoggerAdapter):
    """LoggerAdapter with stable TensorGate context fields."""

    def __init__(
        self,
        logger: Logger,
        context: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(logger, dict(context or {}))


def get_logger(
    name: str = "tensorgate",
    *,
    log_file: str | Path | None = None,
    level: int = logging.INFO,
    console: bool = False,
    max_bytes: int = DEFAULT_MAX_BYTES,
    backup_count: int = DEFAULT_BACKUP_COUNT,
) -> Logger:
    """
    Return a configured TensorGate logger.

    Calling this repeatedly will not duplicate handlers.
    """

    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.propagate = False

    destination = Path(log_file) if log_file else DEFAULT_LOG_FILE
    destination = destination.expanduser().resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)

    formatter = logging.Formatter(
        fmt=(
            "%(asctime)s | %(levelname)s | %(name)s | "
            "module=%(module_ctx)s | "
            "case=%(case_id)s | "
            "job=%(job_id)s | "
            "target=%(target)s | "
            "%(message)s"
        ),
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    context_filter = TensorGateContextFilter()

    already_configured = False

    for handler in logger.handlers:
        if getattr(handler, "_tensorgate_managed", False):
            already_configured = True
            break

    if not already_configured:
        file_handler = RotatingFileHandler(
            destination,
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
        )
        file_handler.setLevel(level)
        file_handler.setFormatter(formatter)
        file_handler.addFilter(context_filter)
        file_handler._tensorgate_managed = True
        logger.addHandler(file_handler)

        if console:
            console_handler = logging.StreamHandler()
            console_handler.setLevel(level)
            console_handler.setFormatter(formatter)
            console_handler.addFilter(context_filter)
            console_handler._tensorgate_managed = True
            logger.addHandler(console_handler)

    return logger


def get_application_logger(
    *,
    level=logging.INFO,
    console=False,
):
    """Return the canonical TensorGate application logger."""
    return get_logger(
        DEFAULT_LOGGER_NAME,
        level=level,
        console=console,
    )


def get_module_logger(
    module,
    *,
    case_id=None,
    job_id=None,
    target=None,
    level=logging.INFO,
):
    """Return a TensorGate logger carrying module/runtime context."""
    logger = get_application_logger(level=level, console=False)
    return with_context(
        logger,
        module=module,
        case_id=case_id,
        job_id=job_id,
        target=target,
    )

def with_context(
    logger: Logger,
    *,
    module: str | None = None,
    case_id: str | None = None,
    job_id: str | None = None,
    target: str | None = None,
) -> TensorGateLoggerAdapter:
    """Attach TensorGate investigation/runtime context to a logger."""

    context = {
        "module_ctx": module or "-",
        "case_id": case_id or "-",
        "job_id": job_id or "-",
        "target": target or "-",
    }

    return TensorGateLoggerAdapter(logger, context)


def shutdown_logger(logger: Logger) -> None:
    """Flush and close TensorGate-managed handlers."""

    for handler in list(logger.handlers):
        if getattr(handler, "_tensorgate_managed", False):
            handler.flush()
            handler.close()
            logger.removeHandler(handler)


__all__ = [
    "DEFAULT_LOG_FILE",
    "DEFAULT_MAX_BYTES",
    "DEFAULT_BACKUP_COUNT",
    "TensorGateContextFilter",
    "TensorGateLoggerAdapter",
    "get_logger",
    "get_application_logger",
    "get_module_logger",
    "with_context",
    "shutdown_logger",
]
