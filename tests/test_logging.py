"""Tests for TensorGate's application logging layer."""

import logging

from core.logging import (
    DEFAULT_BACKUP_COUNT,
    DEFAULT_MAX_BYTES,
    TensorGateContextFilter,
    TensorGateLoggerAdapter,
    get_application_logger,
    get_logger,
    get_module_logger,
    shutdown_logger,
    with_context,
)


def _managed_handlers(logger):
    return [
        handler
        for handler in logger.handlers
        if getattr(handler, "_tensorgate_managed", False)
    ]


def test_get_logger_creates_managed_file_handler(tmp_path):
    log_file = tmp_path / "tensor.log"
    logger = get_logger(
        "test.logging.file",
        log_file=log_file,
    )

    try:
        handlers = _managed_handlers(logger)

        assert len(handlers) == 1
        assert isinstance(handlers[0], logging.Handler)
        assert log_file.parent.exists()

        logger.info("hello")
        handlers[0].flush()

        assert log_file.exists()
        assert "hello" in log_file.read_text(encoding="utf-8")
    finally:
        shutdown_logger(logger)


def test_get_logger_does_not_duplicate_managed_handlers(tmp_path):
    log_file = tmp_path / "tensor.log"

    logger1 = get_logger(
        "test.logging.idempotent",
        log_file=log_file,
    )
    logger2 = get_logger(
        "test.logging.idempotent",
        log_file=log_file,
    )

    try:
        assert logger1 is logger2
        assert len(_managed_handlers(logger1)) == 1
    finally:
        shutdown_logger(logger1)


def test_logger_defaults(tmp_path):
    log_file = tmp_path / "tensor.log"

    logger = get_logger(
        "test.logging.defaults",
        log_file=log_file,
    )

    try:
        assert logger.level == logging.INFO
        assert logger.propagate is False

        handlers = _managed_handlers(logger)

        assert len(handlers) == 1
        assert handlers[0].maxBytes == DEFAULT_MAX_BYTES
        assert handlers[0].backupCount == DEFAULT_BACKUP_COUNT
    finally:
        shutdown_logger(logger)


def test_context_filter_supplies_default_fields():
    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="message",
        args=(),
        exc_info=None,
    )

    result = TensorGateContextFilter().filter(record)

    assert result is True
    assert record.module_ctx == "-"
    assert record.case_id == "-"
    assert record.job_id == "-"
    assert record.target == "-"


def test_with_context_returns_tensor_gate_adapter(tmp_path):
    log_file = tmp_path / "tensor.log"

    logger = get_logger(
        "test.logging.context",
        log_file=log_file,
    )

    try:
        adapter = with_context(
            logger,
            module="Phase8C",
            case_id="CASE-0001",
            job_id="JOB-0001",
            target="local-test",
        )

        assert isinstance(adapter, TensorGateLoggerAdapter)
        assert adapter.extra["module_ctx"] == "Phase8C"
        assert adapter.extra["case_id"] == "CASE-0001"
        assert adapter.extra["job_id"] == "JOB-0001"
        assert adapter.extra["target"] == "local-test"

        adapter.info("context test")

        for handler in _managed_handlers(logger):
            handler.flush()

        content = log_file.read_text(encoding="utf-8")

        assert "module=Phase8C" in content
        assert "case=CASE-0001" in content
        assert "job=JOB-0001" in content
        assert "target=local-test" in content
        assert "context test" in content
    finally:
        shutdown_logger(logger)


def test_get_module_logger_attaches_context(tmp_path):
    log_file = tmp_path / "tensor.log"

    logger = get_logger(
        "test.logging.module",
        log_file=log_file,
    )

    try:
        adapter = get_module_logger(
            "Registry",
            case_id="CASE-0002",
            job_id="JOB-0002",
            target="127.0.0.1",
        )

        assert isinstance(adapter, TensorGateLoggerAdapter)
        assert adapter.extra["module_ctx"] == "Registry"
        assert adapter.extra["case_id"] == "CASE-0002"
        assert adapter.extra["job_id"] == "JOB-0002"
        assert adapter.extra["target"] == "127.0.0.1"
    finally:
        shutdown_logger(logger)


def test_application_logger_uses_canonical_name():
    logger = get_application_logger()

    try:
        assert logger.name == "tensorgate"
    finally:
        shutdown_logger(logger)


def test_shutdown_logger_removes_managed_handlers(tmp_path):
    log_file = tmp_path / "tensor.log"

    logger = get_logger(
        "test.logging.shutdown",
        log_file=log_file,
    )

    assert len(_managed_handlers(logger)) == 1

    shutdown_logger(logger)

    assert len(_managed_handlers(logger)) == 0


def test_console_option_adds_console_handler(tmp_path):
    log_file = tmp_path / "tensor.log"

    logger = get_logger(
        "test.logging.console",
        log_file=log_file,
        console=True,
    )

    try:
        handlers = _managed_handlers(logger)

        assert len(handlers) == 2
        assert any(
            isinstance(handler, logging.StreamHandler)
            for handler in handlers
        )
    finally:
        shutdown_logger(logger)
