"""Tests for TensorGate Doctor."""

import json

from core.doctor import (
    FAIL,
    PASS,
    WARN,
    CheckResult,
    DoctorReport,
    check_commands,
    check_config,
    check_core_modules,
    check_project_structure,
    check_python,
    check_registry,
    run_checks,
)


def test_check_result_status_properties():
    passed = CheckResult("test", PASS, "ok")
    warning = CheckResult("test", WARN, "warning")
    failed = CheckResult("test", FAIL, "failed")

    assert passed.passed is True
    assert passed.warning is False
    assert passed.failed is False

    assert warning.passed is False
    assert warning.warning is True
    assert warning.failed is False

    assert failed.passed is False
    assert failed.warning is False
    assert failed.failed is True


def test_doctor_report_counts():
    report = DoctorReport(
        checks=(
            CheckResult("a", PASS, "ok"),
            CheckResult("b", PASS, "ok"),
            CheckResult("c", WARN, "warning"),
            CheckResult("d", FAIL, "failed"),
        )
    )

    assert report.passed == 2
    assert report.warnings == 1
    assert report.failed == 1
    assert report.ok is False
    assert report.summary() == "2 PASS | 1 WARN | 1 FAIL"


def test_check_project_structure_valid(tmp_path):
    (tmp_path / "tensorgate.py").write_text(
        "# test entrypoint\n",
        encoding="utf-8",
    )

    result = check_project_structure(tmp_path)

    assert result.status == PASS


def test_check_project_structure_missing_entrypoint(tmp_path):
    result = check_project_structure(tmp_path)

    assert result.status == FAIL


def test_check_config_valid(tmp_path):
    config_path = tmp_path / "config.json"

    config_path.write_text(
        json.dumps({"mode": "safe", "verbose": False}),
        encoding="utf-8",
    )

    before = config_path.read_text(encoding="utf-8")

    result = check_config(config_path)

    after = config_path.read_text(encoding="utf-8")

    assert result.status == PASS
    assert before == after


def test_check_config_missing_is_warning(tmp_path):
    result = check_config(tmp_path / "missing.json")

    assert result.status == WARN


def test_check_config_malformed_is_failure(tmp_path):
    config_path = tmp_path / "config.json"
    config_path.write_text(
        "{ invalid json",
        encoding="utf-8",
    )

    result = check_config(config_path)

    assert result.status == FAIL


def test_check_commands_reports_missing_commands():
    def fake_which(command):
        if command == "available":
            return "/usr/bin/available"
        return None

    result = check_commands(
        ("available", "missing"),
        which=fake_which,
    )

    assert result.status == WARN
    assert "missing" in result.details


def test_check_commands_passes_when_all_available():
    def fake_which(command):
        return f"/usr/bin/{command}"

    result = check_commands(
        ("one", "two", "three"),
        which=fake_which,
    )

    assert result.status == PASS
    assert result.details == "All 3 required command-line tools are available."


def test_check_python_passes():
    result = check_python()

    assert result.status == PASS


def test_check_core_modules_uses_project_root(tmp_path):
    core_dir = tmp_path / "core"
    core_dir.mkdir()

    for filename in (
        "paths.py",
        "config.py",
        "logging.py",
        "executor.py",
        "output.py",
        "registry.py",
        "doctor.py",
    ):
        (core_dir / filename).write_text(
            "# test\n",
            encoding="utf-8",
        )

    result = check_core_modules(tmp_path)

    assert result.status == PASS


def test_check_registry_detects_current_tensor_gate_registry():
    from core.paths import PROJECT_ROOT

    result = check_registry(PROJECT_ROOT)

    assert result.status == PASS
    assert "8 external modules" in result.details


def test_run_checks_returns_structured_report():
    from core.paths import PROJECT_ROOT

    report = run_checks(PROJECT_ROOT)

    assert isinstance(report, DoctorReport)
    assert len(report.checks) == 7

    names = [check.name for check in report.checks]

    assert names == [
        "project",
        "core",
        "directories",
        "config",
        "python",
        "tools",
        "registry",
    ]
