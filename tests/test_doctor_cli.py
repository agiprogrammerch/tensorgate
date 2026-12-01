"""Tests for the non-interactive TensorGate Doctor CLI."""

from pathlib import Path

from core import doctor


def test_format_report_contains_all_checks():
    report = doctor.DoctorReport(
        checks=(
            doctor.CheckResult("project", doctor.PASS, "root ok"),
            doctor.CheckResult("tools", doctor.WARN, "one missing"),
            doctor.CheckResult("registry", doctor.FAIL, "broken"),
        )
    )

    output = doctor.format_report(report)

    assert "=== TensorGate Doctor ===" in output
    assert "[PASS] project: root ok" in output
    assert "[WARN] tools: one missing" in output
    assert "[FAIL] registry: broken" in output
    assert "Summary: 1 PASS | 1 WARN | 1 FAIL" in output


def test_main_returns_zero_when_no_failures(monkeypatch, capsys):
    report = doctor.DoctorReport(
        checks=(
            doctor.CheckResult("project", doctor.PASS, "ok"),
            doctor.CheckResult("tools", doctor.WARN, "warning"),
        )
    )

    monkeypatch.setattr(doctor, "run_checks", lambda: report)

    assert doctor.main() == 0

    output = capsys.readouterr().out

    assert "0 FAIL" in output
    assert "1 WARN" in output


def test_main_returns_one_when_failures_exist(monkeypatch, capsys):
    report = doctor.DoctorReport(
        checks=(
            doctor.CheckResult("project", doctor.FAIL, "broken"),
        )
    )

    monkeypatch.setattr(doctor, "run_checks", lambda: report)

    assert doctor.main() == 1

    output = capsys.readouterr().out

    assert "[FAIL] project: broken" in output
    assert "1 FAIL" in output


def test_doctor_script_exists():
    root = Path(__file__).resolve().parents[1]
    script = root / "scripts" / "doctor.sh"

    assert script.is_file()
    assert script.stat().st_mode & 0o111


def test_doctor_script_uses_core_doctor():
    root = Path(__file__).resolve().parents[1]
    script = (root / "scripts" / "doctor.sh").read_text(
        encoding="utf-8"
    )

    assert "python3 -m core.doctor" in script
    assert 'PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"' in script
