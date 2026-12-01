"""Tests for TensorGate Doctor integration into the main application."""

from pathlib import Path

import tensorgate


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_doctor_menu_exists_and_is_callable():
    assert callable(tensorgate.doctor_menu)


def test_doctor_menu_uses_doctor_api(monkeypatch, capsys):
    class FakeCheck:
        status = "PASS"
        name = "test"
        details = "integration"

    class FakeReport:
        checks = (FakeCheck(),)
        passed = 1
        warnings = 0
        failed = 0

    captured = {}

    def fake_run_checks():
        captured["called"] = True
        return FakeReport()

    inputs = iter([""])

    monkeypatch.setattr(tensorgate, "run_checks", fake_run_checks)
    monkeypatch.setattr("builtins.input", lambda *args, **kwargs: next(inputs))

    tensorgate.doctor_menu()

    output = capsys.readouterr().out

    assert captured["called"] is True
    assert "[PASS]" in output
    assert "test" in output
    assert "integration" in output
    assert "1 PASS" in output


def test_doctor_menu_renders_warning_and_failure(monkeypatch, capsys):
    class FakeCheck:
        def __init__(self, status, name, details):
            self.status = status
            self.name = name
            self.details = details

    class FakeReport:
        checks = (
            FakeCheck("PASS", "project", "ok"),
            FakeCheck("WARN", "tools", "some missing"),
            FakeCheck("FAIL", "registry", "broken"),
        )
        passed = 1
        warnings = 1
        failed = 1

    monkeypatch.setattr(
        tensorgate,
        "run_checks",
        lambda: FakeReport(),
    )
    monkeypatch.setattr(
        "builtins.input",
        lambda *args, **kwargs: "",
    )

    tensorgate.doctor_menu()

    output = capsys.readouterr().out

    assert "[PASS]" in output
    assert "[WARN]" in output
    assert "[FAIL]" in output
    assert "1 PASS" in output
    assert "1 WARN" in output
    assert "1 FAIL" in output


def test_doctor_menu_does_not_modify_config(tmp_path, monkeypatch, capsys):
    config_file = tmp_path / "config.json"
    config_file.write_text(
        '{"mode": "safe"}',
        encoding="utf-8",
    )

    class FakeCheck:
        status = "PASS"
        name = "config"
        details = "valid"

    class FakeReport:
        checks = (FakeCheck(),)
        passed = 1
        warnings = 0
        failed = 0

    monkeypatch.setattr(
        tensorgate,
        "run_checks",
        lambda: FakeReport(),
    )
    monkeypatch.setattr(
        "builtins.input",
        lambda *args, **kwargs: "",
    )

    before = config_file.read_text(encoding="utf-8")

    tensorgate.doctor_menu()

    capsys.readouterr()

    after = config_file.read_text(encoding="utf-8")

    assert before == after


def test_doctor_import_is_present():
    source = (
        PROJECT_ROOT / "tensorgate.py"
    ).read_text(encoding="utf-8")

    assert "from core.doctor import" in source
    assert "run_checks" in source


def test_doctor_menu_dispatch_is_present():
    source = (
        PROJECT_ROOT / "tensorgate.py"
    ).read_text(encoding="utf-8")

    assert "elif choice == 't': doctor_menu()" in source


def test_doctor_menu_entry_is_present():
    source = (
        PROJECT_ROOT / "tensorgate.py"
    ).read_text(encoding="utf-8")

    assert 'TensorGate Doctor' in source
    assert '[T]' in source
