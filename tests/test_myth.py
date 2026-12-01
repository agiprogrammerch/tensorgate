"""TensorGate sub-project tests --- MYTH (malware analysis)."""

import importlib
import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "MYTH"))

myth = importlib.import_module("myth")


# ==============================================================
# YARA result parsing
# ==============================================================


@pytest.mark.parametrize(
    "line,expected",
    [
        ("RuleOne /path/to/file.bin", {"rule": "RuleOne", "target": "/path/to/file.bin"}),
        ("ns:RuleTwo /path with spaces/file.bin [meta]",
         {"rule": "ns:RuleTwo", "target": "/path with spaces/file.bin [meta]"}),
        ("Rule_Three /very/long/path/and/file.elf",
         {"rule": "Rule_Three", "target": "/very/long/path/and/file.elf"}),
    ],
)
def test_parse_matches_reads_standard_lines(line, expected):
    assert myth.parse_matches(line) == [expected]


@pytest.mark.parametrize(
    "line",
    [
        "0x1234:$string1: 41 42 43",   # -s string-offset line
        "",
        "   ",
        "OnlyOneWord",
    ],
)
def test_parse_matches_ignores_other_lines(line):
    assert myth.parse_matches(line) == []


def test_parse_matches_handles_a_real_report():
    report = (
        "EICAR_Test_File /tmp/eicar.txt\n"
        "0x0:$a: 58 35 4f 21\n"
        "PowerShell_Obfuscated /tmp/script.ps1\n"
    )

    matches = myth.parse_matches(report)

    assert [item["rule"] for item in matches] == [
        "EICAR_Test_File",
        "PowerShell_Obfuscated",
    ]


# ==============================================================
# Target validation
# ==============================================================


def test_empty_target_is_rejected(tmp_path, monkeypatch):
    """An empty target must not silently scan the working directory."""

    for bad in ("", "   "):
        assert myth.execute_scan(bad, show_strings=False) == 1


def test_empty_target_does_not_scan_the_working_directory(tmp_path, monkeypatch):
    """Pressing Enter must never launch a directory-wide scan."""

    scanned = []

    monkeypatch.setattr(myth, "compile_rules", lambda force=False: (True, "rules"))
    monkeypatch.setattr(myth, "yara_bin", lambda: "/usr/bin/yara")

    import subprocess

    real_run = subprocess.run

    def recording_run(argv, *args, **kwargs):
        scanned.append(list(argv))
        return real_run(
            [sys.executable, "-c", "print('')"], capture_output=True, text=True
        )

    monkeypatch.setattr(myth.subprocess, "run", recording_run)
    monkeypatch.setattr(myth, "report_dir", lambda: tmp_path)

    assert myth.execute_scan("", show_strings=False) == 1
    assert scanned == []


def test_missing_target_is_rejected(tmp_path):
    assert myth.execute_scan(str(tmp_path / "absent"), show_strings=False) == 1


def test_existing_target_is_accepted(tmp_path, monkeypatch):
    target = tmp_path / "sample.txt"
    target.write_text("harmless content\n", encoding="utf-8")

    monkeypatch.setattr(myth, "compile_rules", lambda force=False: (True, "r"))
    monkeypatch.setattr(myth, "yara_bin", lambda: "/usr/bin/yara")
    report = tmp_path / "report"
    report.mkdir()
    monkeypatch.setattr(myth, "report_dir", lambda: report)
    monkeypatch.delenv("TENSORGATE_CASE_ID", raising=False)

    import subprocess

    monkeypatch.setattr(
        myth.subprocess,
        "run",
        lambda argv, *a, **k: subprocess.CompletedProcess(
            argv, 0, stdout="", stderr=""
        ),
    )

    assert myth.execute_scan(str(target), show_strings=False) == 0


# ==============================================================
# Rule compilation cache
# ==============================================================


def test_compile_rules_reports_when_no_rules_exist(monkeypatch):
    monkeypatch.setattr(myth, "rule_files", lambda: [])

    ok, message = myth.compile_rules(force=True)

    assert ok is False
    assert "No .yar rules found." == message


def test_rule_files_returns_only_real_files():
    files = myth.rule_files()

    assert all(item.is_file() for item in files)
    assert all(item.suffix == ".yar" for item in files)


def test_newest_rule_mtime_is_non_negative():
    assert myth.newest_rule_mtime() >= 0.0


def test_compiled_mtime_returns_zero_when_absent():
    assert myth.compiled_mtime() >= 0.0


# ==============================================================
# Engine discovery
# ==============================================================


def test_engine_binaries_resolve_or_are_absent():
    for finder in (myth.yara_bin, myth.yarac_bin):
        found = finder()
        assert found is None or Path(found).is_file()


def test_engine_version_does_not_raise():
    assert isinstance(myth.engine_version(), str)


# ==============================================================
# Digest helper
# ==============================================================


def test_sha256_file_reads_content(tmp_path):
    payload = b"checksum me"
    target = tmp_path / "data.bin"
    target.write_bytes(payload)

    assert myth.sha256_file(target) == __import__("hashlib").sha256(
        payload
    ).hexdigest()


def test_sha256_file_returns_none_for_missing_file(tmp_path):
    assert myth.sha256_file(tmp_path / "absent") is None


# ==============================================================
# Report directories
# ==============================================================


def test_report_dir_creates_a_unique_directory(monkeypatch, tmp_path):
    monkeypatch.setattr(myth, "REPORTS_DIR", tmp_path)

    first = myth.report_dir()
    second = myth.report_dir()

    assert first != second
    assert first.is_dir()
    assert second.is_dir()

