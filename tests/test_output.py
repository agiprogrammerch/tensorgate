"""Tests for TensorGate's centralized output manager."""

from pathlib import Path

from core.output import (
    artifact_path,
    ensure_output_dir,
    open_artifact,
    report_path,
    sanitize_filename,
    timestamped_filename,
)


def test_ensure_output_dir_creates_directory(tmp_path):
    output_dir = tmp_path / "reports"

    result = ensure_output_dir(output_dir)

    assert result == output_dir
    assert result.is_dir()


def test_sanitize_filename_removes_unsafe_characters():
    result = sanitize_filename("hello/world?.txt")

    assert "/" not in result
    assert "?" not in result
    assert result


def test_sanitize_filename_uses_fallback():
    result = sanitize_filename("", fallback="fallback")

    assert result == "fallback"


def test_artifact_path_points_into_reports():
    result = artifact_path("example.txt")

    assert isinstance(result, Path)
    assert result.parent.name == "reports"
    assert result.name.endswith(".txt")


def test_timestamped_filename_contains_timestamp():
    result = timestamped_filename("example", ".log")

    assert result.startswith("example_")
    assert result.endswith(".log")


def test_report_path_points_into_reports():
    result = report_path("example", ".log")

    assert isinstance(result, Path)
    assert result.parent.name == "reports"
    assert result.name.startswith("example_")
    assert result.name.endswith(".log")


def test_open_artifact_writes_file(tmp_path):
    output_dir = ensure_output_dir(tmp_path / "reports")
    filename = "open-artifact-test.txt"

    with open_artifact(
        filename,
        mode="w",
        directory=output_dir,
    ) as handle:
        handle.write("TensorGate test\n")

    artifact = output_dir / filename

    assert artifact.exists()
    assert artifact.read_text(encoding="utf-8") == "TensorGate test\n"
