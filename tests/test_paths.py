"""Tests for TensorGate path authority."""

from pathlib import Path

from core import paths


def test_project_root_exists():
    assert isinstance(paths.PROJECT_ROOT, Path)
    assert paths.PROJECT_ROOT.name == "tensorgate"


def test_project_subdirectories_are_under_project_root():
    path_values = (
        paths.LOGS_DIR,
        paths.REPORTS_DIR,
        paths.CASES_DIR,
        paths.CACHE_DIR,
        paths.TMP_DIR,
        paths.TESTS_DIR,
        paths.VENDOR_DIR,
    )

    for value in path_values:
        assert Path(value).parent == paths.PROJECT_ROOT or (
            paths.PROJECT_ROOT in Path(value).parents
        )


def test_database_and_canary_paths_are_under_project_root():
    assert paths.PROJECT_ROOT in Path(paths.DB_PATH).parents
    assert paths.PROJECT_ROOT in Path(paths.CANARY_LOG).parents


def test_project_path_helpers():
    result = paths.project_path("reports", "example.txt")

    assert isinstance(result, Path)
    assert result == paths.PROJECT_ROOT / "reports" / "example.txt"


def test_project_path_string_helper():
    result = paths.project_path_str("reports", "example.txt")

    assert isinstance(result, str)
    assert result == str(paths.PROJECT_ROOT / "reports" / "example.txt")
