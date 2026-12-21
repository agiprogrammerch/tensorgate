"""TensorGate Phase 20 — release-readiness tests.

These tests run the release checks directly. The full test-suite check
is excluded here to avoid recursive invocation; it is run explicitly by
the release procedure and reported to the operator.
"""

import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

import pytest

from core.release import (
    ReleaseChecker,
    ReleaseCheckFailure,
    ReleaseReport,
)


@pytest.fixture
def checker():
    return ReleaseChecker()


# ==============================================================
# Individual checks
# ==============================================================

def test_compilation_check_passes(checker):
    detail = checker.check_compilation()

    assert "modules" in detail
    assert "test files" in detail


def test_dependency_discipline_passes(checker):
    detail = checker.check_dependency_discipline()

    assert "standard-library only" in detail


def test_debug_leftovers_check_passes(checker):
    assert "no debug statements" in checker.check_no_debug_leftovers()


def test_hardcoded_path_check_passes(checker):
    assert "core.paths" in checker.check_no_hardcoded_paths()


def test_documentation_check_passes(checker):
    assert "pyproject.toml" in checker.check_documentation()


def test_manifest_integrity_check_passes(checker):
    assert "JSON documents parsed" in checker.check_manifest_integrity()


def test_credential_leakage_check_passes(checker):
    detail = checker.check_config_secrets_are_not_duplicated_in_code()

    assert "duplicated" in detail or "credentials" in detail


def test_gitignore_check_passes(checker):
    assert "ignored" in checker.check_gitignore_coverage()


def test_checkpoint_integrity_check_passes(checker):
    detail = checker.check_checkpoint_integrity()

    assert "verified" in detail


def test_packaging_check_passes(checker):
    assert "pyproject.toml" in checker.check_packaging()


# ==============================================================
# Checks detect genuine problems
# ==============================================================

def test_compilation_check_detects_a_syntax_error(tmp_path):
    directory = tmp_path / "core"
    directory.mkdir()
    (directory / "broken.py").write_text("def oops(:\n", encoding="utf-8")

    checker = ReleaseChecker(tmp_path)

    with pytest.raises(ReleaseCheckFailure) as error:
        checker.check_compilation()

    assert "broken.py" in str(error.value)


def test_dependency_check_detects_third_party_imports(tmp_path):
    directory = tmp_path / "core"
    directory.mkdir()
    (directory / "external.py").write_text(
        "import requests\n", encoding="utf-8"
    )

    checker = ReleaseChecker(tmp_path)

    with pytest.raises(ReleaseCheckFailure) as error:
        checker.check_dependency_discipline()

    assert "requests" in str(error.value)


def test_debug_check_detects_work_markers(tmp_path):
    directory = tmp_path / "core"
    directory.mkdir()
    (directory / "unfinished.py").write_text(
        "def value():\n    return 1  # TO" "DO: finish this\n",
        encoding="utf-8",
    )

    checker = ReleaseChecker(tmp_path)

    with pytest.raises(ReleaseCheckFailure) as error:
        checker.check_no_debug_leftovers()

    assert "todo" in str(error.value)


def test_debug_check_detects_breakpoints(tmp_path):
    directory = tmp_path / "core"
    directory.mkdir()
    (directory / "debugging.py").write_text(
        "def broken():\n    breakpoint()\n",
        encoding="utf-8",
    )

    checker = ReleaseChecker(tmp_path)

    with pytest.raises(ReleaseCheckFailure) as error:
        checker.check_no_debug_leftovers()

    assert "breakpoint" in str(error.value)


def test_hardcoded_path_check_detects_absolute_paths(tmp_path):
    directory = tmp_path / "core"
    directory.mkdir()
    (directory / "hardcoded.py").write_text(
        'DATA = "/home/example-user/export.json"\n',
        encoding="utf-8",
    )

    checker = ReleaseChecker(tmp_path)

    with pytest.raises(ReleaseCheckFailure) as error:
        checker.check_no_hardcoded_paths()

    assert "hardcoded.py" in str(error.value)


SUB_PROJECTS = [
    "darkvector",
    "droidoverwatch",
    "QuishStrike",
    "EntitySieve",
    "MYTH",
    "MemQuarry",
    "NovaMend",
    "forensicwave",
]


@pytest.mark.parametrize("name", SUB_PROJECTS)
def test_every_subproject_has_a_contributing_readme(name):
    """Each sub-project ships a README naming it as a TensorGate component."""

    readme = PROJECT_ROOT / name / "README.md"

    assert readme.is_file(), f"{name} has no README.md"

    text = readme.read_text(encoding="utf-8")

    assert "Part of TensorGate" in text, f"{name} README lacks attribution"
    assert "Arush Shakya" in text, f"{name} README lacks the author"
    assert "TensorGate" in text


@pytest.mark.parametrize("name", SUB_PROJECTS)
def test_every_subproject_readme_documents_usage(name):
    """A README is only useful if it says how to run the tool."""

    text = (PROJECT_ROOT / name / "README.md").read_text(encoding="utf-8")

    assert "## Launching" in text, f"{name} README has no Launching section"
    assert "## Usage" in text, f"{name} README has no Usage section"
    assert "## Prerequisites" in text, f"{name} README has no Prerequisites section"


@pytest.mark.parametrize("name", SUB_PROJECTS)
def test_every_subproject_readme_states_the_coupling(name):
    """The TensorGate-only restriction must be stated in every README."""

    text = (PROJECT_ROOT / name / "README.md").read_text(encoding="utf-8")

    assert "TENSORGATE_LAUNCHED" in text, (
        f"{name} README does not explain the launch handshake"
    )


def test_readme_check_reports_missing_files(tmp_path):
    checker = ReleaseChecker(tmp_path)

    # No sub-project directories exist at all.
    assert len(checker._check_subproject_readmes()) == len(SUB_PROJECTS)


def test_readme_check_reports_a_wrong_author(tmp_path):
    for name in SUB_PROJECTS:
        (tmp_path / name).mkdir()
        (tmp_path / name / "README.md").write_text(
            "# tool\nPart of TensorGate\nSomeone Else\n", encoding="utf-8"
        )

    checker = ReleaseChecker(tmp_path)

    assert checker._check_subproject_readmes() == [
        f"{name} (missing author)" for name in SUB_PROJECTS
    ]


def test_project_readme_exists():
    """The project ships a README (a later brief reversed the original
    sub-project-only scope)."""

    readme = PROJECT_ROOT / "README.md"

    assert readme.is_file()

    text = readme.read_text(encoding="utf-8")

    assert "TensorGate" in text
    assert "1.0" in text


def test_project_license_exists():
    """The project declares a license in a file the packaging points at."""

    licence = PROJECT_ROOT / "LICENSE"

    assert licence.is_file()

    text = licence.read_text(encoding="utf-8")

    assert "Arush Shakya" in text
    assert "THIRD-PARTY COMPONENTS" in text


def test_packaging_points_at_the_readme_and_license():
    import tomllib

    data = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text("utf-8"))
    project = data["project"]

    assert project["readme"] == "README.md"
    assert project["license"]["file"] == "LICENSE"
    assert project["authors"][0]["name"] == "Arush Shakya"
    assert project["version"] == "1.1.0"


def test_packaging_check_detects_missing_manifest(tmp_path):
    checker = ReleaseChecker(tmp_path)

    with pytest.raises(ReleaseCheckFailure):
        checker.check_packaging()


def test_documentation_check_detects_missing_packaging(tmp_path):
    checker = ReleaseChecker(tmp_path)

    with pytest.raises(ReleaseCheckFailure):
        checker.check_documentation()


def test_documentation_check_detects_an_incomplete_declaration(tmp_path):
    checker = ReleaseChecker(tmp_path)
    (tmp_path / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["setuptools"]\n', encoding="utf-8"
    )

    with pytest.raises(ReleaseCheckFailure):
        checker.check_documentation()


def test_checkpoint_check_detects_a_mismatch(tmp_path, monkeypatch):
    import core.release as release_module
    from core.paths import PROJECT_ROOT

    monkeypatch.setattr(
        release_module, "CHECKPOINT_DIR", tmp_path / "checkpoints"
    )

    directory = tmp_path / "checkpoints" / "phase-99"
    directory.mkdir(parents=True)
    (directory / "file.py").write_text("value = 1\n", encoding="utf-8")
    (directory / "SHA256SUMS").write_text(
        "0" * 64 + "  file.py\n", encoding="utf-8"
    )

    checker = ReleaseChecker(PROJECT_ROOT)

    with pytest.raises(ReleaseCheckFailure) as error:
        checker.check_checkpoint_integrity()

    assert "mismatch" in str(error.value)


# ==============================================================
# Report behaviour
# ==============================================================

def test_report_records_skips_without_failing():
    report = ReleaseReport()
    report.checks.append(
        type(report.checks[0]) if report.checks else None
    )

    report = ReleaseReport()

    from core.release import CheckResult

    report.checks.append(
        CheckResult(name="skipped", passed=True, skipped=True)
    )
    report.checks.append(CheckResult(name="failed", passed=False))

    assert report.ready is False
    assert len(report.skips) == 1
    assert len(report.failures) == 1
    assert report.to_dict()["skipped"] == 1


def test_report_of_a_clean_run_is_ready():
    from core.release import CheckResult

    report = ReleaseReport()
    report.checks.append(CheckResult(name="ok", passed=True))

    assert report.ready is True
    assert report.to_dict()["passed"] == 1
    assert report.to_dict()["failed"] == 0


def test_release_report_serializes():
    from core.release import CheckResult

    report = ReleaseReport()
    report.checks.append(CheckResult(name="ok", passed=True, detail="fine"))

    payload = json.dumps(report.to_dict())

    assert json.loads(payload)["checks"][0]["detail"] == "fine"


def test_run_reports_every_check(checker):
    report = checker.run(include_tests=False)
    names = [item.name for item in report.checks]

    assert names == [
        "compilation",
        "dependency_discipline",
        "debug_leftovers",
        "hardcoded_paths",
        "documentation",
        "manifest_integrity",
        "credential_leakage",
        "gitignore_coverage",
        "checkpoint_integrity",
        "packaging",
        "test_suite",
    ]


def test_run_with_tests_is_skipped_by_default_in_tests(checker):
    report = checker.run(include_tests=False)

    skipped = [item for item in report.checks if item.name == "test_suite"]

    assert skipped[0].skipped is True
    assert skipped[0].passed is True


def test_checker_uses_a_custom_root(tmp_path):
    (tmp_path / "core").mkdir()

    checker = ReleaseChecker(tmp_path)

    assert checker.core_dir == tmp_path / "core"
    assert checker.root == tmp_path


def test_checker_finds_python_files(checker):
    files = checker._iter_python_files(checker.core_dir)

    assert files
    assert all(path.suffix == ".py" for path in files)
    assert all("__pycache__" not in path.parts for path in files)


def test_imported_roots_extraction():
    from core.release import ReleaseChecker as Checker

    roots = Checker._imported_roots(Path("core/findings.py").resolve())

    assert "json" in roots
    assert "core" in roots
    assert "requests" not in roots


# ==============================================================
# The test-suite check must not recurse
# ==============================================================

def test_test_suite_check_is_bounded_and_non_recursive():
    """The release check must run the suite without re-running itself.

    An earlier version of this file executed the whole suite again from
    inside the suite, which doubled memory use and risked recursion. The
    release check now invokes pytest directly, and this module contains
    no nested invocation of the suite.
    """

    import core.release as release_module
    from pathlib import Path as SourcePath

    source = Path(release_module.__file__).read_text(encoding="utf-8")

    import inspect

    signature = inspect.signature(release_module.ReleaseChecker.check_test_suite)
    assert "self" in signature.parameters

    # The checker enforces its own timeout so a runaway suite cannot
    # hang release verification.
    assert "timeout=900" in source

    # This test module must not spawn the suite again. The needle is
    # assembled from fragments so the assertion cannot match itself.
    test_source = SourcePath(__file__).read_text(encoding="utf-8")
    needle = '"' + "-m" + '"' + ", " + '"' + "pytest" + '"'
    assert needle not in test_source


# ==============================================================
# Test-suite check edge cases (isolated, no recursive run)
# ==============================================================

def test_check_test_suite_non_zero_return_code(tmp_path, monkeypatch):
    """A non-zero pytest exit code is surfaced as a check failure.

    `subprocess.run` is stubbed so the real suite is never invoked.
    """

    import core.release as release_module

    class _CompletedProcess:
        returncode = 1
        stdout = "collected 1 item\n\nFAILED tests/test_foo.py::test_bar\n"

    monkeypatch.setattr(
        release_module.subprocess,
        "run",
        lambda *args, **kwargs: _CompletedProcess(),
    )

    checker = ReleaseChecker(tmp_path)

    with pytest.raises(ReleaseCheckFailure) as error:
        checker.check_test_suite()

    assert "test suite failed" in str(error.value)


def test_check_test_suite_timeout_is_propagated(tmp_path, monkeypatch):
    """A runaway suite raises `TimeoutExpired` instead of hanging the
    release gate. `subprocess.run` is stubbed so no suite runs."""

    import core.release as release_module

    def _raise(*args, **kwargs):
        raise release_module.subprocess.TimeoutExpired(cmd="pytest", timeout=900)

    monkeypatch.setattr(release_module.subprocess, "run", _raise)

    checker = ReleaseChecker(tmp_path)

    with pytest.raises(release_module.subprocess.TimeoutExpired):
        checker.check_test_suite()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit("Run with pytest")
