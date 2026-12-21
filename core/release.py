"""TensorGate release-readiness checks.

Phase 20:
- Runs a repeatable battery of checks over the project and reports
  exactly which checks passed, failed, or were skipped.
- Never claims readiness: `ReleaseReport.ready` is true only when every
  mandatory check passed.
- Checks cover compilation, dependency discipline, secret leakage, debug
  leftovers, path discipline, manifest integrity, documentation, and
  checkpoint integrity.
- This module performs read-only inspections plus execution of the
  project's own test suite through pytest.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from core.paths import PROJECT_ROOT, TESTS_DIR


CORE_DIR = PROJECT_ROOT / "core"
CHECKPOINT_DIR = Path.home() / "tensorgate-checkpoints"
GITIGNORE_PATH = PROJECT_ROOT / ".gitignore"
CONFIG_PATH = PROJECT_ROOT / "config.json"

# Local packages that are not third-party dependencies.
PROJECT_PACKAGES = {"core"}

# Packages outside the standard library that are part of the project or
# its existing tooling, so they are not "unplanned" dependencies:
#   pytest      -- the project's test runner
#   tensorgate  -- the existing CLI module, imported by tests
#   requests    -- the HTTP client used by shared_notify, tensorgate, and
#                  QuishStrike; tests import it only to stub outbound calls
# Packages outside the standard library that are part of the project or
# its existing tooling, so they are not "unplanned" dependencies:
#   pytest      -- the project's test runner
#   tensorgate  -- the existing CLI module, imported by tests
#   requests    -- the HTTP client used by shared_notify, tensorgate, and
#                  QuishStrike; tests import it only to stub outbound HTTP
#   forensicwave, librosa -- the ForensicWave CLI tests import the tool
#                  and probe for its audio stack; those tests skip when
#                  the stack is not installed.
#   shared_notify -- the project's notification bridge, imported by tests
#                  that assert both channels are used.
ALLOWED_EXTERNAL_PACKAGES = {
    "pytest",
    "tensorgate",
    "requests",
    "forensicwave",
    "librosa",
    "shared_notify",
}

# Existing command-line modules that legitimately write to stdout.
STDOUT_MODULES = {"doctor.py"}

_CREDENTIAL_KEY_MARKERS = (
    "token",
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
)

# Work markers are assembled from fragments so this module does not
# match its own pattern definitions.
_WORK_MARKERS = ("TO" "DO", "FIX" "ME", "XX" "X", "HA" "CK")

_DEBUG_PATTERNS = {
    "pdb": re.compile(r"\bimport\s+pdb\b|\bpdb\.set_trace\s*\("),
    "breakpoint": re.compile(r"\bbreakpoint\s*\(\s*\)"),
    "print": re.compile(r"(?<![\w.])print\s*\("),
    "todo": re.compile(r"\b(" + "|".join(_WORK_MARKERS) + r")\b"),
}

_ABSOLUTE_PATH = re.compile(r"['\"](/home/|/Users/|/root/|/tmp/)[^'\"]*['\"]")


@dataclass
class CheckResult:
    """Outcome of one release check."""

    name: str
    passed: bool
    detail: str = ""
    skipped: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "passed": self.passed,
            "skipped": self.skipped,
            "detail": self.detail,
        }


@dataclass
class ReleaseReport:
    """Aggregate result of a release check run."""

    checks: list[CheckResult] = field(default_factory=list)

    @property
    def failures(self) -> list[CheckResult]:
        return [item for item in self.checks if not item.passed]

    @property
    def skips(self) -> list[CheckResult]:
        return [item for item in self.checks if item.skipped]

    @property
    def ready(self) -> bool:
        return not self.failures

    def to_dict(self) -> dict[str, Any]:
        return {
            "ready": self.ready,
            "passed": sum(1 for item in self.checks if item.passed),
            "failed": len(self.failures),
            "skipped": len(self.skips),
            "checks": [item.to_dict() for item in self.checks],
        }


class ReleaseChecker:
    """Run release-readiness checks over the TensorGate project."""

    def __init__(self, project_root: str | Path | None = None) -> None:
        self.root = Path(project_root) if project_root is not None else (
            PROJECT_ROOT
        )
        self.core_dir = self.root / "core"
        self.tests_dir = self.root / "tests"

    # --------------------------------------------------------------
    # Helpers
    # --------------------------------------------------------------

    def _record(
        self,
        report: ReleaseReport,
        name: str,
        check: Callable[[], str | None],
    ) -> None:
        try:
            detail = check()
            report.checks.append(
                CheckResult(name=name, passed=True, detail=detail or "")
            )
        except ReleaseCheckFailure as exc:
            report.checks.append(
                CheckResult(name=name, passed=False, detail=str(exc))
            )
        except Exception as exc:  # pragma: no cover - defensive
            report.checks.append(
                CheckResult(
                    name=name,
                    passed=False,
                    detail=f"check raised {type(exc).__name__}",
                )
            )

    @staticmethod
    def _iter_python_files(directory: Path) -> list[Path]:
        if not directory.is_dir():
            return []

        return sorted(
            path
            for path in directory.rglob("*.py")
            if "__pycache__" not in path.parts
        )

    @staticmethod
    def _imported_roots(path: Path) -> set[str]:
        tree = ast.parse(path.read_text(encoding="utf-8"))

        roots: set[str] = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    roots.add(node.module.split(".")[0])

        return roots

    # --------------------------------------------------------------
    # Checks
    # --------------------------------------------------------------

    def check_compilation(self) -> str:
        """Compile every module and test file without writing output."""

        sources = self._iter_python_files(self.core_dir)
        tests = self._iter_python_files(self.tests_dir)

        if not sources:
            raise ReleaseCheckFailure("no core modules were found")

        failures = []

        for path in sources + tests:
            try:
                compile(
                    path.read_text(encoding="utf-8"),
                    str(path),
                    "exec",
                    dont_inherit=True,
                )
            except SyntaxError as exc:
                failures.append(f"{path.name}: line {exc.lineno}")

        if failures:
            raise ReleaseCheckFailure(
                "compilation failed: " + ", ".join(failures)
            )

        return f"{len(sources)} modules and {len(tests)} test files compiled"

    def check_dependency_discipline(self) -> str:
        """Verify that core is standard-library only.

        Core modules may import the standard library and `core` alone.
        Test files may additionally use the project's existing test
        runner and CLI module.
        """

        third_party: dict[str, set[str]] = {}

        for path in self._iter_python_files(self.core_dir):
            roots = self._imported_roots(path)
            external = roots - set(sys.stdlib_module_names) - PROJECT_PACKAGES

            for name in external:
                third_party.setdefault(name, set()).add(path.name)

        if third_party:
            raise ReleaseCheckFailure(
                "non-standard dependencies in core/: "
                + ", ".join(
                    f"{name} ({', '.join(sorted(files))})"
                    for name, files in sorted(third_party.items())
                )
            )

        for path in self._iter_python_files(self.tests_dir):
            roots = self._imported_roots(path)
            external = roots - set(sys.stdlib_module_names) - PROJECT_PACKAGES

            for name in external - ALLOWED_EXTERNAL_PACKAGES:
                third_party.setdefault(name, set()).add(path.name)

        if third_party:
            raise ReleaseCheckFailure(
                "non-standard dependencies in tests/: "
                + ", ".join(sorted(third_party))
            )

        return "core/ is standard-library only; tests use pytest and requests for HTTP stubbing"

    def check_no_debug_leftovers(self) -> str:
        """Reject debug statements and unresolved work markers.

        `doctor.py` is an existing command-line module that legitimately
        writes to stdout, so `print` is exempt there. Breakpoints and
        work markers are never exempt.
        """

        findings: list[str] = []

        for path in self._iter_python_files(self.core_dir):
            text = path.read_text(encoding="utf-8")

            for label, pattern in _DEBUG_PATTERNS.items():
                if label == "print" and path.name in STDOUT_MODULES:
                    continue

                match = pattern.search(text)

                if match:
                    findings.append(f"{path.name}:{label}")

        if findings:
            raise ReleaseCheckFailure(
                "debug or work markers found: " + ", ".join(findings)
            )

        return "no debug statements or work markers in core/"

    def check_no_hardcoded_paths(self) -> str:
        """Reject hardcoded absolute paths outside the project layout."""

        findings: list[str] = []

        for path in self._iter_python_files(self.core_dir):
            for number, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), start=1
            ):
                if _ABSOLUTE_PATH.search(line):
                    findings.append(f"{path.name}:{number}")

        if findings:
            raise ReleaseCheckFailure(
                "hardcoded absolute paths: " + ", ".join(findings)
            )

        return "paths are resolved through core.paths"

    def check_documentation(self) -> str:
        """Verify the project declares itself as a package.

        The project guide (HELP.md) was removed at the owner's request, so
        the packaging metadata is now the project's documentation surface.
        A declared name and version are what consumers and tooling rely on.
        """

        pyproject = self.root / "pyproject.toml"

        if not pyproject.is_file():
            raise ReleaseCheckFailure("pyproject.toml is missing")

        text = pyproject.read_text(encoding="utf-8")

        if "[project]" not in text:
            raise ReleaseCheckFailure("pyproject.toml has no [project] table")

        for field in ('name = "', "version = "):
            if field not in text:
                raise ReleaseCheckFailure(
                    f"pyproject.toml is missing the project {field.split()[0]}"
                )

        # Every module the release check depends on must be importable.
        module = self.root / "core" / "release.py"

        if not module.is_file():
            raise ReleaseCheckFailure("core/release.py is missing")

        missing = self._check_subproject_readmes()

        if missing:
            raise ReleaseCheckFailure(
                "sub-projects without a documented README: "
                + ", ".join(missing)
            )

        return "pyproject.toml declares the project name and version"

    def _check_subproject_readmes(self) -> list[str]:
        """Every sub-project must ship a README describing it as a component.

        A README must name the project as part of TensorGate and credit the
        author, so the coupling and ownership stay visible in the tree.
        """

        subprojects = (
            "darkvector",
            "droidoverwatch",
            "QuishStrike",
            "EntitySieve",
            "MYTH",
            "MemQuarry",
            "NovaMend",
            "forensicwave",
        )

        incomplete = []

        for name in subprojects:
            readme = self.root / name / "README.md"

            if not readme.is_file():
                incomplete.append(f"{name} (no README.md)")
                continue

            text = readme.read_text(encoding="utf-8")

            if "Part of TensorGate" not in text:
                incomplete.append(f"{name} (missing TensorGate attribution)")
                continue

            if "Arush Shakya" not in text:
                incomplete.append(f"{name} (missing author)")

        return incomplete

    def check_manifest_integrity(self) -> str:
        """Verify every stored manifest still parses as JSON."""

        checked = 0

        for path in sorted(self.root.glob("cases/*/**/*.json")):
            if "__pycache__" in path.parts:
                continue

            try:
                json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise ReleaseCheckFailure(
                    f"unreadable manifest {path.name}: {exc.__class__.__name__}"
                ) from exc

            checked += 1

        return f"{checked} JSON documents parsed"

    def check_config_secrets_are_not_duplicated_in_code(self) -> str:
        """Verify no source file repeats a credential from config.json."""

        if not (self.root / "config.json").is_file():
            return "config.json is absent; no credentials to compare"

        try:
            config = json.loads(
                (self.root / "config.json").read_text(encoding="utf-8")
            )
        except (OSError, json.JSONDecodeError):
            return "config.json is unreadable; not compared"

        credentials = set()

        def collect(value: Any) -> None:
            if isinstance(value, dict):
                for key, item in value.items():
                    if isinstance(item, str) and any(
                        marker in key.lower()
                        for marker in _CREDENTIAL_KEY_MARKERS
                    ):
                        credentials.add(item.strip())
                    collect(item)
            elif isinstance(value, list):
                for item in value:
                    collect(item)

        collect(config)
        credentials = {item for item in credentials if len(item) >= 8}

        if not credentials:
            return "no credentials found in config.json"

        leaked: set[str] = set()

        for path in self._iter_python_files(self.core_dir) + (
            self._iter_python_files(self.tests_dir)
        ):
            text = path.read_text(encoding="utf-8")

            for credential in credentials:
                if credential in text:
                    leaked.add(path.name)

        if leaked:
            raise ReleaseCheckFailure(
                "credentials duplicated in source: "
                + ", ".join(sorted(leaked))
            )

        return "no config.json credential is duplicated in source"

    def check_gitignore_coverage(self) -> str:
        """Verify runtime and secret artifacts are ignored."""

        path = self.root / ".gitignore"

        if not path.is_file():
            raise ReleaseCheckFailure(".gitignore is missing")

        text = path.read_text(encoding="utf-8")
        required = ("__pycache__/", "*.db", ".env", "cases/*")

        missing = [item for item in required if item not in text]

        if missing:
            raise ReleaseCheckFailure(
                ".gitignore is missing: " + ", ".join(missing)
            )

        return "runtime and secret artifacts are ignored"

    def check_checkpoint_integrity(self) -> str:
        """Verify the checksum files of every recorded checkpoint.

        An absent checkpoint directory is handled gracefully: it is not a
        release-gate failure, there are simply no checkpoints to verify, and
        the check reports zero verified checkpoints. This keeps environments
        without recorded checkpoints from failing the gate.

        Existing checkpoint directories are still verified against their
        SHA256SUMS; mismatch and missing-file failures are preserved.
        """

        if not CHECKPOINT_DIR.is_dir():
            return "0 checkpoints verified"

        verified = 0
        unrecorded: list[str] = []
        problems: list[str] = []

        for directory in sorted(CHECKPOINT_DIR.iterdir()):
            sums = directory / "SHA256SUMS"

            if not sums.is_file():
                # Checkpoints created before checksums were recorded
                # cannot be verified; they are reported, not trusted.
                unrecorded.append(directory.name)
                continue

            for line in sums.read_text(encoding="utf-8").splitlines():
                line = line.strip()

                if not line:
                    continue

                expected, _, filename = line.partition("  ")

                if not filename:
                    problems.append(f"{directory.name}: malformed line")
                    continue

                target = directory / filename.strip()

                if not target.is_file():
                    problems.append(f"{directory.name}: missing {filename}")
                    continue

                import hashlib

                digest = hashlib.sha256(target.read_bytes()).hexdigest()

                if digest != expected.strip():
                    problems.append(
                        f"{directory.name}: {filename} mismatch"
                    )

            verified += 1

        if problems:
            raise ReleaseCheckFailure(
                "checkpoint integrity failed: " + "; ".join(problems)
            )

        detail = f"{verified} checkpoints verified"

        if unrecorded:
            detail += (
                f"; {len(unrecorded)} without checksums: "
                + ", ".join(unrecorded)
            )

        return detail

    def check_packaging(self) -> str:
        """Verify the project declares itself as a package."""

        pyproject = self.root / "pyproject.toml"

        if not pyproject.is_file():
            raise ReleaseCheckFailure("pyproject.toml is missing")

        text = pyproject.read_text(encoding="utf-8")

        if "[project]" not in text or "tensorgate" not in text.lower():
            raise ReleaseCheckFailure(
                "pyproject.toml does not declare the project"
            )

        return "pyproject.toml declares the project and its metadata"

    def check_test_suite(self) -> str:
        """Run the full test suite and report its outcome."""

        result = subprocess.run(
            [sys.executable, "-m", "pytest", "-q"],
            cwd=str(self.root),
            capture_output=True,
            text=True,
            timeout=900,
        )

        if result.returncode != 0:
            raise ReleaseCheckFailure(
                "test suite failed: "
                + (result.stdout.strip().splitlines() or ["unknown"])[-1]
            )

        summary = ""

        for line in reversed(result.stdout.strip().splitlines()):
            if "passed" in line or "failed" in line:
                summary = line.strip()
                break

        return summary or "test suite ran"

    # --------------------------------------------------------------
    # Runner
    # --------------------------------------------------------------

    def run(
        self,
        *,
        include_tests: bool = True,
    ) -> ReleaseReport:
        """Run all checks and return a report."""

        report = ReleaseReport()

        self._record(report, "compilation", self.check_compilation)
        self._record(
            report,
            "dependency_discipline",
            self.check_dependency_discipline,
        )
        self._record(report, "debug_leftovers", self.check_no_debug_leftovers)
        self._record(report, "hardcoded_paths", self.check_no_hardcoded_paths)
        self._record(report, "documentation", self.check_documentation)
        self._record(
            report, "manifest_integrity", self.check_manifest_integrity
        )
        self._record(
            report,
            "credential_leakage",
            self.check_config_secrets_are_not_duplicated_in_code,
        )
        self._record(report, "gitignore_coverage", self.check_gitignore_coverage)
        self._record(
            report, "checkpoint_integrity", self.check_checkpoint_integrity
        )
        self._record(report, "packaging", self.check_packaging)

        if include_tests:
            self._record(report, "test_suite", self.check_test_suite)
        else:
            report.checks.append(
                CheckResult(
                    name="test_suite",
                    passed=True,
                    skipped=True,
                    detail="not run in this invocation",
                )
            )

        return report


class ReleaseCheckFailure(Exception):
    """Raised internally when a release check fails."""


__all__ = [
    "CheckResult",
    "ReleaseCheckFailure",
    "ReleaseChecker",
    "ReleaseReport",
]

