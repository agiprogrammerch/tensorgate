"""TensorGate read-only diagnostic engine.

Phase 9A:
- Reports project/runtime health.
- Never installs packages.
- Never rewrites configuration.
- Never launches TensorGate modules.
- Returns structured diagnostic results.
"""

from __future__ import annotations

import ast
import json
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from core.paths import (
    CACHE_DIR,
    CASES_DIR,
    LOGS_DIR,
    PROJECT_ROOT,
    REPORTS_DIR,
    TESTS_DIR,
    TMP_DIR,
)


PASS = "PASS"
WARN = "WARN"
FAIL = "FAIL"


@dataclass(frozen=True)
class CheckResult:
    """One Doctor diagnostic result."""

    name: str
    status: str
    details: str

    @property
    def passed(self) -> bool:
        return self.status == PASS

    @property
    def warning(self) -> bool:
        return self.status == WARN

    @property
    def failed(self) -> bool:
        return self.status == FAIL


@dataclass(frozen=True)
class DoctorReport:
    """Collection of TensorGate diagnostic results."""

    checks: tuple[CheckResult, ...]

    @property
    def passed(self) -> int:
        return sum(check.passed for check in self.checks)

    @property
    def warnings(self) -> int:
        return sum(check.warning for check in self.checks)

    @property
    def failed(self) -> int:
        return sum(check.failed for check in self.checks)

    @property
    def ok(self) -> bool:
        return self.failed == 0

    def summary(self) -> str:
        return (
            f"{self.passed} PASS | "
            f"{self.warnings} WARN | "
            f"{self.failed} FAIL"
        )


SYSTEM_TOOLS = (
    "nmap",
    "sqlmap",
    "theHarvester",
    "dnsrecon",
    "hydra",
    "hashcat",
    "aircrack-ng",
    "bettercap",
    "tshark",
    "john",
    "exiftool",
    "sublist3r",
    "whatweb",
    "whois",
    "tcpdump",
)

PYTHON_TOOLS = (
    "sherlock",
    "holehe",
    "spiderfoot",
)

BINARY_TOOLS = (
    "phoneinfoga",
)

REQUIRED_CORE_MODULES = (
    "paths.py",
    "config.py",
    "logging.py",
    "executor.py",
    "output.py",
    "registry.py",
    "doctor.py",
)

REQUIRED_RUNTIME_DIRS = (
    ("cases", CASES_DIR),
    ("cache", CACHE_DIR),
    ("tmp", TMP_DIR),
    ("tests", TESTS_DIR),
    ("logs", LOGS_DIR),
    ("reports", REPORTS_DIR),
)

EXPECTED_REGISTRY = {
    "k": ("DARKVECTOR", "launch_darkvector"),
    "a": ("DroidOverwatch", "launch_droidoverwatch"),
    "q": ("QuishStrike", "launch_quishstrike"),
    "f": ("ForensicWave", "launch_forensicwave"),
    "r": ("NovaMend", "launch_novamend"),
    "l": ("MemQuarry", "launch_memquarry"),
    "y": ("MYTH", "launch_myth"),
    "e": ("EntitySieve", "launch_entitysieve"),
}


def _result(name: str, status: str, details: str) -> CheckResult:
    return CheckResult(
        name=name,
        status=status,
        details=details,
    )


def check_project_structure(
    project_root: Path = PROJECT_ROOT,
) -> CheckResult:
    """Verify the expected TensorGate project root and entrypoint."""
    root = Path(project_root)
    entrypoint = root / "tensorgate.py"

    if not root.is_dir():
        return _result(
            "project",
            FAIL,
            f"Project root does not exist: {root}",
        )

    if not entrypoint.is_file():
        return _result(
            "project",
            FAIL,
            f"Main entrypoint missing: {entrypoint}",
        )

    return _result(
        "project",
        PASS,
        f"Project root valid: {root}",
    )


def check_core_modules(
    project_root: Path = PROJECT_ROOT,
) -> CheckResult:
    """Verify required core Python modules exist."""
    core_dir = Path(project_root) / "core"
    missing = [
        filename
        for filename in REQUIRED_CORE_MODULES
        if not (core_dir / filename).is_file()
    ]

    if missing:
        return _result(
            "core",
            FAIL,
            "Missing core modules: " + ", ".join(missing),
        )

    return _result(
        "core",
        PASS,
        f"{len(REQUIRED_CORE_MODULES)} required core modules present.",
    )


def check_runtime_directories() -> CheckResult:
    """Verify required runtime directories exist."""
    missing = [
        name
        for name, directory in REQUIRED_RUNTIME_DIRS
        if not Path(directory).is_dir()
    ]

    if missing:
        return _result(
            "directories",
            FAIL,
            "Missing runtime directories: " + ", ".join(missing),
        )

    return _result(
        "directories",
        PASS,
        "All required runtime directories are present.",
    )


def check_config(
    config_path: Path | None = None,
) -> CheckResult:
    """Validate config.json without modifying it."""
    path = Path(config_path) if config_path is not None else PROJECT_ROOT / "config.json"

    if not path.exists():
        return _result(
            "config",
            WARN,
            f"Configuration file is missing: {path}",
        )

    if not path.is_file():
        return _result(
            "config",
            FAIL,
            f"Configuration path is not a file: {path}",
        )

    try:
        data = path.read_text(encoding="utf-8").strip()

        if not data:
            return _result(
                "config",
                WARN,
                "Configuration file is empty.",
            )

        parsed = json.loads(data)

        if not isinstance(parsed, dict):
            return _result(
                "config",
                FAIL,
                "Configuration root is not a JSON object.",
            )

        return _result(
            "config",
            PASS,
            f"Configuration is valid JSON with {len(parsed)} top-level keys.",
        )

    except (OSError, UnicodeError) as exc:
        return _result(
            "config",
            FAIL,
            f"Unable to read configuration: {exc}",
        )
    except json.JSONDecodeError as exc:
        return _result(
            "config",
            FAIL,
            f"Malformed JSON: {exc}",
        )


def check_python() -> CheckResult:
    """Check the running Python interpreter."""
    version = sys.version_info

    if version < (3, 10):
        return _result(
            "python",
            FAIL,
            f"Python {version.major}.{version.minor} is too old.",
        )

    return _result(
        "python",
        PASS,
        f"Python {version.major}.{version.minor}.{version.micro} is running.",
    )


def check_commands(
    commands: Iterable[str],
    which: Callable[[str], str | None] = shutil.which,
) -> CheckResult:
    """Check availability of external command-line tools."""
    commands = tuple(commands)

    missing = [
        command
        for command in commands
        if which(command) is None
    ]

    available = len(commands) - len(missing)

    if missing:
        return _result(
            "tools",
            WARN,
            (
                f"{available}/{len(commands)} tools available; "
                f"missing: {', '.join(missing)}"
            ),
        )

    return _result(
        "tools",
        PASS,
        f"All {len(commands)} required command-line tools are available.",
    )


def _extract_registry_definitions(
    source: str,
) -> tuple[dict[str, tuple[str, str]], bool]:
    """Extract ModuleSpec registrations from TensorGate source."""
    tree = ast.parse(source)

    definitions: dict[str, tuple[str, str]] = {}
    registry_assignment_found = False

    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "build_module_registry":
            for child in ast.walk(node):
                if not isinstance(child, ast.Call):
                    continue

                if not isinstance(child.func, ast.Attribute):
                    continue

                if child.func.attr != "register":
                    continue

                if not child.args:
                    continue

                spec_call = child.args[0]

                if not isinstance(spec_call, ast.Call):
                    continue

                if not isinstance(spec_call.func, ast.Name):
                    continue

                if spec_call.func.id != "ModuleSpec":
                    continue

                values = {}

                for keyword in spec_call.keywords:
                    if keyword.arg in {"key", "name", "handler"}:
                        values[keyword.arg] = keyword.value

                key_node = values.get("key")
                name_node = values.get("name")
                handler_node = values.get("handler")

                if not (
                    isinstance(key_node, ast.Constant)
                    and isinstance(key_node.value, str)
                    and isinstance(name_node, ast.Constant)
                    and isinstance(name_node.value, str)
                    and isinstance(handler_node, ast.Name)
                ):
                    continue

                definitions[key_node.value.strip().lower()] = (
                    name_node.value,
                    handler_node.id,
                )

    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue

        for target in node.targets:
            if (
                isinstance(target, ast.Name)
                and target.id == "MODULE_REGISTRY"
                and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Name)
                and node.value.func.id == "build_module_registry"
            ):
                registry_assignment_found = True

    return definitions, registry_assignment_found


def check_registry(
    project_root: Path = PROJECT_ROOT,
) -> CheckResult:
    """Verify registry structure without importing TensorGate."""
    source_path = Path(project_root) / "tensorgate.py"

    try:
        source = source_path.read_text(encoding="utf-8")
        definitions, assignment_found = _extract_registry_definitions(source)
    except (OSError, UnicodeError) as exc:
        return _result(
            "registry",
            FAIL,
            f"Unable to inspect TensorGate registry: {exc}",
        )
    except SyntaxError as exc:
        return _result(
            "registry",
            FAIL,
            f"TensorGate source cannot be parsed: {exc}",
        )

    if not assignment_found:
        return _result(
            "registry",
            FAIL,
            "MODULE_REGISTRY = build_module_registry() is missing.",
        )

    missing = sorted(set(EXPECTED_REGISTRY) - set(definitions))
    unexpected = sorted(set(definitions) - set(EXPECTED_REGISTRY))

    mismatched = []

    for key, expected in EXPECTED_REGISTRY.items():
        if key in definitions and definitions[key] != expected:
            mismatched.append(
                f"{key}: expected {expected}, found {definitions[key]}"
            )

    if missing or unexpected or mismatched:
        details = []

        if missing:
            details.append("missing=" + ",".join(missing))

        if unexpected:
            details.append("unexpected=" + ",".join(unexpected))

        if mismatched:
            details.append("mismatch=" + " | ".join(mismatched))

        return _result(
            "registry",
            FAIL,
            "; ".join(details),
        )

    return _result(
        "registry",
        PASS,
        f"All {len(EXPECTED_REGISTRY)} external modules are registered correctly.",
    )


def run_checks(
    project_root: Path = PROJECT_ROOT,
) -> DoctorReport:
    """Run the complete read-only Phase 9A diagnostic set."""
    root = Path(project_root)

    checks = (
        check_project_structure(root),
        check_core_modules(root),
        check_runtime_directories(),
        check_config(root / "config.json"),
        check_python(),
        check_commands(
            SYSTEM_TOOLS + PYTHON_TOOLS + BINARY_TOOLS,
        ),
        check_registry(root),
    )

    return DoctorReport(checks=checks)



def format_report(report: DoctorReport) -> str:
    """Render a Doctor report as plain terminal-friendly text."""
    lines = [
        "=== TensorGate Doctor ===",
        "",
    ]

    for check in report.checks:
        lines.append(
            f"[{check.status}] {check.name}: {check.details}"
        )

    lines.extend(
        [
            "",
            "-" * 72,
            f"Summary: {report.summary()}",
        ]
    )

    return "\n".join(lines)


def main() -> int:
    """Run Doctor from the command line."""
    report = run_checks()

    print(format_report(report))

    return 1 if report.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "BINARY_TOOLS",
    "CheckResult",
    "DoctorReport",
    "EXPECTED_REGISTRY",
    "FAIL",
    "PASS",
    "PYTHON_TOOLS",
    "REQUIRED_CORE_MODULES",
    "REQUIRED_RUNTIME_DIRS",
    "SYSTEM_TOOLS",
    "WARN",
    "check_commands",
    "check_config",
    "check_core_modules",
    "check_project_structure",
    "check_python",
    "check_registry",
    "check_runtime_directories",
    "format_report",
    "main",
    "run_checks",
]
