"""Regression guards for TensorGate architectural refactors."""

import ast
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
TENSORGATE_SOURCE = PROJECT_ROOT / "tensorgate.py"


def _source():
    return TENSORGATE_SOURCE.read_text(encoding="utf-8")


def _tree():
    return ast.parse(_source(), filename=str(TENSORGATE_SOURCE))


def test_tensorgate_has_no_direct_subprocess_call():
    tree = _tree()

    forbidden = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            function = node.func

            if isinstance(function, ast.Attribute):
                if function.attr in {"run", "call", "Popen"}:
                    if isinstance(function.value, ast.Name):
                        if function.value.id == "subprocess":
                            forbidden.append(ast.unparse(node))

    assert forbidden == []


def test_tensorgate_has_no_os_system_calls():
    tree = _tree()

    forbidden = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            function = node.func

            if (
                isinstance(function, ast.Attribute)
                and function.attr == "system"
                and isinstance(function.value, ast.Name)
                and function.value.id == "os"
            ):
                forbidden.append(ast.unparse(node))

    assert forbidden == []


def test_tensorgate_has_no_shell_true():
    tree = _tree()

    shell_true_calls = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for keyword in node.keywords:
                if keyword.arg == "shell":
                    if isinstance(keyword.value, ast.Constant):
                        if keyword.value.value is True:
                            shell_true_calls.append(ast.unparse(node))

    assert shell_true_calls == []


def test_tensorgate_uses_centralized_executor():
    source = _source()

    assert "from core.executor import run as run_command, start_process" in source
    assert "run_command(" in source


def test_tensorgate_uses_output_manager():
    source = _source()

    assert "from core.output import" in source
    assert "artifact_path" in source
    assert "open_artifact" in source
    assert "report_path" in source
    assert "ensure_output_dir" in source


def test_tensorgate_does_not_reference_reports_dir():
    source = _source()

    assert "REPORTS_DIR" not in source


def test_tensorgate_has_unified_module_dispatch():
    source = _source()

    assert "elif choice in MODULE_REGISTRY:" in source
    assert "MODULE_REGISTRY.dispatch(choice)" in source


def test_tensorgate_has_no_legacy_external_module_dispatch():
    source = _source()

    legacy_keys = "kaqfrlye"
    legacy_handlers = (
        "launch_darkvector",
        "launch_droidoverwatch",
        "launch_quishstrike",
        "launch_forensicwave",
        "launch_novamend",
        "launch_memquarry",
        "launch_myth",
        "launch_entitysieve",
    )

    for key in legacy_keys:
        for handler in legacy_handlers:
            assert (
                f"choice == '{key}': {handler}()" not in source
            )


def test_module_registry_declares_expected_external_modules():
    registry_source = (
        PROJECT_ROOT / "core" / "registry.py"
    ).read_text(encoding="utf-8")

    tensorgate_source = _source()

    assert "MODULE_REGISTRY = build_module_registry()" in tensorgate_source

    for key in ("k", "a", "q", "f", "r", "l", "y", "e"):
        assert f'key="{key}"' in tensorgate_source

    assert "ModuleRegistry" in registry_source
    assert "ModuleSpec" in registry_source


def test_core_modules_exist():
    expected = (
        "paths.py",
        "config.py",
        "logging.py",
        "executor.py",
        "output.py",
        "registry.py",
    )

    for filename in expected:
        assert (PROJECT_ROOT / "core" / filename).is_file()


def test_test_suite_is_configured():
    pytest_config = PROJECT_ROOT / "pytest.ini"

    assert pytest_config.is_file()

    contents = pytest_config.read_text(encoding="utf-8")

    assert "[pytest]" in contents
    assert "testpaths = tests" in contents
