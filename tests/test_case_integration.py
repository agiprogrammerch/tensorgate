from pathlib import Path
import ast

import tensorgate
from core.cases import CaseManager


SOURCE = Path("tensorgate.py").read_text()


def test_global_case_manager_exists():
    assert isinstance(tensorgate.CASE_MANAGER, CaseManager)


def test_active_case_initially_none():
    assert tensorgate.current_case_id is None


def test_case_manager_menu_exists():
    assert callable(tensorgate.case_manager_menu)


def test_case_manager_menu_entry_present():
    assert "[W]" in SOURCE
    assert "Case Manager" in SOURCE


def test_case_manager_dispatch_present():
    assert "elif choice == 'w': case_manager_menu()" in SOURCE


def test_case_manager_status_present():
    assert "Active Case:" in SOURCE


def test_case_manager_import_present():
    assert "from core.cases import CaseManager" in SOURCE


def test_case_manager_global_state_present():
    assert "CASE_MANAGER = CaseManager()" in SOURCE
    assert "current_case_id = None" in SOURCE


def test_case_manager_menu_is_defined():
    tree = ast.parse(SOURCE)

    names = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }

    assert "case_manager_menu" in names
