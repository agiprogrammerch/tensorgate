from pathlib import Path
import ast


SOURCE = Path("tensorgate.py").read_text()


def _main_function():
    tree = ast.parse(SOURCE)

    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "main":
            return node

    raise AssertionError("main() not found")


def _external_target_branch():
    main_node = _main_function()

    # The command dispatch lives inside the main() while-loop, so search
    # recursively rather than assuming the branch is a direct child of main.
    for node in ast.walk(main_node):
        if not isinstance(node, ast.If):
            continue

        for item in ast.walk(node):
            if (
                isinstance(item, ast.Assign)
                and any(
                    isinstance(target, ast.Name)
                    and target.id == "external_target"
                    for target in item.targets
                )
            ):
                return node

    raise AssertionError("External-target branch not found")


def test_external_target_branch_exists():
    branch = _external_target_branch()
    assert branch is not None


def test_external_target_association_call_present():
    branch = _external_target_branch()

    calls = [
        node
        for node in ast.walk(branch)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "associate_target_with_active_case"
    ]

    assert len(calls) == 1


def test_external_target_association_uses_selected_target():
    branch = _external_target_branch()

    calls = [
        node
        for node in ast.walk(branch)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "associate_target_with_active_case"
    ]

    assert len(calls) == 1

    call = calls[0]

    assert len(call.args) == 1
    assert isinstance(call.args[0], ast.Name)
    assert call.args[0].id == "external_target"


def test_original_external_target_assignment_preserved():
    branch = _external_target_branch()

    assignments = [
        node
        for node in ast.walk(branch)
        if (
            isinstance(node, ast.Assign)
            and any(
                isinstance(target, ast.Name)
                and target.id == "external_target"
                for target in node.targets
            )
        )
    ]

    assert len(assignments) == 1


def test_existing_external_target_output_preserved():
    assert 'print(f"{G}[+] {external_target}{END}"); time.sleep(1)' in SOURCE
