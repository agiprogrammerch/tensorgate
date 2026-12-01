from pathlib import Path
import ast

import tensorgate


SOURCE = Path("tensorgate.py").read_text()


def _discovery_function():
    tree = ast.parse(SOURCE)

    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "discovery_loop":
            return node

    raise AssertionError("discovery_loop() not found")


def test_discovery_loop_exists():
    assert callable(tensorgate.discovery_loop)


def test_discovery_loop_associates_new_targets_with_active_case():
    discovery = _discovery_function()

    calls = [
        node
        for node in ast.walk(discovery)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "associate_target_with_active_case"
        )
    ]

    assert len(calls) == 1


def test_discovery_association_uses_discovered_ip():
    discovery = _discovery_function()

    calls = [
        node
        for node in ast.walk(discovery)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "associate_target_with_active_case"
        )
    ]

    assert len(calls) == 1
    assert len(calls[0].args) == 1
    assert isinstance(calls[0].args[0], ast.Name)
    assert calls[0].args[0].id == "ip"


def test_discovery_preserves_existing_target_registration():
    discovery = _discovery_function()

    calls = [
        node
        for node in ast.walk(discovery)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "known_targets"
        )
    ]

    # This is intentionally structural only; the concrete set update is
    # verified from the source below.
    assert "known_targets.add(ip)" in ast.unparse(discovery)


def test_discovery_preserves_logging():
    discovery = _discovery_function()

    names = {
        node.func.id
        for node in ast.walk(discovery)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
        )
    }

    assert "log_device" in names


def test_discovery_preserves_notification():
    discovery = _discovery_function()

    names = {
        node.func.id
        for node in ast.walk(discovery)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
        )
    }

    assert "notify_new_device" in names


def test_discovery_behavior_invokes_case_association(monkeypatch):
    calls = []

    # One discovery iteration, then stop.
    monkeypatch.setattr(tensorgate, "running", True)

    def fake_sleep(_seconds):
        monkeypatch.setattr(tensorgate, "running", False)

    monkeypatch.setattr(tensorgate.time, "sleep", fake_sleep)

    monkeypatch.setattr(
        tensorgate,
        "scan_network",
        lambda: {"192.168.31.238"},
    )

    monkeypatch.setattr(tensorgate, "GATEWAY", "192.168.31.1")
    monkeypatch.setattr(tensorgate, "self_ip", "192.168.31.100")
    monkeypatch.setattr(tensorgate, "FIXED_PRIMARY_IP", "")
    monkeypatch.setattr(tensorgate, "discovered_ips", set())
    monkeypatch.setattr(tensorgate, "known_targets", set())
    monkeypatch.setattr(tensorgate, "mitm_active", False)

    monkeypatch.setattr(
        tensorgate,
        "log_device",
        lambda ip: None,
    )
    monkeypatch.setattr(
        tensorgate,
        "notify_new_device",
        lambda ip: None,
    )
    monkeypatch.setattr(
        tensorgate,
        "record_behavior",
        lambda ip: None,
    )
    monkeypatch.setattr(
        tensorgate,
        "associate_target_with_active_case",
        lambda ip: calls.append(ip),
    )

    tensorgate.discovery_loop()

    assert calls == ["192.168.31.238"]
    assert "192.168.31.238" in tensorgate.known_targets
    assert "192.168.31.238" in tensorgate.discovered_ips


def test_discovery_behavior_does_not_require_active_case(monkeypatch):
    calls = []

    monkeypatch.setattr(tensorgate, "running", True)

    def fake_sleep(_seconds):
        monkeypatch.setattr(tensorgate, "running", False)

    monkeypatch.setattr(tensorgate.time, "sleep", fake_sleep)

    monkeypatch.setattr(
        tensorgate,
        "scan_network",
        lambda: {"192.168.31.239"},
    )

    monkeypatch.setattr(tensorgate, "GATEWAY", "192.168.31.1")
    monkeypatch.setattr(tensorgate, "self_ip", "192.168.31.100")
    monkeypatch.setattr(tensorgate, "FIXED_PRIMARY_IP", "")
    monkeypatch.setattr(tensorgate, "discovered_ips", set())
    monkeypatch.setattr(tensorgate, "known_targets", set())
    monkeypatch.setattr(tensorgate, "mitm_active", False)

    monkeypatch.setattr(tensorgate, "log_device", lambda ip: None)
    monkeypatch.setattr(tensorgate, "notify_new_device", lambda ip: None)
    monkeypatch.setattr(tensorgate, "record_behavior", lambda ip: None)

    # The real helper safely handles the absence of an active case.
    monkeypatch.setattr(tensorgate, "current_case_id", None)

    tensorgate.discovery_loop()

    assert "192.168.31.239" in tensorgate.known_targets
    assert "192.168.31.239" in tensorgate.discovered_ips
    assert calls == []
