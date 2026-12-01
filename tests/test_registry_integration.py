"""Integration tests for TensorGate's global module registry."""

import tensorgate


EXPECTED_MODULES = {
    "k": ("DARKVECTOR", "launch_darkvector"),
    "a": ("DroidOverwatch", "launch_droidoverwatch"),
    "q": ("QuishStrike", "launch_quishstrike"),
    "f": ("ForensicWave", "launch_forensicwave"),
    "r": ("NovaMend", "launch_novamend"),
    "l": ("MemQuarry", "launch_memquarry"),
    "y": ("MYTH", "launch_myth"),
    "e": ("EntitySieve", "launch_entitysieve"),
}


def test_global_registry_contains_expected_modules():
    registry = tensorgate.MODULE_REGISTRY

    assert len(registry) == len(EXPECTED_MODULES)
    assert set(registry.keys()) == set(EXPECTED_MODULES)


def test_global_registry_handlers_match_launcher_functions():
    registry = tensorgate.MODULE_REGISTRY

    for key, (name, handler_name) in EXPECTED_MODULES.items():
        spec = registry.get(key)

        assert spec.name == name
        assert spec.handler is getattr(tensorgate, handler_name)
        assert spec.enabled is True


def test_build_module_registry_recreates_expected_registry():
    registry = tensorgate.build_module_registry()

    assert len(registry) == len(EXPECTED_MODULES)

    for key, (name, handler_name) in EXPECTED_MODULES.items():
        spec = registry.get(key)

        assert spec.name == name
        assert spec.handler is getattr(tensorgate, handler_name)
        assert spec.enabled is True


def test_registered_handlers_are_callable():
    registry = tensorgate.MODULE_REGISTRY

    for key in EXPECTED_MODULES:
        assert callable(registry.get(key).handler)


def test_registry_contains_only_external_module_keys():
    registry = tensorgate.MODULE_REGISTRY

    assert set(registry.keys()) == set(EXPECTED_MODULES)

    for key in ("1", "2", "3", "4", "5", "6", "7", "8",
                "9", "0", "d", "s", "h", "x", "o", "b",
                "v", "n", "c", "p", "m"):
        assert key not in registry


def test_global_registry_is_independent_of_rebuilt_registry():
    global_registry = tensorgate.MODULE_REGISTRY
    rebuilt_registry = tensorgate.build_module_registry()

    assert global_registry is not rebuilt_registry
    assert global_registry.keys() == rebuilt_registry.keys()


def test_dispatch_can_be_verified_without_executing_real_launchers(monkeypatch):
    calls = []

    def fake_handler():
        calls.append("called")
        return "integration-test"

    monkeypatch.setattr(
        tensorgate,
        "launch_myth",
        fake_handler,
    )

    registry = tensorgate.build_module_registry()

    result = registry.dispatch("y")

    assert result == "integration-test"
    assert calls == ["called"]
