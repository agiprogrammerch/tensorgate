"""Tests for the TensorGate module registry."""

import pytest

from core.registry import (
    DuplicateModuleError,
    ModuleNotFoundError,
    ModuleRegistry,
    ModuleSpec,
    RegistryError,
)


def test_register_and_lookup():
    registry = ModuleRegistry()

    def handler():
        return "OK"

    registry.register(
        ModuleSpec(
            key="K",
            name="DARKVECTOR",
            handler=handler,
            description="Android security module",
        )
    )

    assert len(registry) == 1
    assert registry.keys() == ("k",)

    spec = registry.get("K")

    assert spec.key == "K"
    assert spec.name == "DARKVECTOR"
    assert spec.handler is handler
    assert spec.description == "Android security module"
    assert spec.enabled is True


def test_key_normalization():
    registry = ModuleRegistry()

    def handler():
        return None

    registry.register(
        ModuleSpec(
            key="  K  ",
            name="Test",
            handler=handler,
        )
    )

    assert "k" in registry
    assert "K" in registry
    assert "  k  " in registry
    assert registry.get(" k ").name == "Test"


def test_dispatch_calls_handler():
    registry = ModuleRegistry()
    calls = []

    def handler():
        calls.append("called")
        return "RESULT"

    registry.register(
        ModuleSpec(
            key="x",
            name="Test",
            handler=handler,
        )
    )

    assert registry.dispatch("X") == "RESULT"
    assert calls == ["called"]


def test_duplicate_registration_is_rejected():
    registry = ModuleRegistry()

    def handler():
        return None

    spec = ModuleSpec(
        key="x",
        name="First",
        handler=handler,
    )

    registry.register(spec)

    with pytest.raises(DuplicateModuleError):
        registry.register(
            ModuleSpec(
                key="X",
                name="Duplicate",
                handler=handler,
            )
        )


def test_missing_module_lookup_is_rejected():
    registry = ModuleRegistry()

    with pytest.raises(ModuleNotFoundError):
        registry.get("missing")


def test_missing_module_dispatch_is_rejected():
    registry = ModuleRegistry()

    with pytest.raises(ModuleNotFoundError):
        registry.dispatch("missing")


def test_disabled_module_cannot_dispatch():
    registry = ModuleRegistry()
    calls = []

    def handler():
        calls.append("called")

    registry.register(
        ModuleSpec(
            key="x",
            name="Disabled Test",
            handler=handler,
            enabled=False,
        )
    )

    with pytest.raises(RegistryError, match="disabled"):
        registry.dispatch("x")

    assert calls == []


def test_items_preserve_registration_order():
    registry = ModuleRegistry()

    def first():
        return None

    def second():
        return None

    registry.register(
        ModuleSpec(
            key="a",
            name="First",
            handler=first,
        )
    )

    registry.register(
        ModuleSpec(
            key="b",
            name="Second",
            handler=second,
        )
    )

    assert [item.key for item in registry.items()] == ["a", "b"]
    assert [item.name for item in registry.items()] == ["First", "Second"]


def test_unregister_returns_removed_spec():
    registry = ModuleRegistry()

    def handler():
        return None

    registry.register(
        ModuleSpec(
            key="x",
            name="Test",
            handler=handler,
        )
    )

    removed = registry.unregister("X")

    assert removed.name == "Test"
    assert len(registry) == 0

    with pytest.raises(ModuleNotFoundError):
        registry.get("x")


def test_invalid_key_is_rejected():
    registry = ModuleRegistry()

    def handler():
        return None

    with pytest.raises(ValueError):
        registry.register(
            ModuleSpec(
                key="   ",
                name="Invalid",
                handler=handler,
            )
        )


def test_non_callable_handler_is_rejected():
    registry = ModuleRegistry()

    with pytest.raises(TypeError):
        registry.register(
            ModuleSpec(
                key="x",
                name="Invalid",
                handler="not-callable",
            )
        )
