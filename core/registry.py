"""TensorGate module registry.

Phase 7A:
Provides a small, dependency-free registry for top-level modules.
No TensorGate runtime code is imported here.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable


class RegistryError(Exception):
    """Base exception for module-registry errors."""


class DuplicateModuleError(RegistryError):
    """Raised when a module key is already registered."""


class ModuleNotFoundError(RegistryError):
    """Raised when a requested module key does not exist."""


Handler = Callable[[], Any]


@dataclass(frozen=True)
class ModuleSpec:
    """Definition of one registered TensorGate module."""

    key: str
    name: str
    handler: Handler
    description: str = ""
    enabled: bool = True


class ModuleRegistry:
    """Registry for top-level TensorGate modules."""

    def __init__(self) -> None:
        self._modules: dict[str, ModuleSpec] = {}

    @staticmethod
    def _normalize_key(key: str) -> str:
        if not isinstance(key, str):
            raise TypeError("Module key must be a string.")

        normalized = key.strip().lower()

        if not normalized:
            raise ValueError("Module key cannot be empty.")

        return normalized

    def register(self, spec: ModuleSpec) -> None:
        """Register one module."""
        if not isinstance(spec, ModuleSpec):
            raise TypeError("register() requires a ModuleSpec.")

        key = self._normalize_key(spec.key)

        if not callable(spec.handler):
            raise TypeError(f"Handler for module '{key}' must be callable.")

        if key in self._modules:
            raise DuplicateModuleError(
                f"Module key already registered: {key}"
            )

        self._modules[key] = spec

    def unregister(self, key: str) -> ModuleSpec:
        """Remove and return one registered module."""
        normalized = self._normalize_key(key)

        if normalized not in self._modules:
            raise ModuleNotFoundError(
                f"Module not found: {normalized}"
            )

        return self._modules.pop(normalized)

    def get(self, key: str) -> ModuleSpec:
        """Return a module definition by key."""
        normalized = self._normalize_key(key)

        try:
            return self._modules[normalized]
        except KeyError as exc:
            raise ModuleNotFoundError(
                f"Module not found: {normalized}"
            ) from exc

    def dispatch(self, key: str) -> Any:
        """Execute a registered enabled module."""
        module = self.get(key)

        if not module.enabled:
            raise RegistryError(
                f"Module is disabled: {module.key}"
            )

        return module.handler()

    def keys(self) -> tuple[str, ...]:
        """Return registered module keys in registration order."""
        return tuple(self._modules.keys())

    def items(self) -> tuple[ModuleSpec, ...]:
        """Return registered module definitions in registration order."""
        return tuple(self._modules.values())

    def __contains__(self, key: object) -> bool:
        if not isinstance(key, str):
            return False

        return self._normalize_key(key) in self._modules

    def __len__(self) -> int:
        return len(self._modules)


__all__ = [
    "DuplicateModuleError",
    "ModuleNotFoundError",
    "ModuleRegistry",
    "ModuleSpec",
    "RegistryError",
]
