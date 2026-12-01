"""TensorGate case-management foundation.

Phase 10A:
- Provides a first-class case record.
- Stores case metadata under the centralized cases/ directory.
- Uses JSON metadata, not the existing TensorGate SQLite database.
- Does not modify tensorgate.py or existing database tables.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from uuid import uuid4

from core.paths import CASES_DIR


OPEN = "open"
CLOSED = "closed"

_VALID_STATUSES = {OPEN, CLOSED}
_CASE_ID_PATTERN = re.compile(r"^CASE-[A-Z0-9_-]+$")


class CaseError(Exception):
    """Base exception for case-management errors."""


class CaseNotFoundError(CaseError):
    """Raised when a requested case does not exist."""


class DuplicateCaseError(CaseError):
    """Raised when a case ID already exists."""


class InvalidCaseError(CaseError):
    """Raised when case data is invalid."""


def _utc_now() -> str:
    """Return the current UTC time in ISO-8601 form."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _validate_case_id(case_id: str) -> str:
    """Validate and normalize a case identifier."""
    if not isinstance(case_id, str):
        raise InvalidCaseError("Case ID must be a string.")

    normalized = case_id.strip().upper()

    if not _CASE_ID_PATTERN.fullmatch(normalized):
        raise InvalidCaseError(
            "Invalid case ID. Expected format such as CASE-20261008-001."
        )

    return normalized


def _normalize_targets(
    targets: Iterable[str] | None,
) -> list[str]:
    """Normalize target strings while preserving insertion order."""
    if targets is None:
        return []

    result = []

    for target in targets:
        if not isinstance(target, str):
            raise InvalidCaseError("Case targets must be strings.")

        normalized = target.strip()

        if not normalized:
            continue

        if normalized not in result:
            result.append(normalized)

    return result


@dataclass
class CaseRecord:
    """Persistent TensorGate investigation case metadata."""

    case_id: str
    name: str
    created_at: str
    updated_at: str
    status: str = OPEN
    primary_target: str | None = None
    targets: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.case_id = _validate_case_id(self.case_id)

        if not isinstance(self.name, str) or not self.name.strip():
            raise InvalidCaseError("Case name cannot be empty.")

        self.name = self.name.strip()

        if self.status not in _VALID_STATUSES:
            raise InvalidCaseError(
                f"Invalid case status: {self.status}"
            )

        self.targets = _normalize_targets(self.targets)

        if self.primary_target is not None:
            if not isinstance(self.primary_target, str):
                raise InvalidCaseError(
                    "Primary target must be a string or None."
                )

            self.primary_target = self.primary_target.strip() or None

            if (
                self.primary_target is not None
                and self.primary_target not in self.targets
            ):
                self.targets.insert(0, self.primary_target)

    def to_dict(self) -> dict:
        """Return a JSON-serializable representation."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "CaseRecord":
        """Construct a case record from serialized metadata."""
        if not isinstance(data, dict):
            raise InvalidCaseError("Case metadata must be a JSON object.")

        required = {
            "case_id",
            "name",
            "created_at",
            "updated_at",
        }

        missing = sorted(required - data.keys())

        if missing:
            raise InvalidCaseError(
                "Missing case fields: " + ", ".join(missing)
            )

        return cls(
            case_id=data["case_id"],
            name=data["name"],
            created_at=data["created_at"],
            updated_at=data["updated_at"],
            status=data.get("status", OPEN),
            primary_target=data.get("primary_target"),
            targets=data.get("targets", []),
        )


class CaseManager:
    """Create, persist, retrieve, and update TensorGate cases."""

    def __init__(
        self,
        root: str | Path | None = None,
    ) -> None:
        self.root = (
            Path(root)
            if root is not None
            else Path(CASES_DIR)
        )

    def case_dir(self, case_id: str) -> Path:
        """Return the directory containing a case."""
        normalized = _validate_case_id(case_id)
        return self.root / normalized

    def metadata_path(self, case_id: str) -> Path:
        """Return the metadata file path for a case."""
        return self.case_dir(case_id) / "case.json"

    def exists(self, case_id: str) -> bool:
        """Return whether a case metadata file exists."""
        return self.metadata_path(case_id).is_file()

    def create(
        self,
        name: str,
        *,
        primary_target: str | None = None,
        targets: Iterable[str] | None = None,
        case_id: str | None = None,
    ) -> CaseRecord:
        """Create and persist a new case."""
        if not isinstance(name, str) or not name.strip():
            raise InvalidCaseError("Case name cannot be empty.")

        if case_id is None:
            timestamp = datetime.now(timezone.utc).strftime(
                "%Y%m%d-%H%M%S"
            )
            case_id = f"CASE-{timestamp}-{uuid4().hex[:8].upper()}"

        normalized_case_id = _validate_case_id(case_id)

        if self.exists(normalized_case_id):
            raise DuplicateCaseError(
                f"Case already exists: {normalized_case_id}"
            )

        initial_targets = _normalize_targets(targets)

        if primary_target is not None:
            if not isinstance(primary_target, str):
                raise InvalidCaseError(
                    "Primary target must be a string or None."
                )

            primary_target = primary_target.strip() or None

            if (
                primary_target is not None
                and primary_target not in initial_targets
            ):
                initial_targets.insert(0, primary_target)

        now = _utc_now()

        case = CaseRecord(
            case_id=normalized_case_id,
            name=name,
            created_at=now,
            updated_at=now,
            primary_target=primary_target,
            targets=initial_targets,
        )

        self.save(case)

        return case

    def get(self, case_id: str) -> CaseRecord:
        """Load one case from disk."""
        path = self.metadata_path(case_id)

        if not path.is_file():
            raise CaseNotFoundError(
                f"Case not found: {_validate_case_id(case_id)}"
            )

        try:
            data = json.loads(
                path.read_text(encoding="utf-8")
            )
            return CaseRecord.from_dict(data)

        except json.JSONDecodeError as exc:
            raise InvalidCaseError(
                f"Malformed case metadata: {path}"
            ) from exc

        except OSError as exc:
            raise CaseError(
                f"Unable to read case metadata: {path}"
            ) from exc

    def save(self, case: CaseRecord) -> CaseRecord:
        """Persist a case atomically."""
        if not isinstance(case, CaseRecord):
            raise TypeError("save() requires a CaseRecord.")

        case.case_id = _validate_case_id(case.case_id)
        case.updated_at = _utc_now()

        directory = self.case_dir(case.case_id)
        directory.mkdir(parents=True, exist_ok=True)

        destination = self.metadata_path(case.case_id)
        temporary = destination.with_suffix(".json.tmp")

        payload = json.dumps(
            case.to_dict(),
            indent=2,
            ensure_ascii=False,
        )

        try:
            temporary.write_text(
                payload,
                encoding="utf-8",
            )
            temporary.replace(destination)

        except OSError as exc:
            raise CaseError(
                f"Unable to save case: {case.case_id}"
            ) from exc

        finally:
            if temporary.exists():
                try:
                    temporary.unlink()
                except OSError:
                    pass

        return case

    def add_target(
        self,
        case_id: str,
        target: str,
        *,
        primary: bool = False,
    ) -> CaseRecord:
        """Add a target to a case and optionally make it primary."""
        case = self.get(case_id)

        if not isinstance(target, str):
            raise InvalidCaseError("Target must be a string.")

        normalized = target.strip()

        if not normalized:
            raise InvalidCaseError("Target cannot be empty.")

        if normalized not in case.targets:
            case.targets.append(normalized)

        if primary:
            case.primary_target = normalized
            case.targets.remove(normalized)
            case.targets.insert(0, normalized)

        return self.save(case)

    def close(self, case_id: str) -> CaseRecord:
        """Close an open case."""
        case = self.get(case_id)
        case.status = CLOSED
        return self.save(case)

    def list_cases(self) -> list[CaseRecord]:
        """Return valid case records sorted by newest update."""
        if not self.root.is_dir():
            return []

        cases = []

        for directory in self.root.iterdir():
            if not directory.is_dir():
                continue

            metadata = directory / "case.json"

            if not metadata.is_file():
                continue

            cases.append(
                self.get(directory.name)
            )

        cases.sort(
            key=lambda case: case.updated_at,
            reverse=True,
        )

        return cases


__all__ = [
    "CLOSED",
    "CaseError",
    "CaseManager",
    "CaseNotFoundError",
    "CaseRecord",
    "DuplicateCaseError",
    "InvalidCaseError",
    "OPEN",
]
