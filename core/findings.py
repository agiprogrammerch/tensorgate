
"""TensorGate case-scoped finding records."""

from __future__ import annotations

import json
import math
import os
import re
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from core.cases import CaseManager, InvalidCaseError
from core.paths import CASES_DIR


_CASE_ID_PATTERN = re.compile(r"^CASE-[A-Z0-9_-]+$")
_FINDING_ID_PATTERN = re.compile(r"^FND-[A-F0-9]{16}$")
_EVIDENCE_ID_PATTERN = re.compile(r"^EVID-[A-F0-9]{16}$")
_EVENT_ID_PATTERN = re.compile(r"^EVT-[A-F0-9]{16}$")

VALID_SEVERITIES = {
    "informational",
    "low",
    "medium",
    "high",
    "critical",
}

VALID_STATUSES = {
    "open",
    "under_review",
    "confirmed",
    "false_positive",
    "resolved",
}


class FindingError(Exception):
    """Base exception for finding-management errors."""


class InvalidFindingError(FindingError):
    """Raised when finding data is invalid."""


def _parse_aware_timestamp(value: str, field_name: str) -> datetime:
    """Parse an ISO-8601 timestamp and require timezone information."""

    if not isinstance(value, str) or not value.strip():
        raise InvalidFindingError(
            f"{field_name} must be a non-empty ISO-8601 timestamp."
        )

    timestamp = value.strip()

    if timestamp.endswith(("Z", "z")):
        timestamp = timestamp[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(timestamp)
    except ValueError as exc:
        raise InvalidFindingError(
            f"Invalid {field_name} timestamp."
        ) from exc

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise InvalidFindingError(
            f"{field_name} must include timezone information."
        )

    return parsed


def _validate_timestamp(value: str, field_name: str) -> str:
    """Validate a timestamp and return its trimmed representation."""

    _parse_aware_timestamp(value, field_name)
    return value.strip()


def _normalize_references(
    values: list[str],
    pattern: re.Pattern,
    field_name: str,
) -> list[str]:
    """Validate references and remove duplicates while preserving order."""

    if not isinstance(values, list):
        raise InvalidFindingError(
            f"{field_name} must be a list."
        )

    result = []

    for value in values:
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise InvalidFindingError(
                f"Invalid reference in {field_name}: {value!r}"
            )

        if value not in result:
            result.append(value)

    return result


MAX_METADATA_DEPTH = 32


def _metadata_depth(value: Any) -> int:
    """Return the maximum nesting depth of a JSON-compatible value.

    Traversal is iterative so that checking depth never itself raises
    ``RecursionError``.
    """

    # Only nested containers count toward depth, so a flat dictionary is
    # depth 1 and a scalar value is depth 0.
    stack = [(value, 1)]
    deepest = 1 if isinstance(value, (dict, list, tuple)) else 0

    while stack:
        current, depth = stack.pop()

        if isinstance(current, dict):
            children = current.values()
        elif isinstance(current, (list, tuple)):
            children = current
        else:
            continue

        if depth > deepest:
            deepest = depth

        for child in children:
            if isinstance(child, (dict, list, tuple)):
                stack.append((child, depth + 1))

    return deepest


def _validate_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
    """Validate and independently copy JSON-compatible metadata.

    Nesting depth is bounded so that deeply nested input is rejected with
    a clean validation error instead of surfacing later as an unhandled
    ``RecursionError`` from a recursive consumer such as ``deepcopy``.
    """

    if not isinstance(metadata, dict):
        raise InvalidFindingError(
            "metadata must be a dictionary."
        )

    if _metadata_depth(metadata) > MAX_METADATA_DEPTH:
        raise InvalidFindingError(
            "metadata nesting depth must not exceed "
            f"{MAX_METADATA_DEPTH}."
        )

    try:
        serialized = json.dumps(
            metadata,
            allow_nan=False,
        )
        copied = json.loads(serialized)
    except RecursionError as exc:
        raise InvalidFindingError(
            "metadata is nested too deeply to validate."
        ) from exc
    except (TypeError, ValueError, OverflowError) as exc:
        raise InvalidFindingError(
            "metadata must contain JSON-compatible values."
        ) from exc

    return copied

def _validate_confidence_filter(
    value: float | None,
    field_name: str,
) -> float | None:
    """Validate an optional confidence filter."""
    if value is None:
        return None

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InvalidFindingError(
            f"{field_name} must be a number between 0 and 1."
        )

    if not math.isfinite(value) or not 0.0 <= value <= 1.0:
        raise InvalidFindingError(
            f"{field_name} must be between 0 and 1."
        )

    return float(value)


def _metadata_contains_text(
    value: Any,
    query: str,
) -> bool:
    """Search string values within validated metadata.

    Traversal is iterative, using an explicit stack, so that arbitrarily
    deep JSON structures cannot exhaust the interpreter's recursion limit.

    Only string values are matched; dictionary keys and non-string values
    (numbers, booleans, null) are intentionally ignored so that filtering
    never matches an incidental serialized representation.
    """

    stack = [value]

    while stack:
        current = stack.pop()

        if isinstance(current, str):
            if query in current.casefold():
                return True
            continue

        if isinstance(current, dict):
            stack.extend(current.values())
            continue

        if isinstance(current, (list, tuple)):
            stack.extend(current)
            continue

    return False


@dataclass
class FindingRecord:
    """Metadata describing one analytical finding."""

    finding_id: str
    case_id: str
    title: str
    description: str
    category: str
    severity: str
    confidence: float
    status: str
    created_at: str
    updated_at: str
    evidence_ids: list[str] = field(default_factory=list)
    timeline_event_ids: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if (
            not isinstance(self.finding_id, str)
            or not _FINDING_ID_PATTERN.fullmatch(self.finding_id)
        ):
            raise InvalidFindingError("Invalid finding ID.")

        if (
            not isinstance(self.case_id, str)
            or not _CASE_ID_PATTERN.fullmatch(self.case_id)
        ):
            raise InvalidFindingError("Invalid case ID.")

        for field_name in ("title", "description", "category"):
            value = getattr(self, field_name)

            if not isinstance(value, str) or not value.strip():
                raise InvalidFindingError(
                    f"{field_name} must be a non-empty string."
                )

            setattr(self, field_name, value.strip())

        if not isinstance(self.severity, str):
            raise InvalidFindingError("Invalid finding severity.")

        self.severity = self.severity.strip().lower()

        if self.severity not in VALID_SEVERITIES:
            raise InvalidFindingError(
                f"Unsupported severity: {self.severity!r}"
            )

        if isinstance(self.confidence, bool) or not isinstance(
            self.confidence, (int, float)
        ):
            raise InvalidFindingError(
                "Confidence must be a numeric value."
            )

        if not math.isfinite(self.confidence):
            raise InvalidFindingError(
                "Confidence must be a finite numeric value."
            )

        if not 0.0 <= self.confidence <= 1.0:
            raise InvalidFindingError(
                "Confidence must be between 0.0 and 1.0."
            )

        self.confidence = float(self.confidence)

        if not isinstance(self.status, str):
            raise InvalidFindingError("Invalid finding status.")

        self.status = self.status.strip().lower()

        if self.status not in VALID_STATUSES:
            raise InvalidFindingError(
                f"Unsupported finding status: {self.status!r}"
            )

        self.created_at = _validate_timestamp(
            self.created_at,
            "created_at",
        )
        self.updated_at = _validate_timestamp(
            self.updated_at,
            "updated_at",
        )

        created = _parse_aware_timestamp(
            self.created_at,
            "created_at",
        )
        updated = _parse_aware_timestamp(
            self.updated_at,
            "updated_at",
        )

        if updated < created:
            raise InvalidFindingError(
                "updated_at cannot precede created_at."
            )

        self.evidence_ids = _normalize_references(
            self.evidence_ids,
            _EVIDENCE_ID_PATTERN,
            "evidence_ids",
        )

        self.timeline_event_ids = _normalize_references(
            self.timeline_event_ids,
            _EVENT_ID_PATTERN,
            "timeline_event_ids",
        )

        self.metadata = _validate_metadata(self.metadata)

    def to_dict(self) -> dict[str, Any]:
        """Return an independently copied, JSON-compatible representation."""

        return {
            "finding_id": self.finding_id,
            "case_id": self.case_id,
            "title": self.title,
            "description": self.description,
            "category": self.category,
            "severity": self.severity,
            "confidence": self.confidence,
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "evidence_ids": list(self.evidence_ids),
            "timeline_event_ids": list(self.timeline_event_ids),
            "metadata": deepcopy(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FindingRecord:
        """Construct a finding from serialized metadata."""

        if not isinstance(data, dict):
            raise InvalidFindingError(
                "Finding data must be a JSON object."
            )

        required = {
            "finding_id",
            "case_id",
            "title",
            "description",
            "category",
            "severity",
            "confidence",
            "status",
            "created_at",
            "updated_at",
        }

        missing = required - set(data)

        if missing:
            raise InvalidFindingError(
                f"Missing finding fields: {sorted(missing)}"
            )

        return cls(
            finding_id=data["finding_id"],
            case_id=data["case_id"],
            title=data["title"],
            description=data["description"],
            category=data["category"],
            severity=data["severity"],
            confidence=data["confidence"],
            status=data["status"],
            created_at=data["created_at"],
            updated_at=data["updated_at"],
            evidence_ids=data.get("evidence_ids", []),
            timeline_event_ids=data.get("timeline_event_ids", []),
            metadata=data.get("metadata", {}),
        )




class FindingCaseNotFoundError(FindingError):
    """Raised when the requested case does not exist."""


class FindingNotFoundError(FindingError):
    """Raised when a finding cannot be located."""


class FindingsManager:
    """Manage findings within individual TensorGate cases."""

    UPDATE_FIELDS = {
        "title",
        "description",
        "category",
        "severity",
        "confidence",
        "status",
        "evidence_ids",
        "timeline_event_ids",
        "metadata",
    }

    def __init__(self, root: str | Path | None = None) -> None:
        self.root = Path(root) if root is not None else Path(CASES_DIR)
        self.case_manager = CaseManager(self.root)

    # --------------------------------------------------------------
    # Case boundary
    # --------------------------------------------------------------

    def _case_dir(self, case_id: str) -> Path:
        """Resolve an existing case directory safely."""
        try:
            case_dir = self.case_manager.case_dir(case_id)
        except InvalidCaseError as exc:
            raise InvalidFindingError(
                f"Invalid case ID: {case_id!r}"
            ) from exc

        if not (case_dir / "case.json").is_file():
            raise FindingCaseNotFoundError(
                f"Case not found: {case_dir.name}"
            )

        return case_dir

    def findings_dir(self, case_id: str) -> Path:
        """Return or create the findings directory for a case."""
        directory = self._case_dir(case_id) / "findings"
        directory.mkdir(parents=True, exist_ok=True)
        return directory

    def manifest_path(self, case_id: str) -> Path:
        """Return the findings manifest path."""
        return self.findings_dir(case_id) / "manifest.json"

    def _read_manifest_path(self, case_id: str) -> Path:
        """Resolve the manifest path without creating anything."""
        return self._case_dir(case_id) / "findings" / "manifest.json"

    # --------------------------------------------------------------
    # Manifest persistence
    # --------------------------------------------------------------

    def _load_manifest(self, case_id: str) -> list[FindingRecord]:
        """Load and validate all findings belonging to a case.

        Reading never creates directories or files: filtering, retrieval,
        deletion, and update preparation are all side-effect free until a
        record is actually persisted.
        """
        path = self._read_manifest_path(case_id)
        canonical_case_id = path.parent.parent.name

        if not path.exists():
            return []

        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise FindingError(
                f"Unable to read findings manifest: {path}"
            ) from exc

        if not isinstance(data, list):
            raise FindingError(
                "Findings manifest must contain a JSON list."
            )

        records = []

        try:
            for item in data:
                record = FindingRecord.from_dict(item)

                if record.case_id != canonical_case_id:
                    raise InvalidFindingError(
                        "Manifest contains a finding from another case."
                    )

                records.append(record)

        except (InvalidFindingError, TypeError, ValueError) as exc:
            raise FindingError(
                f"Invalid findings data in {path}: {exc}"
            ) from exc

        finding_ids = [record.finding_id for record in records]

        if len(finding_ids) != len(set(finding_ids)):
            raise FindingError(
                "Findings manifest contains duplicate finding IDs."
            )

        return records

    def _save_manifest(
        self,
        case_id: str,
        records: list[FindingRecord],
    ) -> None:
        """Persist findings using atomic file replacement."""
        path = self.manifest_path(case_id)
        temporary_path = path.with_suffix(".json.tmp")

        payload = [record.to_dict() for record in records]

        try:
            temporary_path.write_text(
                json.dumps(
                    payload,
                    indent=2,
                    sort_keys=True,
                    allow_nan=False,
                ) + "\n",
                encoding="utf-8",
            )

            os.replace(temporary_path, path)

        except (OSError, TypeError, ValueError) as exc:
            temporary_path.unlink(missing_ok=True)
            raise FindingError(
                f"Unable to save findings manifest: {path}"
            ) from exc

    # --------------------------------------------------------------
    # Creation
    # --------------------------------------------------------------

    def add(
        self,
        case_id: str,
        title: str,
        description: str,
        category: str,
        severity: str,
        confidence: float,
        *,
        status: str = "open",
        evidence_ids: list[str] | None = None,
        timeline_event_ids: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> FindingRecord:
        """Create and persist a finding."""
        case_dir = self._case_dir(case_id)
        canonical_case_id = case_dir.name

        now = datetime.now(timezone.utc).isoformat()

        record = FindingRecord(
            finding_id=f"FND-{uuid4().hex[:16].upper()}",
            case_id=canonical_case_id,
            title=title,
            description=description,
            category=category,
            severity=severity,
            confidence=confidence,
            status=status,
            created_at=now,
            updated_at=now,
            evidence_ids=evidence_ids if evidence_ids is not None else [],
            timeline_event_ids=(
                timeline_event_ids
                if timeline_event_ids is not None
                else []
            ),
            metadata=metadata if metadata is not None else {},
        )

        records = self._load_manifest(canonical_case_id)

        if any(
            item.finding_id == record.finding_id
            for item in records
        ):
            raise FindingError(
                f"Duplicate finding ID: {record.finding_id}"
            )

        records.append(record)
        self._save_manifest(canonical_case_id, records)

        return record

    # --------------------------------------------------------------
    # Retrieval
    # --------------------------------------------------------------

    def get(
        self,
        case_id: str,
        finding_id: str,
    ) -> FindingRecord:
        """Retrieve one finding by its ID."""
        records = self._load_manifest(case_id)

        for record in records:
            if record.finding_id == finding_id:
                return record

        raise FindingNotFoundError(
            f"Finding not found: {finding_id}"
        )

    def list(
        self,
        case_id: str,
        *,
        severity: str | None = None,
        status: str | None = None,
        category: str | None = None,
        confidence_min: float | None = None,
        confidence_max: float | None = None,
        evidence_id: str | None = None,
        timeline_event_id: str | None = None,
        search: str | None = None,
    ) -> list[FindingRecord]:
        """Return findings matching all supplied filters."""

        if severity is not None:
            if not isinstance(severity, str):
                raise InvalidFindingError("severity must be a string.")
            severity = severity.strip().lower()
            if severity not in VALID_SEVERITIES:
                raise InvalidFindingError("Invalid severity filter.")

        if status is not None:
            if not isinstance(status, str):
                raise InvalidFindingError("status must be a string.")
            status = status.strip().lower()
            if status not in VALID_STATUSES:
                raise InvalidFindingError("Invalid status filter.")

        if category is not None:
            if not isinstance(category, str) or not category.strip():
                raise InvalidFindingError("category must be a non-empty string.")
            category = category.strip().casefold()

        confidence_min = _validate_confidence_filter(
            confidence_min, "confidence_min"
        )
        confidence_max = _validate_confidence_filter(
            confidence_max, "confidence_max"
        )

        if (
            confidence_min is not None
            and confidence_max is not None
            and confidence_min > confidence_max
        ):
            raise InvalidFindingError(
                "confidence_min cannot exceed confidence_max."
            )

        for field_name, value in (
            ("evidence_id", evidence_id),
            ("timeline_event_id", timeline_event_id),
        ):
            if value is not None and (
                not isinstance(value, str) or not value.strip()
            ):
                raise InvalidFindingError(
                    f"{field_name} must be a non-empty string."
                )

        if search is not None:
            if not isinstance(search, str) or not search.strip():
                raise InvalidFindingError(
                    "search must be a non-empty string."
                )
            search = search.strip().casefold()

        records = self._load_manifest(case_id)
        results = []

        for record in records:
            if severity is not None and record.severity != severity:
                continue

            if status is not None and record.status != status:
                continue

            if (
                category is not None
                and record.category.casefold() != category
            ):
                continue

            if (
                confidence_min is not None
                and record.confidence < confidence_min
            ):
                continue

            if (
                confidence_max is not None
                and record.confidence > confidence_max
            ):
                continue

            if (
                evidence_id is not None
                and evidence_id not in record.evidence_ids
            ):
                continue

            if (
                timeline_event_id is not None
                and timeline_event_id not in record.timeline_event_ids
            ):
                continue

            if search is not None:
                searchable_text = (
                    record.finding_id,
                    record.title,
                    record.description,
                    record.category,
                )

                if not (
                    any(search in value.casefold() for value in searchable_text)
                    or _metadata_contains_text(record.metadata, search)
                ):
                    continue

            results.append(record)

        return results
    # --------------------------------------------------------------
    # Update
    # --------------------------------------------------------------

    def update(
        self,
        case_id: str,
        finding_id: str,
        **changes: Any,
    ) -> FindingRecord:
        """Update permitted finding fields and persist the result."""
        unknown_fields = set(changes) - self.UPDATE_FIELDS

        if unknown_fields:
            raise InvalidFindingError(
                f"Unsupported update fields: {sorted(unknown_fields)}"
            )

        if not changes:
            raise InvalidFindingError(
                "At least one update field must be supplied."
            )

        records = self._load_manifest(case_id)

        for index, existing in enumerate(records):
            if existing.finding_id != finding_id:
                continue

            data = existing.to_dict()
            data.update(deepcopy(changes))
            data["updated_at"] = datetime.now(
                timezone.utc
            ).isoformat()

            updated = FindingRecord.from_dict(data)

            records[index] = updated
            self._save_manifest(case_id, records)

            return updated

        raise FindingNotFoundError(
            f"Finding not found: {finding_id}"
        )

    # --------------------------------------------------------------
    # Deletion
    # --------------------------------------------------------------

    def delete(
        self,
        case_id: str,
        finding_id: str,
    ) -> FindingRecord:
        """Remove a finding from the manifest and return it."""
        records = self._load_manifest(case_id)

        for index, record in enumerate(records):
            if record.finding_id == finding_id:
                removed = records.pop(index)
                self._save_manifest(case_id, records)
                return removed

        raise FindingNotFoundError(
            f"Finding not found: {finding_id}"
        )


__all__ = [
    "FindingError",
    "InvalidFindingError",
    "FindingCaseNotFoundError",
    "FindingNotFoundError",
    "FindingRecord",
    "FindingsManager",
]
