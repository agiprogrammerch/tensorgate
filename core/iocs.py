
"""TensorGate case-scoped IOC records."""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

from core.cases import CaseManager, InvalidCaseError
from core.paths import CASES_DIR


_CASE_ID_PATTERN = re.compile(r"^CASE-[A-Z0-9_-]+$")
_IOC_ID_PATTERN = re.compile(r"^IOC-[A-F0-9]{16}$")
_EVIDENCE_ID_PATTERN = re.compile(r"^EVID-[A-F0-9]{16}$")
_FINDING_ID_PATTERN = re.compile(r"^FND-[A-F0-9]{16}$")
_EVENT_ID_PATTERN = re.compile(r"^EVT-[A-F0-9]{16}$")

VALID_INDICATOR_TYPES = {
    "ipv4",
    "ipv6",
    "domain",
    "url",
    "md5",
    "sha1",
    "sha256",
    "email",
}

VALID_STATUSES = {
    "active",
    "under_review",
    "false_positive",
    "expired",
    "resolved",
}


class IOCError(Exception):
    """Base exception for IOC-management errors."""


class InvalidIOCError(IOCError):
    """Raised when IOC data is invalid."""


def _parse_aware_timestamp(value: str, field_name: str) -> datetime:
    """Parse an ISO-8601 timestamp and require timezone information."""

    if not isinstance(value, str) or not value.strip():
        raise InvalidIOCError(
            f"{field_name} must be a non-empty ISO-8601 timestamp."
        )

    timestamp = value.strip()

    if timestamp.endswith(("Z", "z")):
        timestamp = timestamp[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(timestamp)
    except ValueError as exc:
        raise InvalidIOCError(
            f"Invalid {field_name} timestamp."
        ) from exc

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise InvalidIOCError(
            f"{field_name} must include timezone information."
        )

    return parsed


def _validate_timestamp(value: str, field_name: str) -> str:
    """Validate and return a trimmed timestamp."""

    _parse_aware_timestamp(value, field_name)
    return value.strip()


def _normalize_domain(value: str) -> str:
    """Validate a DNS-style domain and return its lowercase IDNA form."""

    if not isinstance(value, str) or not value:
        raise InvalidIOCError("Domain must be a non-empty string.")

    domain = value.rstrip(".")

    if not domain or len(domain) > 253:
        raise InvalidIOCError("Invalid domain length.")

    try:
        domain = domain.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise InvalidIOCError("Invalid internationalized domain.") from exc

    labels = domain.split(".")

    if len(labels) < 2:
        raise InvalidIOCError("Domain must contain at least two labels.")

    for label in labels:
        if (
            not label
            or len(label) > 63
            or not re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                label,
            )
        ):
            raise InvalidIOCError("Invalid domain label.")

    return domain


def _normalize_email(value: str) -> str:
    """Validate an email address and normalize its domain."""

    if not isinstance(value, str) or not value:
        raise InvalidIOCError("Email must be a non-empty string.")

    if value.count("@") != 1:
        raise InvalidIOCError("Invalid email address.")

    local_part, domain = value.rsplit("@", 1)

    if (
        not local_part
        or len(local_part) > 64
        or local_part.startswith(".")
        or local_part.endswith(".")
        or ".." in local_part
    ):
        raise InvalidIOCError("Invalid email local part.")

    if not re.fullmatch(
        r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+",
        local_part,
    ):
        raise InvalidIOCError("Invalid email local part.")

    normalized_domain = _normalize_domain(domain)

    normalized = f"{local_part}@{normalized_domain}"

    if len(normalized) > 254:
        raise InvalidIOCError("Email address is too long.")

    return normalized


def _normalize_url(value: str) -> str:
    """Validate an HTTP(S) URL and normalize its hostname."""

    if not isinstance(value, str) or not value:
        raise InvalidIOCError("URL must be a non-empty string.")

    if any(character.isspace() or ord(character) < 32 for character in value):
        raise InvalidIOCError("URL cannot contain whitespace or control characters.")

    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise InvalidIOCError("Invalid URL.") from exc

    if parsed.scheme.lower() not in {"http", "https"}:
        raise InvalidIOCError("URL scheme must be HTTP or HTTPS.")

    if not hostname:
        raise InvalidIOCError("URL must contain a hostname.")

    if not parsed.netloc:
        raise InvalidIOCError("URL must contain a network location.")

    if port is not None and not 1 <= port <= 65535:
        raise InvalidIOCError("Invalid URL port.")

    try:
        normalized_host = str(ipaddress.ip_address(hostname))
    except ValueError:
        normalized_host = _normalize_domain(hostname)

    if ":" in normalized_host:
        normalized_host = f"[{normalized_host}]"

    authority = normalized_host

    if port is not None:
        authority = f"{authority}:{port}"

    if parsed.username is not None or parsed.password is not None:
        raise InvalidIOCError("URLs containing embedded credentials are not supported.")

    return parsed._replace(
        scheme=parsed.scheme.lower(),
        netloc=authority,
    ).geturl()


def _normalize_indicator_value(
    indicator_type: str,
    value: str,
) -> str:
    """Validate and normalize an IOC value according to its type."""

    if not isinstance(value, str) or not value.strip():
        raise InvalidIOCError("IOC value must be a non-empty string.")

    value = value.strip()

    if indicator_type in {"ipv4", "ipv6"}:
        try:
            address = ipaddress.ip_address(value)
        except ValueError as exc:
            raise InvalidIOCError("Invalid IP address.") from exc

        if indicator_type == "ipv4" and address.version != 4:
            raise InvalidIOCError("Expected an IPv4 address.")

        if indicator_type == "ipv6" and address.version != 6:
            raise InvalidIOCError("Expected an IPv6 address.")

        return str(address)

    if indicator_type == "domain":
        return _normalize_domain(value)

    if indicator_type == "url":
        return _normalize_url(value)

    if indicator_type in {"md5", "sha1", "sha256"}:
        expected_lengths = {
            "md5": 32,
            "sha1": 40,
            "sha256": 64,
        }

        if not re.fullmatch(
            rf"[A-Fa-f0-9]{{{expected_lengths[indicator_type]}}}",
            value,
        ):
            raise InvalidIOCError(
                f"Invalid {indicator_type.upper()} hash."
            )

        return value.lower()

    if indicator_type == "email":
        return _normalize_email(value)

    raise InvalidIOCError(
        f"Unsupported indicator type: {indicator_type!r}"
    )


def _normalize_references(
    values: list[str],
    pattern: re.Pattern,
    field_name: str,
) -> list[str]:
    """Validate references and remove duplicates while preserving order."""

    if not isinstance(values, list):
        raise InvalidIOCError(f"{field_name} must be a list.")

    result = []

    for value in values:
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise InvalidIOCError(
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
        raise InvalidIOCError("metadata must be a dictionary.")

    if _metadata_depth(metadata) > MAX_METADATA_DEPTH:
        raise InvalidIOCError(
            "metadata nesting depth must not exceed "
            f"{MAX_METADATA_DEPTH}."
        )

    try:
        serialized = json.dumps(metadata, allow_nan=False)
        return json.loads(serialized)
    except RecursionError as exc:
        raise InvalidIOCError(
            "metadata is nested too deeply to validate."
        ) from exc
    except (TypeError, ValueError, OverflowError) as exc:
        raise InvalidIOCError(
            "metadata must contain JSON-compatible values."
        ) from exc


def _validate_confidence_filter(
    value: float | None,
    field_name: str,
) -> float | None:
    """Validate an optional confidence filter."""
    if value is None:
        return None

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InvalidIOCError(
            f"{field_name} must be a number between 0 and 1."
        )

    if not math.isfinite(value) or not 0.0 <= value <= 1.0:
        raise InvalidIOCError(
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
class IOCRecord:
    """Metadata describing one case-scoped indicator of compromise."""

    ioc_id: str
    case_id: str
    indicator_type: str
    value: str
    confidence: float
    status: str
    created_at: str
    updated_at: str
    evidence_ids: list[str] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)
    timeline_event_ids: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if (
            not isinstance(self.ioc_id, str)
            or not _IOC_ID_PATTERN.fullmatch(self.ioc_id)
        ):
            raise InvalidIOCError("Invalid IOC ID.")

        if (
            not isinstance(self.case_id, str)
            or not _CASE_ID_PATTERN.fullmatch(self.case_id)
        ):
            raise InvalidIOCError("Invalid case ID.")

        if not isinstance(self.indicator_type, str):
            raise InvalidIOCError("Invalid indicator type.")

        self.indicator_type = self.indicator_type.strip().lower()

        if self.indicator_type not in VALID_INDICATOR_TYPES:
            raise InvalidIOCError(
                f"Unsupported indicator type: {self.indicator_type!r}"
            )

        self.value = _normalize_indicator_value(
            self.indicator_type,
            self.value,
        )

        if isinstance(self.confidence, bool) or not isinstance(
            self.confidence, (int, float)
        ):
            raise InvalidIOCError(
                "Confidence must be a numeric value."
            )

        if not math.isfinite(self.confidence):
            raise InvalidIOCError(
                "Confidence must be a finite numeric value."
            )

        if not 0.0 <= self.confidence <= 1.0:
            raise InvalidIOCError(
                "Confidence must be between 0.0 and 1.0."
            )

        self.confidence = float(self.confidence)

        if not isinstance(self.status, str):
            raise InvalidIOCError("Invalid IOC status.")

        self.status = self.status.strip().lower()

        if self.status not in VALID_STATUSES:
            raise InvalidIOCError(
                f"Unsupported IOC status: {self.status!r}"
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
            raise InvalidIOCError(
                "updated_at cannot precede created_at."
            )

        self.evidence_ids = _normalize_references(
            self.evidence_ids,
            _EVIDENCE_ID_PATTERN,
            "evidence_ids",
        )

        self.finding_ids = _normalize_references(
            self.finding_ids,
            _FINDING_ID_PATTERN,
            "finding_ids",
        )

        self.timeline_event_ids = _normalize_references(
            self.timeline_event_ids,
            _EVENT_ID_PATTERN,
            "timeline_event_ids",
        )

        self.metadata = _validate_metadata(self.metadata)

    def to_dict(self) -> dict[str, Any]:
        """Return an independently copied JSON-compatible representation."""

        return {
            "ioc_id": self.ioc_id,
            "case_id": self.case_id,
            "indicator_type": self.indicator_type,
            "value": self.value,
            "confidence": self.confidence,
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "evidence_ids": list(self.evidence_ids),
            "finding_ids": list(self.finding_ids),
            "timeline_event_ids": list(self.timeline_event_ids),
            "metadata": json.loads(json.dumps(self.metadata)),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> IOCRecord:
        """Construct an IOC record from serialized metadata."""

        if not isinstance(data, dict):
            raise InvalidIOCError(
                "IOC data must be a JSON object."
            )

        required = {
            "ioc_id",
            "case_id",
            "indicator_type",
            "value",
            "confidence",
            "status",
            "created_at",
            "updated_at",
        }

        missing = required - set(data)

        if missing:
            raise InvalidIOCError(
                f"Missing IOC fields: {sorted(missing)}"
            )

        return cls(
            ioc_id=data["ioc_id"],
            case_id=data["case_id"],
            indicator_type=data["indicator_type"],
            value=data["value"],
            confidence=data["confidence"],
            status=data["status"],
            created_at=data["created_at"],
            updated_at=data["updated_at"],
            evidence_ids=data.get("evidence_ids", []),
            finding_ids=data.get("finding_ids", []),
            timeline_event_ids=data.get("timeline_event_ids", []),
            metadata=data.get("metadata", {}),
        )


# --------------------------------------------------------------
# IOC Manager
# --------------------------------------------------------------

class IOCCaseNotFoundError(IOCError):
    """Raised when the requested case does not exist."""


class IOCNotFoundError(IOCError):
    """Raised when an IOC cannot be located."""


class IOCManager:
    """Manage indicators of compromise within individual cases."""

    UPDATE_FIELDS = {
        "indicator_type",
        "value",
        "confidence",
        "status",
        "evidence_ids",
        "finding_ids",
        "timeline_event_ids",
        "metadata",
    }

    def __init__(self, root: str | Path | None = None) -> None:
        self.root = Path(root) if root is not None else Path(CASES_DIR)
        self.case_manager = CaseManager(self.root)

    # ----------------------------------------------------------
    # Case boundary
    # ----------------------------------------------------------

    def _case_dir(self, case_id: str) -> Path:
        """Resolve an existing case directory safely."""
        try:
            case_dir = self.case_manager.case_dir(case_id)
        except InvalidCaseError as exc:
            raise InvalidIOCError(
                f"Invalid case ID: {case_id!r}"
            ) from exc

        if not (case_dir / "case.json").is_file():
            raise IOCCaseNotFoundError(
                f"Case not found: {case_dir.name}"
            )

        return case_dir

    def iocs_dir(self, case_id: str) -> Path:
        """Return or create the IOC directory for a case."""
        directory = self._case_dir(case_id) / "iocs"
        directory.mkdir(parents=True, exist_ok=True)
        return directory

    def manifest_path(self, case_id: str) -> Path:
        """Return the IOC manifest path."""
        return self.iocs_dir(case_id) / "manifest.json"

    def _read_manifest_path(self, case_id: str) -> Path:
        """Resolve the manifest path without creating anything."""
        return self._case_dir(case_id) / "iocs" / "manifest.json"

    # ----------------------------------------------------------
    # Manifest persistence
    # ----------------------------------------------------------

    def _load_manifest(self, case_id: str) -> list[IOCRecord]:
        """Load and validate all IOCs belonging to a case.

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
            raise IOCError(
                f"Unable to read IOC manifest: {path}"
            ) from exc

        if not isinstance(data, list):
            raise IOCError("IOC manifest must contain a JSON list.")

        records: list[IOCRecord] = []

        try:
            for item in data:
                record = IOCRecord.from_dict(item)

                if record.case_id != canonical_case_id:
                    raise InvalidIOCError(
                        "Manifest contains an IOC from another case."
                    )

                records.append(record)

        except (InvalidIOCError, TypeError, ValueError) as exc:
            raise IOCError(
                f"Invalid IOC data in {path}: {exc}"
            ) from exc

        ioc_ids = [record.ioc_id for record in records]
        if len(ioc_ids) != len(set(ioc_ids)):
            raise IOCError("IOC manifest contains duplicate IOC IDs.")

        return records

    def _save_manifest(
        self,
        case_id: str,
        records: list[IOCRecord],
    ) -> None:
        """Persist IOCs using atomic file replacement."""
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
            raise IOCError(
                f"Unable to save IOC manifest: {path}"
            ) from exc

    # ----------------------------------------------------------
    # Creation
    # ----------------------------------------------------------

    def add(
        self,
        case_id: str,
        indicator_type: str,
        value: str,
        confidence: float,
        *,
        status: str = "active",
        evidence_ids: list[str] | None = None,
        finding_ids: list[str] | None = None,
        timeline_event_ids: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> IOCRecord:
        """Create and persist an IOC."""
        case_dir = self._case_dir(case_id)
        canonical_case_id = case_dir.name
        now = datetime.now(timezone.utc).isoformat()

        record = IOCRecord(
            ioc_id=f"IOC-{uuid4().hex[:16].upper()}",
            case_id=canonical_case_id,
            indicator_type=indicator_type,
            value=value,
            confidence=confidence,
            status=status,
            created_at=now,
            updated_at=now,
            evidence_ids=evidence_ids if evidence_ids is not None else [],
            finding_ids=finding_ids if finding_ids is not None else [],
            timeline_event_ids=(
                timeline_event_ids if timeline_event_ids is not None else []
            ),
            metadata=metadata if metadata is not None else {},
        )

        records = self._load_manifest(canonical_case_id)
        if any(item.ioc_id == record.ioc_id for item in records):
            raise IOCError(f"Duplicate IOC ID: {record.ioc_id}")

        records.append(record)
        self._save_manifest(canonical_case_id, records)
        return record

    # ----------------------------------------------------------
    # Retrieval
    # ----------------------------------------------------------

    def get(self, case_id: str, ioc_id: str) -> IOCRecord:
        """Retrieve one IOC by its ID."""
        records = self._load_manifest(case_id)

        for record in records:
            if record.ioc_id == ioc_id:
                return record

        raise IOCNotFoundError(f"IOC not found: {ioc_id}")

    def list(
        self,
        case_id: str,
        *,
        indicator_type: str | None = None,
        status: str | None = None,
        confidence_min: float | None = None,
        confidence_max: float | None = None,
        evidence_id: str | None = None,
        finding_id: str | None = None,
        timeline_event_id: str | None = None,
        search: str | None = None,
    ) -> list[IOCRecord]:
        """Return IOCs matching all supplied filters."""

        if indicator_type is not None:
            if not isinstance(indicator_type, str):
                raise InvalidIOCError("indicator_type must be a string.")
            indicator_type = indicator_type.strip().lower()
            if indicator_type not in VALID_INDICATOR_TYPES:
                raise InvalidIOCError("Invalid indicator_type filter.")

        if status is not None:
            if not isinstance(status, str):
                raise InvalidIOCError("status must be a string.")
            status = status.strip().lower()
            if status not in VALID_STATUSES:
                raise InvalidIOCError("Invalid status filter.")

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
            raise InvalidIOCError(
                "confidence_min cannot exceed confidence_max."
            )

        for field_name, value in (
            ("evidence_id", evidence_id),
            ("finding_id", finding_id),
            ("timeline_event_id", timeline_event_id),
        ):
            if value is not None and (
                not isinstance(value, str) or not value.strip()
            ):
                raise InvalidIOCError(
                    f"{field_name} must be a non-empty string."
                )

        if search is not None:
            if not isinstance(search, str) or not search.strip():
                raise InvalidIOCError(
                    "search must be a non-empty string."
                )
            search = search.strip().casefold()

        records = self._load_manifest(case_id)
        results = []

        for record in records:
            if (
                indicator_type is not None
                and record.indicator_type != indicator_type
            ):
                continue

            if status is not None and record.status != status:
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
                finding_id is not None
                and finding_id not in record.finding_ids
            ):
                continue

            if (
                timeline_event_id is not None
                and timeline_event_id not in record.timeline_event_ids
            ):
                continue

            if search is not None:
                searchable_text = (
                    record.ioc_id,
                    record.value,
                    record.indicator_type,
                )

                if not (
                    any(search in value.casefold() for value in searchable_text)
                    or _metadata_contains_text(record.metadata, search)
                ):
                    continue

            results.append(record)

        return results

    # ----------------------------------------------------------
    # Update
    # ----------------------------------------------------------

    def update(
        self,
        case_id: str,
        ioc_id: str,
        **changes: Any,
    ) -> IOCRecord:
        """Update permitted IOC fields and persist the result."""
        unknown_fields = set(changes) - self.UPDATE_FIELDS
        if unknown_fields:
            raise InvalidIOCError(
                f"Unsupported update fields: {sorted(unknown_fields)}"
            )

        if not changes:
            raise InvalidIOCError(
                "At least one update field must be supplied."
            )

        records = self._load_manifest(case_id)

        for index, existing in enumerate(records):
            if existing.ioc_id != ioc_id:
                continue

            data = existing.to_dict()
            data.update(deepcopy(changes))
            data["updated_at"] = datetime.now(timezone.utc).isoformat()
            updated = IOCRecord.from_dict(data)

            records[index] = updated
            self._save_manifest(case_id, records)
            return updated

        raise IOCNotFoundError(f"IOC not found: {ioc_id}")

    # ----------------------------------------------------------
    # Deletion
    # ----------------------------------------------------------

    def delete(self, case_id: str, ioc_id: str) -> IOCRecord:
        """Remove an IOC from the manifest and return it."""
        records = self._load_manifest(case_id)

        for index, record in enumerate(records):
            if record.ioc_id == ioc_id:
                removed = records.pop(index)
                self._save_manifest(case_id, records)
                return removed

        raise IOCNotFoundError(f"IOC not found: {ioc_id}")


__all__ = [
    "IOCError",
    "InvalidIOCError",
    "IOCCaseNotFoundError",
    "IOCNotFoundError",
    "IOCRecord",
    "IOCManager",
    "VALID_INDICATOR_TYPES",
    "VALID_STATUSES",
]
