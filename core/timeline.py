"""Case-scoped chronological event storage for TensorGate."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from core.cases import CaseManager, InvalidCaseError
from core.paths import CASES_DIR


_CASE_ID_PATTERN = re.compile(r"^CASE-[A-Z0-9_-]+$")
_EVENT_ID_PATTERN = re.compile(r"^EVT-[A-F0-9]{16}$")


class TimelineError(Exception):
    """Base exception for timeline-management errors."""


class TimelineCaseNotFoundError(TimelineError):
    """Raised when the requested case does not exist."""


class InvalidTimelineEventError(TimelineError):
    """Raised when timeline event data is invalid."""


class TimelineEventNotFoundError(TimelineError):
    """Raised when a requested timeline event does not exist."""


def _utc_now() -> str:
    """Return the current UTC timestamp."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def normalize_timestamp(value: str) -> str:
    """Validate an ISO-8601 timestamp and normalize it to UTC."""

    if not isinstance(value, str) or not value.strip():
        raise InvalidTimelineEventError(
            "event_timestamp must be a non-empty ISO-8601 string."
        )

    original = value
    timestamp_text = value.strip()

    # A terminal Z denotes UTC. Convert only that suffix so stray Z
    # characters elsewhere are rejected by the ISO-8601 parser.
    if timestamp_text.endswith(("Z", "z")):
        timestamp_text = timestamp_text[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(timestamp_text)
    except ValueError as exc:
        raise InvalidTimelineEventError(
            f"Invalid ISO-8601 timestamp: {original!r}"
        ) from exc

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise InvalidTimelineEventError(
            "Timestamp must include timezone information."
        )

    return parsed.astimezone(timezone.utc).isoformat()


@dataclass
class TimelineEvent:
    """Metadata describing one event in a TensorGate investigation."""

    event_id: str
    case_id: str
    event_timestamp: str
    recorded_at: str
    event_type: str
    source: str
    summary: str
    # Optional at construction for compatibility with existing callers.
    # __post_init__ always fills this with the validated UTC representation.
    event_timestamp_utc: str | None = None
    evidence_ids: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if (
            not isinstance(self.event_id, str)
            or not _EVENT_ID_PATTERN.fullmatch(self.event_id)
        ):
            raise InvalidTimelineEventError("Invalid event ID.")

        if (
            not isinstance(self.case_id, str)
            or not _CASE_ID_PATTERN.fullmatch(self.case_id)
        ):
            raise InvalidTimelineEventError("Invalid case ID.")

        for field_name in (
            "event_timestamp",
            "recorded_at",
            "event_type",
            "source",
            "summary",
        ):
            value = getattr(self, field_name)

            if not isinstance(value, str) or not value.strip():
                raise InvalidTimelineEventError(
                    f"{field_name} must be a non-empty string."
                )

        # Preserve the supplied timestamp exactly and retain its UTC
        # equivalent separately for consistent chronological comparisons.
        expected_utc = normalize_timestamp(self.event_timestamp)
        if self.event_timestamp_utc is None:
            self.event_timestamp_utc = expected_utc
        elif (
            not isinstance(self.event_timestamp_utc, str)
            or self.event_timestamp_utc != expected_utc
        ):
            raise InvalidTimelineEventError(
                "event_timestamp_utc does not match event_timestamp."
            )

        self.event_type = self.event_type.strip()
        self.source = self.source.strip()
        self.summary = self.summary.strip()

        if not isinstance(self.evidence_ids, list):
            raise InvalidTimelineEventError(
                "evidence_ids must be a list."
            )

        normalized_ids = []

        for evidence_id in self.evidence_ids:
            if not isinstance(evidence_id, str) or not evidence_id.strip():
                raise InvalidTimelineEventError(
                    "Evidence IDs must be non-empty strings."
                )

            evidence_id = evidence_id.strip()

            if evidence_id not in normalized_ids:
                normalized_ids.append(evidence_id)

        self.evidence_ids = normalized_ids

        if not isinstance(self.metadata, dict):
            raise InvalidTimelineEventError(
                "metadata must be a dictionary."
            )

        try:
            json.dumps(self.metadata, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise InvalidTimelineEventError(
                "metadata must contain JSON-compatible values."
            ) from exc

        expected_utc = normalize_timestamp(self.event_timestamp)
        
        if self.event_timestamp_utc != expected_utc:
            raise InvalidTimelineEventError(
                "event_timestamp_utc does not match event_timestamp."
            )


    def to_dict(self) -> dict:
        """Return a JSON-serializable representation."""
        return {
            "event_id": self.event_id,
            "case_id": self.case_id,
            "event_timestamp": self.event_timestamp,
            "event_timestamp_utc": self.event_timestamp_utc,
            "recorded_at": self.recorded_at,
            "event_type": self.event_type,
            "source": self.source,
            "summary": self.summary,
            "evidence_ids": list(self.evidence_ids),
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "TimelineEvent":
        """Construct an event from serialized metadata."""


        if not isinstance(data, dict):
            raise InvalidTimelineEventError(
                "Timeline event must be a JSON object."
            )


        required = {
            "event_id",
            "case_id",
            "event_timestamp",
            "recorded_at",
            "event_type",
            "source",
            "summary",
        }

        missing = required - set(data)

        if missing:
            raise InvalidTimelineEventError(
                f"Missing event fields: {sorted(missing)}"
            )

        return cls(
            event_id=data["event_id"],
            case_id=data["case_id"],
            event_timestamp=data["event_timestamp"],
            event_timestamp_utc=data.get(
                "event_timestamp_utc",
                normalize_timestamp(data["event_timestamp"]),
            ),
            recorded_at=data["recorded_at"],
            event_type=data["event_type"],
            source=data["source"],
            summary=data["summary"],
            evidence_ids=data.get("evidence_ids", []),
            metadata=data.get("metadata", {}),
        )


class TimelineManager:
    """Create, persist, retrieve, and list case timeline events."""

    def __init__(self, root: str | Path | None = None) -> None:
        self.root = Path(root) if root is not None else Path(CASES_DIR)
        self.case_manager = CaseManager(self.root)

    def _case_dir(self, case_id: str) -> Path:
        """Resolve an existing case directory safely."""
        try:
            case_dir = self.case_manager.case_dir(case_id)
        except InvalidCaseError as exc:
            raise InvalidTimelineEventError(
                f"Invalid case ID: {case_id!r}"
            ) from exc

        if not (case_dir / "case.json").is_file():
            raise TimelineCaseNotFoundError(
                f"Case not found: {case_dir.name}"
            )

        return case_dir

    def timeline_dir(self, case_id: str) -> Path:
        """Return or create the timeline directory for a case."""
        directory = self._case_dir(case_id) / "timeline"
        directory.mkdir(parents=True, exist_ok=True)
        return directory

    def events_path(self, case_id: str) -> Path:
        """Return the event storage path for a case."""
        return self.timeline_dir(case_id) / "events.json"

    def _load_events(self, case_id: str) -> list[TimelineEvent]:
        """Load and validate all events belonging to a case."""
        path = self.events_path(case_id)
        canonical_case_id = path.parent.parent.name

        if not path.exists():
            return []

        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise TimelineError(
                f"Unable to read timeline: {path}"
            ) from exc

        if not isinstance(data, list):
            raise TimelineError(
                "Timeline storage must contain a JSON list."
            )

        events = []

        try:
            for item in data:
                event = TimelineEvent.from_dict(item)

                if event.case_id != canonical_case_id:
                    raise InvalidTimelineEventError(
                        "Timeline contains an event from another case."
                    )

                events.append(event)

        except InvalidTimelineEventError as exc:
            raise TimelineError(
                f"Invalid timeline data in {path}: {exc}"
            ) from exc

        return events

    def _save_events(
        self,
        case_id: str,
        events: list[TimelineEvent],
    ) -> None:
        """Persist events using atomic file replacement."""
        path = self.events_path(case_id)
        temporary_path = path.with_suffix(".json.tmp")

        payload = [event.to_dict() for event in events]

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
            raise TimelineError(
                f"Unable to save timeline: {path}"
            ) from exc

    def add(
        self,
        case_id: str,
        event_timestamp: str,
        event_type: str,
        source: str,
        summary: str,
        *,
        evidence_ids: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> TimelineEvent:
        """Create and persist a timeline event."""
        case_dir = self._case_dir(case_id)

        event = TimelineEvent(
            event_id=f"EVT-{uuid4().hex[:16].upper()}",
            case_id=case_dir.name,
            event_timestamp=event_timestamp,
            event_timestamp_utc=normalize_timestamp(event_timestamp),
            recorded_at=_utc_now(),
            event_type=event_type,
            source=source,
            summary=summary,
            evidence_ids=evidence_ids or [],
            metadata=metadata or {},
        )

        events = self._load_events(case_dir.name)
        events.append(event)
        self._save_events(case_dir.name, events)

        return event

    def get(
        self,
        case_id: str,
        event_id: str,
    ) -> TimelineEvent:
        """Retrieve one event by its ID."""
        for event in self._load_events(case_id):
            if event.event_id == event_id:
                return event

        raise TimelineEventNotFoundError(
            f"Timeline event not found: {event_id}"
        )

    def list(self, case_id: str) -> list[TimelineEvent]:
        """Return events in their stored insertion order."""
        return self._load_events(case_id)

    def list_chronological(
        self,
        case_id: str,
    ) -> list[TimelineEvent]:
        """Return events in chronological order without modifying storage."""

        events = self._load_events(case_id)

        return sorted(
            events,
            key=lambda event: (
                datetime.fromisoformat(event.event_timestamp_utc or ""),
                event.event_id,
            ),
        )



    def filter(
        self,
        case_id: str,
        *,
        event_type: str | None = None,
        source: str | None = None,
        start_timestamp: str | None = None,
        end_timestamp: str | None = None,
    ) -> list[TimelineEvent]:
        """Filter timeline events and return chronological results."""

        start_utc = (
            normalize_timestamp(start_timestamp)
            if start_timestamp is not None
            else None
        )

        end_utc = (
            normalize_timestamp(end_timestamp)
            if end_timestamp is not None
            else None
        )

        start_dt = (
            datetime.fromisoformat(start_utc)
            if start_utc is not None
            else None
        )

        end_dt = (
            datetime.fromisoformat(end_utc)
            if end_utc is not None
            else None
        )

        if (
            start_dt is not None
            and end_dt is not None
            and start_dt > end_dt
        ):
            raise InvalidTimelineEventError(
                "Start timestamp cannot be later than end timestamp."
            )

        events = self._load_events(case_id)
        matches = []

        for event in events:
            event_dt = datetime.fromisoformat(
                event.event_timestamp_utc or ""
            )

            if event_type is not None and event.event_type != event_type:
                continue

            if source is not None and event.source != source:
                continue

            if start_dt is not None and event_dt < start_dt:
                continue

            if end_dt is not None and event_dt > end_dt:
                continue

            matches.append(event)

        return sorted(
            matches,
            key=lambda event: (
                datetime.fromisoformat(event.event_timestamp_utc or ""),
                event.event_id,
            ),
        )


    def search(
        self,
        case_id: str,
        query: str,
        *,
        event_type: str | None = None,
        source: str | None = None,
    ) -> list[TimelineEvent]:
        """Search timeline events using case-insensitive substring matching."""

        if not isinstance(query, str) or not query.strip():
            raise InvalidTimelineEventError(
                "Search query must be a non-empty string."
            )

        search_term = query.strip().casefold()

        events = self._load_events(case_id)
        matches = []

        for event in events:
            if event_type is not None and event.event_type != event_type:
                continue

            if source is not None and event.source != source:
                continue

            searchable_fields = (
                event.summary,
                event.event_type,
                event.source,
            )

            if not any(
                search_term in value.casefold()
                for value in searchable_fields
            ):
                continue

            matches.append(event)

        return sorted(
            matches,
            key=lambda event: (
                datetime.fromisoformat(event.event_timestamp_utc or ""),
                event.event_id,
            ),
        )
