"""Cross-manager relationship validation for TensorGate."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

from core.cases import CaseManager, InvalidCaseError
from core.evidence import EvidenceManager, EvidenceNotFoundError
from core.findings import (
    FindingRecord,
    FindingNotFoundError,
    FindingsManager,
)
from core.iocs import IOCManager, IOCNotFoundError, IOCRecord
from core.paths import CASES_DIR
from core.timeline import (
    TimelineEvent,
    TimelineEventNotFoundError,
    TimelineManager,
)


class InvalidRelationshipError(Exception):
    """Raised when a cross-manager reference is invalid."""


class RelationshipValidator:
    """Validate record references across TensorGate case managers."""

    def __init__(self, root: str | Path | None = None) -> None:
        self.root = Path(root) if root is not None else Path(CASES_DIR)

        self.case_manager = CaseManager(self.root)
        self.evidence_manager = EvidenceManager(self.root)
        self.timeline_manager = TimelineManager(self.root)
        self.findings_manager = FindingsManager(self.root)
        self.ioc_manager = IOCManager(self.root)

    def _validate_references(
        self,
        case_id: str,
        references: Iterable[str],
        lookup,
        relationship_name: str,
    ) -> None:
        try:
            self.case_manager.case_dir(case_id)

            if not self.case_manager.exists(case_id):
                raise InvalidRelationshipError(
                    f"Case does not exist: {case_id!r}."
                )

        except InvalidCaseError as exc:
            raise InvalidRelationshipError(
                f"Invalid case ID: {case_id!r}."
            ) from exc

        if isinstance(references, (str, bytes)):
            raise InvalidRelationshipError(
                f"{relationship_name} references must be an iterable of IDs."
            )

        try:
            reference_ids = list(references)
        except TypeError as exc:
            raise InvalidRelationshipError(
                f"{relationship_name} references must be iterable."
            ) from exc

        seen = set()

        for reference_id in reference_ids:
            if not isinstance(reference_id, str) or not reference_id.strip():
                raise InvalidRelationshipError(
                    f"{relationship_name} reference IDs must be non-empty strings."
                )

            if reference_id in seen:
                continue

            seen.add(reference_id)

            try:
                lookup(case_id, reference_id)
            except (
                EvidenceNotFoundError,
                TimelineEventNotFoundError,
                FindingNotFoundError,
                IOCNotFoundError,
            ) as exc:
                raise InvalidRelationshipError(
                    f"Invalid {relationship_name} reference "
                    f"{reference_id!r} in case {case_id!r}."
                ) from exc

    def validate_evidence_references(
        self,
        case_id: str,
        evidence_ids: Iterable[str],
    ) -> None:
        """Verify that all evidence references exist in the specified case."""
        self._validate_references(
            case_id,
            evidence_ids,
            self.evidence_manager.get,
            "evidence",
        )

    def validate_timeline_references(
        self,
        case_id: str,
        timeline_event_ids: Iterable[str],
    ) -> None:
        """Verify that all timeline references exist in the specified case."""
        self._validate_references(
            case_id,
            timeline_event_ids,
            self.timeline_manager.get,
            "timeline event",
        )

    def validate_finding_references(
        self,
        case_id: str,
        finding_ids: Iterable[str],
    ) -> None:
        """Verify that all finding references exist in the specified case."""
        self._validate_references(
            case_id,
            finding_ids,
            self.findings_manager.get,
            "finding",
        )

    def validate_ioc_references(
        self,
        case_id: str,
        ioc_ids: Iterable[str],
    ) -> None:
        """Verify that all IOC references exist in the specified case."""
        self._validate_references(
            case_id,
            ioc_ids,
            self.ioc_manager.get,
            "IOC",
        )

    def validate_timeline_event(self, event: TimelineEvent) -> None:
        """Validate all references stored by a timeline event."""
        if not isinstance(event, TimelineEvent):
            raise InvalidRelationshipError(
                "Expected a TimelineEvent record."
            )

        self.validate_evidence_references(
            event.case_id,
            event.evidence_ids,
        )

    def validate_finding(self, finding: FindingRecord) -> None:
        """Validate all references stored by a finding."""
        if not isinstance(finding, FindingRecord):
            raise InvalidRelationshipError(
                "Expected a FindingRecord."
            )

        self.validate_evidence_references(
            finding.case_id,
            finding.evidence_ids,
        )
        self.validate_timeline_references(
            finding.case_id,
            finding.timeline_event_ids,
        )

    def validate_ioc(self, ioc: IOCRecord) -> None:
        """Validate all references stored by an IOC."""
        if not isinstance(ioc, IOCRecord):
            raise InvalidRelationshipError(
                "Expected an IOCRecord."
            )

        self.validate_evidence_references(
            ioc.case_id,
            ioc.evidence_ids,
        )
        self.validate_finding_references(
            ioc.case_id,
            ioc.finding_ids,
        )
        self.validate_timeline_references(
            ioc.case_id,
            ioc.timeline_event_ids,
        )


__all__ = [
    "InvalidRelationshipError",
    "RelationshipValidator",
]
