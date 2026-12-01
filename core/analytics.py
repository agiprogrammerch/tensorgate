"""TensorGate case analytics engine.

Phase 18:
- Computes reproducible metrics from verified case data only.
- Clearly separates measured facts (counts of stored records) from
  derived metrics (ratios, aggregates, distributions).
- Never invents, infers, or estimates data that is not stored.
- Reports are deterministic: the same manifests always produce the
  same metrics, and identical inputs are reported as such.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from core.cases import CaseManager, InvalidCaseError
from core.evidence import EvidenceManager
from core.findings import FindingsManager
from core.iocs import IOCManager
from core.paths import CASES_DIR
from core.timeline import TimelineManager


SEVERITY_ORDER = {
    "informational": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

FINDING_SEVERITIES = set(SEVERITY_ORDER)
FINDING_STATUSES = {
    "open",
    "under_review",
    "confirmed",
    "false_positive",
    "resolved",
}


class AnalyticsError(Exception):
    """Base exception for analytics errors."""


class InvalidAnalyticsError(AnalyticsError):
    """Raised when analytics input is invalid."""


class AnalyticsCaseNotFoundError(AnalyticsError):
    """Raised when the requested case does not exist."""


def _utc_now() -> str:
    """Return the current UTC time in ISO-8601 form."""

    return datetime.now(timezone.utc).isoformat()


def _ratio(numerator: int, denominator: int) -> float | None:
    """Return a ratio or None when the denominator is zero."""

    if denominator == 0:
        return None

    return round(numerator / denominator, 6)


def _parse_timestamp(value: str) -> datetime | None:
    """Parse an ISO-8601 timestamp, returning None when unparsable."""

    if not isinstance(value, str) or not value.strip():
        return None

    text = value.strip()

    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed


def _distribution(values: Iterable[str]) -> dict[str, int]:
    """Count occurrences of each value, preserving sorted key order."""

    counts: dict[str, int] = {}

    for value in values:
        counts[value] = counts.get(value, 0) + 1

    return {key: counts[key] for key in sorted(counts)}


def _top_values(counts: dict[str, int], limit: int) -> list[dict[str, Any]]:
    """Return the highest counts in deterministic order."""

    ordered = sorted(
        counts.items(),
        key=lambda item: (-item[1], item[0]),
    )

    return [{"value": key, "count": value} for key, value in ordered[:limit]]


@dataclass
class AnalyticsResult:
    """Metrics computed from one case."""

    case_id: str
    generated_at: str
    facts: dict[str, Any] = field(default_factory=dict)
    metrics: dict[str, Any] = field(default_factory=dict)
    series: dict[str, Any] = field(default_factory=dict)
    derived_from: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation of the metrics."""

        return {
            "case_id": self.case_id,
            "generated_at": self.generated_at,
            "facts": self.facts,
            "metrics": self.metrics,
            "series": self.series,
            "derived_from": self.derived_from,
        }

    def canonical_form(self) -> dict[str, Any]:
        """Return the deterministic part of the result.

        `generated_at` is excluded so two runs over identical data are
        byte-comparable.
        """

        return {
            "case_id": self.case_id,
            "facts": self.facts,
            "metrics": self.metrics,
            "series": self.series,
            "derived_from": self.derived_from,
        }

    def __eq__(self, other: Any) -> bool:
        if not isinstance(other, AnalyticsResult):
            return NotImplemented

        return self.canonical_form() == other.canonical_form()


class AnalyticsEngine:
    """Compute reproducible case metrics from stored records."""

    def __init__(self, root: str | Path | None = None) -> None:
        self.root = Path(root) if root is not None else Path(CASES_DIR)
        self.case_manager = CaseManager(self.root)
        self.evidence_manager = EvidenceManager(self.root)
        self.timeline_manager = TimelineManager(self.root)
        self.findings_manager = FindingsManager(self.root)
        self.ioc_manager = IOCManager(self.root)

    # --------------------------------------------------------------
    # Case boundary
    # --------------------------------------------------------------

    def _case_dir(self, case_id: str) -> Path:
        """Resolve an existing case directory safely."""
        try:
            case_dir = self.case_manager.case_dir(case_id)
        except InvalidCaseError as exc:
            raise InvalidAnalyticsError(
                f"Invalid case ID: {case_id!r}"
            ) from exc

        if not (case_dir / "case.json").is_file():
            raise AnalyticsCaseNotFoundError(
                f"Case not found: {case_dir.name}"
            )

        return case_dir

    def _load_case(self, case_id: str) -> dict[str, Any]:
        path = self._case_dir(case_id) / "case.json"

        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise AnalyticsError(
                f"Unable to read case metadata: {path}"
            ) from exc

        if not isinstance(data, dict):
            raise AnalyticsError(
                f"Case metadata must be a JSON object: {path}"
            )

        return data

    # --------------------------------------------------------------
    # Metric computation
    # --------------------------------------------------------------

    @staticmethod
    def _finding_facts(findings: list[Any]) -> dict[str, Any]:
        severities = _distribution(item.severity for item in findings)
        statuses = _distribution(item.status for item in findings)

        confidences = [item.confidence for item in findings]

        return {
            "total": len(findings),
            "severities": severities,
            "statuses": statuses,
            "confidence_sum": round(sum(confidences), 6),
            "confidence_min": min(confidences) if confidences else None,
            "confidence_max": max(confidences) if confidences else None,
            "confidence_average": (
                round(sum(confidences) / len(confidences), 6)
                if confidences
                else None
            ),
        }

    @staticmethod
    def _ioc_facts(iocs: list[Any]) -> dict[str, Any]:
        types = _distribution(item.indicator_type for item in iocs)
        statuses = _distribution(item.status for item in iocs)
        confidences = [item.confidence for item in iocs]

        return {
            "total": len(iocs),
            "types": types,
            "statuses": statuses,
            "confidence_average": (
                round(sum(confidences) / len(confidences), 6)
                if confidences
                else None
            ),
        }

    @staticmethod
    def _timeline_facts(events: list[Any]) -> dict[str, Any]:
        sources = _distribution(item.source for item in events)
        types = _distribution(item.event_type for item in events)

        timestamps = [
            parsed
            for parsed in (
                _parse_timestamp(event.event_timestamp) for event in events
            )
            if parsed is not None
        ]

        span_seconds = None
        earliest = None
        latest = None

        if timestamps:
            earliest = min(timestamps)
            latest = max(timestamps)
            span_seconds = round((latest - earliest).total_seconds(), 6)

        return {
            "total": len(events),
            "unparsable_timestamps": len(events) - len(timestamps),
            "sources": sources,
            "event_types": types,
            "earliest_event": earliest.isoformat() if earliest else None,
            "latest_event": latest.isoformat() if latest else None,
            "span_seconds": span_seconds,
        }

    @staticmethod
    def _evidence_facts(evidence: list[Any]) -> dict[str, Any]:
        categories = _distribution(item.category for item in evidence)

        return {
            "total": len(evidence),
            "categories": categories,
            "total_size_bytes": sum(item.size_bytes for item in evidence),
        }

    @staticmethod
    def _linkage_facts(
        findings: list[Any],
        iocs: list[Any],
        events: list[Any],
    ) -> dict[str, int]:
        return {
            "finding_evidence_links": sum(
                len(item.evidence_ids) for item in findings
            ),
            "finding_timeline_links": sum(
                len(item.timeline_event_ids) for item in findings
            ),
            "ioc_evidence_links": sum(len(item.evidence_ids) for item in iocs),
            "ioc_finding_links": sum(len(item.finding_ids) for item in iocs),
            "ioc_timeline_links": sum(
                len(item.timeline_event_ids) for item in iocs
            ),
            "event_evidence_links": sum(
                len(item.evidence_ids) for item in events
            ),
        }

    def analyze(self, case_id: str) -> AnalyticsResult:
        """Return computed metrics for one case.

        Facts are counts and aggregates of stored records. Derived
        metrics are computed only from those facts; ratios are `null`
        when their denominator is zero rather than being guessed.
        """

        case_dir = self._case_dir(case_id)
        canonical_case_id = case_dir.name
        case_record = self._load_case(canonical_case_id)

        evidence = self.evidence_manager.list(canonical_case_id)
        events = self.timeline_manager.list(canonical_case_id)
        findings = self.findings_manager.list(canonical_case_id)
        iocs = self.ioc_manager.list(canonical_case_id)

        evidence_facts = self._evidence_facts(evidence)
        timeline_facts = self._timeline_facts(events)
        finding_facts = self._finding_facts(findings)
        ioc_facts = self._ioc_facts(iocs)
        linkage = self._linkage_facts(findings, iocs, events)

        # ----------------------------------------------------------
        # Facts: measured directly from stored records
        # ----------------------------------------------------------
        facts = {
            "case": {
                "case_id": canonical_case_id,
                "name": case_record.get("name"),
                "status": case_record.get("status"),
                "targets": list(case_record.get("targets") or []),
            },
            "evidence": evidence_facts,
            "timeline": timeline_facts,
            "findings": finding_facts,
            "iocs": ioc_facts,
            "links": linkage,
        }

        # ----------------------------------------------------------
        # Metrics: derived from the facts above
        # ----------------------------------------------------------
        total_findings = finding_facts["total"]
        total_iocs = ioc_facts["total"]
        total_events = timeline_facts["total"]
        total_evidence = evidence_facts["total"]

        actionable_statuses = {
            "open",
            "under_review",
            "confirmed",
        }

        actionable = sum(
            count
            for status, count in finding_facts["statuses"].items()
            if status in actionable_statuses
        )

        high_or_critical = sum(
            count
            for severity, count in finding_facts["severities"].items()
            if severity in {"high", "critical"}
        )

        false_positives = finding_facts["statuses"].get("false_positive", 0)

        metrics = {
            "findings_per_evidence_record": _ratio(
                total_findings, total_evidence
            ),
            "iocs_per_finding": _ratio(total_iocs, total_findings),
            "events_per_finding": _ratio(total_events, total_findings),
            "actionable_findings": actionable,
            "actionable_finding_ratio": _ratio(actionable, total_findings),
            "false_positive_ratio": _ratio(false_positives, total_findings),
            "high_or_critical_findings": high_or_critical,
            "high_or_critical_ratio": _ratio(
                high_or_critical, total_findings
            ),
            "average_finding_confidence": finding_facts[
                "confidence_average"
            ],
            "average_ioc_confidence": ioc_facts["confidence_average"],
            "evidence_bytes_per_event": _ratio(
                evidence_facts["total_size_bytes"], total_events
            ),
        }

        series = {
            "findings_by_severity": finding_facts["severities"],
            "findings_by_status": finding_facts["statuses"],
            "iocs_by_type": ioc_facts["types"],
            "timeline_events_by_source": timeline_facts["sources"],
            "evidence_by_category": evidence_facts["categories"],
            "top_ioc_types": _top_values(ioc_facts["types"], 5),
        }

        derived_from = {
            "cases": 1,
            "evidence": total_evidence,
            "timeline_events": total_events,
            "findings": total_findings,
            "iocs": total_iocs,
        }

        return AnalyticsResult(
            case_id=canonical_case_id,
            generated_at=_utc_now(),
            facts=facts,
            metrics=metrics,
            series=series,
            derived_from=derived_from,
        )

    def compare(
        self,
        case_ids: list[str],
    ) -> dict[str, Any]:
        """Return a side-by-side metric comparison for several cases."""

        if isinstance(case_ids, str) or not isinstance(case_ids, (list, tuple)):
            raise InvalidAnalyticsError(
                "case_ids must be a list of case IDs."
            )

        if not case_ids:
            raise InvalidAnalyticsError("case_ids cannot be empty.")

        if len(case_ids) != len(set(case_ids)):
            raise InvalidAnalyticsError(
                "case_ids must not contain duplicates."
            )

        results = [self.analyze(case_id) for case_id in case_ids]

        comparison = {
            "generated_at": _utc_now(),
            "cases": [
                {
                    "case_id": result.case_id,
                    "facts": result.facts,
                    "metrics": result.metrics,
                }
                for result in results
            ],
            "totals": {
                "findings": sum(
                    result.facts["findings"]["total"] for result in results
                ),
                "iocs": sum(
                    result.facts["iocs"]["total"] for result in results
                ),
                "timeline_events": sum(
                    result.facts["timeline"]["total"] for result in results
                ),
                "evidence": sum(
                    result.facts["evidence"]["total"] for result in results
                ),
            },
        }

        return comparison

    def summary(self, case_id: str) -> dict[str, Any]:
        """Return a short, human-readable summary of one case."""

        result = self.analyze(case_id)

        return {
            "case_id": result.case_id,
            "case_status": result.facts["case"]["status"],
            "findings": result.facts["findings"]["total"],
            "actionable_findings": result.metrics["actionable_findings"],
            "iocs": result.facts["iocs"]["total"],
            "timeline_events": result.facts["timeline"]["total"],
            "evidence": result.facts["evidence"]["total"],
            "high_or_critical_findings": result.metrics[
                "high_or_critical_findings"
            ],
        }


__all__ = [
    "AnalyticsCaseNotFoundError",
    "AnalyticsEngine",
    "AnalyticsError",
    "AnalyticsResult",
    "FINDING_SEVERITIES",
    "FINDING_STATUSES",
    "InvalidAnalyticsError",
]

