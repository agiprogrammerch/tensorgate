"""TensorGate case-scoped report engine.

Phase 13:
- Aggregates validated case, evidence, timeline, finding, and IOC data.
- Writes a machine-readable JSON report and a human-readable Markdown
  report under the case directory.
- Records every generated report in a case-scoped manifest.
- Never fabricates data: only stored records are reported.
- References that do not resolve to stored records are listed as
  anomalies instead of being invented or silently dropped.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from core.cases import CaseManager, InvalidCaseError
from core.evidence import EvidenceManager
from core.findings import FindingsManager
from core.iocs import IOCManager
from core.paths import CASES_DIR
from core.timeline import TimelineManager


_CASE_ID_PATTERN = re.compile(r"^CASE-[A-Z0-9_-]+$")
_REPORT_ID_PATTERN = re.compile(r"^RPT-[A-F0-9]{16}$")
_HASH_PATTERN = re.compile(r"^[a-f0-9]{64}$")

GENERATOR = "tensorgate-core-report-engine/1"
REPORT_SCHEMA_VERSION = 1
REPORT_JSON_FILENAME = "report.json"
REPORT_MARKDOWN_FILENAME = "report.md"
REPORT_FORMATS = ("json", "markdown")


class ReportError(Exception):
    """Base exception for report-management errors."""


class InvalidReportError(ReportError):
    """Raised when report data or filters are invalid."""


class ReportCaseNotFoundError(ReportError):
    """Raised when the requested case does not exist."""


class ReportNotFoundError(ReportError):
    """Raised when a report cannot be located."""


def _parse_aware_timestamp(value: str, field_name: str) -> datetime:
    """Parse an ISO-8601 timestamp and require timezone information."""

    if not isinstance(value, str) or not value.strip():
        raise InvalidReportError(
            f"{field_name} must be a non-empty ISO-8601 timestamp."
        )

    timestamp = value.strip()

    if timestamp.endswith(("Z", "z")):
        timestamp = timestamp[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(timestamp)
    except ValueError as exc:
        raise InvalidReportError(
            f"Invalid {field_name} timestamp."
        ) from exc

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise InvalidReportError(
            f"{field_name} must include timezone information."
        )

    return parsed


def _validate_timestamp(value: str, field_name: str) -> str:
    """Validate a timestamp and return its trimmed representation."""

    _parse_aware_timestamp(value, field_name)
    return value.strip()


def _canonical_json(payload: Any) -> str:
    """Serialize data deterministically so hashes are reproducible."""

    return json.dumps(
        payload,
        sort_keys=True,
        allow_nan=False,
        separators=(",", ":"),
    )


def _content_hash(payload: Any) -> str:
    """Return the SHA-256 of a canonical JSON serialization."""

    return hashlib.sha256(
        _canonical_json(payload).encode("utf-8")
    ).hexdigest()


@dataclass
class ReportRecord:
    """Manifest entry describing one generated case report."""

    report_id: str
    case_id: str
    title: str
    summary: str
    generated_at: str
    generator: str
    counts: dict[str, int] = field(default_factory=dict)
    unresolved_references: int = 0
    formats: tuple[str, ...] = REPORT_FORMATS
    content_hash: str = ""

    def __post_init__(self) -> None:
        if (
            not isinstance(self.report_id, str)
            or not _REPORT_ID_PATTERN.fullmatch(self.report_id)
        ):
            raise InvalidReportError("Invalid report ID.")

        if (
            not isinstance(self.case_id, str)
            or not _CASE_ID_PATTERN.fullmatch(self.case_id)
        ):
            raise InvalidReportError("Invalid case ID.")

        if not isinstance(self.title, str) or not self.title.strip():
            raise InvalidReportError(
                "Report title must be a non-empty string."
            )

        self.title = self.title.strip()

        if not isinstance(self.summary, str):
            raise InvalidReportError(
                "Report summary must be a string."
            )

        self.summary = self.summary.strip()

        self.generated_at = _validate_timestamp(
            self.generated_at,
            "generated_at",
        )

        if not isinstance(self.generator, str) or not self.generator.strip():
            raise InvalidReportError(
                "Report generator must be a non-empty string."
            )

        self.generator = self.generator.strip()

        if not isinstance(self.counts, dict):
            raise InvalidReportError("counts must be a dictionary.")

        counts = {}

        for key, value in self.counts.items():
            if not isinstance(key, str) or not key:
                raise InvalidReportError(
                    "counts keys must be non-empty strings."
                )

            if isinstance(value, bool) or not isinstance(value, int):
                raise InvalidReportError("counts values must be integers.")

            if value < 0:
                raise InvalidReportError(
                    "counts values cannot be negative."
                )

            counts[key] = value

        self.counts = counts

        if (
            isinstance(self.unresolved_references, bool)
            or not isinstance(self.unresolved_references, int)
            or self.unresolved_references < 0
        ):
            raise InvalidReportError(
                "unresolved_references must be a non-negative integer."
            )

        if isinstance(self.formats, str) or not isinstance(
            self.formats, (list, tuple)
        ):
            raise InvalidReportError("formats must be a sequence.")

        formats = tuple(self.formats)

        if not formats:
            raise InvalidReportError(
                "At least one report format must be requested."
            )

        normalized = []

        for value in formats:
            if not isinstance(value, str):
                raise InvalidReportError(
                    "Report formats must be strings."
                )

            normalized.append(value.strip().lower())

        if any(value not in REPORT_FORMATS for value in normalized):
            raise InvalidReportError(
                f"Unsupported report format: {sorted(set(normalized))}"
            )

        # Preserve request order while removing duplicates.
        seen = []
        for value in normalized:
            if value not in seen:
                seen.append(value)

        self.formats = tuple(seen)

        if not isinstance(self.content_hash, str) or not _HASH_PATTERN.fullmatch(
            self.content_hash
        ):
            raise InvalidReportError(
                "content_hash must be a 64-character hexadecimal digest."
            )

    def to_dict(self) -> dict[str, Any]:
        """Return an independently copied, JSON-compatible representation."""

        return {
            "report_id": self.report_id,
            "case_id": self.case_id,
            "title": self.title,
            "summary": self.summary,
            "generated_at": self.generated_at,
            "generator": self.generator,
            "counts": dict(self.counts),
            "unresolved_references": self.unresolved_references,
            "formats": list(self.formats),
            "content_hash": self.content_hash,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ReportRecord:
        """Construct a report record from serialized metadata."""

        if not isinstance(data, dict):
            raise InvalidReportError(
                "Report data must be a JSON object."
            )

        required = {
            "report_id",
            "case_id",
            "title",
            "summary",
            "generated_at",
            "generator",
        }

        missing = required - set(data)

        if missing:
            raise InvalidReportError(
                f"Missing report fields: {sorted(missing)}"
            )

        return cls(
            report_id=data["report_id"],
            case_id=data["case_id"],
            title=data["title"],
            summary=data["summary"],
            generated_at=data["generated_at"],
            generator=data["generator"],
            counts=data.get("counts", {}),
            unresolved_references=data.get("unresolved_references", 0),
            formats=data.get("formats", REPORT_FORMATS),
            content_hash=data.get("content_hash", "0" * 64),
        )


class ReportEngine:
    """Generate and manage reports within individual TensorGate cases."""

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
            raise InvalidReportError(
                f"Invalid case ID: {case_id!r}"
            ) from exc

        if not (case_dir / "case.json").is_file():
            raise ReportCaseNotFoundError(
                f"Case not found: {case_dir.name}"
            )

        return case_dir

    def reports_dir(self, case_id: str) -> Path:
        """Return or create the reports directory for a case."""
        directory = self._case_dir(case_id) / "reports"
        directory.mkdir(parents=True, exist_ok=True)
        return directory

    def manifest_path(self, case_id: str) -> Path:
        """Return the reports manifest path."""
        return self.reports_dir(case_id) / "manifest.json"

    def _read_manifest_path(self, case_id: str) -> Path:
        """Resolve the manifest path without creating anything."""
        return self._case_dir(case_id) / "reports" / "manifest.json"

    def report_dir(self, case_id: str, report_id: str) -> Path:
        """Return the directory holding one report's artifacts."""
        return self._case_dir(case_id) / "reports" / report_id

    def _report_json_path(self, case_id: str, report_id: str) -> Path:
        return self.report_dir(case_id, report_id) / REPORT_JSON_FILENAME

    def _report_markdown_path(self, case_id: str, report_id: str) -> Path:
        return self.report_dir(case_id, report_id) / REPORT_MARKDOWN_FILENAME

    # --------------------------------------------------------------
    # Manifest persistence
    # --------------------------------------------------------------

    def _load_manifest(self, case_id: str) -> list[ReportRecord]:
        """Load and validate all reports belonging to a case.

        Reading never creates directories or files.
        """
        path = self._read_manifest_path(case_id)
        canonical_case_id = path.parent.parent.name

        if not path.exists():
            return []

        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ReportError(
                f"Unable to read reports manifest: {path}"
            ) from exc

        if not isinstance(data, list):
            raise ReportError(
                "Reports manifest must contain a JSON list."
            )

        records = []

        try:
            for item in data:
                record = ReportRecord.from_dict(item)

                if record.case_id != canonical_case_id:
                    raise InvalidReportError(
                        "Manifest contains a report from another case."
                    )

                records.append(record)

        except (InvalidReportError, TypeError, ValueError) as exc:
            raise ReportError(
                f"Invalid reports data in {path}: {exc}"
            ) from exc

        report_ids = [record.report_id for record in records]

        if len(report_ids) != len(set(report_ids)):
            raise ReportError(
                "Reports manifest contains duplicate report IDs."
            )

        return records

    def _save_manifest(
        self,
        case_id: str,
        records: list[ReportRecord],
    ) -> None:
        """Persist reports using atomic file replacement."""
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
            raise ReportError(
                f"Unable to save reports manifest: {path}"
            ) from exc

    # --------------------------------------------------------------
    # Reference resolution
    # --------------------------------------------------------------

    @staticmethod
    def _unresolved_references(
        evidence_ids: set[str],
        event_ids: set[str],
        finding_ids: set[str],
        finding_records: list[Any],
        ioc_records: list[Any],
        timeline_events: list[Any],
    ) -> list[dict[str, str]]:
        """Report references that do not resolve to stored records.

        The result preserves source-record order and the reference order
        stored on each record, so two runs over the same manifests always
        produce the same anomalies list.
        """
        anomalies: list[dict[str, str]] = []

        def check(
            source_kind: str,
            source_id: str,
            references: list[str],
            reference_kind: str,
            known: set[str],
        ) -> None:
            for reference in references:
                if reference not in known:
                    anomalies.append(
                        {
                            "source_kind": source_kind,
                            "source_id": source_id,
                            "reference_kind": reference_kind,
                            "reference_id": reference,
                        }
                    )

        for finding in finding_records:
            check(
                "finding",
                finding.finding_id,
                finding.evidence_ids,
                "evidence",
                evidence_ids,
            )
            check(
                "finding",
                finding.finding_id,
                finding.timeline_event_ids,
                "timeline_event",
                event_ids,
            )

        for ioc in ioc_records:
            check(
                "ioc",
                ioc.ioc_id,
                ioc.evidence_ids,
                "evidence",
                evidence_ids,
            )
            check(
                "ioc",
                ioc.ioc_id,
                ioc.finding_ids,
                "finding",
                finding_ids,
            )
            check(
                "ioc",
                ioc.ioc_id,
                ioc.timeline_event_ids,
                "timeline_event",
                event_ids,
            )

        for event in timeline_events:
            check(
                "timeline_event",
                event.event_id,
                event.evidence_ids,
                "evidence",
                evidence_ids,
            )

        return anomalies

    # --------------------------------------------------------------
    # Report payload construction
    # --------------------------------------------------------------

    def _collect_case_data(
        self, case_id: str
    ) -> tuple[Any, list[Any], list[Any], list[Any], list[Any]]:
        case_record = self.case_manager.get(case_id)
        evidence_records = self.evidence_manager.list(case_id)
        timeline_events = self.timeline_manager.list(case_id)
        finding_records = self.findings_manager.list(case_id)
        ioc_records = self.ioc_manager.list(case_id)

        return (
            case_record,
            evidence_records,
            timeline_events,
            finding_records,
            ioc_records,
        )

    def _build_payload(
        self,
        *,
        title: str,
        generated_at: str,
        summary: str,
        case_record: Any,
        evidence_records: list[Any],
        timeline_events: list[Any],
        finding_records: list[Any],
        ioc_records: list[Any],
        unresolved_references: list[dict[str, str]],
    ) -> dict[str, Any]:
        counts = {
            "evidence": len(evidence_records),
            "timeline_events": len(timeline_events),
            "findings": len(finding_records),
            "iocs": len(ioc_records),
            "unresolved_references": len(unresolved_references),
        }

        payload: dict[str, Any] = {
            "schema_version": REPORT_SCHEMA_VERSION,
            "generator": GENERATOR,
            "generated_at": generated_at,
            "case": case_record.to_dict(),
            "title": title,
            "summary": summary,
            "counts": counts,
            "evidence": [record.to_dict() for record in evidence_records],
            "timeline": [event.to_dict() for event in timeline_events],
            "findings": [record.to_dict() for record in finding_records],
            "iocs": [record.to_dict() for record in ioc_records],
            "unresolved_references": [
                dict(item) for item in unresolved_references
            ],
        }

        return payload

    # --------------------------------------------------------------
    # Markdown rendering
    # --------------------------------------------------------------

    @staticmethod
    def _md_text(value: Any) -> str:
        """Render a value as plain Markdown text.

        Newlines and carriage returns are replaced so that a stored value
        cannot break out of a list item, a table cell, or a heading and
        inject additional Markdown structure into the report.
        """

        text = "" if value is None else str(value)

        return (
            text.replace("\r\n", " ")
            .replace("\n", " ")
            .replace("\r", " ")
        )

    @staticmethod
    def _md_cell(value: Any) -> str:
        """Render a value safely inside a Markdown table cell.

        Pipe characters are escaped so a value cannot add columns, and
        newlines are neutralized so it cannot start a new row.
        """

        return ReportEngine._md_text(value).replace("|", "\\|")

    @staticmethod
    def _md_heading(value: Any) -> str:
        """Render a value safely as a Markdown heading.

        A newline in a title would otherwise terminate the heading line
        and inject an arbitrary section, so the value is flattened.
        """

        return ReportEngine._md_text(value).lstrip("#").lstrip()

    @staticmethod
    def _render_reference_list(references: list[str]) -> str:
        if not references:
            return "none"

        return ", ".join(
            f"`{ReportEngine._md_text(reference)}`" for reference in references
        )

    def _render_markdown(
        self,
        record: ReportRecord,
        payload: dict[str, Any],
    ) -> str:
        case = payload["case"]
        counts = payload["counts"]

        lines: list[str] = []

        lines.append(f"# {self._md_heading(record.title)}")
        lines.append("")
        lines.append(f"- **Case:** {case.get('case_id')}")
        lines.append(f"- **Case status:** {case.get('status')}")
        lines.append(f"- **Name:** {case.get('name')}")
        lines.append(f"- **Generated:** {record.generated_at}")
        lines.append(f"- **Generator:** {record.generator}")
        lines.append(
            "- **Content hash:** "
            f"`{record.content_hash}`"
        )
        lines.append("")

        if case.get("targets"):
            lines.append(
                "- **Targets:** "
                + ", ".join(
                    f"`{self._md_text(target)}`" for target in case["targets"]
                )
            )
            lines.append("")

        if record.summary:
            lines.append("## Summary")
            lines.append("")
            lines.append(self._md_text(record.summary))
            lines.append("")

        lines.append("## Record counts")
        lines.append("")
        lines.append(f"- Evidence records: {counts['evidence']}")
        lines.append(f"- Timeline events: {counts['timeline_events']}")
        lines.append(f"- Findings: {counts['findings']}")
        lines.append(f"- Indicators of compromise: {counts['iocs']}")
        lines.append(
            "- Unresolved references: "
            f"{counts['unresolved_references']}"
        )
        lines.append("")

        lines.append("## Findings")
        lines.append("")

        if not payload["findings"]:
            lines.append("_No findings are recorded for this case._")
        else:
            for finding in payload["findings"]:
                lines.append(f"### {self._md_heading(finding.get('title'))}")
                lines.append("")
                lines.append(
                    f"- **ID:** `{finding.get('finding_id')}`"
                )
                lines.append(
                    f"- **Category:** "
                    f"{self._md_cell(finding.get('category'))}"
                )
                lines.append(
                    f"- **Severity:** {finding.get('severity')}"
                )
                lines.append(
                    f"- **Status:** {finding.get('status')}"
                )
                lines.append(
                    f"- **Confidence:** {finding.get('confidence')}"
                )
                lines.append(
                    "- **Evidence:** "
                    + self._render_reference_list(
                        finding.get("evidence_ids") or []
                    )
                )
                lines.append(
                    "- **Timeline events:** "
                    + self._render_reference_list(
                        finding.get("timeline_event_ids") or []
                    )
                )
                lines.append("")
                lines.append(self._md_text(finding.get("description", "")))
                lines.append("")

        lines.append("## Indicators of compromise")
        lines.append("")

        if not payload["iocs"]:
            lines.append("_No indicators are recorded for this case._")
        else:
            lines.append("| Type | Value | Confidence | Status |")
            lines.append("| --- | --- | --- | --- |")

            for ioc in payload["iocs"]:
                lines.append(
                    "| {type} | `{value}` | {confidence} | {status} |".format(
                        type=self._md_cell(ioc.get("indicator_type")),
                        value=self._md_text(ioc.get("value")),
                        confidence=self._md_cell(ioc.get("confidence")),
                        status=self._md_cell(ioc.get("status")),
                    )
                )

            lines.append("")

        lines.append("## Timeline")
        lines.append("")

        if not payload["timeline"]:
            lines.append("_No timeline events are recorded for this case._")
        else:
            lines.append("| Timestamp (UTC) | Type | Source | Summary |")
            lines.append("| --- | --- | --- | --- |")

            for event in payload["timeline"]:
                lines.append(
                    "| {timestamp} | {type} | {source} | {summary} |".format(
                        timestamp=self._md_cell(
                            event.get("event_timestamp_utc")
                            or event.get("event_timestamp")
                        ),
                        type=self._md_cell(event.get("event_type")),
                        source=self._md_cell(event.get("source")),
                        summary=self._md_cell(event.get("summary", "")),
                    )
                )

            lines.append("")

        lines.append("## Evidence")
        lines.append("")

        if not payload["evidence"]:
            lines.append("_No evidence is registered for this case._")
        else:
            lines.append("| Name | Category | Size (bytes) | SHA-256 |")
            lines.append("| --- | --- | --- | --- |")

            for item in payload["evidence"]:
                lines.append(
                    "| {name} | {category} | {size} | `{digest}` |".format(
                        name=self._md_cell(item.get("name")),
                        category=self._md_cell(item.get("category")),
                        size=self._md_cell(item.get("size_bytes")),
                        digest=self._md_text(item.get("sha256")),
                    )
                )

            lines.append("")

        lines.append("## Unresolved references")
        lines.append("")

        if not payload["unresolved_references"]:
            lines.append(
                "_No unresolved references were detected in stored records._"
            )
        else:
            lines.append("| Source | Reference | Status |")
            lines.append("| --- | --- | --- |")

            for item in payload["unresolved_references"]:
                lines.append(
                    "| {source_kind} `{source_id}` | {reference_kind} "
                    "`{reference_id}` | not stored in this case |".format(
                        **item
                    )
                )

            lines.append("")

        lines.append("---")
        lines.append("")
        lines.append(
            "Generated by TensorGate. Only records stored in the case "
            "manifests are reported."
        )

        return "\n".join(lines) + "\n"

    # --------------------------------------------------------------
    # Atomic artifact writes
    # --------------------------------------------------------------

    @staticmethod
    def _atomic_write(path: Path, text: str) -> None:
        temporary_path = path.with_suffix(path.suffix + ".tmp")

        try:
            temporary_path.write_text(text, encoding="utf-8")
            os.replace(temporary_path, path)
        except (OSError, TypeError, ValueError) as exc:
            temporary_path.unlink(missing_ok=True)
            raise ReportError(
                f"Unable to write report artifact: {path}"
            ) from exc

    # --------------------------------------------------------------
    # Generation
    # --------------------------------------------------------------

    def _default_title(self, case_id: str) -> str:
        return f"Case report for {case_id}"

    def _default_summary(
        self,
        case_record: Any,
        counts: dict[str, int],
    ) -> str:
        parts = [
            f"Case {case_record.case_id} ({case_record.status}) holds "
            f"{counts['findings']} finding(s), "
            f"{counts['iocs']} indicator(s), "
            f"{counts['evidence']} evidence record(s), and "
            f"{counts['timeline_events']} timeline event(s)."
        ]

        if counts["unresolved_references"]:
            parts.append(
                f"{counts['unresolved_references']} reference(s) do not "
                "resolve to stored records."
            )

        return " ".join(parts)

    def generate(
        self,
        case_id: str,
        *,
        title: str | None = None,
        summary: str | None = None,
        formats: tuple[str, ...] | list[str] = REPORT_FORMATS,
    ) -> ReportRecord:
        """Generate and persist a case report.

        The report aggregates only data stored in the case manifests.
        References that do not resolve to stored records are reported as
        unresolved rather than invented.
        """
        case_dir = self._case_dir(case_id)
        canonical_case_id = case_dir.name

        if title is not None:
            if not isinstance(title, str) or not title.strip():
                raise InvalidReportError(
                    "Report title must be a non-empty string."
                )
            report_title = title.strip()
        else:
            report_title = self._default_title(canonical_case_id)

        if summary is not None:
            if not isinstance(summary, str):
                raise InvalidReportError(
                    "Report summary must be a string."
                )
            report_summary = summary.strip()
        else:
            report_summary = ""

        if isinstance(formats, str) or not isinstance(
            formats, (list, tuple)
        ):
            raise InvalidReportError("formats must be a sequence.")

        requested_formats = tuple(formats)

        (
            case_record,
            evidence_records,
            timeline_events,
            finding_records,
            ioc_records,
        ) = self._collect_case_data(canonical_case_id)

        evidence_ids = {
            record.evidence_id for record in evidence_records
        }
        event_ids = {event.event_id for event in timeline_events}
        finding_ids = {
            record.finding_id for record in finding_records
        }

        unresolved = self._unresolved_references(
            evidence_ids,
            event_ids,
            finding_ids,
            finding_records,
            ioc_records,
            timeline_events,
        )

        counts = {
            "evidence": len(evidence_records),
            "timeline_events": len(timeline_events),
            "findings": len(finding_records),
            "iocs": len(ioc_records),
        }

        if not report_summary:
            report_summary = self._default_summary(case_record, {
                **counts,
                "unresolved_references": len(unresolved),
            })

        generated_at = datetime.now(timezone.utc).isoformat()

        payload = self._build_payload(
            title=report_title,
            generated_at=generated_at,
            summary=report_summary,
            case_record=case_record,
            evidence_records=evidence_records,
            timeline_events=timeline_events,
            finding_records=finding_records,
            ioc_records=ioc_records,
            unresolved_references=unresolved,
        )

        digest = _content_hash(payload)

        record = ReportRecord(
            report_id=f"RPT-{uuid4().hex[:16].upper()}",
            case_id=canonical_case_id,
            title=report_title,
            summary=report_summary,
            generated_at=generated_at,
            generator=GENERATOR,
            counts={**counts, "unresolved_references": len(unresolved)},
            unresolved_references=len(unresolved),
            formats=requested_formats,
            content_hash=digest,
        )

        records = self._load_manifest(canonical_case_id)

        if any(
            item.report_id == record.report_id for item in records
        ):
            raise ReportError(
                f"Duplicate report ID: {record.report_id}"
            )

        directory = self.reports_dir(canonical_case_id) / record.report_id
        directory.mkdir(parents=True, exist_ok=True)

        self._atomic_write(
            directory / REPORT_JSON_FILENAME,
            json.dumps(
                payload,
                indent=2,
                sort_keys=True,
                allow_nan=False,
            ) + "\n",
        )

        if "markdown" in record.formats:
            self._atomic_write(
                directory / REPORT_MARKDOWN_FILENAME,
                self._render_markdown(record, payload),
            )

        records.append(record)
        self._save_manifest(canonical_case_id, records)

        return record

    # --------------------------------------------------------------
    # Retrieval
    # --------------------------------------------------------------

    def get(self, case_id: str, report_id: str) -> ReportRecord:
        """Retrieve one report record by its ID."""
        records = self._load_manifest(case_id)

        for record in records:
            if record.report_id == report_id:
                return record

        raise ReportNotFoundError(
            f"Report not found: {report_id}"
        )

    def list(
        self,
        case_id: str,
        *,
        search: str | None = None,
    ) -> list[ReportRecord]:
        """Return report records in manifest insertion order.

        The optional `search` filter matches report IDs, titles, and
        summaries case-insensitively. Filtering is read-only.
        """
        if search is not None:
            if not isinstance(search, str) or not search.strip():
                raise InvalidReportError(
                    "search must be a non-empty string."
                )
            search = search.strip().casefold()

        records = self._load_manifest(case_id)

        if search is None:
            return records

        results = []

        for record in records:
            haystack = (
                record.report_id,
                record.title,
                record.summary,
            )

            if any(search in value.casefold() for value in haystack):
                results.append(record)

        return results

    def payload(self, case_id: str, report_id: str) -> dict[str, Any]:
        """Return the stored JSON payload of a report, read-only."""
        record = self.get(case_id, report_id)
        path = self._report_json_path(record.case_id, report_id)

        if not path.is_file():
            raise ReportNotFoundError(
                f"Report payload not found: {path}"
            )

        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ReportError(
                f"Unable to read report payload: {path}"
            ) from exc

        if not isinstance(data, dict):
            raise ReportError(
                "Report payload must contain a JSON object."
            )

        return data

    def markdown(self, case_id: str, report_id: str) -> str:
        """Return the stored Markdown rendering of a report, read-only."""
        record = self.get(case_id, report_id)
        path = self._report_markdown_path(record.case_id, report_id)

        if not path.is_file():
            raise ReportNotFoundError(
                f"Markdown report not found: {path}"
            )

        try:
            return path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ReportError(
                f"Unable to read Markdown report: {path}"
            ) from exc

    def verify(self, case_id: str, report_id: str) -> bool:
        """Verify that a stored report still matches its content hash."""

        record = self.get(case_id, report_id)
        path = self._report_json_path(record.case_id, report_id)

        if not path.is_file():
            return False

        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return False

        if not isinstance(data, dict):
            return False

        if _content_hash(data) != record.content_hash:
            return False

        if "markdown" in record.formats:
            return self._report_markdown_path(
                record.case_id, report_id
            ).is_file()

        return True

    # --------------------------------------------------------------
    # Deletion
    # --------------------------------------------------------------

    def delete(self, case_id: str, report_id: str) -> ReportRecord:
        """Remove a report and its artifacts, and return its record."""
        records = self._load_manifest(case_id)

        for index, record in enumerate(records):
            if record.report_id != report_id:
                continue

            directory = self.report_dir(record.case_id, report_id)
            reports_root = (
                self._case_dir(record.case_id) / "reports"
            ).resolve()

            resolved = directory.resolve()

            # Refuse to delete anything outside this case's report directory.
            if (
                resolved.parent != reports_root
                or resolved.name != report_id
            ):
                raise ReportError(
                    f"Refusing to remove unexpected report path: {directory}"
                )

            if resolved.is_dir():
                shutil.rmtree(resolved)

            removed = records.pop(index)
            self._save_manifest(case_id, records)

            return removed

        raise ReportNotFoundError(
            f"Report not found: {report_id}"
        )


__all__ = [
    "GENERATOR",
    "REPORT_FORMATS",
    "REPORT_SCHEMA_VERSION",
    "ReportError",
    "InvalidReportError",
    "ReportCaseNotFoundError",
    "ReportNotFoundError",
    "ReportRecord",
    "ReportEngine",
]

