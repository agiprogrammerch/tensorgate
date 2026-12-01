"""TensorGate case evidence management.

Phase 10D-A:
- Provides a case-scoped evidence/artifact boundary.
- Does not modify existing report producers.
- Does not touch the database.
- Does not move or delete existing files.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from core.paths import CASES_DIR


class EvidenceError(Exception):
    """Base exception for evidence-management errors."""


class EvidenceCaseNotFoundError(EvidenceError):
    """Raised when the requested case does not exist."""


class EvidenceNotFoundError(EvidenceError):
    """Raised when a requested evidence record does not exist."""


class InvalidEvidenceError(EvidenceError):
    """Raised when evidence metadata or paths are invalid."""


@dataclass(frozen=True)
class EvidenceRecord:
    """Metadata describing one case-scoped evidence artifact."""

    case_id: str
    evidence_id: str
    path: str
    name: str
    category: str
    created_at: str
    size_bytes: int
    sha256: str

    def to_dict(self) -> dict:
        return {
            "case_id": self.case_id,
            "evidence_id": self.evidence_id,
            "path": self.path,
            "name": self.name,
            "category": self.category,
            "created_at": self.created_at,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "EvidenceRecord":
        required = {
            "case_id",
            "evidence_id",
            "path",
            "name",
            "category",
            "created_at",
            "size_bytes",
            "sha256",
        }

        missing = required - set(data)
        if missing:
            raise InvalidEvidenceError(
                f"Missing evidence fields: {sorted(missing)}"
            )

        return cls(
            case_id=str(data["case_id"]),
            evidence_id=str(data["evidence_id"]),
            path=str(data["path"]),
            name=str(data["name"]),
            category=str(data["category"]),
            created_at=str(data["created_at"]),
            size_bytes=int(data["size_bytes"]),
            sha256=str(data["sha256"]),
        )


class EvidenceManager:
    """Manage evidence metadata and files within a case boundary."""

    CASE_ID_PATTERN = re.compile(r"^CASE-[A-Z0-9_-]+$")
    EVIDENCE_ID_PATTERN = re.compile(r"^EVID-[A-F0-9]{16}$")

    def __init__(self, root: str | Path | None = None):
        self.root = Path(root) if root is not None else Path(CASES_DIR)
        self.root.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Case boundary
    # ------------------------------------------------------------------

    def _validate_case_id(self, case_id: str) -> None:
        if not isinstance(case_id, str):
            raise InvalidEvidenceError("Case ID must be a string.")

        if not self.CASE_ID_PATTERN.fullmatch(case_id):
            raise InvalidEvidenceError(
                f"Invalid case ID: {case_id!r}"
            )

    def _case_dir(self, case_id: str) -> Path:
        self._validate_case_id(case_id)

        case_dir = self.root / case_id

        if not case_dir.is_dir():
            raise EvidenceCaseNotFoundError(
                f"Case not found: {case_id}"
            )

        return case_dir

    def evidence_dir(self, case_id: str) -> Path:
        """Return/create the evidence directory for a case."""
        case_dir = self._case_dir(case_id)
        evidence_dir = case_dir / "evidence"
        evidence_dir.mkdir(parents=True, exist_ok=True)
        return evidence_dir

    def manifest_path(self, case_id: str) -> Path:
        """Return the case evidence manifest path."""
        return self.evidence_dir(case_id) / "manifest.json"

    # ------------------------------------------------------------------
    # Manifest
    # ------------------------------------------------------------------

    def _load_manifest(self, case_id: str) -> list[EvidenceRecord]:
        path = self.manifest_path(case_id)

        if not path.exists():
            return []

        try:
            data = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            raise EvidenceError(
                f"Unable to read evidence manifest: {path}"
            ) from exc

        if not isinstance(data, list):
            raise InvalidEvidenceError(
                "Evidence manifest must contain a JSON list."
            )

        return [EvidenceRecord.from_dict(item) for item in data]

    def _save_manifest(
        self,
        case_id: str,
        records: list[EvidenceRecord],
    ) -> None:
        path = self.manifest_path(case_id)
        tmp = path.with_suffix(".json.tmp")

        payload = [record.to_dict() for record in records]

        tmp.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n"
        )
        os.replace(tmp, path)

    # ------------------------------------------------------------------
    # Integrity
    # ------------------------------------------------------------------

    @staticmethod
    def _sha256(path: Path) -> str:
        digest = hashlib.sha256()

        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)

        return digest.hexdigest()

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------

    def register(
        self,
        case_id: str,
        source: str | Path,
        *,
        category: str = "general",
        copy: bool = True,
    ) -> EvidenceRecord:
        """Register an artifact with an active case.

        By default the source is copied into the case's evidence directory.
        Existing source files are never modified.
        """
        evidence_dir = self.evidence_dir(case_id)

        source_path = Path(source)

        if not source_path.is_file():
            raise InvalidEvidenceError(
                f"Evidence source is not a file: {source_path}"
            )

        if not isinstance(category, str) or not category.strip():
            raise InvalidEvidenceError(
                "Evidence category cannot be empty."
            )

        category = category.strip()

        digest = self._sha256(source_path)
        evidence_id = f"EVID-{digest[:16].upper()}"

        destination = evidence_dir / source_path.name

        if copy:
            if source_path.resolve() != destination.resolve():
                shutil.copy2(source_path, destination)
        else:
            destination = source_path

        stat = destination.stat()

        record = EvidenceRecord(
            case_id=case_id,
            evidence_id=evidence_id,
            path=str(destination),
            name=destination.name,
            category=category,
            created_at=datetime.now(timezone.utc).isoformat(),
            size_bytes=stat.st_size,
            sha256=self._sha256(destination),
        )

        records = self._load_manifest(case_id)

        # Idempotent registration of the same artifact.
        existing = next(
            (
                item
                for item in records
                if item.evidence_id == record.evidence_id
            ),
            None,
        )

        if existing is None:
            records.append(record)
            self._save_manifest(case_id, records)
            return record

        return existing

    # ------------------------------------------------------------------
    # Query
    # ------------------------------------------------------------------

    def get(
        self,
        case_id: str,
        evidence_id: str,
    ) -> EvidenceRecord:
        records = self._load_manifest(case_id)

        for record in records:
            if record.evidence_id == evidence_id:
                return record

        raise EvidenceNotFoundError(
            f"Evidence not found: {evidence_id}"
        )

    def list(
        self,
        case_id: str,
        *,
        category: Optional[str] = None,
    ) -> list[EvidenceRecord]:
        records = self._load_manifest(case_id)

        if category is None:
            return records

        return [
            record
            for record in records
            if record.category == category
        ]

    def verify(
        self,
        case_id: str,
        evidence_id: str,
    ) -> bool:
        """Verify that an evidence artifact still matches its SHA-256."""
        record = self.get(case_id, evidence_id)
        path = Path(record.path)

        if not path.is_file():
            return False

        return (
            path.stat().st_size == record.size_bytes
            and self._sha256(path) == record.sha256
        )


__all__ = [
    "EvidenceError",
    "EvidenceCaseNotFoundError",
    "InvalidEvidenceError",
    "EvidenceRecord",
    "EvidenceManager",
]
