"""TensorGate case-scoped managed jobs.

Phase 16:
- Submits jobs that execute argument-list commands through
  `core.executor`, which never invokes a shell.
- Enforces an explicit lifecycle state machine with validated
  transitions.
- Records exit codes, durations, and failure causes.
- Stores command output as artifacts under the job directory instead of
  embedding it in manifests.
- Logs only safe job metadata; command arguments are never logged
  because they may contain credentials or sensitive paths.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from core.cases import CaseManager, InvalidCaseError
from core.executor import ExecutionResult, run
from core.paths import CASES_DIR


_JOB_ID_PATTERN = re.compile(r"^JOB-[A-F0-9]{16}$")
_CASE_ID_PATTERN = re.compile(r"^CASE-[A-Z0-9_-]+$")
_KIND_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")

PENDING = "pending"
RUNNING = "running"
SUCCEEDED = "succeeded"
FAILED = "failed"
CANCELLED = "cancelled"
TIMED_OUT = "timed_out"

VALID_KINDS = {
    "process",
    "analysis",
    "report",
    "import",
    "maintenance",
}

VALID_STATES = {
    PENDING,
    RUNNING,
    SUCCEEDED,
    FAILED,
    CANCELLED,
    TIMED_OUT,
}

# Terminal states accept no further transition.
TRANSITIONS: dict[str, set[str]] = {
    PENDING: {RUNNING, CANCELLED},
    RUNNING: {SUCCEEDED, FAILED, TIMED_OUT, CANCELLED},
    SUCCEEDED: set(),
    FAILED: set(),
    CANCELLED: set(),
    TIMED_OUT: set(),
}

TERMINAL_STATES = {
    SUCCEEDED,
    FAILED,
    CANCELLED,
    TIMED_OUT,
}

_MAX_CAPTURE_BYTES = 1024 * 1024
GENERATOR = "tensorgate-core-job-manager/1"
DEFAULT_LOGGER_NAME = "tensorgate.jobs"


class JobError(Exception):
    """Base exception for job-management errors."""


class InvalidJobError(JobError):
    """Raised when job data or commands are invalid."""


class JobNotFoundError(JobError):
    """Raised when a job cannot be located."""


class JobCaseNotFoundError(JobError):
    """Raised when the requested case does not exist."""


class InvalidJobStateError(JobError):
    """Raised when a job state transition is not permitted."""


def _utc_now() -> str:
    """Return the current UTC time in ISO-8601 form."""

    return datetime.now(timezone.utc).isoformat()


def _validate_timestamp(value: str, field_name: str) -> str:
    """Validate an ISO-8601 timestamp and return it trimmed."""

    if not isinstance(value, str) or not value.strip():
        raise InvalidJobError(
            f"{field_name} must be a non-empty ISO-8601 timestamp."
        )

    timestamp = value.strip()

    if timestamp.endswith(("Z", "z")):
        timestamp = timestamp[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(timestamp)
    except ValueError as exc:
        raise InvalidJobError(f"Invalid {field_name} timestamp.") from exc

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise InvalidJobError(
            f"{field_name} must include timezone information."
        )

    return timestamp


def _validate_command(command: Any) -> tuple[str, ...]:
    """Validate a command argument sequence, rejecting shell strings."""

    if isinstance(command, (str, bytes)):
        raise InvalidJobError(
            "command must be a sequence of arguments, not a shell string"
        )

    try:
        argv = tuple(str(part) for part in command)
    except TypeError as exc:
        raise InvalidJobError(
            "command must be an iterable of arguments"
        ) from exc

    if not argv:
        raise InvalidJobError("command cannot be empty")

    if not argv[0].strip():
        raise InvalidJobError("executable cannot be empty")

    return argv


def _validate_timeout(value: Any) -> float | None:
    """Validate an optional timeout in seconds."""

    if value is None:
        return None

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InvalidJobError("timeout must be a number of seconds.")

    if not math.isfinite(value) or value <= 0:
        raise InvalidJobError("timeout must be a positive finite number.")

    return float(value)


def _validate_duration(value: Any) -> float | None:
    """Validate an optional recorded duration."""

    if value is None:
        return None

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InvalidJobError("duration_seconds must be a number.")

    if not math.isfinite(value) or value < 0:
        raise InvalidJobError(
            "duration_seconds must be a non-negative finite number."
        )

    return float(value)


@dataclass
class JobRecord:
    """Manifest metadata describing one managed job."""

    job_id: str
    case_id: str
    name: str
    kind: str
    state: str
    command: list[str] = field(default_factory=list)
    created_at: str = ""
    updated_at: str = ""
    started_at: str = ""
    finished_at: str = ""
    exit_code: int | None = None
    duration_seconds: float | None = None
    error: str = ""
    artifacts: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if (
            not isinstance(self.job_id, str)
            or not _JOB_ID_PATTERN.fullmatch(self.job_id)
        ):
            raise InvalidJobError("Invalid job ID.")

        if (
            not isinstance(self.case_id, str)
            or not _CASE_ID_PATTERN.fullmatch(self.case_id)
        ):
            raise InvalidJobError("Invalid case ID.")

        if not isinstance(self.name, str) or not self.name.strip():
            raise InvalidJobError("Job name must be a non-empty string.")

        self.name = self.name.strip()

        if not isinstance(self.kind, str):
            raise InvalidJobError("Job kind must be a string.")

        self.kind = self.kind.strip().lower()

        if self.kind not in VALID_KINDS:
            raise InvalidJobError(f"Unsupported job kind: {self.kind!r}")

        if not isinstance(self.state, str):
            raise InvalidJobError("Job state must be a string.")

        self.state = self.state.strip().lower()

        if self.state not in VALID_STATES:
            raise InvalidJobError(f"Unsupported job state: {self.state!r}")

        if not isinstance(self.command, list):
            raise InvalidJobError("command must be a list of arguments.")

        self.command = list(_validate_command(self.command))

        self.created_at = _validate_timestamp(
            self.created_at if self.created_at else _utc_now(),
            "created_at",
        )
        self.updated_at = _validate_timestamp(
            self.updated_at if self.updated_at else self.created_at,
            "updated_at",
        )

        if self.started_at:
            self.started_at = _validate_timestamp(
                self.started_at, "started_at"
            )

        if self.finished_at:
            self.finished_at = _validate_timestamp(
                self.finished_at, "finished_at"
            )

        if self.exit_code is not None and (
            isinstance(self.exit_code, bool)
            or not isinstance(self.exit_code, int)
        ):
            raise InvalidJobError("exit_code must be an integer or null.")

        self.duration_seconds = _validate_duration(self.duration_seconds)

        if not isinstance(self.error, str):
            raise InvalidJobError("error must be a string.")

        self.error = self.error.strip()

        if not isinstance(self.artifacts, list) or not all(
            isinstance(item, str) and item.strip()
            for item in self.artifacts
        ):
            raise InvalidJobError("artifacts must be a list of file names.")

        self.artifacts = [item.strip() for item in self.artifacts]

    # ----------------------------------------------------------
    # Lifecycle helpers
    # ----------------------------------------------------------

    def can_transition_to(self, state: str) -> bool:
        """Return whether this job may move to the given state."""

        return state in TRANSITIONS.get(self.state, set())

    @property
    def is_terminal(self) -> bool:
        """Return whether the job has reached a terminal state."""

        return self.state in TERMINAL_STATES

    def to_dict(self) -> dict[str, Any]:
        """Return an independently copied, JSON-compatible representation."""

        return {
            "job_id": self.job_id,
            "case_id": self.case_id,
            "name": self.name,
            "kind": self.kind,
            "state": self.state,
            "command": list(self.command),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "exit_code": self.exit_code,
            "duration_seconds": self.duration_seconds,
            "error": self.error,
            "artifacts": list(self.artifacts),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> JobRecord:
        """Construct a job record from serialized metadata."""

        if not isinstance(data, dict):
            raise InvalidJobError("Job data must be a JSON object.")

        required = {
            "job_id",
            "case_id",
            "name",
            "kind",
            "state",
        }

        missing = required - set(data)

        if missing:
            raise InvalidJobError(
                f"Missing job fields: {sorted(missing)}"
            )

        return cls(
            job_id=data["job_id"],
            case_id=data["case_id"],
            name=data["name"],
            kind=data["kind"],
            state=data["state"],
            command=data.get("command", []),
            created_at=data.get("created_at", ""),
            updated_at=data.get("updated_at", ""),
            started_at=data.get("started_at", ""),
            finished_at=data.get("finished_at", ""),
            exit_code=data.get("exit_code"),
            duration_seconds=data.get("duration_seconds"),
            error=data.get("error", ""),
            artifacts=data.get("artifacts", []),
        )


class JobManager:
    """Submit, execute, and inspect jobs within individual cases."""

    def __init__(
        self,
        root: str | Path | None = None,
        *,
        logger: logging.Logger | None = None,
    ) -> None:
        self.root = Path(root) if root is not None else Path(CASES_DIR)
        self.case_manager = CaseManager(self.root)
        self.logger = (
            logger if logger is not None else logging.getLogger(
                DEFAULT_LOGGER_NAME
            )
        )

    # --------------------------------------------------------------
    # Case boundary
    # --------------------------------------------------------------

    def _case_dir(self, case_id: str) -> Path:
        """Resolve an existing case directory safely."""
        try:
            case_dir = self.case_manager.case_dir(case_id)
        except InvalidCaseError as exc:
            raise InvalidJobError(
                f"Invalid case ID: {case_id!r}"
            ) from exc

        if not (case_dir / "case.json").is_file():
            raise JobCaseNotFoundError(
                f"Case not found: {case_dir.name}"
            )

        return case_dir

    def jobs_dir(self, case_id: str) -> Path:
        """Return or create the jobs directory for a case."""
        directory = self._case_dir(case_id) / "jobs"
        directory.mkdir(parents=True, exist_ok=True)
        return directory

    def manifest_path(self, case_id: str) -> Path:
        """Return the jobs manifest path."""
        return self.jobs_dir(case_id) / "manifest.json"

    def _read_manifest_path(self, case_id: str) -> Path:
        """Resolve the manifest path without creating anything."""
        return self._case_dir(case_id) / "jobs" / "manifest.json"

    def job_dir(self, case_id: str, job_id: str) -> Path:
        """Return the artifact directory of one job."""
        return self._case_dir(case_id) / "jobs" / job_id

    # --------------------------------------------------------------
    # Manifest persistence
    # --------------------------------------------------------------

    def _load_manifest(self, case_id: str) -> list[JobRecord]:
        """Load and validate all jobs belonging to a case.

        Reading never creates directories or files.
        """
        path = self._read_manifest_path(case_id)
        canonical_case_id = path.parent.parent.name

        if not path.exists():
            return []

        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise JobError(
                f"Unable to read jobs manifest: {path}"
            ) from exc

        if not isinstance(data, list):
            raise JobError("Jobs manifest must contain a JSON list.")

        records = []

        try:
            for item in data:
                record = JobRecord.from_dict(item)

                if record.case_id != canonical_case_id:
                    raise InvalidJobError(
                        "Manifest contains a job from another case."
                    )

                records.append(record)

        except (InvalidJobError, TypeError, ValueError) as exc:
            raise JobError(
                f"Invalid jobs data in {path}: {exc}"
            ) from exc

        job_ids = [record.job_id for record in records]

        if len(job_ids) != len(set(job_ids)):
            raise JobError("Jobs manifest contains duplicate job IDs.")

        return records

    def _save_manifest(
        self,
        case_id: str,
        records: list[JobRecord],
    ) -> None:
        """Persist jobs using atomic file replacement."""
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
            raise JobError(
                f"Unable to save jobs manifest: {path}"
            ) from exc

    def _index_of(self, records: list[JobRecord], job_id: str) -> int:
        for index, record in enumerate(records):
            if record.job_id == job_id:
                return index

        raise JobNotFoundError(f"Job not found: {job_id}")

    # --------------------------------------------------------------
    # Logging
    # --------------------------------------------------------------

    def _log(self, message: str, *args: Any) -> None:
        """Log job metadata. Command arguments are never included."""

        try:
            self.logger.info(message, *args)
        except Exception:  # pragma: no cover - logging must not break jobs
            pass

    # --------------------------------------------------------------
    # Submission
    # --------------------------------------------------------------

    def submit(
        self,
        case_id: str,
        name: str,
        command: Any,
        *,
        kind: str = "process",
        timeout: float | None = None,
    ) -> JobRecord:
        """Register a pending job without executing it."""

        case_dir = self._case_dir(case_id)
        canonical_case_id = case_dir.name

        if not isinstance(name, str) or not name.strip():
            raise InvalidJobError("Job name must be a non-empty string.")

        if not isinstance(kind, str):
            raise InvalidJobError("Job kind must be a string.")

        normalized_kind = kind.strip().lower()

        if normalized_kind not in VALID_KINDS:
            raise InvalidJobError(f"Unsupported job kind: {kind!r}")

        argv = _validate_command(command)
        _validate_timeout(timeout)

        now = _utc_now()

        record = JobRecord(
            job_id=f"JOB-{uuid4().hex[:16].upper()}",
            case_id=canonical_case_id,
            name=name.strip(),
            kind=normalized_kind,
            state=PENDING,
            command=list(argv),
            created_at=now,
            updated_at=now,
        )

        records = self._load_manifest(canonical_case_id)

        if any(item.job_id == record.job_id for item in records):
            raise JobError(f"Duplicate job ID: {record.job_id}")

        records.append(record)
        self._save_manifest(canonical_case_id, records)

        self._log(
            "Job submitted: job=%s state=%s kind=%s",
            record.job_id,
            PENDING,
            normalized_kind,
        )

        return record

    # --------------------------------------------------------------
    # Execution
    # --------------------------------------------------------------

    def _transition(
        self,
        record: JobRecord,
        state: str,
        *,
        now: str | None = None,
    ) -> None:
        """Apply a validated lifecycle transition to the record."""

        if state not in VALID_STATES:
            raise InvalidJobError(f"Unsupported job state: {state!r}")

        if not record.can_transition_to(state):
            raise InvalidJobStateError(
                f"Job {record.job_id} cannot transition from "
                f"{record.state!r} to {state!r}."
            )

        record.state = state
        record.updated_at = now or _utc_now()

    def execute(
        self,
        case_id: str,
        job_id: str,
        *,
        timeout: float | None = None,
    ) -> JobRecord:
        """Execute a pending job and record its outcome.

        Command arguments are never logged because they may contain
        credentials, tokens, or sensitive paths.
        """

        bounded_timeout = _validate_timeout(timeout)

        records = self._load_manifest(case_id)
        index = self._index_of(records, job_id)
        record = records[index]

        if record.state != PENDING:
            raise InvalidJobStateError(
                f"Job {record.job_id} cannot be executed from state "
                f"{record.state!r}."
            )

        self._transition(record, RUNNING)
        record.started_at = record.updated_at
        records[index] = record
        self._save_manifest(record.case_id, records)

        self._log("Job started: job=%s state=%s", record.job_id, RUNNING)

        started = time.monotonic()

        try:
            result: ExecutionResult = run(
                list(record.command),
                timeout=bounded_timeout,
                logger=None,
            )
        except Exception as exc:
            # A job must never be left in the running state. Any failure
            # while executing the command is recorded as a failed job
            # with its cause, so the lifecycle always reaches a terminal
            # state and the failure is visible in the report.
            result = ExecutionResult(
                argv=tuple(record.command),
                returncode=-1,
                stdout="",
                stderr="",
                duration_seconds=time.monotonic() - started,
                timed_out=False,
                spawn_error=f"{type(exc).__name__}: {exc}",
            )

        duration = time.monotonic() - started
        now = _utc_now()

        record.artifacts = self._store_output(record, result)
        record.duration_seconds = duration
        record.exit_code = result.returncode

        if result.timed_out:
            self._transition(record, TIMED_OUT, now=now)
            record.error = "Job exceeded its timeout."
        elif result.spawn_error is not None:
            self._transition(record, FAILED, now=now)
            record.error = f"Command could not be run: {result.spawn_error}"
        elif result.success:
            self._transition(record, SUCCEEDED, now=now)
        else:
            self._transition(record, FAILED, now=now)
            record.error = (
                f"Command returned exit code {result.returncode}."
            )

        record.finished_at = now
        records[index] = record
        self._save_manifest(record.case_id, records)

        self._log(
            "Job finished: job=%s state=%s exit_code=%s duration=%.3f",
            record.job_id,
            record.state,
            record.exit_code,
            duration,
        )

        return record

    def _store_output(
        self,
        record: JobRecord,
        result: ExecutionResult,
    ) -> list[str]:
        """Write job output to artifact files without logging them."""

        directory = self.job_dir(record.case_id, record.job_id)
        directory.mkdir(parents=True, exist_ok=True)

        artifacts = []

        for filename, content in (
            ("stdout.txt", result.stdout),
            ("stderr.txt", result.stderr),
        ):
            path = directory / filename

            if not content:
                path.write_text("", encoding="utf-8")
            else:
                path.write_bytes(
                    content.encode("utf-8", errors="replace")[
                        :_MAX_CAPTURE_BYTES
                    ]
                )

            artifacts.append(filename)

        return artifacts

    # --------------------------------------------------------------
    # Retrieval
    # --------------------------------------------------------------

    def get(self, case_id: str, job_id: str) -> JobRecord:
        """Retrieve one job record by its ID."""

        for record in self._load_manifest(case_id):
            if record.job_id == job_id:
                return record

        raise JobNotFoundError(f"Job not found: {job_id}")

    def list(
        self,
        case_id: str,
        *,
        state: str | None = None,
        kind: str | None = None,
        search: str | None = None,
    ) -> list[JobRecord]:
        """Return job records matching all supplied filters."""

        if state is not None:
            if not isinstance(state, str):
                raise InvalidJobError("state must be a string.")

            normalized_state = state.strip().lower()

            if normalized_state not in VALID_STATES:
                raise InvalidJobError(f"Unsupported job state: {state!r}")

            state = normalized_state

        if kind is not None:
            if not isinstance(kind, str):
                raise InvalidJobError("kind must be a string.")

            normalized_kind = kind.strip().lower()

            if normalized_kind not in VALID_KINDS:
                raise InvalidJobError(f"Unsupported job kind: {kind!r}")

            kind = normalized_kind

        if search is not None:
            if not isinstance(search, str) or not search.strip():
                raise InvalidJobError(
                    "search must be a non-empty string."
                )
            search = search.strip().casefold()

        results = []

        for record in self._load_manifest(case_id):
            if state is not None and record.state != state:
                continue

            if kind is not None and record.kind != kind:
                continue

            if search is not None:
                haystack = (record.job_id, record.name)

                if not any(
                    search in value.casefold() for value in haystack
                ):
                    continue

            results.append(record)

        return results

    def history(self, case_id: str, job_id: str) -> list[dict[str, Any]]:
        """Return a read-only lifecycle summary for one job."""

        record = self.get(case_id, job_id)

        return [
            {
                "job_id": record.job_id,
                "event": "submitted",
                "state": PENDING,
                "timestamp": record.created_at,
            },
            {
                "job_id": record.job_id,
                "event": "started",
                "state": RUNNING,
                "timestamp": record.started_at,
            },
            {
                "job_id": record.job_id,
                "event": "finished",
                "state": record.state,
                "timestamp": record.finished_at,
                "exit_code": record.exit_code,
                "duration_seconds": record.duration_seconds,
                "error": record.error,
            },
        ]

    def output(
        self,
        case_id: str,
        job_id: str,
        stream: str = "stdout",
    ) -> str:
        """Return a stored job output artifact, read-only."""

        if stream not in {"stdout", "stderr"}:
            raise InvalidJobError("stream must be 'stdout' or 'stderr'.")

        record = self.get(case_id, job_id)
        filename = "stdout.txt" if stream == "stdout" else "stderr.txt"
        path = self.job_dir(record.case_id, record.job_id) / filename

        if not path.is_file():
            raise JobNotFoundError(
                f"Job output not found for {filename}"
            )

        try:
            return path.read_text(encoding="utf-8")
        except OSError as exc:
            raise JobError(
                f"Unable to read job output: {path}"
            ) from exc

    # --------------------------------------------------------------
    # Cancellation
    # --------------------------------------------------------------

    def cancel(self, case_id: str, job_id: str) -> JobRecord:
        """Cancel a pending or running job."""

        records = self._load_manifest(case_id)
        index = self._index_of(records, job_id)
        record = records[index]

        self._transition(record, CANCELLED)
        record.finished_at = record.updated_at

        records[index] = record
        self._save_manifest(case_id, records)

        self._log("Job cancelled: job=%s state=%s", record.job_id, CANCELLED)

        return record

    # --------------------------------------------------------------
    # Reporting
    # --------------------------------------------------------------

    def report(self, case_id: str) -> dict[str, Any]:
        """Return an aggregate job report for a case."""

        records = self._load_manifest(case_id)

        counts = {state: 0 for state in sorted(VALID_STATES)}
        kinds: dict[str, int] = {}

        for record in records:
            counts[record.state] += 1
            kinds[record.kind] = kinds.get(record.kind, 0) + 1

        return {
            "case_id": (
                self._read_manifest_path(case_id).parent.parent.name
            ),
            "jobs": len(records),
            "states": counts,
            "kinds": kinds,
            "failures": [
                {
                    "job_id": record.job_id,
                    "name": record.name,
                    "error": record.error,
                    "exit_code": record.exit_code,
                }
                for record in records
                if record.state in {FAILED, TIMED_OUT}
            ],
        }

    def describe(self, case_id: str, job_id: str) -> dict[str, Any]:
        """Return job metadata with a safe, masked command view."""

        record = self.get(case_id, job_id)

        described = record.to_dict()

        # Arguments are never exposed through diagnostics because they
        # may contain credentials, tokens, or sensitive paths.
        described["command"] = [
            record.command[0],
            f"<{len(record.command) - 1} more argument(s)>",
        ]

        return described


__all__ = [
    "CANCELLED",
    "DEFAULT_LOGGER_NAME",
    "FAILED",
    "GENERATOR",
    "InvalidJobError",
    "InvalidJobStateError",
    "JobCaseNotFoundError",
    "JobError",
    "JobManager",
    "JobNotFoundError",
    "JobRecord",
    "PENDING",
    "RUNNING",
    "SUCCEEDED",
    "TERMINAL_STATES",
    "TIMED_OUT",
    "TRANSITIONS",
    "VALID_KINDS",
    "VALID_STATES",
]

