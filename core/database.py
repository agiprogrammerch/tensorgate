"""TensorGate controlled JSON-to-SQLite migration.

Phase 17:
- Mirrors the existing case-scoped JSON manifests into a SQLite
  database using the standard library `sqlite3` module.
- Records applied migrations in a bookkeeping table so a migration runs
  at most once and is auditable afterwards.
- Provides backup, verification, and rollback (export back to JSON).
- Leaves the JSON manifests untouched unless a rollback is explicitly
  requested.
- Refuses to migrate data that cannot be read, and reports per-table
  discrepancies instead of silently dropping records.

The database uses SQLite because the project already relies on it
(`logs/tensorgate.db`) and because it needs no new dependency.

Rollback writes files rather than deleting the database, so the
original SQLite file remains available for inspection.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from core.paths import CASES_DIR, PROJECT_ROOT


SCHEMA_VERSION = 1
DEFAULT_DB_PATH = PROJECT_ROOT / "runtime" / "tensorgate-cases.db"

TABLES = (
    "cases",
    "evidence",
    "timeline_events",
    "findings",
    "iocs",
    "reports",
    "jobs",
)

_RECORD_KEY = {
    "cases": "case_id",
    "evidence": "evidence_id",
    "timeline_events": "event_id",
    "findings": "finding_id",
    "iocs": "ioc_id",
    "reports": "report_id",
    "jobs": "job_id",
}

_CASE_SCOPED = {
    "evidence",
    "timeline_events",
    "findings",
    "iocs",
    "reports",
    "jobs",
}

# Table name -> manifest path suffix and top-level JSON list key.
_MANIFEST_LAYOUT = {
    "cases": ("", "cases.json"),
    "evidence": ("evidence", "manifest.json"),
    "timeline_events": ("timeline", "events.json"),
    "findings": ("findings", "manifest.json"),
    "iocs": ("iocs", "manifest.json"),
    "reports": ("reports", "manifest.json"),
    "jobs": ("jobs", "manifest.json"),
}

SCHEMA_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS cases (
        case_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at TEXT,
        updated_at TEXT,
        data TEXT NOT NULL,
        digest TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS evidence (
        evidence_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL,
        name TEXT NOT NULL,
        category TEXT NOT NULL,
        data TEXT NOT NULL,
        digest TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS timeline_events (
        event_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL,
        event_timestamp TEXT NOT NULL,
        event_type TEXT NOT NULL,
        data TEXT NOT NULL,
        digest TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS findings (
        finding_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL,
        title TEXT NOT NULL,
        category TEXT NOT NULL,
        severity TEXT NOT NULL,
        status TEXT NOT NULL,
        data TEXT NOT NULL,
        digest TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS iocs (
        ioc_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL,
        indicator_type TEXT NOT NULL,
        value TEXT NOT NULL,
        status TEXT NOT NULL,
        data TEXT NOT NULL,
        digest TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS reports (
        report_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL,
        title TEXT NOT NULL,
        generated_at TEXT,
        data TEXT NOT NULL,
        digest TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS jobs (
        job_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        state TEXT NOT NULL,
        data TEXT NOT NULL,
        digest TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at TEXT NOT NULL,
        checksum TEXT NOT NULL
    )
    """,
)


class DatabaseError(Exception):
    """Base exception for database and migration errors."""


class MigrationError(DatabaseError):
    """Raised when a migration cannot be completed safely."""


class DatabaseNotFoundError(DatabaseError):
    """Raised when a required database file is absent."""


def canonical_json(payload: Any) -> str:
    """Serialize data deterministically so digests are reproducible."""

    return json.dumps(
        payload,
        sort_keys=True,
        allow_nan=False,
        separators=(",", ":"),
    )


def content_digest(payload: Any) -> str:
    """Return the SHA-256 digest of a record's canonical JSON form."""

    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


class Database:
    """SQLite database with schema management and audit records."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path is not None else Path(DEFAULT_DB_PATH)

    # --------------------------------------------------------------
    # Connection handling
    # --------------------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(str(self.path), timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def exists(self) -> bool:
        """Return whether the database file exists."""

        return self.path.is_file()

    def ensure_schema(self) -> None:
        """Create the schema if it does not already exist."""

        self.path.parent.mkdir(parents=True, exist_ok=True)

        try:
            connection = self._connect()

            with connection:
                for statement in SCHEMA_STATEMENTS:
                    connection.execute(statement)

            connection.close()

        except sqlite3.Error as exc:
            raise DatabaseError(
                f"Unable to initialize the database schema: {self.path}"
            ) from exc

    def applied_migrations(self) -> list[dict[str, Any]]:
        """Return the audit trail of applied migrations."""

        if not self.exists():
            return []

        try:
            connection = self._connect()

            rows = connection.execute(
                "SELECT version, name, applied_at, checksum "
                "FROM migrations ORDER BY version"
            ).fetchall()

            connection.close()

        except sqlite3.Error as exc:
            raise DatabaseError("Unable to read the migration log.") from exc

        return [dict(row) for row in rows]

    # --------------------------------------------------------------
    # Helpers
    # --------------------------------------------------------------

    def _existing_tables(self, connection: sqlite3.Connection) -> set[str]:
        rows = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()

        return {row[0] for row in rows}

    def _write_records(
        self,
        connection: sqlite3.Connection,
        table: str,
        records: Iterable[dict[str, Any]],
    ) -> int:
        """Insert records into a table, replacing existing rows by key."""

        key = _RECORD_KEY[table]
        written = 0

        for record in records:
            if not isinstance(record, dict):
                raise MigrationError(
                    f"{table} records must be JSON objects."
                )

            if key not in record:
                raise MigrationError(
                    f"{table} record is missing its key: {key}"
                )

            digest = content_digest(record)

            columns = {}

            for name in _COLUMNS[table]:
                if name == "data":
                    columns[name] = canonical_json(record)
                elif name == "digest":
                    columns[name] = digest
                else:
                    columns[name] = record.get(name)

            names = list(columns)
            placeholders = ", ".join("?" for _ in names)
            updates = ", ".join(f"{name} = ?" for name in names if name != key)

            connection.execute(
                f"INSERT INTO {table} ({', '.join(names)}) "
                f"VALUES ({placeholders}) "
                f"ON CONFLICT({key}) DO UPDATE SET {updates}",
                [columns[name] for name in names]
                + [columns[name] for name in names if name != key],
            )

            written += 1

        return written

    def _read_records(
        self,
        connection: sqlite3.Connection,
        table: str,
    ) -> list[dict[str, Any]]:
        rows = connection.execute(
            f"SELECT data FROM {table} ORDER BY {_RECORD_KEY[table]}"
        ).fetchall()

        return [json.loads(row[0]) for row in rows]

    def _counts(self, connection: sqlite3.Connection) -> dict[str, int]:
        counts = {}

        for table in TABLES:
            counts[table] = connection.execute(
                f"SELECT COUNT(*) FROM {table}"
            ).fetchone()[0]

        return counts


_COLUMNS: dict[str, tuple[str, ...]] = {
    "cases": (
        "case_id",
        "name",
        "status",
        "created_at",
        "updated_at",
        "data",
        "digest",
    ),
    "evidence": (
        "evidence_id",
        "case_id",
        "name",
        "category",
        "data",
        "digest",
    ),
    "timeline_events": (
        "event_id",
        "case_id",
        "event_timestamp",
        "event_type",
        "data",
        "digest",
    ),
    "findings": (
        "finding_id",
        "case_id",
        "title",
        "category",
        "severity",
        "status",
        "data",
        "digest",
    ),
    "iocs": (
        "ioc_id",
        "case_id",
        "indicator_type",
        "value",
        "status",
        "data",
        "digest",
    ),
    "reports": (
        "report_id",
        "case_id",
        "title",
        "generated_at",
        "data",
        "digest",
    ),
    "jobs": (
        "job_id",
        "case_id",
        "name",
        "kind",
        "state",
        "data",
        "digest",
    ),
}


class MigrationReport:
    """Structured result of one migration run."""

    def __init__(
        self,
        *,
        version: int,
        records: dict[str, int],
        cases: list[str],
        applied: bool,
    ) -> None:
        self.version = version
        self.records = records
        self.cases = cases
        self.applied = applied

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "applied": self.applied,
            "records": dict(self.records),
            "cases": list(self.cases),
        }

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return (
            f"MigrationReport(version={self.version}, "
            f"applied={self.applied}, records={self.records})"
        )


class MigrationManager:
    """Migrate case-scoped JSON manifests into SQLite and back."""

    def __init__(
        self,
        root: str | Path | None = None,
        database: Database | None = None,
    ) -> None:
        self.root = Path(root) if root is not None else Path(CASES_DIR)
        self.database = database if database is not None else Database()

    # --------------------------------------------------------------
    # JSON sources
    # --------------------------------------------------------------

    def _case_dirs(self) -> list[Path]:
        if not self.root.is_dir():
            raise MigrationError(f"Cases directory not found: {self.root}")

        return sorted(
            item for item in self.root.iterdir() if (
                item.is_dir() and (item / "case.json").is_file()
            )
        )

    @staticmethod
    def _read_json_list(path: Path) -> list[dict[str, Any]]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise MigrationError(
                f"Unable to read JSON source: {path}"
            ) from exc

        if not isinstance(data, list):
            raise MigrationError(f"JSON source must be a list: {path}")

        return data

    def _read_cases(self) -> list[dict[str, Any]]:
        records = []

        for case_dir in self._case_dirs():
            try:
                data = json.loads(
                    (case_dir / "case.json").read_text(encoding="utf-8")
                )
            except (OSError, json.JSONDecodeError) as exc:
                raise MigrationError(
                    f"Unable to read case metadata: {case_dir.name}"
                ) from exc

            if not isinstance(data, dict):
                raise MigrationError(
                    f"Case metadata must be an object: {case_dir.name}"
                )

            data.setdefault("case_id", case_dir.name)
            records.append(data)

        return records

    def _read_case_table(
        self,
        case_dir: Path,
        table: str,
    ) -> list[dict[str, Any]]:
        subdir, filename = _MANIFEST_LAYOUT[table]
        path = (
            case_dir / subdir / filename if subdir else case_dir / filename
        )

        if not path.is_file():
            return []

        return self._read_json_list(path)

    def _read_project_table(self, table: str) -> list[dict[str, Any]]:
        subdir, filename = _MANIFEST_LAYOUT[table]
        path = self.root.parent / subdir / filename

        if not path.is_file():
            return []

        return self._read_json_list(path)

    # --------------------------------------------------------------
    # Migration
    # --------------------------------------------------------------

    def migrate(self, *, force: bool = False) -> MigrationReport:
        """Mirror JSON data into SQLite.

        Running the same migration twice is a no-op unless `force` is
        set, which re-copies the current JSON state into the database.
        """

        database = self.database
        applied = database.applied_migrations()

        if any(item["version"] == SCHEMA_VERSION for item in applied) and not force:
            return MigrationReport(
                version=SCHEMA_VERSION,
                records=self._stored_counts(),
                cases=[case.name for case in self._case_dirs()],
                applied=False,
            )

        database.ensure_schema()

        cases = self._read_cases()
        case_dirs = self._case_dirs()

        counts = {table: 0 for table in TABLES}

        try:
            connection = database._connect()

            with connection:
                counts["cases"] = database._write_records(
                    connection, "cases", cases
                )

                for table in TABLES:
                    if table == "cases":
                        continue

                    records: list[dict[str, Any]] = []

                    for case_dir in case_dirs:
                        records.extend(
                            self._read_case_table(case_dir, table)
                        )

                    counts[table] = database._write_records(
                        connection, table, records
                    )

                if not any(
                    item["version"] == SCHEMA_VERSION
                    for item in database.applied_migrations()
                ):
                    connection.execute(
                        "INSERT INTO migrations "
                        "(version, name, applied_at, checksum) "
                        "VALUES (?, ?, ?, ?)",
                        (
                            SCHEMA_VERSION,
                            "json-to-sqlite-mirror",
                            datetime.now(timezone.utc).isoformat(),
                            content_digest({"schema": SCHEMA_VERSION}),
                        ),
                    )

            connection.close()

        except sqlite3.Error as exc:
            raise MigrationError(
                f"Unable to write to the database: {database.path}"
            ) from exc

        return MigrationReport(
            version=SCHEMA_VERSION,
            records=counts,
            cases=[case.name for case in case_dirs],
            applied=True,
        )

    def _stored_counts(self) -> dict[str, int]:
        database = self.database

        if not database.exists():
            return {table: 0 for table in TABLES}

        connection = database._connect()

        try:
            counts = database._counts(connection)
        finally:
            connection.close()

        return counts

    # --------------------------------------------------------------
    # Verification
    # --------------------------------------------------------------

    def verify(self) -> dict[str, Any]:
        """Compare the database contents with the JSON sources."""

        database = self.database

        if not database.exists():
            raise DatabaseNotFoundError(
                f"Database not found: {database.path}"
            )

        connection = database._connect()

        try:
            counts = database._counts(connection)

            mismatches: dict[str, Any] = {}

            for table in TABLES:
                expected = self._expected_records(table)
                actual = {
                    record[_RECORD_KEY[table]]: record
                    for record in database._read_records(connection, table)
                }

                expected_ids = [record[_RECORD_KEY[table]] for record in expected]

                missing = [
                    key for key in expected_ids if key not in actual
                ]
                unexpected = sorted(set(actual) - set(expected_ids))

                changed = [
                    key
                    for key in expected_ids
                    if key in actual
                    and content_digest(actual[key]) != content_digest(
                        self._find(expected, key, table)
                    )
                ]

                # Projected columns are checked alongside the stored JSON
                # document so that a tampered summary column is detectable
                # even when the JSON blob is untouched.
                projected: list[str] = []

                for key in expected_ids:
                    if key not in actual:
                        continue

                    source = self._find(expected, key, table)
                    row = connection.execute(
                        f"SELECT * FROM {table} "
                        f"WHERE {_RECORD_KEY[table]} = ?",
                        (key,),
                    ).fetchone()

                    if row is None:
                        continue

                    for name in _COLUMNS[table]:
                        if name in {"data", "digest"}:
                            continue

                        if row[name] != source.get(name):
                            projected.append(f"{key}:{name}")
                            break

                stale_digests = [
                    key
                    for key in expected_ids
                    if key in actual
                    and connection.execute(
                        f"SELECT digest FROM {table} "
                        f"WHERE {_RECORD_KEY[table]} = ?",
                        (key,),
                    ).fetchone()[0]
                    != content_digest(actual[key])
                ]

                if any(
                    (missing, unexpected, changed, stale_digests, projected)
                ):
                    mismatches[table] = {
                        "missing": missing,
                        "unexpected": unexpected,
                        "changed": changed,
                        "stale_digests": stale_digests,
                        "projected_columns": projected,
                    }

        finally:
            connection.close()

        expected_counts = {
            table: len(self._expected_records(table)) for table in TABLES
        }

        return {
            "database": str(database.path),
            "schema_version": SCHEMA_VERSION,
            "consistent": not mismatches,
            "counts": {
                "database": counts,
                "json": expected_counts,
            },
            "mismatches": mismatches,
        }

    def _expected_records(self, table: str) -> list[dict[str, Any]]:
        if table == "cases":
            return self._read_cases()

        records: list[dict[str, Any]] = []

        for case_dir in self._case_dirs():
            records.extend(self._read_case_table(case_dir, table))

        return records

    @staticmethod
    def _find(
        records: list[dict[str, Any]],
        key: str,
        table: str,
    ) -> dict[str, Any]:
        identifier = _RECORD_KEY[table]

        return next(
            record for record in records if record[identifier] == key
        )

    # --------------------------------------------------------------
    # Backup and rollback
    # --------------------------------------------------------------

    def backup(self, destination: str | Path) -> Path:
        """Copy the database to a destination and return that path."""

        database = self.database

        if not database.exists():
            raise DatabaseNotFoundError(
                f"Database not found: {database.path}"
            )

        target = Path(destination)
        target.parent.mkdir(parents=True, exist_ok=True)

        try:
            shutil.copy2(database.path, target)
        except OSError as exc:
            raise DatabaseError(
                f"Unable to back up the database: {target}"
            ) from exc

        return target

    def rollback(self, case_id: str | None = None) -> dict[str, int]:
        """Export database rows back into JSON manifests.

        The database file is never deleted, and only manifests for the
        restored records are rewritten.
        """

        database = self.database

        if not database.exists():
            raise DatabaseNotFoundError(
                f"Database not found: {database.path}"
            )

        connection = database._connect()

        restored: dict[str, int] = {table: 0 for table in TABLES}

        try:
            for table in TABLES:
                records = database._read_records(connection, table)

                if case_id is not None and table in _CASE_SCOPED:
                    records = [
                        record
                        for record in records
                        if record.get("case_id") == case_id
                    ]
                elif case_id is not None and table == "cases":
                    records = [
                        record
                        for record in records
                        if record.get("case_id") == case_id
                    ]

                self._write_json(table, records)
                restored[table] = len(records)

        finally:
            connection.close()

        return restored

    _CASE_ID_RE = re.compile(r"^CASE-[A-Z0-9_-]+$")

    def _safe_case_path(self, case_id: Any, subdir: str) -> Path | None:
        """Resolve a case directory inside the cases root.

        Database content is untrusted: a forged or hand-edited row can
        carry a case ID containing traversal sequences. Such a row is
        rejected rather than written outside the cases root.
        """

        if not isinstance(case_id, str) or not self._CASE_ID_RE.fullmatch(
            case_id
        ):
            return None

        directory = (self.root / case_id / subdir).resolve()

        try:
            root = self.root.resolve()
        except OSError:
            return None

        if directory.parent != root or directory.name != case_id:
            return None

        return directory

    def _write_json(self, table: str, records: list[dict[str, Any]]) -> None:
        if table == "cases":
            written = 0

            for record in records:
                directory = self._safe_case_path(record.get("case_id"), "")

                if directory is None:
                    continue

                directory.mkdir(parents=True, exist_ok=True)
                path = directory / "case.json"
                path.write_text(
                    json.dumps(record, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
                written += 1

            if written != len(records):
                raise MigrationError(
                    "Refusing to restore case metadata for records whose "
                    "case ID is outside the cases root."
                )

            return

        subdir, filename = _MANIFEST_LAYOUT[table]
        grouped: dict[str, list[dict[str, Any]]] = {}
        rejected: list[str] = []

        for record in records:
            case_id = record.get("case_id")

            if not isinstance(case_id, str) or not self._CASE_ID_RE.fullmatch(
                case_id
            ):
                rejected.append(str(case_id))
                continue

            grouped.setdefault(case_id, []).append(record)

        if rejected:
            raise MigrationError(
                "Refusing to restore records whose case ID is outside the "
                "cases root: " + ", ".join(sorted(set(rejected)))
            )

        for case_id, items in grouped.items():
            directory = self.root / case_id / subdir
            directory.mkdir(parents=True, exist_ok=True)
            path = directory / filename

            path.write_text(
                json.dumps(items, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )

    # --------------------------------------------------------------
    # Diagnostics
    # --------------------------------------------------------------

    def summary(self) -> dict[str, Any]:
        """Return database and migration state."""

        return {
            "database": str(self.database.path),
            "exists": self.database.exists(),
            "schema_version": SCHEMA_VERSION,
            "counts": self._stored_counts(),
            "migrations": self.database.applied_migrations(),
        }

    def vacuum(self) -> None:
        """Compact the database file in place."""

        if not self.database.exists():
            raise DatabaseNotFoundError(
                f"Database not found: {self.database.path}"
            )

        try:
            connection = self.database._connect()
            connection.execute("VACUUM")
            connection.close()
        except sqlite3.Error as exc:
            raise DatabaseError("Unable to compact the database.") from exc


__all__ = [
    "DEFAULT_DB_PATH",
    "Database",
    "DatabaseError",
    "DatabaseNotFoundError",
    "MigrationError",
    "MigrationManager",
    "MigrationReport",
    "SCHEMA_VERSION",
    "TABLES",
    "canonical_json",
    "content_digest",
]

