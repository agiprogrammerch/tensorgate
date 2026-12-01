"""TensorGate Phase 17 — database migration tests."""

import json
import sqlite3

import pytest

from core.cases import CaseManager
from core.database import (
    Database,
    DatabaseError,
    DatabaseNotFoundError,
    MigrationError,
    MigrationManager,
    content_digest,
    canonical_json,
)
from core.evidence import EvidenceManager
from core.findings import FindingsManager
from core.iocs import IOCManager
from core.jobs import JobManager
from core.reports import ReportEngine
from core.timeline import TimelineManager


MIGRATION_CASE = "CASE-17-MIGRATION"
OTHER_CASE = "CASE-17-OTHER"


@pytest.fixture
def workspace(tmp_path):
    root = tmp_path / "cases"
    cases = CaseManager(root)
    cases.create("Migration Case", case_id=MIGRATION_CASE)
    cases.create("Other Case", case_id=OTHER_CASE)
    return tmp_path


@pytest.fixture
def populated(workspace):
    root = workspace / "cases"
    evidence = EvidenceManager(root)
    timeline = TimelineManager(root)
    findings = FindingsManager(root)
    iocs = IOCManager(root)
    reports = ReportEngine(root)

    artifact = workspace / "artifact.bin"
    artifact.write_bytes(b"tensorgate database fixture")
    evidence_record = evidence.register(MIGRATION_CASE, artifact)

    event = timeline.add(
        MIGRATION_CASE,
        "2026-11-20T09:15:00Z",
        "execution",
        "sysmon",
        "Encoded PowerShell command executed.",
        evidence_ids=[evidence_record.evidence_id],
    )

    finding = findings.add(
        MIGRATION_CASE,
        "Suspicious execution",
        "An encoded PowerShell command was observed.",
        "process_activity",
        "high",
        0.9,
        evidence_ids=[evidence_record.evidence_id],
        timeline_event_ids=[event.event_id],
        metadata={"source": "edr"},
    )

    ioc = iocs.add(
        MIGRATION_CASE,
        "ipv4",
        "192.0.2.10",
        0.8,
        evidence_ids=[evidence_record.evidence_id],
        finding_ids=[finding.finding_id],
    )

    report = reports.generate(MIGRATION_CASE, title="Migration report")

    other_finding = findings.add(
        OTHER_CASE,
        "Other case finding",
        "Belongs to a different case.",
        "test",
        "low",
        0.4,
    )

    return {
        "root": root,
        "evidence": evidence_record,
        "event": event,
        "finding": finding,
        "ioc": ioc,
        "report": report,
        "other_finding": other_finding,
    }


@pytest.fixture
def database(workspace):
    return Database(workspace / "tensorgate-cases.db")


@pytest.fixture
def migrations(populated, database):
    return MigrationManager(populated["root"], database)


# ==============================================================
# Canonical JSON and digests
# ==============================================================

def test_canonical_json_is_stable():
    first = {"b": 1, "a": 2}
    second = {"a": 2, "b": 1}

    assert canonical_json(first) == canonical_json(second)
    assert canonical_json(first) == '{"a":2,"b":1}'


def test_content_digest_ignores_key_order():
    assert content_digest({"a": 1, "b": 2}) == content_digest({"b": 2, "a": 1})


def test_content_digest_changes_with_content():
    assert content_digest({"a": 1}) != content_digest({"a": 2})


# ==============================================================
# Schema management
# ==============================================================

def test_ensure_schema_creates_tables(database):
    database.ensure_schema()

    connection = sqlite3.connect(str(database.path))
    tables = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
    }
    connection.close()

    assert "cases" in tables
    assert "migrations" in tables
    assert "findings" in tables
    assert "iocs" in tables


def test_ensure_schema_is_idempotent(database):
    database.ensure_schema()
    database.ensure_schema()

    assert database.exists() is True


def test_applied_migrations_empty_for_new_database(database):
    assert database.applied_migrations() == []


def test_applied_migrations_are_recorded(migrations, database):
    migrations.migrate()

    records = database.applied_migrations()

    assert len(records) == 1
    assert records[0]["version"] == 1
    assert records[0]["name"] == "json-to-sqlite-mirror"


def test_database_exists_reports_accurately(database):
    assert database.exists() is False

    database.ensure_schema()

    assert database.exists() is True


# ==============================================================
# Migration
# ==============================================================

def test_migrate_mirrors_all_records(migrations):
    report = migrations.migrate()

    assert report.applied is True
    assert report.records["cases"] == 2
    assert report.records["evidence"] == 1
    assert report.records["timeline_events"] == 1
    assert report.records["findings"] == 2
    assert report.records["iocs"] == 1
    assert report.records["reports"] == 1
    assert report.cases == [MIGRATION_CASE, OTHER_CASE]


def test_migrate_is_read_only_with_respect_to_json(populated, migrations):
    case_dir = populated["root"] / MIGRATION_CASE
    relative_paths = [
        "case.json",
        "findings/manifest.json",
        "iocs/manifest.json",
        "timeline/events.json",
        "evidence/manifest.json",
        "reports/manifest.json",
    ]

    before = {
        relative: (case_dir / relative).read_text(encoding="utf-8")
        for relative in relative_paths
    }

    # Report artifacts must remain byte-identical as well.
    report_dir = case_dir / "reports" / populated["report"].report_id
    report_before = {
        item.name: item.read_bytes() for item in report_dir.iterdir()
    }

    migrations.migrate()

    for relative, contents in before.items():
        assert (case_dir / relative).read_text(encoding="utf-8") == contents

    assert {
        item.name: item.read_bytes() for item in report_dir.iterdir()
    } == report_before


def test_migrate_is_idempotent(migrations):
    first = migrations.migrate()
    second = migrations.migrate()

    assert first.applied is True
    assert second.applied is False
    assert first.records == second.records


def test_migrate_force_reapplies(migrations):
    migrations.migrate()
    forced = migrations.migrate(force=True)

    assert forced.applied is True
    assert forced.records["findings"] == 2


def test_migrate_reports_counts_in_the_database(migrations):
    migrations.migrate()

    counts = migrations._stored_counts()

    assert counts["cases"] == 2
    assert counts["findings"] == 2


def test_migrate_rejects_missing_cases_directory(tmp_path):
    migrations = MigrationManager(tmp_path / "absent", Database(tmp_path / "x.db"))

    with pytest.raises(MigrationError):
        migrations.migrate()


def test_migrate_rejects_corrupt_case_metadata(tmp_path):
    root = tmp_path / "cases"
    case_dir = root / MIGRATION_CASE
    case_dir.mkdir(parents=True)
    (case_dir / "case.json").write_text("{broken", encoding="utf-8")

    migrations = MigrationManager(root, Database(tmp_path / "x.db"))

    with pytest.raises(MigrationError):
        migrations.migrate()


def test_migrate_rejects_non_object_case_metadata(tmp_path):
    root = tmp_path / "cases"
    case_dir = root / MIGRATION_CASE
    case_dir.mkdir(parents=True)
    (case_dir / "case.json").write_text("[]", encoding="utf-8")

    migrations = MigrationManager(root, Database(tmp_path / "x.db"))

    with pytest.raises(MigrationError):
        migrations.migrate()


def test_migrate_rejects_corrupt_manifest(populated, migrations):
    (populated["root"] / MIGRATION_CASE / "findings" / "manifest.json").write_text(
        "{broken", encoding="utf-8"
    )

    with pytest.raises(MigrationError):
        migrations.migrate()


def test_migrate_rejects_non_list_manifest(populated, migrations):
    (populated["root"] / MIGRATION_CASE / "findings" / "manifest.json").write_text(
        '{"not": "a list"}', encoding="utf-8"
    )

    with pytest.raises(MigrationError):
        migrations.migrate()


def test_migrate_keeps_cases_isolated(migrations, populated):
    migrations.migrate()

    connection = migrations.database._connect()
    try:
        rows = connection.execute(
            "SELECT case_id FROM findings ORDER BY finding_id"
        ).fetchall()
        case_ids = {row[0] for row in rows}
    finally:
        connection.close()

    assert case_ids == {MIGRATION_CASE, OTHER_CASE}


def test_migrate_stores_full_records(migrations, populated):
    migrations.migrate()

    connection = migrations.database._connect()
    try:
        row = connection.execute(
            "SELECT data, digest FROM findings WHERE finding_id = ?",
            (populated["finding"].finding_id,),
        ).fetchone()
    finally:
        connection.close()

    stored = json.loads(row[0])

    assert stored["title"] == populated["finding"].title
    assert stored["severity"] == "high"
    assert stored["metadata"] == {"source": "edr"}
    assert row[1] == content_digest(stored)


def test_migrate_reports_errors_on_database_failure(
    populated, database, monkeypatch
):
    migrations = MigrationManager(populated["root"], database)

    def failing_write(*args, **kwargs):
        raise sqlite3.OperationalError("disk failure")

    monkeypatch.setattr(database, "_write_records", failing_write)

    with pytest.raises(MigrationError):
        migrations.migrate()


# ==============================================================
# Verification
# ==============================================================

def test_verify_accepts_a_clean_migration(migrations):
    migrations.migrate()
    result = migrations.verify()

    assert result["consistent"] is True
    assert result["mismatches"] == {}
    assert result["counts"]["database"] == result["counts"]["json"]


def test_verify_requires_a_database(migrations):
    with pytest.raises(DatabaseNotFoundError):
        migrations.verify()


def test_verify_detects_missing_records(migrations, populated, database):
    migrations.migrate()

    connection = sqlite3.connect(str(database.path))
    connection.execute(
        "DELETE FROM findings WHERE finding_id = ?",
        (populated["finding"].finding_id,),
    )
    connection.commit()
    connection.close()

    result = migrations.verify()

    assert result["consistent"] is False
    assert populated["finding"].finding_id in result["mismatches"]["findings"][
        "missing"
    ]


def test_verify_detects_extra_records(migrations, populated, database):
    migrations.migrate()

    connection = sqlite3.connect(str(database.path))
    connection.execute(
        "INSERT INTO findings (finding_id, case_id, title, category, "
        "severity, status, data, digest) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "FND-FFFFFFFFFFFFFFFF",
            MIGRATION_CASE,
            "Injected",
            "test",
            "low",
            "open",
            canonical_json({"finding_id": "FND-FFFFFFFFFFFFFFFF"}),
            content_digest({"finding_id": "FND-FFFFFFFFFFFFFFFF"}),
        ),
    )
    connection.commit()
    connection.close()

    result = migrations.verify()

    assert result["consistent"] is False
    assert "FND-FFFFFFFFFFFFFFFF" in result["mismatches"]["findings"][
        "unexpected"
    ]


def test_verify_detects_changed_data(migrations, populated, database):
    migrations.migrate()

    connection = sqlite3.connect(str(database.path))
    changed = json.dumps(
        {
            "finding_id": populated["finding"].finding_id,
            "case_id": MIGRATION_CASE,
            "title": "Tampered title",
        }
    )
    connection.execute(
        "UPDATE findings SET data = ?, title = ? WHERE finding_id = ?",
        (changed, "Tampered title", populated["finding"].finding_id),
    )
    connection.commit()
    connection.close()

    result = migrations.verify()

    assert result["consistent"] is False
    assert populated["finding"].finding_id in result["mismatches"]["findings"][
        "changed"
    ]


def test_verify_detects_tampered_projected_column(
    migrations, populated, database
):
    migrations.migrate()

    connection = sqlite3.connect(str(database.path))
    connection.execute(
        "UPDATE timeline_events SET event_timestamp = ? "
        "WHERE event_id = ?",
        ("1999-01-01T00:00:00Z", populated["event"].event_id),
    )
    connection.commit()
    connection.close()

    result = migrations.verify()

    assert result["consistent"] is False
    flagged = result["mismatches"]["timeline_events"]["projected_columns"]

    assert any(
        item == f"{populated['event'].event_id}:event_timestamp"
        for item in flagged
    )


def test_verify_detects_stale_digests(migrations, populated, database):
    migrations.migrate()

    connection = sqlite3.connect(str(database.path))
    connection.execute(
        "UPDATE findings SET digest = ? WHERE finding_id = ?",
        ("0" * 64, populated["finding"].finding_id),
    )
    connection.commit()
    connection.close()

    result = migrations.verify()

    assert result["consistent"] is False
    assert populated["finding"].finding_id in result["mismatches"]["findings"][
        "stale_digests"
    ]


def test_verify_after_new_records_detects_the_gap(migrations, populated):
    migrations.migrate()

    FindingsManager(populated["root"]).add(
        MIGRATION_CASE,
        "Added after migration",
        "This finding is not yet in the database.",
        "test",
        "low",
        0.5,
    )

    result = migrations.verify()

    assert result["consistent"] is False
    assert result["counts"]["json"]["findings"] == (
        result["counts"]["database"]["findings"] + 1
    )

    # Re-migrating closes the gap.
    migrations.migrate(force=True)

    assert migrations.verify()["consistent"] is True


# ==============================================================
# Backup and rollback
# ==============================================================

def test_backup_copies_the_database(migrations, workspace):
    migrations.migrate()
    destination = migrations.backup(workspace / "backups" / "copy.db")

    assert destination.is_file()
    assert destination.stat().st_size == migrations.database.path.stat().st_size


def test_backup_requires_a_database(migrations):
    with pytest.raises(DatabaseNotFoundError):
        migrations.backup("/tmp/tensorgate-backup.db")


def test_rollback_restores_json_manifests(migrations, populated, database):
    migrations.migrate()

    finding = populated["finding"]
    manifest_path = (
        populated["root"] / MIGRATION_CASE / "findings" / "manifest.json"
    )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest[0]["title"] = "Damaged by hand"
    manifest_path.write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )

    counts = migrations.rollback()

    assert counts["findings"] == 2
    restored = json.loads(manifest_path.read_text(encoding="utf-8"))

    assert restored[0]["title"] == finding.title
    assert restored[0]["description"] == finding.description


def test_rollback_keeps_the_database(migrations, populated, database):
    migrations.migrate()
    migrations.rollback()

    assert database.exists() is True


def test_rollback_restores_every_table(migrations, populated):
    migrations.migrate()

    counts = migrations.rollback()

    assert counts["cases"] == 2
    assert counts["evidence"] == 1
    assert counts["timeline_events"] == 1
    assert counts["findings"] == 2
    assert counts["iocs"] == 1
    assert counts["reports"] == 1


def test_rollback_supports_case_scoped_restore(migrations, populated):
    migrations.migrate()

    other_manifest = (
        populated["root"] / OTHER_CASE / "findings" / "manifest.json"
    )
    other_manifest.write_text("[]", encoding="utf-8")

    counts = migrations.rollback(case_id=OTHER_CASE)

    assert counts["findings"] == 1
    restored = json.loads(other_manifest.read_text(encoding="utf-8"))

    assert restored[0]["finding_id"] == populated["other_finding"].finding_id


def test_rollback_without_case_restores_all_cases(migrations, populated):
    migrations.migrate()

    for case_id in (MIGRATION_CASE, OTHER_CASE):
        (populated["root"] / case_id / "findings" / "manifest.json").write_text(
            "[]", encoding="utf-8"
        )

    counts = migrations.rollback()

    assert counts["findings"] == 2

    for case_id in (MIGRATION_CASE, OTHER_CASE):
        restored = json.loads(
            (populated["root"] / case_id / "findings" / "manifest.json").read_text(
                encoding="utf-8"
            )
        )
        assert restored


def test_rollback_requires_a_database(migrations):
    with pytest.raises(DatabaseNotFoundError):
        migrations.rollback()


# ==============================================================
# Diagnostics
# ==============================================================

def test_summary(migrations, database):
    migrations.migrate()
    summary = migrations.summary()

    assert summary["database"] == str(database.path)
    assert summary["exists"] is True
    assert summary["schema_version"] == 1
    assert summary["counts"]["cases"] == 2
    assert len(summary["migrations"]) == 1


def test_summary_for_a_missing_database(migrations):
    summary = migrations.summary()

    assert summary["exists"] is False
    assert all(count == 0 for count in summary["counts"].values())


def test_vacuum_compacts_the_database(migrations):
    migrations.migrate()
    migrations.vacuum()

    assert migrations.database.exists() is True


def test_vacuum_requires_a_database(migrations):
    with pytest.raises(DatabaseNotFoundError):
        migrations.vacuum()


# ==============================================================
# Job and report migration
# ==============================================================

def test_jobs_migrate(populated, migrations):
    manager = JobManager(populated["root"])
    job = manager.submit(MIGRATION_CASE, "Sample", ["python3", "-c", "print('x')"])
    manager.execute(MIGRATION_CASE, job.job_id)

    report = migrations.migrate(force=True)

    assert report.records["jobs"] == 1

    connection = migrations.database._connect()
    try:
        row = connection.execute(
            "SELECT state, kind FROM jobs WHERE job_id = ?",
            (job.job_id,),
        ).fetchone()
    finally:
        connection.close()

    assert row[0] == "succeeded"
    assert row[1] == "process"


def test_reports_migrate_with_their_payload(populated, migrations):
    migrations.migrate()

    connection = migrations.database._connect()
    try:
        row = connection.execute(
            "SELECT data FROM reports WHERE report_id = ?",
            (populated["report"].report_id,),
        ).fetchone()
    finally:
        connection.close()

    stored = json.loads(row[0])

    assert stored["title"] == populated["report"].title
    assert stored["counts"]["findings"] >= 1


def test_migration_survives_an_empty_cases_root(tmp_path):
    root = tmp_path / "cases"
    root.mkdir()

    migrations = MigrationManager(root, Database(tmp_path / "empty.db"))
    report = migrations.migrate()

    assert report.records["cases"] == 0
    assert migrations.verify()["consistent"] is True


# ==============================================================
# Dependency discipline
# ==============================================================

def test_database_module_uses_only_standard_library():
    import ast
    import sys
    from pathlib import Path

    path = Path(__file__).resolve().parent.parent / "core" / "database.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))

    roots = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                roots.add(node.module.split(".")[0])

    third_party = roots - set(sys.stdlib_module_names) - {"core"}

    assert third_party == set(), sorted(third_party)



# ==============================================================
# Untrusted database content (path traversal)
# ==============================================================


def _forge_finding(db, case_id_payload):
    import sqlite3

    connection = sqlite3.connect(str(db.path))
    connection.execute(
        "INSERT INTO findings (finding_id, case_id, title, category, "
        "severity, status, data, digest) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "FND-0000000000000000",
            populated_finding_case,
            "Forged",
            "test",
            "low",
            "open",
            canonical_json(
                {
                    "finding_id": "FND-0000000000000000",
                    "case_id": case_id_payload,
                    "title": "Forged",
                }
            ),
            content_digest({"finding_id": "FND-0000000000000000"}),
        ),
    )
    connection.commit()
    connection.close()


populated_finding_case = None


@pytest.fixture
def populated_finding_case_value(populated):
    """Expose the case ID used by the traversal tests."""

    global populated_finding_case

    populated_finding_case = MIGRATION_CASE
    return MIGRATION_CASE


@pytest.mark.parametrize(
    "forged_case_id",
    [
        "../../escaped",
        "../escaped",
        "/etc",
        "CASE-../escape",
        "",
    ],
)
def test_rollback_refuses_case_ids_outside_the_root(
    populated, database, populated_finding_case_value, forged_case_id, tmp_path
):
    """A forged case ID must never be written outside the cases root."""

    migrations = MigrationManager(populated["root"], database)
    migrations.migrate()

    _forge_finding(database, forged_case_id)

    outside = tmp_path.parent.parent / "escaped-shadow"

    with pytest.raises(MigrationError):
        migrations.rollback()

    assert not outside.exists()


def test_legitimate_rollback_is_unaffected(populated, database):
    """Bounded validation must not break a genuine restore."""

    migrations = MigrationManager(populated["root"], database)
    migrations.migrate()

    manifest = populated["root"] / MIGRATION_CASE / "findings" / "manifest.json"
    manifest.write_text("[]", encoding="utf-8")

    counts = migrations.rollback()

    assert counts["findings"] == 2
    restored = json.loads(manifest.read_text(encoding="utf-8"))

    # Only this case's finding belongs in this manifest.
    assert [item["finding_id"] for item in restored] == [
        populated["finding"].finding_id,
    ]

    other_manifest = (
        populated["root"] / OTHER_CASE / "findings" / "manifest.json"
    )
    other_restored = json.loads(other_manifest.read_text(encoding="utf-8"))

    assert [item["finding_id"] for item in other_restored] == [
        populated["other_finding"].finding_id,
    ]
