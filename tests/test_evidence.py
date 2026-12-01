from pathlib import Path

import pytest

from core.cases import CaseManager
from core.evidence import (
    EvidenceCaseNotFoundError,
    EvidenceManager,
    InvalidEvidenceError,
)


def make_case(tmp_path):
    cases = tmp_path / "cases"
    manager = CaseManager(cases)

    case = manager.create(
        "Evidence Test",
        case_id="CASE-10D-EVIDENCE",
    )

    return case, EvidenceManager(cases)


def test_evidence_directory(tmp_path):
    case, manager = make_case(tmp_path)

    evidence_dir = manager.evidence_dir(case.case_id)

    assert evidence_dir.is_dir()
    assert evidence_dir.name == "evidence"


def test_missing_case_rejected(tmp_path):
    manager = EvidenceManager(tmp_path / "cases")

    with pytest.raises(EvidenceCaseNotFoundError):
        manager.evidence_dir("CASE-10D-MISSING")


def test_register_copies_artifact(tmp_path):
    case, manager = make_case(tmp_path)

    source = tmp_path / "scan.txt"
    source.write_text("TensorGate evidence\n")

    record = manager.register(
        case.case_id,
        source,
        category="scan",
    )

    assert record.case_id == case.case_id
    assert record.name == "scan.txt"
    assert record.category == "scan"
    assert record.size_bytes == source.stat().st_size
    assert len(record.sha256) == 64
    assert Path(record.path).is_file()
    assert Path(record.path).read_text() == source.read_text()


def test_manifest_persists(tmp_path):
    case, manager = make_case(tmp_path)

    source = tmp_path / "artifact.log"
    source.write_text("test artifact")

    record = manager.register(case.case_id, source)

    manifest = manager.manifest_path(case.case_id)

    assert manifest.is_file()

    records = manager.list(case.case_id)

    assert len(records) == 1
    assert records[0].evidence_id == record.evidence_id


def test_registration_is_idempotent(tmp_path):
    case, manager = make_case(tmp_path)

    source = tmp_path / "same.txt"
    source.write_text("same content")

    first = manager.register(case.case_id, source)
    second = manager.register(case.case_id, source)

    assert first.evidence_id == second.evidence_id
    assert len(manager.list(case.case_id)) == 1


def test_get_evidence(tmp_path):
    case, manager = make_case(tmp_path)

    source = tmp_path / "report.log"
    source.write_text("report")

    record = manager.register(case.case_id, source)

    loaded = manager.get(case.case_id, record.evidence_id)

    assert loaded == record


def test_category_filter(tmp_path):
    case, manager = make_case(tmp_path)

    scan = tmp_path / "scan.txt"
    scan.write_text("scan")

    log = tmp_path / "activity.log"
    log.write_text("activity")

    manager.register(case.case_id, scan, category="scan")
    manager.register(case.case_id, log, category="log")

    scans = manager.list(case.case_id, category="scan")

    assert len(scans) == 1
    assert scans[0].category == "scan"


def test_sha256_verification(tmp_path):
    case, manager = make_case(tmp_path)

    source = tmp_path / "integrity.txt"
    source.write_text("immutable evidence")

    record = manager.register(case.case_id, source)

    assert manager.verify(case.case_id, record.evidence_id) is True


def test_sha256_detects_tampering(tmp_path):
    case, manager = make_case(tmp_path)

    source = tmp_path / "tamper.txt"
    source.write_text("original")

    record = manager.register(case.case_id, source)

    Path(record.path).write_text("modified")

    assert manager.verify(case.case_id, record.evidence_id) is False


def test_empty_category_rejected(tmp_path):
    case, manager = make_case(tmp_path)

    source = tmp_path / "bad.txt"
    source.write_text("bad")

    with pytest.raises(InvalidEvidenceError):
        manager.register(case.case_id, source, category="   ")


def test_missing_source_rejected(tmp_path):
    case, manager = make_case(tmp_path)

    with pytest.raises(InvalidEvidenceError):
        manager.register(
            case.case_id,
            tmp_path / "does-not-exist.txt",
        )


def test_source_is_not_modified(tmp_path):
    case, manager = make_case(tmp_path)

    source = tmp_path / "original.txt"
    source.write_text("original evidence")

    before = source.read_bytes()

    manager.register(case.case_id, source)

    assert source.read_bytes() == before
