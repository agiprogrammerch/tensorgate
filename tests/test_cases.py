"""Tests for TensorGate Case Manager."""

import json

import pytest

from core.cases import (
    CLOSED,
    OPEN,
    CaseManager,
    CaseNotFoundError,
    DuplicateCaseError,
    InvalidCaseError,
    CaseRecord,
)


def test_create_case_persists_metadata(tmp_path):
    manager = CaseManager(tmp_path)

    case = manager.create(
        "Home Lab Investigation",
        primary_target="192.168.1.10",
    )

    assert case.case_id.startswith("CASE-")
    assert case.name == "Home Lab Investigation"
    assert case.status == OPEN
    assert case.primary_target == "192.168.1.10"
    assert case.targets == ["192.168.1.10"]

    metadata = tmp_path / case.case_id / "case.json"

    assert metadata.is_file()

    saved = json.loads(metadata.read_text(encoding="utf-8"))

    assert saved["case_id"] == case.case_id
    assert saved["name"] == "Home Lab Investigation"


def test_create_case_with_explicit_id(tmp_path):
    manager = CaseManager(tmp_path)

    case = manager.create(
        "Explicit ID",
        case_id="CASE-TEST-001",
    )

    assert case.case_id == "CASE-TEST-001"
    assert manager.exists("case-test-001")


def test_duplicate_case_is_rejected(tmp_path):
    manager = CaseManager(tmp_path)

    manager.create(
        "First",
        case_id="CASE-DUPLICATE",
    )

    with pytest.raises(DuplicateCaseError):
        manager.create(
            "Second",
            case_id="CASE-DUPLICATE",
        )


def test_get_case_roundtrip(tmp_path):
    manager = CaseManager(tmp_path)

    created = manager.create(
        "Roundtrip",
        primary_target="10.0.0.5",
        targets=["10.0.0.6", "10.0.0.7"],
        case_id="CASE-ROUNDTRIP",
    )

    loaded = manager.get("case-roundtrip")

    assert loaded.to_dict() == created.to_dict()
    assert loaded.case_id == "CASE-ROUNDTRIP"
    assert loaded.primary_target == "10.0.0.5"
    assert loaded.targets == [
        "10.0.0.5",
        "10.0.0.6",
        "10.0.0.7",
    ]


def test_missing_case_is_rejected(tmp_path):
    manager = CaseManager(tmp_path)

    with pytest.raises(CaseNotFoundError):
        manager.get("CASE-MISSING")


def test_targets_are_deduplicated(tmp_path):
    manager = CaseManager(tmp_path)

    case = manager.create(
        "Targets",
        targets=[
            "192.168.1.10",
            "192.168.1.10",
            "192.168.1.11",
            "192.168.1.11",
        ],
        case_id="CASE-TARGETS",
    )

    assert case.targets == [
        "192.168.1.10",
        "192.168.1.11",
    ]


def test_add_target(tmp_path):
    manager = CaseManager(tmp_path)

    case = manager.create(
        "Target Add",
        case_id="CASE-ADD-TARGET",
    )

    updated = manager.add_target(
        case.case_id,
        "example.internal",
    )

    assert updated.targets == ["example.internal"]


def test_add_target_primary_reorders_targets(tmp_path):
    manager = CaseManager(tmp_path)

    case = manager.create(
        "Primary Target",
        targets=["10.0.0.1", "10.0.0.2"],
        primary_target="10.0.0.1",
        case_id="CASE-PRIMARY",
    )

    updated = manager.add_target(
        case.case_id,
        "10.0.0.2",
        primary=True,
    )

    assert updated.primary_target == "10.0.0.2"
    assert updated.targets == ["10.0.0.2", "10.0.0.1"]


def test_close_case(tmp_path):
    manager = CaseManager(tmp_path)

    case = manager.create(
        "Close Me",
        case_id="CASE-CLOSE",
    )

    closed = manager.close(case.case_id)

    assert closed.status == CLOSED
    assert manager.get(case.case_id).status == CLOSED


def test_list_cases_returns_newest_first(tmp_path):
    manager = CaseManager(tmp_path)

    first = manager.create(
        "First",
        case_id="CASE-FIRST",
    )

    second = manager.create(
        "Second",
        case_id="CASE-SECOND",
    )

    cases = manager.list_cases()

    assert {case.case_id for case in cases} == {
        first.case_id,
        second.case_id,
    }

    assert cases[0].updated_at >= cases[1].updated_at


def test_case_record_validation():
    with pytest.raises(InvalidCaseError):
        CaseRecord(
            case_id="bad-id",
            name="Invalid",
            created_at="2026-01-01T00:00:00+00:00",
            updated_at="2026-01-01T00:00:00+00:00",
        )

    with pytest.raises(InvalidCaseError):
        CaseRecord(
            case_id="CASE-VALID",
            name="",
            created_at="2026-01-01T00:00:00+00:00",
            updated_at="2026-01-01T00:00:00+00:00",
        )

    with pytest.raises(InvalidCaseError):
        CaseRecord(
            case_id="CASE-VALID",
            name="Invalid Status",
            created_at="2026-01-01T00:00:00+00:00",
            updated_at="2026-01-01T00:00:00+00:00",
            status="archived",
        )


def test_list_cases_returns_empty_for_missing_root(tmp_path):
    manager = CaseManager(tmp_path / "does-not-exist")

    assert manager.list_cases() == []
