from pathlib import Path

import tensorgate
from core.cases import CaseManager


def make_case(monkeypatch, tmp_path, *, case_id="CASE-10C-A-TEST"):
    manager = CaseManager(tmp_path / "cases")

    case = manager.create(
        "10C-A Test Case",
        primary_target="192.168.1.10",
        case_id=case_id,
    )

    monkeypatch.setattr(tensorgate, "CASE_MANAGER", manager)
    monkeypatch.setattr(tensorgate, "current_case_id", case.case_id)

    return manager, case


def test_no_active_case_is_noop(monkeypatch, tmp_path):
    manager = CaseManager(tmp_path / "cases")

    case = manager.create(
        "No Active Case",
        primary_target="192.168.1.10",
        case_id="CASE-10C-NO-ACTIVE",
    )

    monkeypatch.setattr(tensorgate, "CASE_MANAGER", manager)
    monkeypatch.setattr(tensorgate, "current_case_id", None)

    assert tensorgate.associate_target_with_active_case(
        "192.168.1.20"
    ) is False

    loaded = manager.get(case.case_id)
    assert loaded.targets == ["192.168.1.10"]


def test_open_case_target_association(monkeypatch, tmp_path):
    manager, case = make_case(monkeypatch, tmp_path)

    assert tensorgate.associate_target_with_active_case(
        "192.168.1.20"
    ) is True

    loaded = manager.get(case.case_id)

    assert loaded.targets == [
        "192.168.1.10",
        "192.168.1.20",
    ]


def test_duplicate_target_is_deduplicated(monkeypatch, tmp_path):
    manager, case = make_case(monkeypatch, tmp_path)

    assert tensorgate.associate_target_with_active_case(
        "192.168.1.10"
    ) is True

    loaded = manager.get(case.case_id)

    assert loaded.targets == ["192.168.1.10"]


def test_primary_target_is_reordered(monkeypatch, tmp_path):
    manager, case = make_case(monkeypatch, tmp_path)

    assert tensorgate.associate_target_with_active_case(
        "192.168.1.20",
        primary=True,
    ) is True

    loaded = manager.get(case.case_id)

    assert loaded.primary_target == "192.168.1.20"
    assert loaded.targets == [
        "192.168.1.20",
        "192.168.1.10",
    ]


def test_closed_case_is_not_modified(monkeypatch, tmp_path):
    manager, case = make_case(monkeypatch, tmp_path)

    manager.close(case.case_id)

    assert tensorgate.associate_target_with_active_case(
        "192.168.1.20"
    ) is False

    loaded = manager.get(case.case_id)

    assert loaded.status == "closed"
    assert loaded.targets == ["192.168.1.10"]


def test_empty_target_is_rejected_safely(monkeypatch, tmp_path):
    manager, case = make_case(monkeypatch, tmp_path)

    assert tensorgate.associate_target_with_active_case("") is False
    assert tensorgate.associate_target_with_active_case("   ") is False

    loaded = manager.get(case.case_id)

    assert loaded.targets == ["192.168.1.10"]


def test_missing_active_case_is_rejected_safely(monkeypatch, tmp_path):
    manager = CaseManager(tmp_path / "cases")

    monkeypatch.setattr(tensorgate, "CASE_MANAGER", manager)
    monkeypatch.setattr(
        tensorgate,
        "current_case_id",
        "CASE-10C-MISSING",
    )

    assert tensorgate.associate_target_with_active_case(
        "192.168.1.20"
    ) is False


def test_association_preserves_case_identity(monkeypatch, tmp_path):
    manager, case = make_case(monkeypatch, tmp_path)

    tensorgate.associate_target_with_active_case(
        "localhost"
    )

    loaded = manager.get(case.case_id)

    assert loaded.case_id == case.case_id
    assert loaded.name == "10C-A Test Case"
    assert loaded.primary_target == "192.168.1.10"
    assert loaded.targets == [
        "192.168.1.10",
        "localhost",
    ]
