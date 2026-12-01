from core.cases import CaseManager

import tensorgate


def make_manager(tmp_path):
    return CaseManager(tmp_path / "cases")


def test_no_active_case_is_noop(monkeypatch, tmp_path):
    manager = make_manager(tmp_path)

    case = manager.create(
        "No Active Case",
        case_id="CASE-10C-NO-ACTIVE",
    )

    monkeypatch.setattr(tensorgate, "CASE_MANAGER", manager)
    monkeypatch.setattr(tensorgate, "current_case_id", None)
    monkeypatch.setattr(tensorgate, "primary_ip", "192.168.1.10")

    assert tensorgate.synchronize_active_case_primary_target() is False

    loaded = manager.get(case.case_id)
    assert loaded.primary_target is None
    assert loaded.targets == []


def test_no_primary_ip_is_noop(monkeypatch, tmp_path):
    manager = make_manager(tmp_path)

    case = manager.create(
        "No Primary IP",
        case_id="CASE-10C-NO-PRIMARY",
    )

    monkeypatch.setattr(tensorgate, "CASE_MANAGER", manager)
    monkeypatch.setattr(tensorgate, "current_case_id", case.case_id)
    monkeypatch.setattr(tensorgate, "primary_ip", None)

    assert tensorgate.synchronize_active_case_primary_target() is False

    loaded = manager.get(case.case_id)
    assert loaded.primary_target is None
    assert loaded.targets == []


def test_empty_open_case_adopts_current_primary(monkeypatch, tmp_path):
    manager = make_manager(tmp_path)

    case = manager.create(
        "Adopt Primary",
        case_id="CASE-10C-ADOPT",
    )

    monkeypatch.setattr(tensorgate, "CASE_MANAGER", manager)
    monkeypatch.setattr(tensorgate, "current_case_id", case.case_id)
    monkeypatch.setattr(tensorgate, "primary_ip", "192.168.31.149")

    assert tensorgate.synchronize_active_case_primary_target() is True

    loaded = manager.get(case.case_id)

    assert loaded.primary_target == "192.168.31.149"
    assert loaded.targets == ["192.168.31.149"]


def test_existing_primary_is_never_overwritten(monkeypatch, tmp_path):
    manager = make_manager(tmp_path)

    case = manager.create(
        "Preserve Primary",
        primary_target="192.168.31.100",
        case_id="CASE-10C-PRESERVE",
    )

    monkeypatch.setattr(tensorgate, "CASE_MANAGER", manager)
    monkeypatch.setattr(tensorgate, "current_case_id", case.case_id)
    monkeypatch.setattr(tensorgate, "primary_ip", "192.168.31.149")

    assert tensorgate.synchronize_active_case_primary_target() is False

    loaded = manager.get(case.case_id)

    assert loaded.primary_target == "192.168.31.100"
    assert loaded.targets == ["192.168.31.100"]


def test_closed_case_is_not_modified(monkeypatch, tmp_path):
    manager = make_manager(tmp_path)

    case = manager.create(
        "Closed Case",
        case_id="CASE-10C-CLOSED",
    )
    manager.close(case.case_id)

    monkeypatch.setattr(tensorgate, "CASE_MANAGER", manager)
    monkeypatch.setattr(tensorgate, "current_case_id", case.case_id)
    monkeypatch.setattr(tensorgate, "primary_ip", "192.168.31.149")

    assert tensorgate.synchronize_active_case_primary_target() is False

    loaded = manager.get(case.case_id)

    assert loaded.status == "closed"
    assert loaded.primary_target is None
    assert loaded.targets == []


def test_missing_case_is_safe(monkeypatch, tmp_path):
    manager = make_manager(tmp_path)

    monkeypatch.setattr(tensorgate, "CASE_MANAGER", manager)
    monkeypatch.setattr(tensorgate, "current_case_id", "CASE-10C-MISSING")
    monkeypatch.setattr(tensorgate, "primary_ip", "192.168.31.149")

    assert tensorgate.synchronize_active_case_primary_target() is False


def test_helper_uses_current_primary(monkeypatch, tmp_path):
    manager = make_manager(tmp_path)

    case = manager.create(
        "Current Primary",
        case_id="CASE-10C-CURRENT",
    )

    monkeypatch.setattr(tensorgate, "CASE_MANAGER", manager)
    monkeypatch.setattr(tensorgate, "current_case_id", case.case_id)
    monkeypatch.setattr(
        tensorgate,
        "primary_ip",
        "example-authorized-target",
    )

    assert tensorgate.synchronize_active_case_primary_target() is True

    loaded = manager.get(case.case_id)
    assert loaded.primary_target == "example-authorized-target"


def test_primary_association_preserves_case_identity(monkeypatch, tmp_path):
    manager = make_manager(tmp_path)

    case = manager.create(
        "Identity",
        case_id="CASE-10C-IDENTITY",
    )

    monkeypatch.setattr(tensorgate, "CASE_MANAGER", manager)
    monkeypatch.setattr(tensorgate, "current_case_id", case.case_id)
    monkeypatch.setattr(tensorgate, "primary_ip", "192.168.31.149")

    assert tensorgate.synchronize_active_case_primary_target() is True

    loaded = manager.get(case.case_id)

    assert loaded.case_id == case.case_id
    assert loaded.name == "Identity"
    assert loaded.status == "open"
    assert loaded.primary_target == "192.168.31.149"
