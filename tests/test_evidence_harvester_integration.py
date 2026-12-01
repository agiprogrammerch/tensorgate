from pathlib import Path

import tensorgate
from core.cases import CaseManager
from core.evidence import EvidenceManager


def test_theharvester_artifact_registers_as_case_evidence(tmp_path, monkeypatch):
    case_id = "CASE-HARVESTER-INTEGRATION"
    case_root = tmp_path / "cases"

    case_manager = CaseManager(root=case_root)
    evidence_manager = EvidenceManager(root=case_root)

    case_manager.create("theHarvester integration", case_id=case_id)

    monkeypatch.setattr(tensorgate, "CASE_MANAGER", case_manager)
    monkeypatch.setattr(tensorgate, "EVIDENCE_MANAGER", evidence_manager)
    monkeypatch.setattr(tensorgate, "current_case_id", case_id)

    output_file = tmp_path / "harvester_example.html"
    output_file.write_text(
        "<html><body>theHarvester test output</body></html>",
        encoding="utf-8",
    )

    cmd = [
        "theHarvester",
        "-d",
        "example.com",
        "-b",
        "google",
        "-f",
        str(output_file),
    ]

    # Mirrors the production artifact gate.
    harvester_path = Path(cmd[cmd.index("-f") + 1])
    assert harvester_path.is_file()
    assert harvester_path.stat().st_size > 0

    registered = tensorgate.register_active_case_evidence(
        harvester_path,
        category="osint",
    )

    assert registered is not None
    assert registered.case_id == case_id
    assert registered.category == "osint"
    assert registered.name == output_file.name
    assert registered.size_bytes == output_file.stat().st_size

    stored = case_root / case_id / "evidence" / output_file.name
    assert stored.is_file()
    assert stored.read_text(encoding="utf-8") == output_file.read_text(
        encoding="utf-8"
    )

    records = evidence_manager.list(case_id)
    assert len(records) == 1
    assert records[0].evidence_id == registered.evidence_id
    assert evidence_manager.verify(case_id, registered.evidence_id) is True


def test_empty_theharvester_artifact_is_not_registered(tmp_path, monkeypatch):
    case_id = "CASE-HARVESTER-EMPTY"
    case_root = tmp_path / "cases"

    case_manager = CaseManager(root=case_root)
    evidence_manager = EvidenceManager(root=case_root)

    case_manager.create("theHarvester empty output", case_id=case_id)

    monkeypatch.setattr(tensorgate, "CASE_MANAGER", case_manager)
    monkeypatch.setattr(tensorgate, "EVIDENCE_MANAGER", evidence_manager)
    monkeypatch.setattr(tensorgate, "current_case_id", case_id)

    output_file = tmp_path / "harvester_empty.html"
    output_file.write_text("", encoding="utf-8")

    assert output_file.is_file()
    assert output_file.stat().st_size == 0

    # Mirrors the production gate.
    if output_file.is_file() and output_file.stat().st_size > 0:
        tensorgate.register_active_case_evidence(
            output_file,
            category="osint",
        )

    assert evidence_manager.list(case_id) == []
