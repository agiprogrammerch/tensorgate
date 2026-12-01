from __future__ import annotations

import importlib.util
from pathlib import Path

from core.cases import CaseManager
from core.evidence import EvidenceManager


MYTH_PATH = Path(__file__).resolve().parents[1] / "MYTH" / "myth.py"


def load_myth_module():
    spec = importlib.util.spec_from_file_location("myth_test_module", MYTH_PATH)
    assert spec is not None
    assert spec.loader is not None

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_myth_registers_completed_artifacts(tmp_path, monkeypatch):
    cases_root = tmp_path / "cases"
    case_manager = CaseManager(cases_root)
    case_id = "CASE-MYTH-EVIDENCE"

    case_manager.create(
        "MYTH evidence integration",
        case_id=case_id,
    )

    myth = load_myth_module()

    class TempEvidenceManager(EvidenceManager):
        def __init__(self):
            super().__init__(cases_root)

    monkeypatch.setattr(myth, "EvidenceManager", TempEvidenceManager)
    monkeypatch.setenv("TENSORGATE_CASE_ID", case_id)

    report = tmp_path / "report"
    report.mkdir()

    yara_output = report / "yara_output.txt"
    report_json = report / "report.json"

    yara_output.write_text("YARA MATCH\n", encoding="utf-8")
    report_json.write_text('{"module": "MYTH"}\n', encoding="utf-8")

    myth.register_case_evidence(report)

    evidence_manager = EvidenceManager(cases_root)
    records = evidence_manager.list(case_id)

    assert len(records) == 2
    assert {record.name for record in records} == {
        "yara_output.txt",
        "report.json",
    }
    assert all(
        record.category == "malware_analysis"
        for record in records
    )


def test_myth_evidence_registration_is_safe_without_active_case(
    tmp_path,
    monkeypatch,
):
    myth = load_myth_module()

    monkeypatch.delenv("TENSORGATE_CASE_ID", raising=False)

    report = tmp_path / "report"
    report.mkdir()

    (report / "yara_output.txt").write_text(
        "YARA MATCH\n",
        encoding="utf-8",
    )
    (report / "report.json").write_text(
        '{"module": "MYTH"}\n',
        encoding="utf-8",
    )

    myth.register_case_evidence(report)


def test_myth_registers_only_existing_artifacts(tmp_path, monkeypatch):
    cases_root = tmp_path / "cases"
    case_manager = CaseManager(cases_root)
    case_id = "CASE-MYTH-PARTIAL"

    case_manager.create(
        "MYTH partial evidence",
        case_id=case_id,
    )

    myth = load_myth_module()

    class TempEvidenceManager(EvidenceManager):
        def __init__(self):
            super().__init__(cases_root)

    monkeypatch.setattr(myth, "EvidenceManager", TempEvidenceManager)
    monkeypatch.setenv("TENSORGATE_CASE_ID", case_id)

    report = tmp_path / "report"
    report.mkdir()

    (report / "yara_output.txt").write_text(
        "YARA MATCH\n",
        encoding="utf-8",
    )

    myth.register_case_evidence(report)

    evidence_manager = EvidenceManager(cases_root)
    records = evidence_manager.list(case_id)

    assert len(records) == 1
    assert records[0].name == "yara_output.txt"
    assert records[0].category == "malware_analysis"
