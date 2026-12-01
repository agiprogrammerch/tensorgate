
import importlib.util
import json
import os
import subprocess
from pathlib import Path
from core.cases import CaseManager

import pytest


PROJECT_ROOT = Path(__file__).resolve().parents[1]
ENTITYSIEVE_PATH = PROJECT_ROOT / "EntitySieve" / "entitysieve.py"


@pytest.fixture
def entitysieve_module(monkeypatch):
    """Load EntitySieve without running its command-line entry point."""
    spec = importlib.util.spec_from_file_location(
        "entitysieve_c7_test_module",
        ENTITYSIEVE_PATH,
    )
    assert spec is not None
    assert spec.loader is not None

    module = importlib.util.module_from_spec(spec)

    # Keep imports and output isolated from any real scan.
    monkeypatch.setattr("builtins.input", lambda *args, **kwargs: "")
    spec.loader.exec_module(module)
    return module


def test_register_case_evidence_registers_nonempty_artifacts(
    entitysieve_module, tmp_path, monkeypatch
):
    module = entitysieve_module
    case_id = "CASE-C7TEST"
    evidence_root = tmp_path / "cases"

    # Use an isolated evidence store; never write to real case data.
    from core.evidence import EvidenceManager

    case_manager = CaseManager(root=evidence_root)
    case_manager.create("EntitySieve C7 test", case_id=case_id)
    manager = EvidenceManager(root=evidence_root)
    monkeypatch.setattr(module, "EvidenceManager", lambda: manager)
    monkeypatch.setenv("TENSORGATE_CASE_ID", case_id)

    report_dir = tmp_path / "reports"
    report_dir.mkdir()
    (report_dir / "entitysieve_run.txt").write_text(
        "EntitySieve test run\n", encoding="utf-8"
    )
    (report_dir / "summary.json").write_text(
        json.dumps({"entities_found": 2}), encoding="utf-8"
    )

    module.register_case_evidence(report_dir)

    records = manager.list(case_id, category="entity_discovery")
    assert len(records) == 2
    assert {record.category for record in records} == {"entity_discovery"}


def test_register_case_evidence_skips_when_no_active_case(
    entitysieve_module, tmp_path, monkeypatch
):
    module = entitysieve_module
    monkeypatch.delenv("TENSORGATE_CASE_ID", raising=False)

    def fail_if_called():
        pytest.fail("EvidenceManager should not be initialized without a case ID")

    monkeypatch.setattr(module, "EvidenceManager", fail_if_called)

    report_dir = tmp_path / "reports"
    report_dir.mkdir()
    (report_dir / "entitysieve_run.txt").write_text("test", encoding="utf-8")

    module.register_case_evidence(report_dir)


def test_register_case_evidence_skips_missing_and_empty_artifacts(
    entitysieve_module, tmp_path, monkeypatch
):
    module = entitysieve_module
    from core.evidence import EvidenceManager

    evidence_root = tmp_path / "cases"
    case_manager = CaseManager(root=evidence_root)
    case_manager.create("EntitySieve empty-artifact test", case_id="CASE-C7EMPTY")
    manager = EvidenceManager(root=tmp_path / "cases")
    monkeypatch.setattr(module, "EvidenceManager", lambda: manager)
    monkeypatch.setenv("TENSORGATE_CASE_ID", "CASE-C7EMPTY")

    report_dir = tmp_path / "reports"
    report_dir.mkdir()
    (report_dir / "entitysieve_run.txt").write_text("", encoding="utf-8")
    # summary.json is intentionally missing.

    module.register_case_evidence(report_dir)

    records = manager.list("CASE-C7EMPTY", category="entity_discovery")
    assert records == []


def test_execute_scan_does_not_register_evidence_on_engine_failure(
    entitysieve_module, tmp_path, monkeypatch
):
    module = entitysieve_module

    # Create a harmless temporary target.
    target = tmp_path / "target.txt"
    target.write_text("synthetic test data\n", encoding="utf-8")

    report_dir = tmp_path / "report"
    report_dir.mkdir()

    # Prevent any real engine execution.
    monkeypatch.setattr(module, "ensure_engine", lambda: "/fake/bulk_extractor")
    monkeypatch.setattr(module, "new_report_dir", lambda _name: report_dir)
    monkeypatch.setattr(module, "scanner_env", lambda: {})
    monkeypatch.setattr(
        module.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args=args[0], returncode=1
        ),
    )

    # Create the artifacts a failed scan might leave behind.
    (report_dir / "entitysieve_run.txt").write_text(
        "Synthetic failed scan\n", encoding="utf-8"
    )
    (report_dir / "summary.json").write_text(
        '{"returncode": 1}', encoding="utf-8"
    )

    registration_calls = []
    monkeypatch.setattr(
        module,
        "register_case_evidence",
        lambda path: registration_calls.append(path),
    )
    monkeypatch.setenv("TENSORGATE_CASE_ID", "CASE-C7FAIL")
    monkeypatch.setattr("builtins.input", lambda *args, **kwargs: "")

    result = module.execute_scan(str(target), "Test", threads=1)

    assert result == 1
    assert registration_calls == []


def test_execute_scan_registers_metadata_after_success(
    entitysieve_module, tmp_path, monkeypatch
):
    module = entitysieve_module
    from core.evidence import EvidenceManager
    from core.cases import CaseManager

    case_id = "CASE-C8SUCCESS"
    evidence_root = tmp_path / "cases"

    case_manager = CaseManager(root=evidence_root)
    case_manager.create("EntitySieve C8 success test", case_id=case_id)
    manager = EvidenceManager(root=evidence_root)

    monkeypatch.setattr(module, "EvidenceManager", lambda: manager)
    monkeypatch.setenv("TENSORGATE_CASE_ID", case_id)

    target = tmp_path / "synthetic_target.txt"
    target.write_text("Synthetic test data only\n", encoding="utf-8")

    report_dir = tmp_path / "report"
    report_dir.mkdir()

    monkeypatch.setattr(
        module, "ensure_engine", lambda: Path("/fake/bulk_extractor")
    )
    monkeypatch.setattr(module, "new_report_dir", lambda _name: report_dir)
    monkeypatch.setattr(module, "scanner_env", lambda: {})
    monkeypatch.setattr(
        module.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args=args[0], returncode=0
        ),
    )
    monkeypatch.setattr(module, "summarize_report", lambda _path: [])
    monkeypatch.setattr("builtins.input", lambda *args, **kwargs: "")

    result = module.execute_scan(str(target), "Test", threads=2)

    assert result == 0

    metadata_path = report_dir / "entitysieve_run.txt"
    summary_path = report_dir / "summary.json"

    assert metadata_path.is_file()
    assert summary_path.is_file()
    assert metadata_path.stat().st_size > 0

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["module"] == "EntitySieve"
    assert summary["returncode"] == 0
    assert summary["mode"] == "Test"
    assert summary["threads"] == 2

    records = manager.list(case_id, category="entity_discovery")
    assert len(records) == 2
    assert {record.category for record in records} == {"entity_discovery"}
