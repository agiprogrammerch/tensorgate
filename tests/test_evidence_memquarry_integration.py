
from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

from core.cases import CaseManager
from core.evidence import EvidenceManager


MEMQUARRY_PATH = (
    Path(__file__).resolve().parents[1]
    / "MemQuarry"
    / "memquarry.py"
)


def load_memquarry_module():
    spec = importlib.util.spec_from_file_location(
        "memquarry_test_module",
        MEMQUARRY_PATH,
    )
    assert spec is not None
    assert spec.loader is not None

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def prepare_case(tmp_path, monkeypatch, case_id):
    cases_root = tmp_path / "cases"
    CaseManager(cases_root).create(
        "MemQuarry evidence integration",
        case_id=case_id,
    )

    memquarry = load_memquarry_module()

    class TempEvidenceManager(EvidenceManager):
        def __init__(self):
            super().__init__(cases_root)

    monkeypatch.setattr(
        memquarry,
        "EvidenceManager",
        TempEvidenceManager,
    )
    monkeypatch.setenv("TENSORGATE_CASE_ID", case_id)

    return memquarry, cases_root


def configure_volatility_mocks(
    monkeypatch,
    memquarry,
    tmp_path,
    *,
    output_text="Volatility analysis complete\n",
    return_code=0,
):
    image = tmp_path / "memory.raw"
    image.write_bytes(b"test memory image")

    monkeypatch.setattr(
        memquarry,
        "find_volatility",
        lambda: "/fake/vol",
    )
    monkeypatch.setattr(
        memquarry,
        "analysis_dir",
        lambda _image: tmp_path / "analysis",
    )

    if not (tmp_path / "analysis").exists():
        (tmp_path / "analysis").mkdir()

    class FakeStdout:
        def __iter__(self):
            return iter(output_text.splitlines(keepends=True))

    class FakePopen:
        def __init__(self, *args, **kwargs):
            self.stdout = FakeStdout()

        def wait(self):
            return return_code

    monkeypatch.setattr(memquarry.subprocess, "Popen", FakePopen)

    return image


def test_memquarry_registers_successful_volatility_output(
    tmp_path,
    monkeypatch,
):
    memquarry, cases_root = prepare_case(
        tmp_path,
        monkeypatch,
        "CASE-MEMQUARRY-SUCCESS",
    )
    image = configure_volatility_mocks(
        monkeypatch,
        memquarry,
        tmp_path,
    )

    assert memquarry.run_volatility(
        image,
        "linux.pslist",
        require_symbols=False,
        save_name="pslist.txt",
    ) is True

    records = EvidenceManager(cases_root).list(
        "CASE-MEMQUARRY-SUCCESS"
    )

    assert len(records) == 1
    assert records[0].name == "pslist.txt"
    assert records[0].category == "memory_analysis"
    assert records[0].sha256


def test_memquarry_does_not_register_without_active_case(
    tmp_path,
    monkeypatch,
):
    memquarry = load_memquarry_module()
    monkeypatch.delenv("TENSORGATE_CASE_ID", raising=False)

    output_file = tmp_path / "pslist.txt"
    output_file.write_text("Process list\n", encoding="utf-8")

    # No active case means registration should safely do nothing.
    memquarry.register_case_evidence(output_file)


def test_memquarry_does_not_register_empty_output(
    tmp_path,
    monkeypatch,
):
    memquarry, cases_root = prepare_case(
        tmp_path,
        monkeypatch,
        "CASE-MEMQUARRY-EMPTY",
    )
    image = configure_volatility_mocks(
        monkeypatch,
        memquarry,
        tmp_path,
        output_text="",
        return_code=0,
    )

    assert memquarry.run_volatility(
        image,
        "linux.pslist",
        require_symbols=False,
        save_name="empty.txt",
    ) is True

    assert EvidenceManager(cases_root).list(
        "CASE-MEMQUARRY-EMPTY"
    ) == []


def test_memquarry_does_not_register_failed_analysis(
    tmp_path,
    monkeypatch,
):
    memquarry, cases_root = prepare_case(
        tmp_path,
        monkeypatch,
        "CASE-MEMQUARRY-FAILED",
    )
    image = configure_volatility_mocks(
        monkeypatch,
        memquarry,
        tmp_path,
        output_text="Partial output\n",
        return_code=2,
    )

    assert memquarry.run_volatility(
        image,
        "linux.pslist",
        require_symbols=False,
        save_name="failed.txt",
    ) is False

    assert EvidenceManager(cases_root).list(
        "CASE-MEMQUARRY-FAILED"
    ) == []
