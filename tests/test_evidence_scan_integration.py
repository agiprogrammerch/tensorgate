from pathlib import Path
import shutil


def test_completed_scan_log_registers_as_case_evidence(tmp_path):
    import tensorgate

    case_id = "CASE-10D-C1-TEST"
    original_case = tensorgate.current_case_id

    try:
        case = tensorgate.CASE_MANAGER.create(
            "10D-C1 Scan Evidence Test",
            case_id=case_id,
        )

        tensorgate.current_case_id = case.case_id

        source = tmp_path / "scan_normal.log"
        source.write_text(
            "TensorGate NORMAL Scan\n"
            "Scan completed\n"
            "Total: 1 | Successful: 1\n",
            encoding="utf-8",
        )

        record = tensorgate.register_active_case_evidence(
            source,
            category="network_scan",
        )

        assert record is not None
        assert record.case_id == case_id
        assert record.category == "network_scan"

        evidence_path = Path(record.path)

        assert evidence_path.is_file()
        assert evidence_path.parent.name == "evidence"
        assert evidence_path.read_text(encoding="utf-8") == source.read_text(
            encoding="utf-8"
        )

        assert record.size_bytes == source.stat().st_size
        assert len(record.sha256) == 64

        manifest = tensorgate.EVIDENCE_MANAGER.manifest_path(case_id)
        assert manifest.is_file()

        records = tensorgate.EVIDENCE_MANAGER.list(case_id)
        assert len(records) == 1
        assert records[0].evidence_id == record.evidence_id

        verified = tensorgate.EVIDENCE_MANAGER.verify(
            case_id,
            record.evidence_id,
        )
        assert verified is True

    finally:
        tensorgate.current_case_id = original_case

        case_dir = tensorgate.CASE_MANAGER.case_dir(case_id)
        if case_dir.exists():
            shutil.rmtree(case_dir)
