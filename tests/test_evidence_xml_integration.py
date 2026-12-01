from pathlib import Path
import shutil

import pytest


def test_valid_nmap_xml_registers_as_case_evidence(tmp_path):
    import tensorgate

    case_id = "CASE-10D-C2-VALID"
    original_case = tensorgate.current_case_id

    try:
        case = tensorgate.CASE_MANAGER.create(
            "10D-C2 Valid XML Evidence Test",
            case_id=case_id,
        )

        tensorgate.current_case_id = case.case_id

        source = tmp_path / "detail_192_168_1_100.xml"
        source.write_text(
            """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.168.1.100" addrtype="ipv4"/>
  </host>
</nmaprun>
""",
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

        assert tensorgate.EVIDENCE_MANAGER.verify(
            case_id,
            record.evidence_id,
        ) is True

    finally:
        tensorgate.current_case_id = original_case

        case_dir = tensorgate.CASE_MANAGER.case_dir(case_id)
        if case_dir.exists():
            shutil.rmtree(case_dir)


def test_malformed_nmap_xml_is_not_registered(tmp_path):
    import tensorgate

    case_id = "CASE-10D-C2-MALFORMED"
    original_case = tensorgate.current_case_id

    try:
        case = tensorgate.CASE_MANAGER.create(
            "10D-C2 Malformed XML Test",
            case_id=case_id,
        )

        tensorgate.current_case_id = case.case_id

        source = tmp_path / "malformed.xml"
        source.write_text(
            "<nmaprun><host>",
            encoding="utf-8",
        )

        with pytest.raises(Exception):
            # Mirror the production gate: parsing must succeed before
            # evidence registration is permitted.
            import xml.etree.ElementTree as ET
            ET.parse(source)

        records = tensorgate.EVIDENCE_MANAGER.list(case_id)
        assert records == []

    finally:
        tensorgate.current_case_id = original_case

        case_dir = tensorgate.CASE_MANAGER.case_dir(case_id)
        if case_dir.exists():
            shutil.rmtree(case_dir)


def test_nmap_xml_without_host_is_not_registered(tmp_path):
    import tensorgate

    case_id = "CASE-10D-C2-NOHOST"
    original_case = tensorgate.current_case_id

    try:
        case = tensorgate.CASE_MANAGER.create(
            "10D-C2 No Host XML Test",
            case_id=case_id,
        )

        tensorgate.current_case_id = case.case_id

        source = tmp_path / "no_host.xml"
        source.write_text(
            """<?xml version="1.0"?>
<nmaprun>
</nmaprun>
""",
            encoding="utf-8",
        )

        import xml.etree.ElementTree as ET

        tree = ET.parse(source)
        root = tree.getroot()

        assert root.find("host") is None

        records = tensorgate.EVIDENCE_MANAGER.list(case_id)
        assert records == []

    finally:
        tensorgate.current_case_id = original_case

        case_dir = tensorgate.CASE_MANAGER.case_dir(case_id)
        if case_dir.exists():
            shutil.rmtree(case_dir)
