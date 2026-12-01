"""Tests for TensorGate cross-manager relationship validation."""

import pytest

from core.cases import CaseManager
from core.evidence import EvidenceError, EvidenceManager
from core.findings import FindingError, FindingsManager
from core.iocs import IOCError, IOCManager
from core.relationships import InvalidRelationshipError, RelationshipValidator
from core.timeline import TimelineError, TimelineManager


@pytest.fixture
def relationship_system(tmp_path):
    root = tmp_path / "cases"

    cases = CaseManager(root)
    cases.create("First relationship case", case_id="CASE-12F-ONE")
    cases.create("Second relationship case", case_id="CASE-12F-TWO")

    evidence = EvidenceManager(root)
    timeline = TimelineManager(root)
    findings = FindingsManager(root)
    iocs = IOCManager(root)

    validator = RelationshipValidator(root)

    return {
        "root": root,
        "cases": cases,
        "evidence": evidence,
        "timeline": timeline,
        "findings": findings,
        "iocs": iocs,
        "validator": validator,
    }


def create_evidence(system, case_id="CASE-12F-ONE"):
    source = system["root"] / f"{case_id}-artifact.txt"
    source.write_text("TensorGate relationship test artifact", encoding="utf-8")

    return system["evidence"].register(case_id, source)


def create_timeline_event(
    system, evidence_ids=None, case_id="CASE-12F-ONE"
):
    return system["timeline"].add(
        case_id,
        "2026-11-24T10:00:00Z",
        "test_event",
        "unit_test",
        "Relationship validation test",
        evidence_ids=evidence_ids or [],
    )


def create_finding(
    system,
    evidence_ids=None,
    timeline_event_ids=None,
    case_id="CASE-12F-ONE",
):
    return system["findings"].add(
        case_id,
        "Relationship test finding",
        "Testing cross-manager references.",
        "test",
        "medium",
        0.9,
        evidence_ids=evidence_ids or [],
        timeline_event_ids=timeline_event_ids or [],
    )


def create_ioc(
    system,
    evidence_ids=None,
    finding_ids=None,
    timeline_event_ids=None,
    case_id="CASE-12F-ONE",
):
    return system["iocs"].add(
        case_id,
        "ipv4",
        "192.0.2.123",
        0.9,
        evidence_ids=evidence_ids or [],
        finding_ids=finding_ids or [],
        timeline_event_ids=timeline_event_ids or [],
    )


# ---------------------------------------------------------
# Evidence relationship validation
# ---------------------------------------------------------

def test_valid_evidence_reference(relationship_system):
    system = relationship_system
    evidence = create_evidence(system)

    assert system["validator"].validate_evidence_references(
        "CASE-12F-ONE",
        [evidence.evidence_id],
    ) is None


def test_missing_evidence_reference_rejected(relationship_system):
    with pytest.raises(InvalidRelationshipError):
        relationship_system["validator"].validate_evidence_references(
            "CASE-12F-ONE",
            ["EVID-0000000000000000"],
        )


def test_cross_case_evidence_reference_rejected(relationship_system):
    system = relationship_system
    foreign = create_evidence(system, "CASE-12F-TWO")

    with pytest.raises(InvalidRelationshipError):
        system["validator"].validate_evidence_references(
            "CASE-12F-ONE",
            [foreign.evidence_id],
        )


def test_empty_evidence_references_are_valid(relationship_system):
    assert relationship_system["validator"].validate_evidence_references(
        "CASE-12F-ONE",
        [],
    ) is None


# ---------------------------------------------------------
# Timeline relationship validation
# ---------------------------------------------------------

def test_valid_timeline_reference(relationship_system):
    system = relationship_system
    event = create_timeline_event(system)

    assert system["validator"].validate_timeline_references(
        "CASE-12F-ONE",
        [event.event_id],
    ) is None


def test_missing_timeline_reference_rejected(relationship_system):
    with pytest.raises(InvalidRelationshipError):
        relationship_system["validator"].validate_timeline_references(
            "CASE-12F-ONE",
            ["EVT-0000000000000000"],
        )


# ---------------------------------------------------------
# Finding relationship validation
# ---------------------------------------------------------

def test_valid_finding_reference(relationship_system):
    system = relationship_system
    finding = create_finding(system)

    assert system["validator"].validate_finding_references(
        "CASE-12F-ONE",
        [finding.finding_id],
    ) is None


def test_missing_finding_reference_rejected(relationship_system):
    with pytest.raises(InvalidRelationshipError):
        relationship_system["validator"].validate_finding_references(
            "CASE-12F-ONE",
            ["FND-0000000000000000"],
        )


# ---------------------------------------------------------
# IOC relationship validation
# ---------------------------------------------------------

def test_valid_ioc_reference(relationship_system):
    system = relationship_system
    ioc = create_ioc(system)

    assert system["validator"].validate_ioc_references(
        "CASE-12F-ONE",
        [ioc.ioc_id],
    ) is None


def test_missing_ioc_reference_rejected(relationship_system):
    with pytest.raises(InvalidRelationshipError):
        relationship_system["validator"].validate_ioc_references(
            "CASE-12F-ONE",
            ["IOC-0000000000000000"],
        )


# ---------------------------------------------------------
# Complete record validation
# ---------------------------------------------------------

def test_validate_timeline_event_with_valid_evidence(relationship_system):
    system = relationship_system
    evidence = create_evidence(system)
    event = create_timeline_event(system, [evidence.evidence_id])

    assert system["validator"].validate_timeline_event(event) is None


def test_validate_timeline_event_with_missing_evidence(relationship_system):
    system = relationship_system
    event = create_timeline_event(
        system,
        ["EVID-0000000000000000"],
    )

    with pytest.raises(InvalidRelationshipError):
        system["validator"].validate_timeline_event(event)


def test_validate_finding_with_valid_references(relationship_system):
    system = relationship_system
    evidence = create_evidence(system)
    event = create_timeline_event(system, [evidence.evidence_id])

    finding = create_finding(
        system,
        [evidence.evidence_id],
        [event.event_id],
    )

    assert system["validator"].validate_finding(finding) is None


def test_validate_finding_with_missing_timeline_reference(relationship_system):
    system = relationship_system
    finding = create_finding(
        system,
        timeline_event_ids=["EVT-0000000000000000"],
    )

    with pytest.raises(InvalidRelationshipError):
        system["validator"].validate_finding(finding)


def test_validate_ioc_with_valid_references(relationship_system):
    system = relationship_system
    evidence = create_evidence(system)
    event = create_timeline_event(system, [evidence.evidence_id])

    finding = create_finding(
        system,
        [evidence.evidence_id],
        [event.event_id],
    )

    ioc = create_ioc(
        system,
        [evidence.evidence_id],
        [finding.finding_id],
        [event.event_id],
    )

    assert system["validator"].validate_ioc(ioc) is None


def test_validate_ioc_with_missing_finding_reference(relationship_system):
    system = relationship_system
    ioc = create_ioc(
        system,
        finding_ids=["FND-0000000000000000"],
    )

    with pytest.raises(InvalidRelationshipError):
        system["validator"].validate_ioc(ioc)


def test_validate_ioc_with_missing_timeline_reference(relationship_system):
    system = relationship_system
    ioc = create_ioc(
        system,
        timeline_event_ids=["EVT-0000000000000000"],
    )

    with pytest.raises(InvalidRelationshipError):
        system["validator"].validate_ioc(ioc)


# ---------------------------------------------------------
# Input and integrity validation
# ---------------------------------------------------------

@pytest.mark.parametrize(
    "case_id",
    ["", "   ", None, "../outside", "INVALID"],
)
def test_invalid_case_id_rejected(relationship_system, case_id):
    with pytest.raises(InvalidRelationshipError):
        relationship_system["validator"].validate_evidence_references(
            case_id,
            [],
        )


@pytest.mark.parametrize(
    "references",
    [
        "EVID-0000000000000000",
        b"EVID-0000000000000000",
        None,
        123,
    ],
)
def test_invalid_reference_container_rejected(
    relationship_system,
    references,
):
    with pytest.raises(InvalidRelationshipError):
        relationship_system["validator"].validate_evidence_references(
            "CASE-12F-ONE",
            references,
        )


@pytest.mark.parametrize(
    "references",
    [
        [""],
        ["   "],
        [None],
        [123],
    ],
)
def test_invalid_reference_values_rejected(
    relationship_system,
    references,
):
    with pytest.raises(InvalidRelationshipError):
        relationship_system["validator"].validate_evidence_references(
            "CASE-12F-ONE",
            references,
        )


def test_duplicate_valid_references_are_accepted(relationship_system):
    system = relationship_system
    evidence = create_evidence(system)

    assert system["validator"].validate_evidence_references(
        "CASE-12F-ONE",
        [evidence.evidence_id, evidence.evidence_id],
    ) is None


def test_generator_references_are_supported(relationship_system):
    system = relationship_system
    evidence = create_evidence(system)

    references = (item for item in [evidence.evidence_id])

    assert system["validator"].validate_evidence_references(
        "CASE-12F-ONE",
        references,
    ) is None


def test_set_references_are_supported(relationship_system):
    system = relationship_system
    evidence = create_evidence(system)

    assert system["validator"].validate_evidence_references(
        "CASE-12F-ONE",
        {evidence.evidence_id},
    ) is None


def test_missing_case_rejected_even_with_empty_references(
    relationship_system,
):
    with pytest.raises(InvalidRelationshipError):
        relationship_system["validator"].validate_evidence_references(
            "CASE-12F-MISSING",
            [],
        )


def test_validator_does_not_modify_reference_list(relationship_system):
    system = relationship_system
    evidence = create_evidence(system)

    references = [evidence.evidence_id, evidence.evidence_id]
    original = references.copy()

    system["validator"].validate_evidence_references(
        "CASE-12F-ONE",
        references,
    )

    assert references == original


# ---------------------------------------------------------
# Record type validation
# ---------------------------------------------------------

@pytest.mark.parametrize(
    "method_name",
    [
        "validate_timeline_event",
        "validate_finding",
        "validate_ioc",
    ],
)
@pytest.mark.parametrize(
    "invalid_record",
    [None, object(), {}, "not-a-record", 123],
)
def test_record_validation_rejects_wrong_types(
    relationship_system,
    method_name,
    invalid_record,
):
    validator = relationship_system["validator"]
    method = getattr(validator, method_name)

    with pytest.raises(InvalidRelationshipError):
        method(invalid_record)


# ---------------------------------------------------------
# Cross-case relationship integrity
# ---------------------------------------------------------

def test_cross_case_timeline_reference_rejected(relationship_system):
    system = relationship_system
    foreign_event = create_timeline_event(
        system,
        case_id="CASE-12F-TWO",
    )

    with pytest.raises(InvalidRelationshipError):
        system["validator"].validate_timeline_references(
            "CASE-12F-ONE",
            [foreign_event.event_id],
        )


def test_cross_case_finding_reference_rejected(relationship_system):
    system = relationship_system
    foreign_finding = create_finding(
        system,
        case_id="CASE-12F-TWO",
    )

    with pytest.raises(InvalidRelationshipError):
        system["validator"].validate_finding_references(
            "CASE-12F-ONE",
            [foreign_finding.finding_id],
        )


def test_cross_case_ioc_reference_rejected(relationship_system):
    system = relationship_system
    foreign_ioc = create_ioc(
        system,
        case_id="CASE-12F-TWO",
    )

    with pytest.raises(InvalidRelationshipError):
        system["validator"].validate_ioc_references(
            "CASE-12F-ONE",
            [foreign_ioc.ioc_id],
        )


def test_corrupt_evidence_manifest_propagates_storage_error(
    relationship_system,
):
    path = relationship_system["evidence"].manifest_path(
        "CASE-12F-ONE"
    )
    path.write_text("{", encoding="utf-8")

    with pytest.raises(EvidenceError):
        relationship_system["validator"].validate_evidence_references(
            "CASE-12F-ONE",
            ["EVID-0123456789ABCDEF"],
        )


def test_corrupt_timeline_manifest_propagates_storage_error(
    relationship_system,
):
    path = relationship_system["timeline"].events_path(
        "CASE-12F-ONE"
    )
    path.write_text("{", encoding="utf-8")

    with pytest.raises(TimelineError):
        relationship_system["validator"].validate_timeline_references(
            "CASE-12F-ONE",
            ["EVT-0123456789ABCDEF"],
        )


def test_corrupt_findings_manifest_propagates_storage_error(
    relationship_system,
):
    path = relationship_system["findings"].manifest_path(
        "CASE-12F-ONE"
    )
    path.write_text("{", encoding="utf-8")

    with pytest.raises(FindingError):
        relationship_system["validator"].validate_finding_references(
            "CASE-12F-ONE",
            ["FND-0123456789ABCDEF"],
        )


def test_corrupt_ioc_manifest_propagates_storage_error(
    relationship_system,
):
    path = relationship_system["iocs"].manifest_path(
        "CASE-12F-ONE"
    )
    path.write_text("{", encoding="utf-8")

    with pytest.raises(IOCError):
        relationship_system["validator"].validate_ioc_references(
            "CASE-12F-ONE",
            ["IOC-0123456789ABCDEF"],
        )
