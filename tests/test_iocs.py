
import pytest

from core.iocs import (
    IOCRecord,
    InvalidIOCError,
)


def make_ioc(**overrides):
    data = {
        "ioc_id": "IOC-0123456789ABCDEF",
        "case_id": "CASE-12-TEST",
        "indicator_type": "ipv4",
        "value": "192.0.2.10",
        "confidence": 0.95,
        "status": "active",
        "created_at": "2026-11-24T10:00:00Z",
        "updated_at": "2026-11-24T10:30:00Z",
        "evidence_ids": ["EVID-0123456789ABCDEF"],
        "finding_ids": ["FND-0123456789ABCDEF"],
        "timeline_event_ids": ["EVT-0123456789ABCDEF"],
        "metadata": {"source": "unit_test"},
    }

    data.update(overrides)
    return IOCRecord(**data)


# ---------------------------------------------------------
# Basic record creation
# ---------------------------------------------------------

def test_valid_ioc_creation():
    ioc = make_ioc()

    assert ioc.ioc_id == "IOC-0123456789ABCDEF"
    assert ioc.case_id == "CASE-12-TEST"
    assert ioc.indicator_type == "ipv4"
    assert ioc.value == "192.0.2.10"
    assert ioc.confidence == 0.95
    assert ioc.status == "active"


def test_indicator_type_is_normalized():
    ioc = make_ioc(indicator_type="  IPV4  ")

    assert ioc.indicator_type == "ipv4"


def test_status_is_normalized():
    ioc = make_ioc(status="  ACTIVE  ")

    assert ioc.status == "active"


# ---------------------------------------------------------
# Identifier validation
# ---------------------------------------------------------

@pytest.mark.parametrize(
    "field,value",
    [
        ("ioc_id", "INVALID-ID"),
        ("ioc_id", "IOC-0123456789ABCDEG"),
        ("case_id", "INVALID-CASE"),
    ],
)
def test_invalid_identifiers(field, value):
    with pytest.raises(InvalidIOCError):
        make_ioc(**{field: value})


# ---------------------------------------------------------
# IPv4 and IPv6 validation
# ---------------------------------------------------------

@pytest.mark.parametrize(
    "value,expected",
    [
        ("192.0.2.10", "192.0.2.10"),
        ("203.0.113.25", "203.0.113.25"),
    ],
)
def test_valid_ipv4(value, expected):
    ioc = make_ioc(
        indicator_type="ipv4",
        value=value,
    )

    assert ioc.value == expected


@pytest.mark.parametrize(
    "value,expected",
    [
        ("2001:0db8:0000:0000:0000:0000:0000:0001",
         "2001:db8::1"),
        ("2001:db8::2", "2001:db8::2"),
    ],
)
def test_valid_ipv6(value, expected):
    ioc = make_ioc(
        indicator_type="ipv6",
        value=value,
    )

    assert ioc.value == expected


@pytest.mark.parametrize(
    "indicator_type,value",
    [
        ("ipv4", "999.999.999.999"),
        ("ipv4", "2001:db8::1"),
        ("ipv6", "192.0.2.10"),
        ("ipv6", "invalid"),
    ],
)
def test_invalid_ip_addresses(indicator_type, value):
    with pytest.raises(InvalidIOCError):
        make_ioc(
            indicator_type=indicator_type,
            value=value,
        )


# ---------------------------------------------------------
# Domain validation
# ---------------------------------------------------------

def test_valid_domain():
    ioc = make_ioc(
        indicator_type="domain",
        value="Example.COM",
    )

    assert ioc.value == "example.com"


def test_domain_trailing_dot_is_normalized():
    ioc = make_ioc(
        indicator_type="domain",
        value="example.com.",
    )

    assert ioc.value == "example.com"


def test_internationalized_domain_is_normalized():
    ioc = make_ioc(
        indicator_type="domain",
        value="bücher.example",
    )

    assert ioc.value == "xn--bcher-kva.example"


@pytest.mark.parametrize(
    "value",
    [
        "",
        "localhost",
        "-example.com",
        "example-.com",
        "example..com",
        "example.com/path",
        "example.com:443",
    ],
)
def test_invalid_domains(value):
    with pytest.raises(InvalidIOCError):
        make_ioc(
            indicator_type="domain",
            value=value,
        )


# ---------------------------------------------------------
# URL validation
# ---------------------------------------------------------

def test_valid_http_url():
    ioc = make_ioc(
        indicator_type="url",
        value="HTTP://Example.COM/path",
    )

    assert ioc.value == "http://example.com/path"


def test_valid_https_url():
    ioc = make_ioc(
        indicator_type="url",
        value="https://example.com/path?query=test",
    )

    assert ioc.value == "https://example.com/path?query=test"


def test_url_with_ipv6_host():
    ioc = make_ioc(
        indicator_type="url",
        value="https://[2001:db8::1]/",
    )

    assert ioc.value == "https://[2001:db8::1]/"


@pytest.mark.parametrize(
    "value",
    [
        "",
        "example.com",
        "ftp://example.com",
        "javascript:alert(1)",
        "http:///missing-host",
        "http://",
        "https://example.com:99999/",
        "https://user:password@example.com/",
        "https://example.com/path with spaces",
    ],
)
def test_invalid_urls(value):
    with pytest.raises(InvalidIOCError):
        make_ioc(
            indicator_type="url",
            value=value,
        )


# ---------------------------------------------------------
# File hash validation
# ---------------------------------------------------------

@pytest.mark.parametrize(
    "indicator_type,value",
    [
        ("md5", "d41d8cd98f00b204e9800998ecf8427e"),
        ("sha1", "a" * 40),
        ("sha256", "b" * 64),
    ],
)
def test_valid_hashes(indicator_type, value):
    ioc = make_ioc(
        indicator_type=indicator_type,
        value=value,
    )

    assert ioc.value == value.lower()


def test_hash_is_normalized_to_lowercase():
    ioc = make_ioc(
        indicator_type="md5",
        value="D41D8CD98F00B204E9800998ECF8427E",
    )

    assert ioc.value == "d41d8cd98f00b204e9800998ecf8427e"


@pytest.mark.parametrize(
    "indicator_type,value",
    [
        ("md5", "a" * 31),
        ("md5", "g" * 32),
        ("sha1", "a" * 39),
        ("sha1", "g" * 40),
        ("sha256", "a" * 63),
        ("sha256", "g" * 64),
    ],
)
def test_invalid_hashes(indicator_type, value):
    with pytest.raises(InvalidIOCError):
        make_ioc(
            indicator_type=indicator_type,
            value=value,
        )


# ---------------------------------------------------------
# Email validation
# ---------------------------------------------------------

def test_valid_email():
    ioc = make_ioc(
        indicator_type="email",
        value="analyst@example.com",
    )

    assert ioc.value == "analyst@example.com"


def test_email_domain_is_normalized():
    ioc = make_ioc(
        indicator_type="email",
        value="analyst@EXAMPLE.COM",
    )

    assert ioc.value == "analyst@example.com"


@pytest.mark.parametrize(
    "value",
    [
        "",
        "example.com",
        "@example.com",
        "analyst@",
        "analyst@@example.com",
        ".analyst@example.com",
        "analyst.@example.com",
        "analyst..test@example.com",
        "analyst@localhost",
    ],
)
def test_invalid_emails(value):
    with pytest.raises(InvalidIOCError):
        make_ioc(
            indicator_type="email",
            value=value,
        )


# ---------------------------------------------------------
# Indicator type and value validation
# ---------------------------------------------------------

def test_unsupported_indicator_type():
    with pytest.raises(InvalidIOCError):
        make_ioc(indicator_type="unknown")


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        None,
        123,
    ],
)
def test_invalid_indicator_values(value):
    with pytest.raises(InvalidIOCError):
        make_ioc(value=value)


# ---------------------------------------------------------
# Confidence validation
# ---------------------------------------------------------

@pytest.mark.parametrize(
    "confidence",
    [0, 0.5, 1],
)
def test_valid_confidence_boundaries(confidence):
    ioc = make_ioc(confidence=confidence)

    assert ioc.confidence == float(confidence)


@pytest.mark.parametrize(
    "confidence",
    [
        -0.01,
        1.01,
        float("nan"),
        float("inf"),
        float("-inf"),
        True,
        "0.5",
    ],
)
def test_invalid_confidence(confidence):
    with pytest.raises(InvalidIOCError):
        make_ioc(confidence=confidence)


# ---------------------------------------------------------
# Status validation
# ---------------------------------------------------------

@pytest.mark.parametrize(
    "status",
    [
        "active",
        "under_review",
        "false_positive",
        "expired",
        "resolved",
    ],
)
def test_valid_statuses(status):
    ioc = make_ioc(status=status)

    assert ioc.status == status


@pytest.mark.parametrize(
    "status",
    ["unknown", "", None],
)
def test_invalid_statuses(status):
    with pytest.raises(InvalidIOCError):
        make_ioc(status=status)


# ---------------------------------------------------------
# Timestamp validation
# ---------------------------------------------------------

@pytest.mark.parametrize(
    "timestamp",
    [
        "2026-11-24T10:00:00",
        "invalid",
        "",
        None,
    ],
)
def test_invalid_created_timestamps(timestamp):
    with pytest.raises(InvalidIOCError):
        make_ioc(created_at=timestamp)


def test_lowercase_z_timestamp_is_supported():
    ioc = make_ioc(
        created_at="2026-11-24T10:00:00z",
        updated_at="2026-11-24T10:30:00z",
    )

    assert ioc.created_at.endswith("z")


def test_timestamp_whitespace_is_trimmed():
    ioc = make_ioc(
        created_at="  2026-11-24T10:00:00Z  ",
        updated_at="  2026-11-24T10:30:00Z  ",
    )

    assert ioc.created_at == "2026-11-24T10:00:00Z"
    assert ioc.updated_at == "2026-11-24T10:30:00Z"


def test_updated_timestamp_cannot_precede_created_timestamp():
    with pytest.raises(InvalidIOCError):
        make_ioc(
            created_at="2026-11-24T11:00:00Z",
            updated_at="2026-11-24T10:00:00Z",
        )


def test_timestamp_comparison_respects_timezone_offsets():
    with pytest.raises(InvalidIOCError):
        make_ioc(
            created_at="2026-11-24T12:00:00+02:00",
            updated_at="2026-11-24T09:00:00Z",
        )


# ---------------------------------------------------------
# Reference validation
# ---------------------------------------------------------

def test_valid_references():
    ioc = make_ioc()

    assert ioc.evidence_ids == ["EVID-0123456789ABCDEF"]
    assert ioc.finding_ids == ["FND-0123456789ABCDEF"]
    assert ioc.timeline_event_ids == ["EVT-0123456789ABCDEF"]


def test_invalid_evidence_reference():
    with pytest.raises(InvalidIOCError):
        make_ioc(evidence_ids=["INVALID-EVIDENCE"])


def test_invalid_finding_reference():
    with pytest.raises(InvalidIOCError):
        make_ioc(finding_ids=["INVALID-FINDING"])


def test_invalid_timeline_reference():
    with pytest.raises(InvalidIOCError):
        make_ioc(timeline_event_ids=["INVALID-EVENT"])


def test_duplicate_references_are_removed():
    ioc = make_ioc(
        evidence_ids=[
            "EVID-0123456789ABCDEF",
            "EVID-0123456789ABCDEF",
        ]
    )

    assert ioc.evidence_ids == ["EVID-0123456789ABCDEF"]


# ---------------------------------------------------------
# Metadata validation and integrity
# ---------------------------------------------------------

def test_metadata_must_be_dictionary():
    with pytest.raises(InvalidIOCError):
        make_ioc(metadata=["invalid"])


@pytest.mark.parametrize(
    "metadata",
    [
        {"value": float("nan")},
        {"value": float("inf")},
        {"value": object()},
    ],
)
def test_metadata_rejects_non_json_values(metadata):
    with pytest.raises(InvalidIOCError):
        make_ioc(metadata=metadata)


def test_metadata_is_independently_copied():
    original = {"nested": {"items": [1, 2, 3]}}

    ioc = make_ioc(metadata=original)

    original["nested"]["items"].append(4)

    assert ioc.metadata["nested"]["items"] == [1, 2, 3]


def test_to_dict_returns_independent_metadata():
    ioc = make_ioc()

    exported = ioc.to_dict()
    exported["metadata"]["source"] = "modified"

    assert ioc.metadata["source"] == "unit_test"


def test_to_dict_returns_independent_reference_lists():
    ioc = make_ioc()

    exported = ioc.to_dict()
    exported["evidence_ids"].clear()
    exported["finding_ids"].clear()
    exported["timeline_event_ids"].clear()

    assert ioc.evidence_ids == ["EVID-0123456789ABCDEF"]
    assert ioc.finding_ids == ["FND-0123456789ABCDEF"]
    assert ioc.timeline_event_ids == ["EVT-0123456789ABCDEF"]


# ---------------------------------------------------------
# Serialization
# ---------------------------------------------------------

def test_to_dict_returns_expected_fields():
    ioc = make_ioc()

    exported = ioc.to_dict()

    assert set(exported) == {
        "ioc_id",
        "case_id",
        "indicator_type",
        "value",
        "confidence",
        "status",
        "created_at",
        "updated_at",
        "evidence_ids",
        "finding_ids",
        "timeline_event_ids",
        "metadata",
    }


def test_from_dict_round_trip():
    original = make_ioc()

    restored = IOCRecord.from_dict(original.to_dict())

    assert restored.to_dict() == original.to_dict()


def test_from_dict_rejects_non_dictionary():
    with pytest.raises(InvalidIOCError):
        IOCRecord.from_dict([])


def test_from_dict_rejects_missing_fields():
    with pytest.raises(InvalidIOCError):
        IOCRecord.from_dict({
            "ioc_id": "IOC-0123456789ABCDEF"
        })


def test_from_dict_uses_default_optional_fields():
    data = make_ioc().to_dict()

    data.pop("evidence_ids")
    data.pop("finding_ids")
    data.pop("timeline_event_ids")
    data.pop("metadata")

    ioc = IOCRecord.from_dict(data)

    assert ioc.evidence_ids == []
    assert ioc.finding_ids == []
    assert ioc.timeline_event_ids == []
    assert ioc.metadata == {}


# ==============================================================
# IOCManager tests — Phase 12E
# ==============================================================

import json

from core.cases import CaseManager
from core.iocs import (
    IOCError,
    IOCCaseNotFoundError,
    IOCManager,
    IOCNotFoundError,
)


@pytest.fixture
def ioc_manager(tmp_path):
    root = tmp_path / "cases"
    case_manager = CaseManager(root)

    case_manager.create(
        "IOC Manager Test",
        case_id="CASE-12-IOC-MANAGER",
    )

    return IOCManager(root)


# ---------------------------------------------------------
# Directory and manifest
# ---------------------------------------------------------

def test_manager_creates_iocs_directory(ioc_manager):
    directory = ioc_manager.iocs_dir("CASE-12-IOC-MANAGER")

    assert directory.is_dir()
    assert directory.name == "iocs"


def test_manager_creates_manifest(ioc_manager):
    ioc = ioc_manager.add(
        "CASE-12-IOC-MANAGER",
        "ipv4",
        "192.0.2.20",
        0.95,
    )

    path = ioc_manager.manifest_path("CASE-12-IOC-MANAGER")

    assert path.is_file()

    data = json.loads(path.read_text(encoding="utf-8"))
    assert data[0]["ioc_id"] == ioc.ioc_id


def test_manager_generates_valid_ioc_id(ioc_manager):
    ioc = ioc_manager.add(
        "CASE-12-IOC-MANAGER",
        "ipv4",
        "192.0.2.20",
        0.95,
    )

    assert ioc.ioc_id.startswith("IOC-")
    assert len(ioc.ioc_id) == 20


def test_manager_uses_canonical_case_id(tmp_path):
    root = tmp_path / "cases"
    cases = CaseManager(root)
    cases.create(
        "Canonical IOC Case",
        case_id="CASE-12-IOC-CANONICAL",
    )

    manager = IOCManager(root)

    ioc = manager.add(
        "case-12-ioc-canonical",
        "ipv4",
        "192.0.2.30",
        0.8,
    )

    assert ioc.case_id == "CASE-12-IOC-CANONICAL"


# ---------------------------------------------------------
# Add, retrieve, and list
# ---------------------------------------------------------

def test_manager_add_and_get_ioc(ioc_manager):
    created = ioc_manager.add(
        "CASE-12-IOC-MANAGER",
        "ipv4",
        "192.0.2.40",
        0.9,
    )

    retrieved = ioc_manager.get(
        "CASE-12-IOC-MANAGER",
        created.ioc_id,
    )

    assert retrieved.to_dict() == created.to_dict()


def test_manager_lists_iocs(ioc_manager):
    first = ioc_manager.add(
        "CASE-12-IOC-MANAGER",
        "ipv4",
        "192.0.2.41",
        0.8,
    )

    second = ioc_manager.add(
        "CASE-12-IOC-MANAGER",
        "domain",
        "example.org",
        0.7,
    )

    records = ioc_manager.list("CASE-12-IOC-MANAGER")

    assert len(records) == 2
    assert {item.ioc_id for item in records} == {
        first.ioc_id,
        second.ioc_id,
    }


def test_manager_returns_empty_list_for_new_case(ioc_manager):
    assert ioc_manager.list("CASE-12-IOC-MANAGER") == []


def test_manager_preserves_references_and_metadata(ioc_manager):
    ioc = ioc_manager.add(
        "CASE-12-IOC-MANAGER",
        "ipv4",
        "192.0.2.42",
        0.95,
        evidence_ids=["EVID-0123456789ABCDEF"],
        finding_ids=["FND-0123456789ABCDEF"],
        timeline_event_ids=["EVT-0123456789ABCDEF"],
        metadata={"source": "unit_test"},
    )

    assert ioc.evidence_ids == ["EVID-0123456789ABCDEF"]
    assert ioc.finding_ids == ["FND-0123456789ABCDEF"]
    assert ioc.timeline_event_ids == ["EVT-0123456789ABCDEF"]
    assert ioc.metadata == {"source": "unit_test"}


# ---------------------------------------------------------
# Update operations
# ---------------------------------------------------------

def test_manager_updates_ioc_status(ioc_manager):
    ioc = ioc_manager.add(
        "CASE-12-IOC-MANAGER",
        "ipv4",
        "192.0.2.50",
        0.8,
    )

    updated = ioc_manager.update(
        "CASE-12-IOC-MANAGER",
        ioc.ioc_id,
        status="under_review",
    )

    assert updated.status == "under_review"


def test_manager_updates_ioc_value(ioc_manager):
    ioc = ioc_manager.add(
        "CASE-12-IOC-MANAGER",
        "ipv4",
        "192.0.2.51",
        0.8,
    )

    updated = ioc_manager.update(
        "CASE-12-IOC-MANAGER",
        ioc.ioc_id,
        value="192.0.2.52",
    )

    assert updated.value == "192.0.2.52"


def test_manager_updates_confidence(ioc_manager):
    ioc = ioc_manager.add(
        "CASE-12-IOC-MANAGER",
        "ipv4",
        "192.0.2.53",
        0.5,
    )

    updated = ioc_manager.update(
        "CASE-12-IOC-MANAGER",
        ioc.ioc_id,
        confidence=0.95,
    )

    assert updated.confidence == 0.95


def test_manager_updates_references_and_metadata(ioc_manager):
    ioc = ioc_manager.add(
        "CASE-12-IOC-MANAGER",
        "ipv4",
        "192.0.2.54",
        0.8,
    )

    updated = ioc_manager.update(
        "CASE-12-IOC-MANAGER",
        ioc.ioc_id,
        evidence_ids=["EVID-0123456789ABCDEF"],
        finding_ids=["FND-0123456789ABCDEF"],
        timeline_event_ids=["EVT-0123456789ABCDEF"],
        metadata={"reviewed": True},
    )

    assert updated.evidence_ids == ["EVID-0123456789ABCDEF"]
    assert updated.finding_ids == ["FND-0123456789ABCDEF"]
    assert updated.timeline_event_ids == ["EVT-0123456789ABCDEF"]
    assert updated.metadata == {"reviewed": True}


def test_manager_persists_updates(ioc_manager):
    ioc = ioc_manager.add(
        "CASE-12-IOC-MANAGER",
        "ipv4",
        "192.0.2.55",
        0.8,
    )

    ioc_manager.update(
        "CASE-12-IOC-MANAGER",
        ioc.ioc_id,
        status="resolved",
    )

    retrieved = ioc_manager.get(
        "CASE-12-IOC-MANAGER",
        ioc.ioc_id,
    )

    assert retrieved.status == "resolved"


def test_manager_rejects_invalid_update(ioc_manager):
    ioc = ioc_manager.add(
        "CASE-12-IOC-MANAGER",
        "ipv4",
        "192.0.2.56",
        0.8,
    )

    with pytest.raises(InvalidIOCError):
        ioc_manager.update(
            "CASE-12-IOC-MANAGER",
            ioc.ioc_id,
            confidence=1.5,
        )


def test_manager_rejects_unknown_update_field(ioc_manager):
    ioc = ioc_manager.add(
        "CASE-12-IOC-MANAGER",
        "ipv4",
        "192.0.2.57",
        0.8,
    )

    with pytest.raises(InvalidIOCError):
        ioc_manager.update(
            "CASE-12-IOC-MANAGER",
            ioc.ioc_id,
            created_at="2026-11-24T10:00:00Z",
        )


def test_manager_rejects_empty_update(ioc_manager):
    ioc = ioc_manager.add(
        "CASE-12-IOC-MANAGER",
        "ipv4",
        "192.0.2.58",
        0.8,
    )

    with pytest.raises(InvalidIOCError):
        ioc_manager.update(
            "CASE-12-IOC-MANAGER",
            ioc.ioc_id,
        )


# ---------------------------------------------------------
# Delete operations
# ---------------------------------------------------------

def test_manager_deletes_ioc(ioc_manager):
    ioc = ioc_manager.add(
        "CASE-12-IOC-MANAGER",
        "ipv4",
        "192.0.2.59",
        0.8,
    )

    deleted = ioc_manager.delete(
        "CASE-12-IOC-MANAGER",
        ioc.ioc_id,
    )

    assert deleted.ioc_id == ioc.ioc_id
    assert ioc_manager.list("CASE-12-IOC-MANAGER") == []


def test_manager_persists_deletion(ioc_manager):
    ioc = ioc_manager.add(
        "CASE-12-IOC-MANAGER",
        "ipv4",
        "192.0.2.60",
        0.8,
    )

    ioc_manager.delete(
        "CASE-12-IOC-MANAGER",
        ioc.ioc_id,
    )

    data = json.loads(
        ioc_manager.manifest_path(
            "CASE-12-IOC-MANAGER"
        ).read_text(encoding="utf-8")
    )

    assert data == []


# ---------------------------------------------------------
# Missing records and invalid cases
# ---------------------------------------------------------

def test_manager_rejects_missing_case(ioc_manager):
    with pytest.raises(IOCCaseNotFoundError):
        ioc_manager.list("CASE-12-MISSING")


def test_manager_rejects_invalid_case_id(ioc_manager):
    with pytest.raises(InvalidIOCError):
        ioc_manager.list("INVALID-CASE")


def test_manager_rejects_missing_ioc(ioc_manager):
    with pytest.raises(IOCNotFoundError):
        ioc_manager.get(
            "CASE-12-IOC-MANAGER",
            "IOC-0123456789ABCDEF",
        )


def test_manager_rejects_delete_of_missing_ioc(ioc_manager):
    with pytest.raises(IOCNotFoundError):
        ioc_manager.delete(
            "CASE-12-IOC-MANAGER",
            "IOC-0123456789ABCDEF",
        )


# ---------------------------------------------------------
# Case isolation
# ---------------------------------------------------------

def test_manager_isolates_cases(tmp_path):
    root = tmp_path / "cases"
    cases = CaseManager(root)

    cases.create(
        "First IOC Case",
        case_id="CASE-12-IOC-FIRST",
    )
    cases.create(
        "Second IOC Case",
        case_id="CASE-12-IOC-SECOND",
    )

    manager = IOCManager(root)

    first = manager.add(
        "CASE-12-IOC-FIRST",
        "ipv4",
        "192.0.2.70",
        0.9,
    )

    second = manager.add(
        "CASE-12-IOC-SECOND",
        "ipv4",
        "192.0.2.71",
        0.8,
    )

    assert first.ioc_id != second.ioc_id
    assert len(manager.list("CASE-12-IOC-FIRST")) == 1
    assert len(manager.list("CASE-12-IOC-SECOND")) == 1


# ---------------------------------------------------------
# Manifest integrity
# ---------------------------------------------------------

def test_manager_rejects_malformed_json_manifest(ioc_manager):
    path = ioc_manager.manifest_path("CASE-12-IOC-MANAGER")
    path.write_text("{invalid json", encoding="utf-8")

    with pytest.raises(IOCError):
        ioc_manager.list("CASE-12-IOC-MANAGER")


def test_manager_rejects_non_list_manifest(ioc_manager):
    path = ioc_manager.manifest_path("CASE-12-IOC-MANAGER")
    path.write_text('{"records": []}', encoding="utf-8")

    with pytest.raises(IOCError):
        ioc_manager.list("CASE-12-IOC-MANAGER")


def test_manager_rejects_cross_case_records(ioc_manager):
    path = ioc_manager.manifest_path("CASE-12-IOC-MANAGER")

    foreign_ioc = make_ioc(
        case_id="CASE-12-OTHER",
    )

    path.write_text(
        json.dumps([foreign_ioc.to_dict()]),
        encoding="utf-8",
    )

    with pytest.raises(IOCError):
        ioc_manager.list("CASE-12-IOC-MANAGER")


def test_manager_rejects_duplicate_ioc_ids(ioc_manager):
    path = ioc_manager.manifest_path("CASE-12-IOC-MANAGER")

    ioc = make_ioc(
        case_id="CASE-12-IOC-MANAGER",
    )

    path.write_text(
        json.dumps([ioc.to_dict(), ioc.to_dict()]),
        encoding="utf-8",
    )

    with pytest.raises(IOCError):
        ioc_manager.list("CASE-12-IOC-MANAGER")


# ---------------------------------------------------------
# Object isolation
# ---------------------------------------------------------

def test_manager_update_does_not_mutate_original_record(ioc_manager):
    original = ioc_manager.add(
        "CASE-12-IOC-MANAGER",
        "ipv4",
        "192.0.2.80",
        0.8,
    )

    updated = ioc_manager.update(
        "CASE-12-IOC-MANAGER",
        original.ioc_id,
        metadata={"reviewed": True},
    )

    assert original.metadata == {}
    assert updated.metadata == {"reviewed": True}


def test_manager_returns_independent_metadata(ioc_manager):
    ioc = ioc_manager.add(
        "CASE-12-IOC-MANAGER",
        "ipv4",
        "192.0.2.81",
        0.8,
        metadata={"nested": {"items": [1, 2]}},
    )

    ioc.metadata["nested"]["items"].append(3)

    retrieved = ioc_manager.get(
        "CASE-12-IOC-MANAGER",
        ioc.ioc_id,
    )

    assert retrieved.metadata["nested"]["items"] == [1, 2]


# ==============================================================
# IOCManager filtering & searching — Phase 12G
# ==============================================================

from copy import deepcopy  # noqa: E402

from core.iocs import (  # noqa: E402
    IOCCaseNotFoundError,
)


IOC_FILTER_CASE = "CASE-12-IOC-FILTER"
IOC_OTHER_CASE = "CASE-12-IOC-FILTER-OTHER"


@pytest.fixture
def filter_manager(tmp_path):
    root = tmp_path / "cases"
    cases = CaseManager(root)
    cases.create("IOC Filter Case", case_id=IOC_FILTER_CASE)
    cases.create("Other IOC Case", case_id=IOC_OTHER_CASE)
    return IOCManager(root)


def _seed_iocs(manager):
    """Create a deterministic set of IOCs and return them in order."""

    return [
        manager.add(
            IOC_FILTER_CASE,
            "ipv4",
            "192.0.2.10",
            0.9,
            status="active",
            evidence_ids=["EVID-AAAAAAAAAAAAAAAA"],
            finding_ids=["FND-AAAAAAAAAAAAAAAA"],
            timeline_event_ids=["EVT-AAAAAAAAAAAAAAAA"],
            metadata={"source": "edr", "tags": ["beacon", "c2"]},
        ),
        manager.add(
            IOC_FILTER_CASE,
            "domain",
            "malware.example.com",
            1.0,
            status="resolved",
            evidence_ids=["EVID-BBBBBBBBBBBBBBBB"],
            finding_ids=["FND-BBBBBBBBBBBBBBBB"],
            metadata={"source": "sinkhole"},
        ),
        manager.add(
            IOC_FILTER_CASE,
            "sha256",
            "A" * 64,
            0.2,
            status="false_positive",
            evidence_ids=["EVID-AAAAAAAAAAAAAAAA"],
            metadata={"analyst": "reviewer"},
        ),
        manager.add(
            IOC_FILTER_CASE,
            "url",
            "https://phishing.example.net/login",
            0.55,
            status="under_review",
            evidence_ids=["EVID-CCCCCCCCCCCCCCCC"],
            finding_ids=["FND-AAAAAAAAAAAAAAAA"],
            timeline_event_ids=["EVT-AAAAAAAAAAAAAAAA"],
            metadata={"nested": {"list": ["deep", "needle"]}},
        ),
    ]


def _ids(records):
    return [record.ioc_id for record in records]


# ---------------------------------------------------------
# Legacy / no-filter behavior
# ---------------------------------------------------------

def test_list_without_filters_returns_all_iocs_in_order(filter_manager):
    created = _seed_iocs(filter_manager)

    assert _ids(filter_manager.list(IOC_FILTER_CASE)) == _ids(created)


def test_list_without_filters_returns_empty_list(filter_manager):
    assert filter_manager.list(IOC_FILTER_CASE) == []


def test_unfiltered_list_and_get_agree(filter_manager):
    created = _seed_iocs(filter_manager)

    listed = filter_manager.list(IOC_FILTER_CASE)

    assert listed == [
        filter_manager.get(IOC_FILTER_CASE, record.ioc_id)
        for record in created
    ]


# ---------------------------------------------------------
# Indicator type filter
# ---------------------------------------------------------

def test_filter_by_indicator_type(filter_manager):
    created = _seed_iocs(filter_manager)

    assert _ids(filter_manager.list(IOC_FILTER_CASE, indicator_type="ipv4")) == [
        created[0].ioc_id
    ]
    assert _ids(filter_manager.list(IOC_FILTER_CASE, indicator_type="domain")) == [
        created[1].ioc_id
    ]


def test_filter_by_indicator_type_is_case_insensitive(filter_manager):
    created = _seed_iocs(filter_manager)

    assert _ids(
        filter_manager.list(IOC_FILTER_CASE, indicator_type="  IPV4  ")
    ) == [created[0].ioc_id]


@pytest.mark.parametrize(
    "indicator_type",
    ["", "   ", "mac", "ipv5", 5, [], {}],
)
def test_filter_rejects_invalid_indicator_type(filter_manager, indicator_type):
    _seed_iocs(filter_manager)

    with pytest.raises(InvalidIOCError):
        filter_manager.list(IOC_FILTER_CASE, indicator_type=indicator_type)


# ---------------------------------------------------------
# Status filter
# ---------------------------------------------------------

def test_filter_by_status(filter_manager):
    created = _seed_iocs(filter_manager)

    assert _ids(filter_manager.list(IOC_FILTER_CASE, status="active")) == [
        created[0].ioc_id
    ]
    assert _ids(filter_manager.list(IOC_FILTER_CASE, status="under_review")) == [
        created[3].ioc_id
    ]


def test_filter_by_status_is_case_insensitive(filter_manager):
    created = _seed_iocs(filter_manager)

    assert _ids(filter_manager.list(IOC_FILTER_CASE, status="RESOLVED")) == [
        created[1].ioc_id
    ]


@pytest.mark.parametrize(
    "status",
    ["", "pending", "unknown", 7, [], True],
)
def test_filter_rejects_invalid_status(filter_manager, status):
    _seed_iocs(filter_manager)

    with pytest.raises(InvalidIOCError):
        filter_manager.list(IOC_FILTER_CASE, status=status)


# ---------------------------------------------------------
# Confidence bounds
# ---------------------------------------------------------

def test_filter_by_confidence_min_is_inclusive(filter_manager):
    created = _seed_iocs(filter_manager)

    assert _ids(filter_manager.list(IOC_FILTER_CASE, confidence_min=0.9)) == [
        created[0].ioc_id,
        created[1].ioc_id,
    ]


def test_filter_by_confidence_max_is_inclusive(filter_manager):
    created = _seed_iocs(filter_manager)

    assert _ids(filter_manager.list(IOC_FILTER_CASE, confidence_max=0.55)) == [
        created[2].ioc_id,
        created[3].ioc_id,
    ]


def test_filter_by_confidence_range(filter_manager):
    created = _seed_iocs(filter_manager)

    results = filter_manager.list(
        IOC_FILTER_CASE,
        confidence_min=0.55,
        confidence_max=0.9,
    )

    assert _ids(results) == [created[0].ioc_id, created[3].ioc_id]


def test_filter_accepts_equal_confidence_bounds(filter_manager):
    created = _seed_iocs(filter_manager)

    assert _ids(
        filter_manager.list(
            IOC_FILTER_CASE,
            confidence_min=0.55,
            confidence_max=0.55,
        )
    ) == [created[3].ioc_id]


def test_filter_accepts_integer_confidence_bounds(filter_manager):
    assert filter_manager.list(IOC_FILTER_CASE, confidence_min=0) == \
        filter_manager.list(IOC_FILTER_CASE)
    assert filter_manager.list(IOC_FILTER_CASE, confidence_max=1) == \
        filter_manager.list(IOC_FILTER_CASE)


def test_filter_rejects_contradictory_confidence_bounds(filter_manager):
    _seed_iocs(filter_manager)

    with pytest.raises(InvalidIOCError):
        filter_manager.list(
            IOC_FILTER_CASE,
            confidence_min=0.9,
            confidence_max=0.1,
        )


@pytest.mark.parametrize(
    "value",
    [
        True,
        False,
        "0.5",
        [],
        {},
        -0.1,
        1.1,
        float("nan"),
        float("inf"),
        float("-inf"),
    ],
)
def test_filter_rejects_invalid_confidence_bounds(filter_manager, value):
    _seed_iocs(filter_manager)

    with pytest.raises(InvalidIOCError):
        filter_manager.list(IOC_FILTER_CASE, confidence_min=value)

    with pytest.raises(InvalidIOCError):
        filter_manager.list(IOC_FILTER_CASE, confidence_max=value)


# ---------------------------------------------------------
# Reference filters
# ---------------------------------------------------------

def test_filter_by_evidence_id(filter_manager):
    created = _seed_iocs(filter_manager)

    assert _ids(
        filter_manager.list(
            IOC_FILTER_CASE, evidence_id="EVID-AAAAAAAAAAAAAAAA"
        )
    ) == [created[0].ioc_id, created[2].ioc_id]


def test_filter_by_finding_id(filter_manager):
    created = _seed_iocs(filter_manager)

    assert _ids(
        filter_manager.list(
            IOC_FILTER_CASE, finding_id="FND-AAAAAAAAAAAAAAAA"
        )
    ) == [created[0].ioc_id, created[3].ioc_id]


def test_filter_by_timeline_event_id(filter_manager):
    created = _seed_iocs(filter_manager)

    assert _ids(
        filter_manager.list(
            IOC_FILTER_CASE, timeline_event_id="EVT-AAAAAAAAAAAAAAAA"
        )
    ) == [created[0].ioc_id, created[3].ioc_id]


def test_filter_by_unknown_references_returns_empty(filter_manager):
    _seed_iocs(filter_manager)

    assert filter_manager.list(
        IOC_FILTER_CASE, evidence_id="EVID-DDDDDDDDDDDDDDDD"
    ) == []
    assert filter_manager.list(
        IOC_FILTER_CASE, finding_id="FND-DDDDDDDDDDDDDDDD"
    ) == []
    assert filter_manager.list(
        IOC_FILTER_CASE, timeline_event_id="EVT-DDDDDDDDDDDDDDDD"
    ) == []


@pytest.mark.parametrize("value", ["", "   ", 42, [], {}, None.__class__])
def test_filter_rejects_blank_reference_filters(filter_manager, value):
    _seed_iocs(filter_manager)

    with pytest.raises(InvalidIOCError):
        filter_manager.list(IOC_FILTER_CASE, evidence_id=value)

    with pytest.raises(InvalidIOCError):
        filter_manager.list(IOC_FILTER_CASE, finding_id=value)

    with pytest.raises(InvalidIOCError):
        filter_manager.list(IOC_FILTER_CASE, timeline_event_id=value)


# ---------------------------------------------------------
# Search filter
# ---------------------------------------------------------

def test_search_matches_value(filter_manager):
    created = _seed_iocs(filter_manager)

    assert _ids(filter_manager.list(IOC_FILTER_CASE, search="malware")) == [
        created[1].ioc_id
    ]


def test_search_matches_indicator_type(filter_manager):
    created = _seed_iocs(filter_manager)

    assert _ids(filter_manager.list(IOC_FILTER_CASE, search="sha256")) == [
        created[2].ioc_id
    ]


def test_search_matches_ioc_id(filter_manager):
    created = _seed_iocs(filter_manager)

    assert _ids(
        filter_manager.list(IOC_FILTER_CASE, search=created[3].ioc_id)
    ) == [created[3].ioc_id]


def test_search_is_case_insensitive(filter_manager):
    created = _seed_iocs(filter_manager)

    assert _ids(filter_manager.list(IOC_FILTER_CASE, search="PHISHING")) == [
        created[3].ioc_id
    ]


def test_search_trims_surrounding_whitespace(filter_manager):
    created = _seed_iocs(filter_manager)

    assert _ids(filter_manager.list(IOC_FILTER_CASE, search="  malware  ")) == [
        created[1].ioc_id
    ]


def test_search_matches_metadata_string_value(filter_manager):
    created = _seed_iocs(filter_manager)

    assert _ids(filter_manager.list(IOC_FILTER_CASE, search="sinkhole")) == [
        created[1].ioc_id
    ]


def test_search_matches_metadata_string_inside_list(filter_manager):
    created = _seed_iocs(filter_manager)

    assert _ids(filter_manager.list(IOC_FILTER_CASE, search="beacon")) == [
        created[0].ioc_id
    ]


def test_search_matches_string_in_nested_metadata(filter_manager):
    created = _seed_iocs(filter_manager)

    # "needle" lives two containers deep: nested -> list -> ["deep", "needle"]
    assert _ids(filter_manager.list(IOC_FILTER_CASE, search="needle")) == [
        created[3].ioc_id
    ]


def test_search_reaches_list_nested_inside_list(filter_manager):
    filter_manager.add(
        IOC_FILTER_CASE,
        "ipv4",
        "203.0.113.7",
        0.3,
        metadata={"outer": ["inner", ["deepest-value"]]},
    )

    assert _ids(filter_manager.list(IOC_FILTER_CASE, search="deepest-value")) == [
        filter_manager.list(IOC_FILTER_CASE)[-1].ioc_id
    ]


def test_search_does_not_match_dictionary_keys(filter_manager):
    _seed_iocs(filter_manager)

    assert filter_manager.list(IOC_FILTER_CASE, search="source") == []


def test_search_does_not_match_non_string_metadata(filter_manager):
    filter_manager.add(
        IOC_FILTER_CASE,
        "ipv4",
        "203.0.113.8",
        0.3,
        metadata={"count": 12345, "enabled": True, "nothing": None},
    )

    for query in ("12345", "true", "null", "none"):
        assert filter_manager.list(IOC_FILTER_CASE, search=query) == []


def test_search_with_no_match_returns_empty(filter_manager):
    _seed_iocs(filter_manager)

    assert filter_manager.list(IOC_FILTER_CASE, search="nonexistenttext") == []


@pytest.mark.parametrize("query", ["", "   ", 10, [], {}, True])
def test_search_rejects_invalid_query(filter_manager, query):
    _seed_iocs(filter_manager)

    with pytest.raises(InvalidIOCError):
        filter_manager.list(IOC_FILTER_CASE, search=query)


# ---------------------------------------------------------
# Combined filters
# ---------------------------------------------------------

def test_filters_combine_with_logical_and(filter_manager):
    created = _seed_iocs(filter_manager)

    results = filter_manager.list(
        IOC_FILTER_CASE,
        status="false_positive",
        indicator_type="sha256",
        evidence_id="EVID-AAAAAAAAAAAAAAAA",
        confidence_min=0.1,
        confidence_max=0.3,
    )

    assert _ids(results) == [created[2].ioc_id]


def test_contradictory_filters_return_empty(filter_manager):
    _seed_iocs(filter_manager)

    assert filter_manager.list(
        IOC_FILTER_CASE,
        indicator_type="domain",
        search="phishing",
    ) == []


def test_all_filters_can_be_combined(filter_manager):
    created = _seed_iocs(filter_manager)

    results = filter_manager.list(
        IOC_FILTER_CASE,
        indicator_type="ipv4",
        status="active",
        confidence_min=0.8,
        confidence_max=1.0,
        evidence_id="EVID-AAAAAAAAAAAAAAAA",
        finding_id="FND-AAAAAAAAAAAAAAAA",
        timeline_event_id="EVT-AAAAAAAAAAAAAAAA",
        search="beacon",
    )

    assert _ids(results) == [created[0].ioc_id]


# ---------------------------------------------------------
# Case isolation
# ---------------------------------------------------------

def test_filtering_is_case_scoped(filter_manager):
    created = _seed_iocs(filter_manager)

    other = filter_manager.add(
        IOC_OTHER_CASE,
        "domain",
        "other.example.com",
        1.0,
        status="resolved",
    )

    # Only the other case holds this phrase; it must not leak.
    assert filter_manager.list(IOC_FILTER_CASE, search="other.example.com") == []
    assert _ids(filter_manager.list(IOC_OTHER_CASE, search="other")) == [
        other.ioc_id
    ]

    assert _ids(
        filter_manager.list(IOC_FILTER_CASE, indicator_type="domain")
    ) == [created[1].ioc_id]


def test_filtering_isolation_by_reference(filter_manager):
    _seed_iocs(filter_manager)

    filter_manager.add(
        IOC_OTHER_CASE,
        "ipv4",
        "198.51.100.7",
        0.5,
        evidence_ids=["EVID-AAAAAAAAAAAAAAAA"],
    )

    results = filter_manager.list(
        IOC_FILTER_CASE, evidence_id="EVID-AAAAAAAAAAAAAAAA"
    )

    assert len(results) == 2
    assert all(item.case_id == IOC_FILTER_CASE for item in results)


def test_filter_rejects_missing_case(filter_manager):
    with pytest.raises(IOCCaseNotFoundError):
        filter_manager.list("CASE-12-IOC-MISSING", indicator_type="ipv4")


def test_filter_rejects_invalid_case_id(filter_manager):
    with pytest.raises(InvalidIOCError):
        filter_manager.list("not-a-case", indicator_type="ipv4")


# ---------------------------------------------------------
# Read-only / integrity guarantees
# ---------------------------------------------------------

def test_filtering_does_not_persist_changes(filter_manager):
    _seed_iocs(filter_manager)

    path = filter_manager.manifest_path(IOC_FILTER_CASE)
    before = path.read_text(encoding="utf-8")

    filter_manager.list(
        IOC_FILTER_CASE,
        indicator_type="ipv4",
        status="active",
        confidence_min=0.1,
        confidence_max=1.0,
        evidence_id="EVID-AAAAAAAAAAAAAAAA",
        finding_id="FND-AAAAAAAAAAAAAAAA",
        timeline_event_id="EVT-AAAAAAAAAAAAAAAA",
        search="beacon",
    )

    assert path.read_text(encoding="utf-8") == before


def test_filtering_does_not_mutate_records(filter_manager):
    _seed_iocs(filter_manager)

    snapshot = [
        record.to_dict() for record in filter_manager.list(IOC_FILTER_CASE)
    ]

    filter_manager.list(IOC_FILTER_CASE, indicator_type="ipv4")

    assert [
        record.to_dict() for record in filter_manager.list(IOC_FILTER_CASE)
    ] == snapshot


def test_filtering_does_not_mutate_metadata(filter_manager):
    created = _seed_iocs(filter_manager)

    original_metadata = deepcopy(created[3].metadata)

    filter_manager.list(IOC_FILTER_CASE, search="needle")

    assert created[3].metadata == original_metadata


def test_filters_are_repeatable(filter_manager):
    created = _seed_iocs(filter_manager)

    assert _ids(filter_manager.list(IOC_FILTER_CASE, status="active")) == [
        created[0].ioc_id
    ]
    assert _ids(filter_manager.list(IOC_FILTER_CASE, status="active")) == [
        created[0].ioc_id
    ]


def test_corrupt_manifest_error_survives_filtering(filter_manager):
    path = filter_manager.manifest_path(IOC_FILTER_CASE)
    path.write_text("{not-json", encoding="utf-8")

    with pytest.raises(IOCError):
        filter_manager.list(IOC_FILTER_CASE, indicator_type="ipv4")


def test_cross_case_manifest_still_rejected_when_filtering(filter_manager):
    path = filter_manager.manifest_path(IOC_FILTER_CASE)

    path.write_text(
        json.dumps([make_ioc(case_id="CASE-12-IOC-FOREIGN").to_dict()]),
        encoding="utf-8",
    )

    with pytest.raises(IOCError):
        filter_manager.list(IOC_FILTER_CASE, search="anything")


def test_duplicate_ids_still_rejected_when_filtering(filter_manager):
    path = filter_manager.manifest_path(IOC_FILTER_CASE)

    duplicate = make_ioc(case_id=IOC_FILTER_CASE)
    path.write_text(
        json.dumps([duplicate.to_dict(), duplicate.to_dict()]),
        encoding="utf-8",
    )

    with pytest.raises(IOCError):
        filter_manager.list(IOC_FILTER_CASE, search="192.0.2.10")


# ---------------------------------------------------------
# Empty-result edge cases
# ---------------------------------------------------------

def test_filters_on_empty_case_return_empty(filter_manager):
    assert filter_manager.list(IOC_FILTER_CASE, indicator_type="ipv4") == []
    assert filter_manager.list(IOC_FILTER_CASE, search="anything") == []
    assert filter_manager.list(IOC_FILTER_CASE, confidence_min=0.5) == []
