
import pytest

from core.findings import (
    FindingRecord,
    InvalidFindingError,
)


def make_finding(**overrides):
    data = {
        "finding_id": "FND-0123456789ABCDEF",
        "case_id": "CASE-12-TEST",
        "title": "Suspicious process execution",
        "description": "An unexpected process execution was identified.",
        "category": "process_activity",
        "severity": "high",
        "confidence": 0.95,
        "status": "open",
        "created_at": "2026-11-24T10:00:00Z",
        "updated_at": "2026-11-24T10:30:00Z",
        "evidence_ids": ["EVID-0123456789ABCDEF"],
        "timeline_event_ids": ["EVT-0123456789ABCDEF"],
        "metadata": {"source": "unit_test"},
    }

    data.update(overrides)
    return FindingRecord(**data)


def test_valid_finding_creation():
    finding = make_finding()

    assert finding.finding_id == "FND-0123456789ABCDEF"
    assert finding.case_id == "CASE-12-TEST"
    assert finding.severity == "high"
    assert finding.confidence == 0.95
    assert finding.status == "open"


def test_text_fields_are_trimmed():
    finding = make_finding(
        title="  Test finding  ",
        description="  Test description  ",
        category="  malware  ",
    )

    assert finding.title == "Test finding"
    assert finding.description == "Test description"
    assert finding.category == "malware"


@pytest.mark.parametrize(
    "field,value",
    [
        ("finding_id", "INVALID-ID"),
        ("case_id", "INVALID-CASE"),
        ("finding_id", "FND-0123456789ABCDEG"),
    ],
)
def test_invalid_identifiers(field, value):
    with pytest.raises(InvalidFindingError):
        make_finding(**{field: value})


@pytest.mark.parametrize(
    "severity",
    ["unknown", "", "severe", None],
)
def test_invalid_severity(severity):
    with pytest.raises(InvalidFindingError):
        make_finding(severity=severity)


@pytest.mark.parametrize(
    "status",
    ["unknown", "", "pending", None],
)
def test_invalid_status(status):
    with pytest.raises(InvalidFindingError):
        make_finding(status=status)


@pytest.mark.parametrize(
    "confidence",
    [-0.01, 1.01, float("nan"), float("inf"), float("-inf"), True, "0.5"],
)
def test_invalid_confidence(confidence):
    with pytest.raises(InvalidFindingError):
        make_finding(confidence=confidence)


@pytest.mark.parametrize(
    "confidence",
    [0, 0.5, 1],
)
def test_valid_confidence_boundaries(confidence):
    finding = make_finding(confidence=confidence)

    assert finding.confidence == float(confidence)


@pytest.mark.parametrize(
    "timestamp",
    [
        "2026-11-24T10:00:00",
        "invalid",
        "",
        None,
    ],
)
def test_invalid_created_timestamp(timestamp):
    with pytest.raises(InvalidFindingError):
        make_finding(created_at=timestamp)


def test_lowercase_z_timestamp_is_supported():
    finding = make_finding(
        created_at="2026-11-24T10:00:00z",
        updated_at="2026-11-24T10:30:00z",
    )

    assert finding.created_at.endswith("z")


def test_timestamp_whitespace_is_trimmed():
    finding = make_finding(
        created_at="  2026-11-24T10:00:00Z  ",
        updated_at="  2026-11-24T10:30:00Z  ",
    )

    assert finding.created_at == "2026-11-24T10:00:00Z"
    assert finding.updated_at == "2026-11-24T10:30:00Z"


def test_updated_timestamp_cannot_precede_created_timestamp():
    with pytest.raises(InvalidFindingError):
        make_finding(
            created_at="2026-11-24T11:00:00Z",
            updated_at="2026-11-24T10:00:00Z",
        )


def test_timestamp_comparison_respects_timezone_offsets():
    with pytest.raises(InvalidFindingError):
        make_finding(
            created_at="2026-11-24T12:00:00+02:00",
            updated_at="2026-11-24T09:00:00Z",
        )


def test_invalid_evidence_reference():
    with pytest.raises(InvalidFindingError):
        make_finding(evidence_ids=["INVALID-EVIDENCE"])


def test_invalid_timeline_reference():
    with pytest.raises(InvalidFindingError):
        make_finding(timeline_event_ids=["INVALID-EVENT"])


def test_duplicate_references_are_removed():
    finding = make_finding(
        evidence_ids=[
            "EVID-0123456789ABCDEF",
            "EVID-0123456789ABCDEF",
        ]
    )

    assert finding.evidence_ids == ["EVID-0123456789ABCDEF"]


def test_metadata_must_be_dictionary():
    with pytest.raises(InvalidFindingError):
        make_finding(metadata=["invalid"])


@pytest.mark.parametrize(
    "metadata",
    [
        {"value": float("nan")},
        {"value": float("inf")},
        {"value": object()},
    ],
)
def test_metadata_rejects_non_json_values(metadata):
    with pytest.raises(InvalidFindingError):
        make_finding(metadata=metadata)


def test_metadata_is_independently_copied():
    original = {"nested": {"items": [1, 2, 3]}}

    finding = make_finding(metadata=original)

    original["nested"]["items"].append(4)

    assert finding.metadata["nested"]["items"] == [1, 2, 3]


def test_to_dict_returns_independent_metadata():
    finding = make_finding()

    exported = finding.to_dict()
    exported["metadata"]["source"] = "modified"

    assert finding.metadata["source"] == "unit_test"


def test_to_dict_returns_independent_reference_lists():
    finding = make_finding()

    exported = finding.to_dict()
    exported["evidence_ids"].clear()
    exported["timeline_event_ids"].clear()

    assert finding.evidence_ids == ["EVID-0123456789ABCDEF"]
    assert finding.timeline_event_ids == ["EVT-0123456789ABCDEF"]


def test_from_dict_round_trip():
    original = make_finding()

    restored = FindingRecord.from_dict(original.to_dict())

    assert restored.to_dict() == original.to_dict()


def test_from_dict_rejects_non_dictionary():
    with pytest.raises(InvalidFindingError):
        FindingRecord.from_dict([])


def test_from_dict_rejects_missing_fields():
    with pytest.raises(InvalidFindingError):
        FindingRecord.from_dict({"finding_id": "FND-0123456789ABCDEF"})


def test_from_dict_uses_default_optional_fields():
    data = make_finding().to_dict()

    data.pop("evidence_ids")
    data.pop("timeline_event_ids")
    data.pop("metadata")

    finding = FindingRecord.from_dict(data)

    assert finding.evidence_ids == []
    assert finding.timeline_event_ids == []
    assert finding.metadata == {}



# ==============================================================
# FindingsManager tests — Phase 12D
# ==============================================================

import json

from core.cases import CaseManager
from core.findings import (
    FindingCaseNotFoundError,
    FindingError,
    FindingNotFoundError,
    FindingsManager,
)


@pytest.fixture
def findings_manager(tmp_path):
    root = tmp_path / "cases"
    case_manager = CaseManager(root)
    case_manager.create(
        "Findings Manager Test",
        case_id="CASE-12-MANAGER",
    )

    return FindingsManager(root)


def test_manager_creates_findings_directory(findings_manager):
    directory = findings_manager.findings_dir("CASE-12-MANAGER")

    assert directory.is_dir()
    assert directory.name == "findings"


def test_manager_creates_manifest(findings_manager):
    finding = findings_manager.add(
        "CASE-12-MANAGER",
        "Test finding",
        "Test description",
        "malware",
        "high",
        0.95,
    )

    path = findings_manager.manifest_path("CASE-12-MANAGER")

    assert path.is_file()

    data = json.loads(path.read_text(encoding="utf-8"))
    assert data[0]["finding_id"] == finding.finding_id


def test_manager_generates_valid_finding_id(findings_manager):
    finding = findings_manager.add(
        "CASE-12-MANAGER",
        "Test finding",
        "Test description",
        "malware",
        "high",
        0.95,
    )

    assert FindingsManager is not None
    assert len(finding.finding_id) == 20
    assert finding.finding_id.startswith("FND-")


def test_manager_uses_canonical_case_id(tmp_path):
    root = tmp_path / "cases"
    cases = CaseManager(root)
    cases.create("Canonical Case", case_id="CASE-12-CANONICAL")

    manager = FindingsManager(root)

    finding = manager.add(
        "case-12-canonical",
        "Canonical test",
        "Case IDs are normalized by CaseManager.",
        "test",
        "low",
        0.5,
    )

    assert finding.case_id == "CASE-12-CANONICAL"


def test_manager_add_and_get_finding(findings_manager):
    created = findings_manager.add(
        "CASE-12-MANAGER",
        "Suspicious activity",
        "Unexpected activity detected.",
        "process_activity",
        "high",
        0.9,
    )

    retrieved = findings_manager.get(
        "CASE-12-MANAGER",
        created.finding_id,
    )

    assert retrieved.to_dict() == created.to_dict()


def test_manager_list_returns_all_findings(findings_manager):
    first = findings_manager.add(
        "CASE-12-MANAGER",
        "Finding one",
        "Description one",
        "test",
        "low",
        0.5,
    )

    second = findings_manager.add(
        "CASE-12-MANAGER",
        "Finding two",
        "Description two",
        "test",
        "medium",
        0.7,
    )

    results = findings_manager.list("CASE-12-MANAGER")

    assert [item.finding_id for item in results] == [
        first.finding_id,
        second.finding_id,
    ]


def test_manager_returns_empty_list_for_new_case(findings_manager):
    assert findings_manager.list("CASE-12-MANAGER") == []


def test_manager_preserves_optional_fields(findings_manager):
    finding = findings_manager.add(
        "CASE-12-MANAGER",
        "Evidence-backed finding",
        "Test references.",
        "test",
        "medium",
        0.8,
        evidence_ids=["EVID-0123456789ABCDEF"],
        timeline_event_ids=["EVT-0123456789ABCDEF"],
        metadata={"source": "unit_test"},
    )

    retrieved = findings_manager.get(
        "CASE-12-MANAGER",
        finding.finding_id,
    )

    assert retrieved.evidence_ids == ["EVID-0123456789ABCDEF"]
    assert retrieved.timeline_event_ids == ["EVT-0123456789ABCDEF"]
    assert retrieved.metadata == {"source": "unit_test"}


def test_manager_update_changes_fields(findings_manager):
    finding = findings_manager.add(
        "CASE-12-MANAGER",
        "Original title",
        "Original description",
        "test",
        "low",
        0.5,
    )

    updated = findings_manager.update(
        "CASE-12-MANAGER",
        finding.finding_id,
        title="Updated title",
        severity="critical",
        confidence=0.99,
    )

    assert updated.title == "Updated title"
    assert updated.severity == "critical"
    assert updated.confidence == 0.99
    assert updated.finding_id == finding.finding_id
    assert updated.created_at == finding.created_at


def test_manager_update_persists_changes(findings_manager):
    finding = findings_manager.add(
        "CASE-12-MANAGER",
        "Original title",
        "Description",
        "test",
        "low",
        0.5,
    )

    findings_manager.update(
        "CASE-12-MANAGER",
        finding.finding_id,
        status="confirmed",
    )

    reloaded = findings_manager.get(
        "CASE-12-MANAGER",
        finding.finding_id,
    )

    assert reloaded.status == "confirmed"


def test_manager_update_refreshes_updated_at(findings_manager):
    finding = findings_manager.add(
        "CASE-12-MANAGER",
        "Original title",
        "Description",
        "test",
        "low",
        0.5,
    )

    updated = findings_manager.update(
        "CASE-12-MANAGER",
        finding.finding_id,
        title="Updated title",
    )

    assert updated.updated_at >= finding.updated_at


def test_manager_rejects_invalid_update(findings_manager):
    finding = findings_manager.add(
        "CASE-12-MANAGER",
        "Original title",
        "Description",
        "test",
        "low",
        0.5,
    )

    with pytest.raises(InvalidFindingError):
        findings_manager.update(
            "CASE-12-MANAGER",
            finding.finding_id,
            severity="unknown",
        )


def test_manager_rejects_unknown_update_field(findings_manager):
    finding = findings_manager.add(
        "CASE-12-MANAGER",
        "Original title",
        "Description",
        "test",
        "low",
        0.5,
    )

    with pytest.raises(InvalidFindingError):
        findings_manager.update(
            "CASE-12-MANAGER",
            finding.finding_id,
            created_at="2026-11-24T10:00:00Z",
        )


def test_manager_rejects_empty_update(findings_manager):
    finding = findings_manager.add(
        "CASE-12-MANAGER",
        "Original title",
        "Description",
        "test",
        "low",
        0.5,
    )

    with pytest.raises(InvalidFindingError):
        findings_manager.update(
            "CASE-12-MANAGER",
            finding.finding_id,
        )


def test_manager_delete_removes_finding(findings_manager):
    finding = findings_manager.add(
        "CASE-12-MANAGER",
        "Delete test",
        "Test deletion.",
        "test",
        "low",
        0.5,
    )

    removed = findings_manager.delete(
        "CASE-12-MANAGER",
        finding.finding_id,
    )

    assert removed.finding_id == finding.finding_id
    assert findings_manager.list("CASE-12-MANAGER") == []


def test_manager_delete_persists(findings_manager):
    finding = findings_manager.add(
        "CASE-12-MANAGER",
        "Delete test",
        "Test deletion.",
        "test",
        "low",
        0.5,
    )

    findings_manager.delete(
        "CASE-12-MANAGER",
        finding.finding_id,
    )

    with pytest.raises(FindingNotFoundError):
        findings_manager.get(
            "CASE-12-MANAGER",
            finding.finding_id,
        )


def test_manager_rejects_missing_case(findings_manager):
    with pytest.raises(FindingCaseNotFoundError):
        findings_manager.list("CASE-12-MISSING")


def test_manager_rejects_invalid_case_id(findings_manager):
    with pytest.raises(InvalidFindingError):
        findings_manager.list("../outside")


def test_manager_rejects_missing_finding(findings_manager):
    with pytest.raises(FindingNotFoundError):
        findings_manager.get(
            "CASE-12-MANAGER",
            "FND-AAAAAAAAAAAAAAAA",
        )


def test_manager_rejects_missing_finding_on_delete(findings_manager):
    with pytest.raises(FindingNotFoundError):
        findings_manager.delete(
            "CASE-12-MANAGER",
            "FND-AAAAAAAAAAAAAAAA",
        )


def test_manager_isolates_cases(tmp_path):
    root = tmp_path / "cases"
    cases = CaseManager(root)

    cases.create("Case One", case_id="CASE-12-ONE")
    cases.create("Case Two", case_id="CASE-12-TWO")

    manager = FindingsManager(root)

    finding = manager.add(
        "CASE-12-ONE",
        "Case one finding",
        "Private to case one.",
        "test",
        "low",
        0.5,
    )

    assert manager.list("CASE-12-TWO") == []

    with pytest.raises(FindingNotFoundError):
        manager.get("CASE-12-TWO", finding.finding_id)


def test_manager_detects_malformed_json(findings_manager):
    path = findings_manager.manifest_path("CASE-12-MANAGER")
    path.write_text("{invalid-json", encoding="utf-8")

    with pytest.raises(FindingError):
        findings_manager.list("CASE-12-MANAGER")


def test_manager_rejects_non_list_manifest(findings_manager):
    path = findings_manager.manifest_path("CASE-12-MANAGER")
    path.write_text('{"not": "a list"}', encoding="utf-8")

    with pytest.raises(FindingError):
        findings_manager.list("CASE-12-MANAGER")


def test_manager_rejects_cross_case_manifest_record(findings_manager):
    path = findings_manager.manifest_path("CASE-12-MANAGER")

    foreign = make_finding(
        case_id="CASE-12-FOREIGN",
    )

    path.write_text(
        json.dumps([foreign.to_dict()]),
        encoding="utf-8",
    )

    with pytest.raises(FindingError):
        findings_manager.list("CASE-12-MANAGER")


def test_manager_rejects_duplicate_ids_in_manifest(findings_manager):
    path = findings_manager.manifest_path("CASE-12-MANAGER")

    finding = make_finding(
        case_id="CASE-12-MANAGER",
    )

    path.write_text(
        json.dumps([finding.to_dict(), finding.to_dict()]),
        encoding="utf-8",
    )

    with pytest.raises(FindingError):
        findings_manager.list("CASE-12-MANAGER")


def test_manager_metadata_isolation(findings_manager):
    metadata = {"nested": {"value": 1}}

    finding = findings_manager.add(
        "CASE-12-MANAGER",
        "Metadata test",
        "Metadata isolation.",
        "test",
        "low",
        0.5,
        metadata=metadata,
    )

    metadata["nested"]["value"] = 999

    assert finding.metadata["nested"]["value"] == 1

    retrieved = findings_manager.get(
        "CASE-12-MANAGER",
        finding.finding_id,
    )

    assert retrieved.metadata["nested"]["value"] == 1


def test_manager_rejects_invalid_metadata_on_add(findings_manager):
    with pytest.raises(InvalidFindingError):
        findings_manager.add(
            "CASE-12-MANAGER",
            "Invalid metadata",
            "Must reject non-JSON values.",
            "test",
            "low",
            0.5,
            metadata={"invalid": object()},
        )


def test_manager_update_does_not_mutate_original_record(findings_manager):
    finding = findings_manager.add(
        "CASE-12-MANAGER",
        "Original title",
        "Description",
        "test",
        "low",
        0.5,
    )

    original_title = finding.title

    findings_manager.update(
        "CASE-12-MANAGER",
        finding.finding_id,
        title="New title",
    )

    assert finding.title == original_title


# ==============================================================
# FindingsManager filtering & searching — Phase 12G
# ==============================================================

from copy import deepcopy  # noqa: E402

from core.findings import (  # noqa: E402
    FindingCaseNotFoundError,
)


FILTER_CASE = "CASE-12-FILTER"
OTHER_CASE = "CASE-12-FILTER-OTHER"


@pytest.fixture
def filter_manager(tmp_path):
    root = tmp_path / "cases"
    cases = CaseManager(root)
    cases.create("Filter Case", case_id=FILTER_CASE)
    cases.create("Other Case", case_id=OTHER_CASE)
    return FindingsManager(root)


def _seed_findings(manager):
    """Create a deterministic set of findings and return them in order."""

    return [
        manager.add(
            FILTER_CASE,
            "Suspicious process execution",
            "An unexpected PowerShell execution was identified.",
            "process_activity",
            "high",
            0.9,
            status="open",
            evidence_ids=["EVID-AAAAAAAAAAAAAAAA"],
            timeline_event_ids=["EVT-AAAAAAAAAAAAAAAA"],
            metadata={"source": "edr", "tags": ["lolbin", "powershell"]},
        ),
        manager.add(
            FILTER_CASE,
            "Malware artifact recovered",
            "A dropper was extracted from disk.",
            "malware",
            "critical",
            1.0,
            status="confirmed",
            evidence_ids=["EVID-BBBBBBBBBBBBBBBB"],
            timeline_event_ids=["EVT-BBBBBBBBBBBBBBBB"],
            metadata={"source": "av", "tags": ["dropper"]},
        ),
        manager.add(
            FILTER_CASE,
            "Benign user activity",
            "Routine administrative logon observed.",
            "user_activity",
            "informational",
            0.2,
            status="false_positive",
            evidence_ids=["EVID-AAAAAAAAAAAAAAAA"],
            metadata={"analyst": "reviewer"},
        ),
        manager.add(
            FILTER_CASE,
            "Credential exposure",
            "A plaintext credential file was located.",
            "credential_access",
            "medium",
            0.55,
            status="under_review",
            evidence_ids=["EVID-CCCCCCCCCCCCCCCC"],
            timeline_event_ids=["EVT-AAAAAAAAAAAAAAAA"],
            metadata={"nested": {"list": ["deep", "needle"]}},
        ),
    ]


def _ids(records):
    return [record.finding_id for record in records]


# ---------------------------------------------------------
# Legacy / no-filter behavior
# ---------------------------------------------------------

def test_list_without_filters_returns_all_findings_in_order(
    filter_manager, tmp_path
):
    created = _seed_findings(filter_manager)

    results = filter_manager.list(FILTER_CASE)

    assert _ids(results) == _ids(created)


def test_list_without_filters_returns_empty_list(filter_manager):
    assert filter_manager.list(FILTER_CASE) == []


def test_unfiltered_list_and_get_agree(filter_manager):
    created = _seed_findings(filter_manager)

    listed = filter_manager.list(FILTER_CASE)

    assert listed == [
        filter_manager.get(FILTER_CASE, record.finding_id)
        for record in created
    ]


# ---------------------------------------------------------
# Severity filter
# ---------------------------------------------------------

def test_filter_by_severity(filter_manager):
    created = _seed_findings(filter_manager)

    results = filter_manager.list(FILTER_CASE, severity="high")

    assert _ids(results) == [created[0].finding_id]


def test_filter_by_severity_is_case_insensitive(filter_manager):
    created = _seed_findings(filter_manager)

    assert _ids(filter_manager.list(FILTER_CASE, severity="HIGH")) == [
        created[0].finding_id
    ]
    assert _ids(filter_manager.list(FILTER_CASE, severity="  Critical  ")) == [
        created[1].finding_id
    ]


def test_filter_by_severity_returns_nothing_when_absent(filter_manager):
    _seed_findings(filter_manager)

    assert filter_manager.list(FILTER_CASE, severity="low") == []


@pytest.mark.parametrize(
    "severity",
    ["", "   ", "urgent", "nonexistent", 5, [], {}],
)
def test_filter_rejects_invalid_severity(filter_manager, severity):
    _seed_findings(filter_manager)

    with pytest.raises(InvalidFindingError):
        filter_manager.list(FILTER_CASE, severity=severity)


# ---------------------------------------------------------
# Status filter
# ---------------------------------------------------------

def test_filter_by_status(filter_manager):
    created = _seed_findings(filter_manager)

    assert _ids(filter_manager.list(FILTER_CASE, status="open")) == [
        created[0].finding_id
    ]
    assert _ids(filter_manager.list(FILTER_CASE, status="under_review")) == [
        created[3].finding_id
    ]


def test_filter_by_status_is_case_insensitive(filter_manager):
    created = _seed_findings(filter_manager)

    assert _ids(filter_manager.list(FILTER_CASE, status="CONFIRMED")) == [
        created[1].finding_id
    ]


@pytest.mark.parametrize(
    "status",
    ["", "pending", "unknown", 7, [], True],
)
def test_filter_rejects_invalid_status(filter_manager, status):
    _seed_findings(filter_manager)

    with pytest.raises(InvalidFindingError):
        filter_manager.list(FILTER_CASE, status=status)


# ---------------------------------------------------------
# Category filter
# ---------------------------------------------------------

def test_filter_by_category(filter_manager):
    created = _seed_findings(filter_manager)

    assert _ids(filter_manager.list(FILTER_CASE, category="malware")) == [
        created[1].finding_id
    ]


def test_filter_by_category_is_case_insensitive(filter_manager):
    created = _seed_findings(filter_manager)

    assert _ids(
        filter_manager.list(FILTER_CASE, category="MALWARE")
    ) == [created[1].finding_id]
    assert _ids(
        filter_manager.list(FILTER_CASE, category="  malware  ")
    ) == [created[1].finding_id]


@pytest.mark.parametrize("category", ["", "   ", 12, [], {}])
def test_filter_rejects_invalid_category(filter_manager, category):
    _seed_findings(filter_manager)

    with pytest.raises(InvalidFindingError):
        filter_manager.list(FILTER_CASE, category=category)


def test_filter_by_unknown_category_returns_empty(filter_manager):
    _seed_findings(filter_manager)

    assert filter_manager.list(FILTER_CASE, category="does_not_exist") == []


# ---------------------------------------------------------
# Confidence bounds
# ---------------------------------------------------------

def test_filter_by_confidence_min_is_inclusive(filter_manager):
    created = _seed_findings(filter_manager)

    results = filter_manager.list(FILTER_CASE, confidence_min=0.9)

    assert _ids(results) == [
        created[0].finding_id,
        created[1].finding_id,
    ]


def test_filter_by_confidence_max_is_inclusive(filter_manager):
    created = _seed_findings(filter_manager)

    results = filter_manager.list(FILTER_CASE, confidence_max=0.55)

    assert _ids(results) == [
        created[2].finding_id,
        created[3].finding_id,
    ]


def test_filter_by_confidence_range(filter_manager):
    created = _seed_findings(filter_manager)

    results = filter_manager.list(
        FILTER_CASE,
        confidence_min=0.55,
        confidence_max=0.9,
    )

    assert _ids(results) == [
        created[0].finding_id,
        created[3].finding_id,
    ]


def test_filter_accepts_equal_confidence_bounds(filter_manager):
    created = _seed_findings(filter_manager)

    results = filter_manager.list(
        FILTER_CASE,
        confidence_min=0.55,
        confidence_max=0.55,
    )

    assert _ids(results) == [created[3].finding_id]


def test_filter_accepts_integer_confidence_bounds(filter_manager):
    assert filter_manager.list(FILTER_CASE, confidence_min=0) == \
        filter_manager.list(FILTER_CASE)
    assert filter_manager.list(FILTER_CASE, confidence_max=1) == \
        filter_manager.list(FILTER_CASE)


def test_filter_rejects_contradictory_confidence_bounds(filter_manager):
    _seed_findings(filter_manager)

    with pytest.raises(InvalidFindingError):
        filter_manager.list(
            FILTER_CASE,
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
    _seed_findings(filter_manager)

    with pytest.raises(InvalidFindingError):
        filter_manager.list(FILTER_CASE, confidence_min=value)

    with pytest.raises(InvalidFindingError):
        filter_manager.list(FILTER_CASE, confidence_max=value)


# ---------------------------------------------------------
# Reference filters
# ---------------------------------------------------------

def test_filter_by_evidence_id(filter_manager):
    created = _seed_findings(filter_manager)

    results = filter_manager.list(
        FILTER_CASE,
        evidence_id="EVID-AAAAAAAAAAAAAAAA",
    )

    assert _ids(results) == [created[0].finding_id, created[2].finding_id]


def test_filter_by_unknown_evidence_id_returns_empty(filter_manager):
    _seed_findings(filter_manager)

    assert filter_manager.list(
        FILTER_CASE,
        evidence_id="EVID-DDDDDDDDDDDDDDDD",
    ) == []


def test_filter_by_timeline_event_id(filter_manager):
    created = _seed_findings(filter_manager)

    results = filter_manager.list(
        FILTER_CASE,
        timeline_event_id="EVT-AAAAAAAAAAAAAAAA",
    )

    assert _ids(results) == [created[0].finding_id, created[3].finding_id]


@pytest.mark.parametrize("value", ["", "   ", 42, [], {}, None.__class__])
def test_filter_rejects_blank_reference_filters(filter_manager, value):
    _seed_findings(filter_manager)

    with pytest.raises(InvalidFindingError):
        filter_manager.list(FILTER_CASE, evidence_id=value)

    with pytest.raises(InvalidFindingError):
        filter_manager.list(FILTER_CASE, timeline_event_id=value)


# ---------------------------------------------------------
# Search filter
# ---------------------------------------------------------

def test_search_matches_title(filter_manager):
    created = _seed_findings(filter_manager)

    results = filter_manager.list(FILTER_CASE, search="malware")

    assert _ids(results) == [created[1].finding_id]


def test_search_matches_description(filter_manager):
    created = _seed_findings(filter_manager)

    assert _ids(filter_manager.list(FILTER_CASE, search="powershell")) == [
        created[0].finding_id
    ]


def test_search_matches_category(filter_manager):
    created = _seed_findings(filter_manager)

    assert _ids(filter_manager.list(FILTER_CASE, search="credential")) == [
        created[3].finding_id
    ]


def test_search_matches_finding_id(filter_manager):
    created = _seed_findings(filter_manager)

    assert _ids(
        filter_manager.list(FILTER_CASE, search=created[2].finding_id)
    ) == [created[2].finding_id]


def test_search_is_case_insensitive(filter_manager):
    created = _seed_findings(filter_manager)

    assert _ids(filter_manager.list(FILTER_CASE, search="MALWARE")) == \
        _ids(filter_manager.list(FILTER_CASE, search="mAlWaRe"))
    assert _ids(filter_manager.list(FILTER_CASE, search="MALWARE")) == [
        created[1].finding_id
    ]


def test_search_trims_surrounding_whitespace(filter_manager):
    created = _seed_findings(filter_manager)

    assert _ids(filter_manager.list(FILTER_CASE, search="  malware  ")) == [
        created[1].finding_id
    ]


def test_search_matches_metadata_string_value(filter_manager):
    created = _seed_findings(filter_manager)

    assert _ids(filter_manager.list(FILTER_CASE, search="edr")) == [
        created[0].finding_id
    ]


def test_search_matches_nested_metadata_dictionary(filter_manager):
    created = _seed_findings(filter_manager)

    assert _ids(filter_manager.list(FILTER_CASE, search="reviewer")) == [
        created[2].finding_id
    ]


def test_search_matches_metadata_string_inside_list(filter_manager):
    created = _seed_findings(filter_manager)

    assert _ids(filter_manager.list(FILTER_CASE, search="lolbin")) == [
        created[0].finding_id
    ]


def test_search_matches_string_in_nested_list_filter_manager(filter_manager):
    created = _seed_findings(filter_manager)

    # "needle" lives two containers deep: nested -> list -> ["deep", "needle"]
    assert _ids(filter_manager.list(FILTER_CASE, search="needle")) == [
        created[3].finding_id
    ]


def test_search_reaches_list_nested_inside_list(filter_manager):
    filter_manager.add(
        FILTER_CASE,
        "Nested containers",
        "Metadata contains a list inside a list.",
        "test",
        "low",
        0.3,
        metadata={"outer": ["inner", ["deepest-value"]]},
    )

    assert _ids(filter_manager.list(FILTER_CASE, search="deepest-value")) == [
        filter_manager.list(FILTER_CASE)[-1].finding_id
    ]


def test_search_does_not_match_dictionary_keys(filter_manager):
    _seed_findings(filter_manager)

    # "source" is a metadata key, not a value; only values are searchable.
    assert filter_manager.list(FILTER_CASE, search="source") == []


def test_search_does_not_match_non_string_metadata(filter_manager):
    filter_manager.add(
        FILTER_CASE,
        "Numeric metadata",
        "Confidence-like numbers must not be stringified for search.",
        "test",
        "low",
        0.3,
        metadata={"count": 12345, "enabled": True, "nothing": None},
    )

    for query in ("12345", "true", "null", "none"):
        assert filter_manager.list(FILTER_CASE, search=query) == []


def test_search_with_no_match_returns_empty(filter_manager):
    _seed_findings(filter_manager)

    assert filter_manager.list(FILTER_CASE, search="nonexistenttext") == []


@pytest.mark.parametrize("query", ["", "   ", 10, [], {}, True])
def test_search_rejects_invalid_query(filter_manager, query):
    _seed_findings(filter_manager)

    with pytest.raises(InvalidFindingError):
        filter_manager.list(FILTER_CASE, search=query)


# ---------------------------------------------------------
# Combined filters
# ---------------------------------------------------------

def test_filters_combine_with_logical_and(filter_manager):
    created = _seed_findings(filter_manager)

    results = filter_manager.list(
        FILTER_CASE,
        severity="informational",
        status="false_positive",
        evidence_id="EVID-AAAAAAAAAAAAAAAA",
        confidence_min=0.1,
        confidence_max=0.3,
    )

    assert _ids(results) == [created[2].finding_id]


def test_contradictory_filters_return_empty(filter_manager):
    _seed_findings(filter_manager)

    results = filter_manager.list(
        FILTER_CASE,
        severity="critical",
        search="powershell",
    )

    assert results == []


def test_search_combines_with_enum_filters(filter_manager):
    created = _seed_findings(filter_manager)

    results = filter_manager.list(
        FILTER_CASE,
        status="open",
        search="powershell",
    )

    assert _ids(results) == [created[0].finding_id]


def test_all_filters_can_be_combined(filter_manager):
    created = _seed_findings(filter_manager)

    results = filter_manager.list(
        FILTER_CASE,
        severity="critical",
        status="confirmed",
        category="malware",
        confidence_min=0.8,
        confidence_max=1.0,
        evidence_id="EVID-BBBBBBBBBBBBBBBB",
        timeline_event_id="EVT-BBBBBBBBBBBBBBBB",
        search="dropper",
    )

    assert _ids(results) == [created[1].finding_id]


# ---------------------------------------------------------
# Case isolation
# ---------------------------------------------------------

def test_filtering_is_case_scoped(filter_manager):
    created = _seed_findings(filter_manager)

    other = filter_manager.add(
        OTHER_CASE,
        "Other case finding",
        "Belongs to a different case.",
        "malware",
        "critical",
        1.0,
        status="confirmed",
    )

    # The only record containing the phrase "case finding" lives in
    # the other case, so the filtered query must not leak it.
    assert filter_manager.list(FILTER_CASE, search="case finding") == []

    assert _ids(filter_manager.list(FILTER_CASE, severity="critical")) == [
        created[1].finding_id
    ]

    assert _ids(filter_manager.list(OTHER_CASE, search="case finding")) == [
        other.finding_id
    ]


def test_filtering_isolation_by_reference(filter_manager):
    _seed_findings(filter_manager)

    filter_manager.add(
        OTHER_CASE,
        "Foreign reference",
        "Shares a reference ID with another case.",
        "test",
        "low",
        0.5,
        evidence_ids=["EVID-AAAAAAAAAAAAAAAA"],
    )

    results = filter_manager.list(
        FILTER_CASE,
        evidence_id="EVID-AAAAAAAAAAAAAAAA",
    )

    assert len(results) == 2
    assert all(item.case_id == FILTER_CASE for item in results)


def test_filter_rejects_missing_case(filter_manager):
    with pytest.raises(FindingCaseNotFoundError):
        filter_manager.list("CASE-12-DOES-NOT-EXIST", severity="high")


def test_filter_rejects_invalid_case_id(filter_manager):
    with pytest.raises(InvalidFindingError):
        filter_manager.list("not-a-case", severity="high")


# ---------------------------------------------------------
# Read-only / integrity guarantees
# ---------------------------------------------------------

def test_filtering_does_not_persist_changes(filter_manager):
    _seed_findings(filter_manager)

    path = filter_manager.manifest_path(FILTER_CASE)
    before = path.read_text(encoding="utf-8")

    filter_manager.list(
        FILTER_CASE,
        severity="high",
        status="open",
        category="process_activity",
        confidence_min=0.1,
        confidence_max=1.0,
        evidence_id="EVID-AAAAAAAAAAAAAAAA",
        timeline_event_id="EVT-AAAAAAAAAAAAAAAA",
        search="powershell",
    )

    assert path.read_text(encoding="utf-8") == before


def test_filtering_does_not_mutate_records(filter_manager):
    _seed_findings(filter_manager)

    snapshot = [
        record.to_dict() for record in filter_manager.list(FILTER_CASE)
    ]

    filter_manager.list(
        FILTER_CASE,
        severity="high",
        search="execution",
    )

    assert [
        record.to_dict() for record in filter_manager.list(FILTER_CASE)
    ] == snapshot


def test_filtering_does_not_mutate_metadata(filter_manager):
    created = _seed_findings(filter_manager)

    original_metadata = deepcopy(created[3].metadata)

    filter_manager.list(FILTER_CASE, search="needle")

    assert created[3].metadata == original_metadata


def test_filters_are_repeatable(filter_manager):
    created = _seed_findings(filter_manager)

    first = filter_manager.list(FILTER_CASE, severity="high")
    second = filter_manager.list(FILTER_CASE, severity="high")

    assert _ids(first) == _ids(second) == [created[0].finding_id]


def test_corrupt_manifest_error_survives_filtering(filter_manager):
    path = filter_manager.manifest_path(FILTER_CASE)
    path.write_text("{not-json", encoding="utf-8")

    with pytest.raises(FindingError):
        filter_manager.list(FILTER_CASE, severity="high")


def test_cross_case_manifest_still_rejected_when_filtering(filter_manager):
    path = filter_manager.manifest_path(FILTER_CASE)

    path.write_text(
        json.dumps([make_finding(case_id="CASE-12-FOREIGN").to_dict()]),
        encoding="utf-8",
    )

    with pytest.raises(FindingError):
        filter_manager.list(FILTER_CASE, search="anything")


# ---------------------------------------------------------
# Empty-result edge cases
# ---------------------------------------------------------

def test_filters_on_empty_case_return_empty(filter_manager):
    assert filter_manager.list(FILTER_CASE, severity="high") == []
    assert filter_manager.list(FILTER_CASE, search="anything") == []
    assert filter_manager.list(FILTER_CASE, confidence_min=0.5) == []
