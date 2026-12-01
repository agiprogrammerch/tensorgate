"""TensorGate Phase 12H — integrity and regression tests.

These tests lock in the guarantees required for Phase 12:

* Filtering and searching are read-only and never persist changes.
* Missing records, invalid inputs, invalid cases, and corrupt storage
  remain distinguishable from one another.
* Every retrieval and filter stays scoped to the requested case.
* Manifest insertion order is preserved.
* No third-party dependency was introduced for filtering support.
"""

import ast
import json
import sys
from copy import deepcopy
from pathlib import Path

import pytest

from core.cases import CaseManager
from core.findings import (
    FindingCaseNotFoundError,
    FindingError,
    InvalidFindingError,
    FindingNotFoundError,
    FindingsManager,
)
from core.iocs import (
    IOCCaseNotFoundError,
    IOCError,
    InvalidIOCError,
    IOCNotFoundError,
    IOCManager,
)
from core.relationships import RelationshipValidator


INTEGRITY_CASE = "CASE-12-INTEGRITY"
COMPANION_CASE = "CASE-12-INTEGRITY-COMPANION"


@pytest.fixture
def integrity_root(tmp_path):
    root = tmp_path / "cases"
    cases = CaseManager(root)
    cases.create("Integrity Case", case_id=INTEGRITY_CASE)
    cases.create("Companion Case", case_id=COMPANION_CASE)
    return root


@pytest.fixture
def populated(integrity_root):
    """Create findings and IOCs in two cases and return both managers."""

    findings = FindingsManager(integrity_root)
    iocs = IOCManager(integrity_root)

    finding_records = [
        findings.add(
            INTEGRITY_CASE,
            "Suspicious execution",
            "PowerShell launched an encoded command.",
            "process_activity",
            "high",
            0.9,
            evidence_ids=["EVID-AAAAAAAAAAAAAAAA"],
            timeline_event_ids=["EVT-AAAAAAAAAAAAAAAA"],
            metadata={"source": "edr", "tags": ["lolbin"]},
        ),
        findings.add(
            INTEGRITY_CASE,
            "Dropper recovered",
            "A malicious installer was carved from disk.",
            "malware",
            "critical",
            1.0,
            evidence_ids=["EVID-BBBBBBBBBBBBBBBB"],
        ),
        findings.add(
            INTEGRITY_CASE,
            "Benign logon",
            "Routine administrative activity.",
            "user_activity",
            "informational",
            0.2,
        ),
    ]

    ioc_records = [
        iocs.add(
            INTEGRITY_CASE,
            "ipv4",
            "192.0.2.10",
            0.9,
            evidence_ids=["EVID-AAAAAAAAAAAAAAAA"],
            finding_ids=[finding_records[0].finding_id],
            metadata={"source": "edr"},
        ),
        iocs.add(
            INTEGRITY_CASE,
            "domain",
            "malware.example.com",
            1.0,
            status="resolved",
        ),
    ]

    findings.add(
        COMPANION_CASE,
        "Companion finding",
        "Belongs to a different case.",
        "malware",
        "critical",
        1.0,
    )

    iocs.add(
        COMPANION_CASE,
        "domain",
        "companion.example.com",
        1.0,
    )

    return findings, iocs, finding_records, ioc_records


# ==============================================================
# Read-only filtering
# ==============================================================

def test_findings_filtering_never_writes_manifest(populated):
    findings, _, _, _ = populated
    path = findings.manifest_path(INTEGRITY_CASE)

    before = path.read_text(encoding="utf-8")
    before_stat = path.stat()

    findings.list(
        INTEGRITY_CASE,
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
    assert path.stat().st_mtime == before_stat.st_mtime


def test_ioc_filtering_never_writes_manifest(populated):
    _, iocs, _, _ = populated
    path = iocs.manifest_path(INTEGRITY_CASE)

    before = path.read_text(encoding="utf-8")
    before_stat = path.stat()

    iocs.list(
        INTEGRITY_CASE,
        indicator_type="domain",
        status="resolved",
        confidence_min=0.5,
        confidence_max=1.0,
        search="example",
    )

    assert path.read_text(encoding="utf-8") == before
    assert path.stat().st_mtime == before_stat.st_mtime


def test_filtering_never_creates_manifest_for_new_case(
    integrity_root, populated
):
    findings, iocs, _, _ = populated
    cases = CaseManager(integrity_root)
    cases.create("Untouched Case", case_id="CASE-12-UNTOUCHED")

    findings.list(
        "CASE-12-UNTOUCHED",
        severity="high",
        search="anything",
    )
    iocs.list(
        "CASE-12-UNTOUCHED",
        indicator_type="ipv4",
        search="anything",
    )

    case_dir = Path(integrity_root) / "CASE-12-UNTOUCHED"

    assert case_dir.is_dir()
    assert not (case_dir / "findings").exists()
    assert not (case_dir / "iocs").exists()
    assert sorted(item.name for item in case_dir.iterdir()) == ["case.json"]


def test_filtering_does_not_create_findings_directory(
    integrity_root, populated
):
    findings, iocs, _, _ = populated
    cases = CaseManager(integrity_root)
    cases.create("No Directory Case", case_id="CASE-12-NO-DIR")

    assert findings.list("CASE-12-NO-DIR", severity="high") == []
    assert iocs.list("CASE-12-NO-DIR", indicator_type="ipv4") == []

    case_dir = Path(integrity_root) / "CASE-12-NO-DIR"

    assert not (case_dir / "findings").exists()
    assert not (case_dir / "iocs").exists()


def test_returned_records_are_independent_copies(populated):
    findings, _, _, _ = populated

    first = findings.list(INTEGRITY_CASE, severity="high")

    first[0].title = "Mutated locally"
    first[0].metadata["source"] = "mutated"
    first[0].evidence_ids.append("EVID-FFFFFFFFFFFFFFFF")

    second = findings.list(INTEGRITY_CASE, severity="high")

    assert second[0].title != "Mutated locally"
    assert second[0].metadata["source"] == "edr"
    assert "EVID-FFFFFFFFFFFFFFFF" not in second[0].evidence_ids

    assert findings.get(INTEGRITY_CASE, second[0].finding_id).title != (
        "Mutated locally"
    )


def test_returned_ioc_records_are_independent_copies(populated):
    _, iocs, _, _ = populated

    first = iocs.list(INTEGRITY_CASE, indicator_type="ipv4")

    first[0].value = "203.0.113.99"
    first[0].metadata["source"] = "mutated"
    first[0].evidence_ids.append("EVID-FFFFFFFFFFFFFFFF")

    second = iocs.list(INTEGRITY_CASE, indicator_type="ipv4")

    assert second[0].value == "192.0.2.10"
    assert second[0].metadata["source"] == "edr"
    assert "EVID-FFFFFFFFFFFFFFFF" not in second[0].evidence_ids


def test_filtering_preserves_manifest_snapshot(populated):
    findings, iocs, finding_records, ioc_records = populated

    finding_snapshot = [
        record.to_dict() for record in findings.list(INTEGRITY_CASE)
    ]
    ioc_snapshot = [record.to_dict() for record in iocs.list(INTEGRITY_CASE)]

    findings.list(INTEGRITY_CASE, severity="critical", search="dropper")
    iocs.list(INTEGRITY_CASE, search="malware")

    assert [
        record.to_dict() for record in findings.list(INTEGRITY_CASE)
    ] == finding_snapshot
    assert [
        record.to_dict() for record in iocs.list(INTEGRITY_CASE)
    ] == ioc_snapshot

    assert finding_snapshot == [
        record.to_dict() for record in finding_records
    ]
    assert ioc_snapshot == [record.to_dict() for record in ioc_records]


def test_no_temporary_files_left_behind(populated):
    findings, iocs, _, _ = populated

    findings.list(INTEGRITY_CASE, severity="high")
    iocs.list(INTEGRITY_CASE, indicator_type="ipv4")

    findings_dir = Path(populated[0].manifest_path(INTEGRITY_CASE)).parent
    iocs_dir = Path(populated[1].manifest_path(INTEGRITY_CASE)).parent

    assert sorted(item.name for item in findings_dir.iterdir()) == [
        "manifest.json"
    ]
    assert sorted(item.name for item in iocs_dir.iterdir()) == [
        "manifest.json"
    ]


# ==============================================================
# Ordering and parity
# ==============================================================

def test_filtered_results_preserve_insertion_order(populated):
    findings, iocs, finding_records, ioc_records = populated

    all_findings = findings.list(INTEGRITY_CASE)
    all_iocs = iocs.list(INTEGRITY_CASE)

    filtered_findings = findings.list(
        INTEGRITY_CASE,
        severity="critical",
        confidence_min=0.0,
    )

    assert [item.finding_id for item in filtered_findings] == [
        record.finding_id
        for record in all_findings
        if record.severity == "critical"
    ]

    # Selection must be a subsequence of the unfiltered order.
    assert [item.finding_id for item in all_findings] == [
        record.finding_id for record in finding_records
    ]

    assert [item.ioc_id for item in all_iocs] == [
        record.ioc_id for record in ioc_records
    ]


def test_unfiltered_list_matches_direct_manifest_read(populated):
    findings, iocs, _, _ = populated

    for manager, key in (
        (findings, "finding_id"),
        (iocs, "ioc_id"),
    ):
        path = manager.manifest_path(INTEGRITY_CASE)
        stored = json.loads(path.read_text(encoding="utf-8"))

        listed = manager.list(INTEGRITY_CASE)

        assert [getattr(item, key) for item in listed] == [
            item[key] for item in stored
        ]


def test_filters_return_subset_of_unfiltered_results(populated):
    findings, iocs, _, _ = populated

    finding_ids = {
        record.finding_id for record in findings.list(INTEGRITY_CASE)
    }
    ioc_ids = {record.ioc_id for record in iocs.list(INTEGRITY_CASE)}

    filtered_findings = findings.list(
        INTEGRITY_CASE,
        search="a",
        confidence_min=0.0,
    )
    filtered_iocs = iocs.list(
        INTEGRITY_CASE,
        search="a",
        confidence_min=0.0,
    )

    assert {item.finding_id for item in filtered_findings} <= finding_ids
    assert {item.ioc_id for item in filtered_iocs} <= ioc_ids


# ==============================================================
# Error distinctions
# ==============================================================

def test_missing_case_remains_distinguishable(populated):
    findings, iocs, _, _ = populated

    with pytest.raises(FindingCaseNotFoundError):
        findings.list("CASE-12-ABSENT", severity="high")

    with pytest.raises(IOCCaseNotFoundError):
        iocs.list("CASE-12-ABSENT", indicator_type="ipv4")


def test_invalid_case_id_remains_distinguishable(populated):
    findings, iocs, _, _ = populated

    with pytest.raises(InvalidFindingError):
        findings.list("bad-case-id", severity="high")

    with pytest.raises(InvalidIOCError):
        iocs.list("bad-case-id", indicator_type="ipv4")


def test_corrupt_storage_is_not_reported_as_missing_record(populated):
    findings, iocs, _, _ = populated

    findings.manifest_path(INTEGRITY_CASE).write_text(
        "{broken", encoding="utf-8"
    )
    iocs.manifest_path(INTEGRITY_CASE).write_text(
        "{broken", encoding="utf-8"
    )

    with pytest.raises(FindingError):
        findings.list(INTEGRITY_CASE, severity="high")
    with pytest.raises(IOCError):
        iocs.list(INTEGRITY_CASE, indicator_type="ipv4")

    # The storage error must not be a "record not found" error.
    with pytest.raises(FindingError) as findings_error:
        findings.list(INTEGRITY_CASE, severity="high")
    assert not isinstance(findings_error.value, FindingNotFoundError)

    with pytest.raises(IOCError) as ioc_error:
        iocs.list(INTEGRITY_CASE, indicator_type="ipv4")
    assert not isinstance(ioc_error.value, IOCNotFoundError)


def test_non_list_manifest_is_not_reported_as_missing_record(populated):
    findings, iocs, _, _ = populated

    findings.manifest_path(INTEGRITY_CASE).write_text(
        '{"not": "a list"}', encoding="utf-8"
    )
    iocs.manifest_path(INTEGRITY_CASE).write_text(
        '{"not": "a list"}', encoding="utf-8"
    )

    with pytest.raises(FindingError) as findings_error:
        findings.list(INTEGRITY_CASE, severity="high")
    assert not isinstance(findings_error.value, FindingNotFoundError)

    with pytest.raises(IOCError) as ioc_error:
        iocs.list(INTEGRITY_CASE, indicator_type="ipv4")
    assert not isinstance(ioc_error.value, IOCNotFoundError)


def test_cross_case_manifest_records_rejected_under_filtering(populated):
    findings, iocs, _, _ = populated

    findings.manifest_path(INTEGRITY_CASE).write_text(
        json.dumps(
            [
                {
                    "finding_id": "FND-AAAAAAAAAAAAAAAA",
                    "case_id": "CASE-12-FOREIGN",
                    "title": "Foreign",
                    "description": "Foreign record.",
                    "category": "test",
                    "severity": "high",
                    "confidence": 0.5,
                    "status": "open",
                    "created_at": "2026-11-24T10:00:00Z",
                    "updated_at": "2026-11-24T10:30:00Z",
                }
            ]
        ),
        encoding="utf-8",
    )

    with pytest.raises(FindingError):
        findings.list(INTEGRITY_CASE, search="foreign")


def test_invalid_filters_are_rejected_before_storage_is_read(populated):
    """Filter validation must not be masked by a storage error."""

    findings, iocs, _, _ = populated

    findings.manifest_path(INTEGRITY_CASE).write_text(
        "{broken", encoding="utf-8"
    )
    iocs.manifest_path(INTEGRITY_CASE).write_text(
        "{broken", encoding="utf-8"
    )

    with pytest.raises(InvalidFindingError):
        findings.list(INTEGRITY_CASE, severity="not-a-severity")

    with pytest.raises(InvalidIOCError):
        iocs.list(INTEGRITY_CASE, indicator_type="not-a-type")

    assert not issubclass(InvalidFindingError, FindingNotFoundError)


def test_missing_finding_error_unchanged(populated):
    findings, _, _, _ = populated

    with pytest.raises(FindingNotFoundError):
        findings.get(INTEGRITY_CASE, "FND-FFFFFFFFFFFFFFFF")


def test_missing_ioc_error_unchanged(populated):
    _, iocs, _, _ = populated

    with pytest.raises(IOCNotFoundError):
        iocs.get(INTEGRITY_CASE, "IOC-FFFFFFFFFFFFFFFF")


# ==============================================================
# Case isolation
# ==============================================================

def test_managers_do_not_leak_between_cases(populated):
    findings, iocs, _, _ = populated

    assert findings.list(COMPANION_CASE, search="malware")
    assert iocs.list(COMPANION_CASE, search="companion")
    assert all(
        record.case_id == COMPANION_CASE
        for record in findings.list(COMPANION_CASE, severity="critical")
    )

    assert findings.list(INTEGRITY_CASE, search="companion") == []
    assert iocs.list(INTEGRITY_CASE, search="companion") == []


def test_findings_and_ioc_manifests_are_independent(populated):
    findings, iocs, _, _ = populated

    findings.manifest_path(INTEGRITY_CASE).write_text(
        "{broken", encoding="utf-8"
    )

    with pytest.raises(FindingError):
        findings.list(INTEGRITY_CASE, severity="high")

    # The IOC manifest must remain readable and filterable.
    assert iocs.list(INTEGRITY_CASE, indicator_type="domain")


def test_filter_scope_uses_canonical_case_id(populated, integrity_root):
    findings, iocs, _, _ = populated

    results = findings.list(
        "case-12-integrity",
        severity="critical",
    )
    ioc_results = iocs.list(
        "case-12-integrity",
        indicator_type="domain",
    )

    assert results
    assert all(record.case_id == INTEGRITY_CASE for record in results)
    assert ioc_results
    assert all(record.case_id == INTEGRITY_CASE for record in ioc_results)


def test_reference_filters_respect_case_boundaries(populated):
    findings, iocs, _, _ = populated

    findings.add(
        COMPANION_CASE,
        "Companion reference",
        "Shares a reference ID with the integrity case.",
        "test",
        "low",
        0.5,
        evidence_ids=["EVID-AAAAAAAAAAAAAAAA"],
    )

    results = findings.list(
        INTEGRITY_CASE,
        evidence_id="EVID-AAAAAAAAAAAAAAAA",
    )

    assert results
    assert all(record.case_id == INTEGRITY_CASE for record in results)
    assert "Companion reference" not in [record.title for record in results]


# ==============================================================
# Relationship validation semantics are preserved
# ==============================================================

def test_relationship_validation_still_distinguishes_missing_records(
    populated,
):
    """Relationship validation must stay standalone and unchanged."""

    from core.relationships import InvalidRelationshipError
    from core.findings import FindingRecord

    findings, _, _, _ = populated
    validator = RelationshipValidator(findings.root)

    # A finding referencing records that do not exist must be rejected.
    orphan = FindingRecord(
        finding_id="FND-DDDDDDDDDDDDDDDD",
        case_id=INTEGRITY_CASE,
        title="Unrelated reference",
        description="References records that do not exist.",
        category="test",
        severity="low",
        confidence=0.5,
        status="open",
        created_at="2026-11-24T10:00:00Z",
        updated_at="2026-11-24T10:30:00Z",
        evidence_ids=["EVID-9999999999999999"],
        timeline_event_ids=["EVT-9999999999999999"],
    )

    with pytest.raises(InvalidRelationshipError):
        validator.validate_finding(orphan)

    # Filtering must not require that referenced records exist.
    stored = findings.list(INTEGRITY_CASE, severity="high")

    assert stored
    assert all(item.finding_id.startswith("FND-") for item in stored)

    with pytest.raises(Exception):
        validator.validate_finding(
            type(orphan_finding)(
                finding_id="FND-DDDDDDDDDDDDDDDD",
                case_id=INTEGRITY_CASE,
                title="Unrelated reference",
                description="References a record that does not exist.",
                category="test",
                severity="low",
                confidence=0.5,
                status="open",
                created_at="2026-11-24T10:00:00Z",
                updated_at="2026-11-24T10:30:00Z",
                evidence_ids=["EVID-9999999999999999"],
                timeline_event_ids=["EVT-9999999999999999"],
            )
        )


def test_filtering_does_not_change_relationship_state(populated):
    findings, iocs, finding_records, ioc_records = populated

    before = (
        [record.to_dict() for record in findings.list(INTEGRITY_CASE)],
        [record.to_dict() for record in iocs.list(INTEGRITY_CASE)],
    )

    findings.list(INTEGRITY_CASE, evidence_id="EVID-AAAAAAAAAAAAAAAA")
    iocs.list(INTEGRITY_CASE, evidence_id="EVID-AAAAAAAAAAAAAAAA")

    after = (
        [record.to_dict() for record in findings.list(INTEGRITY_CASE)],
        [record.to_dict() for record in iocs.list(INTEGRITY_CASE)],
    )

    assert before == after

    assert ioc_records[0].finding_ids == [finding_records[0].finding_id]


# ==============================================================
# Dependency discipline
# ==============================================================

_KNOWN_PROJECT_MODULES = {"core"}


def _imported_roots(module_path: Path) -> set[str]:
    tree = ast.parse(module_path.read_text(encoding="utf-8"))

    roots = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                roots.add(node.module.split(".")[0])

    return roots


@pytest.mark.parametrize(
    "module_name",
    ["core/findings.py", "core/iocs.py"],
)
def test_filtered_modules_use_only_standard_library(module_name):
    path = Path(__file__).resolve().parent.parent / module_name

    third_party = (
        _imported_roots(path) - set(sys.stdlib_module_names) - _KNOWN_PROJECT_MODULES
    )

    assert third_party == set(), (
        f"{module_name} unexpectedly imports third-party modules: "
        f"{sorted(third_party)}"
    )


def test_no_unplanned_modules_were_added_to_core():
    core_dir = Path(__file__).resolve().parent.parent / "core"
    allowed = {
        "__init__.py",
        "cases.py",
        "config.py",
        "doctor.py",
        "evidence.py",
        "executor.py",
        "findings.py",
        "iocs.py",
        "logging.py",
        "output.py",
        "paths.py",
        "analytics.py",
        "api.py",
        "database.py",
        "release.py",
        "jobs.py",
        "registry.py",
        "relationships.py",
        "reports.py",
        "secrets.py",
        "timeline.py",
    }

    present = {item.name for item in core_dir.glob("*.py")}

    assert present == allowed


def test_filter_helpers_are_deterministic():
    from core.findings import _metadata_contains_text as finding_search
    from core.iocs import _metadata_contains_text as ioc_search

    metadata = {
        "level_one": {
            "level_two": [
                {"level_three": ["needle", {"deeper": "buried-token"}]},
            ],
        },
        "ignored_numbers": [1, 2, 3],
        "ignored_keys_only": {"the-key-itself": "not-matched"},
    }

    assert finding_search(metadata, "needle") is True
    assert finding_search(metadata, "buried-token") is True
    assert finding_search(metadata, "the-key-itself") is False
    assert finding_search(metadata, "1") is False
    assert finding_search(metadata, "nothing-here") is False

    assert ioc_search(metadata, "needle") is True
    assert ioc_search(metadata, "buried-token") is True
    assert ioc_search(metadata, "the-key-itself") is False

    # Both helpers must behave identically for the same input.
    for query in ("needle", "buried-token", "absent", "NEEdle"):
        assert finding_search(metadata, query) == ioc_search(metadata, query)


def test_deep_metadata_traversal_is_not_recursion_limited():
    """Metadata search must survive depth that would exhaust recursion."""

    from core.findings import _metadata_contains_text

    node = {"leaf": "target"}

    for _ in range(20000):
        node = {"child": [node]}

    # An iterative traversal has no interpreter recursion limit, so this
    # would previously have raised RecursionError at ~1000 levels.
    assert _metadata_contains_text(node, "target") is True
    assert _metadata_contains_text(node, "missing") is False


def test_deep_metadata_records_can_be_stored_and_filtered(populated):
    findings, _, _, _ = populated

    node = {"leaf": "deep-target"}

    # Each iteration adds two containers, so five iterations is 11 deep.
    for _ in range(5):
        node = {"child": [node]}

    record = findings.add(
        INTEGRITY_CASE,
        "Deep metadata finding",
        "Contains deeply nested metadata.",
        "test",
        "low",
        0.5,
        metadata=deepcopy(node),
    )

    assert [item.finding_id for item in findings.list(
        INTEGRITY_CASE, search="deep-target"
    )] == [record.finding_id]


@pytest.mark.parametrize("nesting", [33, 249, 2000])
def test_unbounded_metadata_depth_is_rejected_cleanly(populated, nesting):
    """Deeply nested metadata must fail validation, not raise RecursionError.

    A recursive consumer such as ``deepcopy`` breaks at roughly 249 levels,
    so an unbounded depth would surface as an unhandled RecursionError
    inside ``to_dict()``, ``update()``, or report generation.
    """

    findings, _, _, _ = populated

    node = {"leaf": "target"}

    for _ in range(nesting):
        node = {"child": [node]}

    with pytest.raises(InvalidFindingError):
        findings.add(
            INTEGRITY_CASE,
            "Over-deep metadata",
            "Must be rejected with a clean validation error.",
            "test",
            "low",
            0.5,
            metadata=node,
        )


@pytest.mark.parametrize("nesting", [33, 249, 2000])
def test_ioc_metadata_depth_is_bounded_identically(populated, nesting):
    from core.iocs import InvalidIOCError

    findings, iocs, _, _ = populated

    node = {"leaf": "target"}

    for _ in range(nesting):
        node = {"child": [node]}

    with pytest.raises(InvalidIOCError):
        iocs.add(
            INTEGRITY_CASE,
            "ipv4",
            "192.0.2.10",
            0.5,
            metadata=node,
        )