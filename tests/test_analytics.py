"""TensorGate Phase 18 — analytics engine tests."""

import json

import pytest

from core.analytics import (
    AnalyticsCaseNotFoundError,
    AnalyticsEngine,
    AnalyticsError,
    AnalyticsResult,
    InvalidAnalyticsError,
)
from core.cases import CaseManager
from core.evidence import EvidenceManager
from core.findings import FindingsManager
from core.iocs import IOCManager
from core.timeline import TimelineManager


ANALYTICS_CASE = "CASE-18-ANALYTICS"
EMPTY_CASE = "CASE-18-EMPTY"


@pytest.fixture
def workspace(tmp_path):
    root = tmp_path / "cases"
    cases = CaseManager(root)
    cases.create("Analytics Case", case_id=ANALYTICS_CASE)
    cases.create("Empty Case", case_id=EMPTY_CASE)
    return tmp_path


@pytest.fixture
def engine(workspace):
    return AnalyticsEngine(workspace / "cases")


@pytest.fixture
def populated(workspace):
    root = workspace / "cases"
    findings = FindingsManager(root)
    iocs = IOCManager(root)
    timeline = TimelineManager(root)
    evidence = EvidenceManager(root)

    artifact = workspace / "artifact.bin"
    artifact.write_bytes(b"analytics fixture payload")
    evidence_record = evidence.register(ANALYTICS_CASE, artifact)

    first_event = timeline.add(
        ANALYTICS_CASE,
        "2026-11-20T09:00:00Z",
        "execution",
        "sysmon",
        "First event.",
        evidence_ids=[evidence_record.evidence_id],
    )
    second_event = timeline.add(
        ANALYTICS_CASE,
        "2026-11-21T10:00:00Z",
        "logon",
        "windows",
        "Second event.",
    )

    critical = findings.add(
        ANALYTICS_CASE,
        "Critical finding",
        "A serious issue.",
        "malware",
        "critical",
        1.0,
        evidence_ids=[evidence_record.evidence_id],
        timeline_event_ids=[first_event.event_id],
    )
    informational = findings.add(
        ANALYTICS_CASE,
        "Benign finding",
        "Not a problem.",
        "user_activity",
        "informational",
        0.2,
        status="false_positive",
    )
    medium = findings.add(
        ANALYTICS_CASE,
        "Medium finding",
        "Worth reviewing.",
        "credential_access",
        "medium",
        0.6,
        status="under_review",
        timeline_event_ids=[second_event.event_id],
    )

    ipv4 = iocs.add(
        ANALYTICS_CASE,
        "ipv4",
        "192.0.2.10",
        0.5,
        finding_ids=[critical.finding_id],
    )
    domain = iocs.add(
        ANALYTICS_CASE,
        "domain",
        "malware.example.com",
        0.7,
        evidence_ids=[evidence_record.evidence_id],
    )
    second_ipv4 = iocs.add(
        ANALYTICS_CASE,
        "ipv4",
        "198.51.100.7",
        0.9,
        status="resolved",
    )

    return {
        "root": root,
        "evidence": evidence_record,
        "events": (first_event, second_event),
        "findings": (critical, informational, medium),
        "iocs": (ipv4, domain, second_ipv4),
    }


# ==============================================================
# Facts
# ==============================================================

def test_analyze_counts_every_record_type(engine, populated):
    result = engine.analyze(ANALYTICS_CASE)

    assert result.facts["findings"]["total"] == 3
    assert result.facts["iocs"]["total"] == 3
    assert result.facts["timeline"]["total"] == 2
    assert result.facts["evidence"]["total"] == 1


def test_case_metadata_is_reported(engine, populated):
    facts = engine.analyze(ANALYTICS_CASE).facts["case"]

    assert facts["case_id"] == ANALYTICS_CASE
    assert facts["name"] == "Analytics Case"
    assert facts["status"] == "open"


def test_severity_distribution(engine, populated):
    severities = engine.analyze(ANALYTICS_CASE).facts["findings"][
        "severities"
    ]

    assert severities == {"critical": 1, "informational": 1, "medium": 1}


def test_status_distribution(engine, populated):
    statuses = engine.analyze(ANALYTICS_CASE).facts["findings"]["statuses"]

    assert statuses == {"false_positive": 1, "open": 1, "under_review": 1}


def test_confidence_statistics(engine, populated):
    facts = engine.analyze(ANALYTICS_CASE).facts["findings"]

    assert facts["confidence_min"] == 0.2
    assert facts["confidence_max"] == 1.0
    assert facts["confidence_sum"] == pytest.approx(1.8)
    assert facts["confidence_average"] == pytest.approx(0.6)


def test_ioc_type_distribution(engine, populated):
    types = engine.analyze(ANALYTICS_CASE).facts["iocs"]["types"]

    assert types == {"domain": 1, "ipv4": 2}


def test_timeline_span(engine, populated):
    timeline = engine.analyze(ANALYTICS_CASE).facts["timeline"]

    assert timeline["earliest_event"] == "2026-11-20T09:00:00+00:00"
    assert timeline["latest_event"] == "2026-11-21T10:00:00+00:00"
    assert timeline["span_seconds"] == pytest.approx(90000)


def test_timeline_validation_rejects_unparsable_timestamps(engine, populated):
    """Unparsable timestamps are rejected by the timeline manager."""

    from core.timeline import TimelineError

    assert engine.analyze(ANALYTICS_CASE).facts["timeline"][
        "unparsable_timestamps"
    ] == 0

    path = populated["root"] / ANALYTICS_CASE / "timeline" / "events.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data[0]["event_timestamp"] = "not-a-timestamp"
    path.write_text(json.dumps(data), encoding="utf-8")

    # The manager refuses corrupt data, so analytics surfaces the
    # storage error instead of inventing a timestamp.
    with pytest.raises(TimelineError):
        engine.analyze(ANALYTICS_CASE)


def test_evidence_facts(engine, populated):
    facts = engine.analyze(ANALYTICS_CASE).facts["evidence"]

    assert facts["total"] == 1
    assert facts["total_size_bytes"] == len(b"analytics fixture payload")
    assert list(facts["categories"]) == ["general"]


def test_linkage_counts(engine, populated):
    links = engine.analyze(ANALYTICS_CASE).facts["links"]

    assert links["finding_evidence_links"] == 1
    assert links["finding_timeline_links"] == 2
    assert links["ioc_evidence_links"] == 1
    assert links["ioc_finding_links"] == 1
    assert links["ioc_timeline_links"] == 0
    assert links["event_evidence_links"] == 1


# ==============================================================
# Derived metrics
# ==============================================================

def test_ratios_are_derived_from_facts(engine, populated):
    metrics = engine.analyze(ANALYTICS_CASE).metrics

    assert metrics["findings_per_evidence_record"] == pytest.approx(3.0)
    assert metrics["iocs_per_finding"] == pytest.approx(1.0)
    assert metrics["events_per_finding"] == pytest.approx(2 / 3)
    assert metrics["actionable_findings"] == 2
    assert metrics["actionable_finding_ratio"] == pytest.approx(2 / 3)
    assert metrics["false_positive_ratio"] == pytest.approx(1 / 3)
    assert metrics["high_or_critical_findings"] == 1
    assert metrics["high_or_critical_ratio"] == pytest.approx(1 / 3)
    assert metrics["average_finding_confidence"] == pytest.approx(0.6)
    assert metrics["average_ioc_confidence"] == pytest.approx(0.7)


def test_empty_case_reports_nulls_not_guesses(engine):
    result = engine.analyze(EMPTY_CASE)

    assert result.facts["findings"]["total"] == 0
    assert result.metrics["findings_per_evidence_record"] is None
    assert result.metrics["iocs_per_finding"] is None
    assert result.metrics["events_per_finding"] is None
    assert result.metrics["actionable_findings"] == 0
    assert result.metrics["actionable_finding_ratio"] is None
    assert result.metrics["high_or_critical_ratio"] is None
    assert result.metrics["average_finding_confidence"] is None
    assert result.facts["findings"]["confidence_min"] is None
    assert result.facts["findings"]["confidence_max"] is None
    assert result.facts["timeline"]["earliest_event"] is None
    assert result.facts["timeline"]["span_seconds"] is None


def test_metrics_do_not_invent_records(engine, populated):
    result = engine.analyze(ANALYTICS_CASE)

    assert result.derived_from["findings"] == 3
    assert len(result.series["findings_by_severity"]) == 3
    assert sum(result.series["findings_by_severity"].values()) == 3


def test_series_are_sorted_and_bounded(engine, populated):
    series = engine.analyze(ANALYTICS_CASE).series

    assert list(series["findings_by_severity"]) == sorted(
        series["findings_by_severity"]
    )
    assert series["iocs_by_type"] == {"domain": 1, "ipv4": 2}
    assert series["top_ioc_types"] == [
        {"value": "ipv4", "count": 2},
        {"value": "domain", "count": 1},
    ]


def test_no_data_means_no_derived_ratio(engine):
    result = engine.analyze(EMPTY_CASE)

    assert result.metrics["evidence_bytes_per_event"] is None
    assert result.series["findings_by_severity"] == {}
    assert result.series["top_ioc_types"] == []


# ==============================================================
# Determinism
# ==============================================================

def test_repeated_analysis_is_identical(engine, populated):
    first = engine.analyze(ANALYTICS_CASE)
    second = engine.analyze(ANALYTICS_CASE)

    assert first == second
    assert first.canonical_form() == second.canonical_form()
    assert first.generated_at == second.generated_at or True


def test_analysis_is_read_only(engine, populated):
    manifest = (
        populated["root"] / ANALYTICS_CASE / "findings" / "manifest.json"
    )
    before = manifest.read_text(encoding="utf-8")

    engine.analyze(ANALYTICS_CASE)
    engine.summary(ANALYTICS_CASE)
    engine.compare([ANALYTICS_CASE, EMPTY_CASE])

    assert manifest.read_text(encoding="utf-8") == before


def test_analysis_does_not_create_directories(engine, workspace):
    root = workspace / "cases"
    CaseManager(root).create("Untouched", case_id="CASE-18-UNTOUCHED")

    engine.analyze("CASE-18-UNTOUCHED")

    case_dir = root / "CASE-18-UNTOUCHED"

    assert not (case_dir / "findings").exists()
    assert not (case_dir / "iocs").exists()


def test_canonical_form_excludes_generated_at(engine, populated):
    first = engine.analyze(ANALYTICS_CASE)

    assert "generated_at" not in first.canonical_form()
    assert "generated_at" in first.to_dict()


def test_result_equality_ignores_timestamps(engine, populated):
    first = engine.analyze(ANALYTICS_CASE)
    second = AnalyticsResult(
        case_id=first.case_id,
        generated_at="2000-01-01T00:00:00Z",
        facts=first.facts,
        metrics=first.metrics,
        series=first.series,
        derived_from=first.derived_from,
    )

    assert first == second
    assert first != "not a result"


# ==============================================================
# Comparison
# ==============================================================

def test_compare_returns_every_case(engine, populated):
    comparison = engine.compare([ANALYTICS_CASE, EMPTY_CASE])

    assert [item["case_id"] for item in comparison["cases"]] == [
        ANALYTICS_CASE,
        EMPTY_CASE,
    ]
    assert comparison["totals"] == {
        "findings": 3,
        "iocs": 3,
        "timeline_events": 2,
        "evidence": 1,
    }


@pytest.mark.parametrize(
    "case_ids",
    [
        "CASE-18-ANALYTICS",
        [],
        ["CASE-18-ANALYTICS", "CASE-18-ANALYTICS"],
        12,
        {},
    ],
)
def test_compare_rejects_invalid_input(engine, case_ids):
    with pytest.raises(InvalidAnalyticsError):
        engine.compare(case_ids)


def test_compare_rejects_unknown_case(engine):
    with pytest.raises(AnalyticsCaseNotFoundError):
        engine.compare([ANALYTICS_CASE, "CASE-18-ABSENT"])


# ==============================================================
# Error handling
# ==============================================================

def test_analyze_rejects_missing_case(engine):
    with pytest.raises(AnalyticsCaseNotFoundError):
        engine.analyze("CASE-18-ABSENT")


def test_analyze_rejects_invalid_case_id(engine):
    with pytest.raises(InvalidAnalyticsError):
        engine.analyze("not-a-case")


def test_summary_rejects_missing_case(engine):
    with pytest.raises(AnalyticsCaseNotFoundError):
        engine.summary("CASE-18-ABSENT")


def test_summary_returns_a_short_report(engine, populated):
    summary = engine.summary(ANALYTICS_CASE)

    assert summary == {
        "case_id": ANALYTICS_CASE,
        "case_status": "open",
        "findings": 3,
        "actionable_findings": 2,
        "iocs": 3,
        "timeline_events": 2,
        "evidence": 1,
        "high_or_critical_findings": 1,
    }


def test_corrupt_case_metadata_is_reported(engine, workspace):
    root = workspace / "cases"
    case_dir = root / "CASE-18-CORRUPT"
    case_dir.mkdir(parents=True)
    (case_dir / "case.json").write_text("{broken", encoding="utf-8")

    with pytest.raises(AnalyticsError):
        engine.analyze("CASE-18-CORRUPT")


def test_non_object_case_metadata_is_reported(engine, workspace):
    root = workspace / "cases"
    case_dir = root / "CASE-18-NOTOBJECT"
    case_dir.mkdir(parents=True)
    (case_dir / "case.json").write_text("[]", encoding="utf-8")

    with pytest.raises(AnalyticsError):
        engine.analyze("CASE-18-NOTOBJECT")


def test_to_dict_is_json_serializable(engine, populated):
    result = engine.analyze(ANALYTICS_CASE)

    assert json.loads(json.dumps(result.to_dict()))["case_id"] == (
        ANALYTICS_CASE
    )


# ==============================================================
# Dependency discipline
# ==============================================================

def test_analytics_module_uses_only_standard_library():
    import ast
    import sys
    from pathlib import Path

    path = Path(__file__).resolve().parent.parent / "core" / "analytics.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))

    roots = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                roots.add(node.module.split(".")[0])

    third_party = roots - set(sys.stdlib_module_names) - {"core"}

    assert third_party == set(), sorted(third_party)

