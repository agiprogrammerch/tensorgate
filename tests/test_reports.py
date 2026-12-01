"""TensorGate Phase 13 — case report engine tests."""

import json

import pytest

from core.cases import CaseManager
from core.evidence import EvidenceManager
from core.findings import FindingsManager
from core.iocs import IOCManager
from core.reports import (
    GENERATOR,
    REPORT_FORMATS,
    REPORT_SCHEMA_VERSION,
    InvalidReportError,
    ReportCaseNotFoundError,
    ReportError,
    ReportEngine,
    ReportNotFoundError,
    ReportRecord,
)
from core.timeline import TimelineManager


REPORT_CASE = "CASE-13-REPORT"
REPORT_OTHER_CASE = "CASE-13-REPORT-OTHER"


@pytest.fixture
def report_engine(tmp_path):
    root = tmp_path / "cases"
    cases = CaseManager(root)
    cases.create("Report Case", case_id=REPORT_CASE)
    cases.create("Other Report Case", case_id=REPORT_OTHER_CASE)
    return ReportEngine(root)


@pytest.fixture
def populated(report_engine, tmp_path):
    """Seed a case with evidence, timeline events, findings, and IOCs."""

    root = tmp_path / "cases"
    evidence = EvidenceManager(root)
    timeline = TimelineManager(root)
    findings = FindingsManager(root)
    iocs = IOCManager(root)

    artifact = tmp_path / "artifact.bin"
    artifact.write_bytes(b"tensorgate report fixture")
    evidence_record = evidence.register(REPORT_CASE, artifact)

    event = timeline.add(
        REPORT_CASE,
        "2026-11-20T09:15:00Z",
        "execution",
        "sysmon",
        "Encoded PowerShell command executed.",
        evidence_ids=[evidence_record.evidence_id],
    )

    first = findings.add(
        REPORT_CASE,
        "Suspicious execution",
        "An encoded PowerShell command was observed.",
        "process_activity",
        "high",
        0.9,
        evidence_ids=[evidence_record.evidence_id],
        timeline_event_ids=[event.event_id],
        metadata={"source": "edr", "tags": ["lolbin"]},
    )

    second = findings.add(
        REPORT_CASE,
        "Stale reference",
        "This finding intentionally references unknown records.",
        "credential_access",
        "medium",
        0.5,
        evidence_ids=["EVID-9999999999999999"],
        timeline_event_ids=["EVT-9999999999999999"],
    )

    ioc = iocs.add(
        REPORT_CASE,
        "ipv4",
        "192.0.2.10",
        0.8,
        evidence_ids=[evidence_record.evidence_id],
        finding_ids=[first.finding_id, "FND-9999999999999999"],
    )

    return {
        "root": root,
        "engine": report_engine,
        "evidence": evidence_record,
        "event": event,
        "first_finding": first,
        "second_finding": second,
        "ioc": ioc,
    }


# ==============================================================
# ReportRecord model
# ==============================================================

def make_report_record(**overrides):
    data = {
        "report_id": "RPT-0123456789ABCDEF",
        "case_id": "CASE-13-REPORT",
        "title": "Test report",
        "summary": "A summary.",
        "generated_at": "2026-11-30T10:00:00Z",
        "generator": GENERATOR,
        "counts": {"evidence": 1, "findings": 2},
        "unresolved_references": 0,
        "formats": ("json", "markdown"),
        "content_hash": "a" * 64,
    }

    data.update(overrides)
    return ReportRecord(**data)


def test_valid_report_record():
    record = make_report_record()

    assert record.title == "Test report"
    assert record.formats == ("json", "markdown")
    assert record.counts == {"evidence": 1, "findings": 2}


def test_report_title_is_trimmed():
    record = make_report_record(title="  Trimmed  ")

    assert record.title == "Trimmed"


@pytest.mark.parametrize(
    "field,value",
    [
        ("report_id", "INVALID-ID"),
        ("report_id", "RPT-0123456789ABCDEG"),
        ("case_id", "INVALID-CASE"),
        ("title", ""),
        ("title", "   "),
        ("title", 12),
        ("summary", 12),
        ("generated_at", "not-a-timestamp"),
        ("generated_at", "2026-11-30T10:00:00"),
        ("generator", ""),
        ("counts", "not-a-dict"),
        ("unresolved_references", -1),
        ("unresolved_references", True),
        ("formats", ()),
        ("formats", "json"),
        ("formats", ("json", "pdf")),
        ("content_hash", "not-a-hash"),
        ("content_hash", "a" * 63),
    ],
)
def test_invalid_report_record(field, value):
    with pytest.raises(InvalidReportError):
        make_report_record(**{field: value})


def test_report_record_round_trip():
    record = make_report_record()
    data = record.to_dict()

    assert data["formats"] == ["json", "markdown"]
    assert ReportRecord.from_dict(data).to_dict() == data


def test_report_record_to_dict_copies_counts():
    record = make_report_record()
    counts = record.to_dict()["counts"]
    counts["evidence"] = 999

    assert record.counts["evidence"] == 1


def test_report_record_from_dict_rejects_non_dictionary():
    with pytest.raises(InvalidReportError):
        ReportRecord.from_dict(["not", "a", "dict"])


def test_report_record_from_dict_rejects_missing_fields():
    data = make_report_record().to_dict()
    data.pop("title")

    with pytest.raises(InvalidReportError):
        ReportRecord.from_dict(data)


def test_report_record_from_dict_uses_defaults():
    data = {
        "report_id": "RPT-0123456789ABCDEF",
        "case_id": "CASE-13-REPORT",
        "title": "Defaults",
        "summary": "",
        "generated_at": "2026-11-30T10:00:00Z",
        "generator": GENERATOR,
    }

    record = ReportRecord.from_dict(data)

    assert record.counts == {}
    assert record.unresolved_references == 0
    assert record.formats == ("json", "markdown")


def test_report_record_rejects_negative_counts():
    with pytest.raises(InvalidReportError):
        make_report_record(counts={"evidence": -1})


def test_report_record_rejects_non_integer_counts():
    with pytest.raises(InvalidReportError):
        make_report_record(counts={"evidence": 1.5})


def test_report_record_formats_remove_duplicates():
    record = make_report_record(formats=("json", "markdown", "json"))

    assert record.formats == ("json", "markdown")


# ==============================================================
# Generation
# ==============================================================

def test_generate_creates_report_artifacts(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE)

    directory = engine.report_dir(REPORT_CASE, record.report_id)

    assert directory.is_dir()
    assert (directory / "report.json").is_file()
    assert (directory / "report.md").is_file()

    payload = json.loads(
        (directory / "report.json").read_text(encoding="utf-8")
    )

    assert payload["schema_version"] == REPORT_SCHEMA_VERSION
    assert payload["generator"] == GENERATOR
    assert payload["generated_at"] == record.generated_at
    assert payload["title"] == record.title


def test_generate_creates_manifest_and_registers_record(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE)

    manifest = json.loads(
        engine.manifest_path(REPORT_CASE).read_text(encoding="utf-8")
    )

    assert [item["report_id"] for item in manifest] == [record.report_id]
    assert engine.get(REPORT_CASE, record.report_id).to_dict() == (
        record.to_dict()
    )


def test_generate_counts_match_stored_records(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE)

    assert record.counts == {
        "evidence": 1,
        "timeline_events": 1,
        "findings": 2,
        "iocs": 1,
        "unresolved_references": 3,
    }


def test_generated_payload_contains_stored_records_only(populated):
    engine = populated["engine"]
    payload = engine.payload(
        REPORT_CASE, engine.generate(REPORT_CASE).report_id
    )

    assert [item["evidence_id"] for item in payload["evidence"]] == [
        populated["evidence"].evidence_id
    ]
    assert [item["event_id"] for item in payload["timeline"]] == [
        populated["event"].event_id
    ]
    assert [item["finding_id"] for item in payload["findings"]] == [
        populated["first_finding"].finding_id,
        populated["second_finding"].finding_id,
    ]
    assert [item["ioc_id"] for item in payload["iocs"]] == [
        populated["ioc"].ioc_id
    ]


def test_generated_payload_includes_case_metadata(populated):
    engine = populated["engine"]
    payload = engine.payload(
        REPORT_CASE, engine.generate(REPORT_CASE).report_id
    )

    assert payload["case"]["case_id"] == REPORT_CASE
    assert payload["case"]["name"] == "Report Case"


def test_summary_is_generated_when_not_supplied(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE)

    assert record.summary.startswith(f"Case {REPORT_CASE} (open) holds")
    assert "2 finding(s)" in record.summary
    assert "1 indicator(s)" in record.summary
    assert "1 evidence record(s)" in record.summary
    assert "1 timeline event(s)" in record.summary
    assert "3 reference(s) do not resolve" in record.summary


def test_custom_title_and_summary_are_used(populated):
    engine = populated["engine"]
    record = engine.generate(
        REPORT_CASE,
        title="  Executive summary  ",
        summary="  Hand-written overview.  ",
    )

    assert record.title == "Executive summary"
    assert record.summary == "Hand-written overview."

    payload = engine.payload(REPORT_CASE, record.report_id)

    assert payload["title"] == "Executive summary"
    assert payload["summary"] == "Hand-written overview."


@pytest.mark.parametrize(
    "kwargs",
    [
        {"title": ""},
        {"title": "   "},
        {"title": 42},
        {"summary": 42},
        {"formats": ("json", "pdf")},
        {"formats": ()},
        {"formats": "json"},
    ],
)
def test_generate_rejects_invalid_arguments(populated, kwargs):
    engine = populated["engine"]

    with pytest.raises(InvalidReportError):
        engine.generate(REPORT_CASE, **kwargs)


def test_generate_with_json_only_skips_markdown(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE, formats=("json",))

    assert record.formats == ("json",)

    directory = engine.report_dir(REPORT_CASE, record.report_id)

    assert (directory / "report.json").is_file()
    assert not (directory / "report.md").exists()
    assert engine.verify(REPORT_CASE, record.report_id) is True


def test_generate_with_markdown_only_writes_json_and_markdown(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE, formats=("markdown",))

    assert record.formats == ("markdown",)
    assert (engine.report_dir(REPORT_CASE, record.report_id) / "report.md").is_file()
    assert engine.verify(REPORT_CASE, record.report_id) is True


def test_generate_preserves_manifest_insertion_order(populated):
    engine = populated["engine"]

    first = engine.generate(REPORT_CASE, title="First report")
    second = engine.generate(REPORT_CASE, title="Second report")
    third = engine.generate(REPORT_CASE, title="Third report")

    assert [item.report_id for item in engine.list(REPORT_CASE)] == [
        first.report_id,
        second.report_id,
        third.report_id,
    ]


def test_generate_assigns_unique_report_ids(populated):
    engine = populated["engine"]

    first = engine.generate(REPORT_CASE)
    second = engine.generate(REPORT_CASE)

    assert first.report_id != second.report_id
    assert first.content_hash != second.content_hash


def test_generate_is_repeatable_for_identical_data(populated):
    engine = populated["engine"]
    first = engine.payload(REPORT_CASE, engine.generate(REPORT_CASE).report_id)

    # The report body must not change when nothing else changed.
    second = engine.payload(
        REPORT_CASE, engine.generate(REPORT_CASE).report_id
    )

    assert first["findings"] == second["findings"]
    assert first["counts"] == second["counts"]
    assert first["unresolved_references"] == second["unresolved_references"]


# ==============================================================
# Unresolved references (report, never block, never fabricate)
# ==============================================================

def test_unresolved_references_are_reported(populated):
    engine = populated["engine"]
    payload = engine.payload(
        REPORT_CASE, engine.generate(REPORT_CASE).report_id
    )

    references = payload["unresolved_references"]

    assert len(references) == 3

    by_kind = {}

    for item in references:
        by_kind.setdefault(
            (item["source_kind"], item["reference_kind"]), []
        ).append(item["reference_id"])

    assert by_kind[("finding", "evidence")] == ["EVID-9999999999999999"]
    assert by_kind[("finding", "timeline_event")] == ["EVT-9999999999999999"]
    assert by_kind[("ioc", "finding")] == ["FND-9999999999999999"]


def test_resolved_references_are_not_reported(populated):
    engine = populated["engine"]
    payload = engine.payload(
        REPORT_CASE, engine.generate(REPORT_CASE).report_id
    )

    reported = {
        item["reference_id"] for item in payload["unresolved_references"]
    }

    assert populated["evidence"].evidence_id not in reported
    assert populated["event"].event_id not in reported
    assert populated["first_finding"].finding_id not in reported


def test_unresolved_reference_order_is_deterministic(populated):
    engine = populated["engine"]

    first = engine.payload(
        REPORT_CASE, engine.generate(REPORT_CASE).report_id
    )["unresolved_references"]
    second = engine.payload(
        REPORT_CASE, engine.generate(REPORT_CASE).report_id
    )["unresolved_references"]

    assert first == second


def test_markdown_lists_unresolved_references(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE)
    text = engine.markdown(REPORT_CASE, record.report_id)

    assert "## Unresolved references" in text
    assert "EVID-9999999999999999" in text


def test_reports_are_generated_despite_unresolved_references(populated):
    engine = populated["engine"]

    # Every finding and IOC references something missing, yet a report
    # must still be produced.
    record = engine.generate(REPORT_CASE)

    assert engine.verify(REPORT_CASE, record.report_id) is True
    assert record.unresolved_references > 0


def test_case_without_unresolved_references(populated):
    root = populated["root"]
    findings = FindingsManager(root)

    findings.add(
        REPORT_CASE,
        "Self-contained",
        "No unresolved references.",
        "test",
        "low",
        0.2,
    )

    engine = populated["engine"]
    payload = engine.payload(
        REPORT_CASE, engine.generate(REPORT_CASE).report_id
    )

    assert payload["unresolved_references"] != []
    # The self-contained finding must not contribute anomalies.
    sources = {
        item["source_id"] for item in payload["unresolved_references"]
    }

    assert payload["findings"][-1]["finding_id"] not in sources


# ==============================================================
# Retrieval and search
# ==============================================================

def test_get_returns_the_generated_record(populated):
    engine = populated["engine"]
    created = engine.generate(REPORT_CASE, title="Retrieval test")

    assert engine.get(REPORT_CASE, created.report_id).title == (
        "Retrieval test"
    )


def test_get_rejects_unknown_report(populated):
    engine = populated["engine"]

    with pytest.raises(ReportNotFoundError):
        engine.get(REPORT_CASE, "RPT-FFFFFFFFFFFFFFFF")


def test_list_without_filters_returns_all_reports(populated):
    engine = populated["engine"]

    first = engine.generate(REPORT_CASE, title="One")
    second = engine.generate(REPORT_CASE, title="Two")

    assert [item.report_id for item in engine.list(REPORT_CASE)] == [
        first.report_id,
        second.report_id,
    ]


def test_list_returns_empty_list_for_new_case(populated):
    engine = populated["engine"]

    CaseManager(populated["root"]).create(
        "Unreferenced Case", case_id="CASE-13-UNREFERENCED"
    )

    assert engine.list("CASE-13-UNREFERENCED", search="anything") == []


def test_search_matches_title_summary_and_id(populated):
    engine = populated["engine"]

    first = engine.generate(REPORT_CASE, title="Malware campaign")
    second = engine.generate(
        REPORT_CASE,
        title="Roadmap",
        summary="Includes credential exposure.",
    )
    engine.generate(REPORT_CASE, title="Unrelated")

    assert [item.report_id for item in engine.list(REPORT_CASE, search="malware")] == [
        first.report_id
    ]
    assert [item.report_id for item in engine.list(REPORT_CASE, search="credential")] == [
        second.report_id
    ]
    assert [item.report_id for item in engine.list(REPORT_CASE, search="MALWARE")] == [
        first.report_id
    ]
    assert [item.report_id for item in engine.list(REPORT_CASE, search=first.report_id)] == [
        first.report_id
    ]


def test_search_is_read_only(populated):
    engine = populated["engine"]
    engine.generate(REPORT_CASE)

    path = engine.manifest_path(REPORT_CASE)
    before = path.read_text(encoding="utf-8")

    engine.list(REPORT_CASE, search="anything")

    assert path.read_text(encoding="utf-8") == before


@pytest.mark.parametrize("query", ["", "   ", 12, [], {}, True])
def test_search_rejects_invalid_query(populated, query):
    engine = populated["engine"]

    with pytest.raises(InvalidReportError):
        engine.list(REPORT_CASE, search=query)


def test_payload_rejects_unknown_report(populated):
    engine = populated["engine"]

    with pytest.raises(ReportNotFoundError):
        engine.payload(REPORT_CASE, "RPT-FFFFFFFFFFFFFFFF")


def test_markdown_rejects_unknown_report(populated):
    engine = populated["engine"]

    with pytest.raises(ReportNotFoundError):
        engine.markdown(REPORT_CASE, "RPT-FFFFFFFFFFFFFFFF")


# ==============================================================
# Read-only guarantees
# ==============================================================

def test_generation_does_not_modify_source_manifests(populated):
    engine = populated["engine"]

    findings_path = FindingsManager(populated["root"]).manifest_path(
        REPORT_CASE
    )
    iocs_path = IOCManager(populated["root"]).manifest_path(REPORT_CASE)
    evidence_path = EvidenceManager(populated["root"]).manifest_path(
        REPORT_CASE
    )
    timeline_path = TimelineManager(populated["root"]).events_path(
        REPORT_CASE
    )

    before = {
        name: path.read_text(encoding="utf-8")
        for name, path in (
            ("findings", findings_path),
            ("iocs", iocs_path),
            ("evidence", evidence_path),
            ("timeline", timeline_path),
        )
    }

    engine.generate(REPORT_CASE)
    engine.list(REPORT_CASE, search="report")
    engine.payload(REPORT_CASE, engine.list(REPORT_CASE)[0].report_id)
    engine.markdown(REPORT_CASE, engine.list(REPORT_CASE)[0].report_id)

    for name, path in (
        ("findings", findings_path),
        ("iocs", iocs_path),
        ("evidence", evidence_path),
        ("timeline", timeline_path),
    ):
        assert path.read_text(encoding="utf-8") == before[name], name


def test_reading_does_not_create_report_directories(report_engine, tmp_path):
    root = tmp_path / "cases"
    CaseManager(root).create("Empty Report Case", case_id="CASE-13-EMPTY")

    report_engine.list("CASE-13-EMPTY")

    case_dir = root / "CASE-13-EMPTY"

    assert not (case_dir / "reports").exists()


def test_no_temporary_files_left_behind(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE)

    report_directory = engine.report_dir(REPORT_CASE, record.report_id)

    assert sorted(item.name for item in report_directory.iterdir()) == [
        "report.json",
        "report.md",
    ]

    reports_directory = engine.reports_dir(REPORT_CASE)

    assert sorted(item.name for item in reports_directory.iterdir()) == [
        record.report_id,
        "manifest.json",
    ]


# ==============================================================
# Integrity verification
# ==============================================================

def test_verify_accepts_an_intact_report(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE)

    assert engine.verify(REPORT_CASE, record.report_id) is True


def test_verify_detects_modified_payload(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE)

    path = engine.report_dir(REPORT_CASE, record.report_id) / "report.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["findings"].append({"forged": True})
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    assert engine.verify(REPORT_CASE, record.report_id) is False


def test_verify_detects_removed_payload(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE)

    (engine.report_dir(REPORT_CASE, record.report_id) / "report.json").unlink()

    assert engine.verify(REPORT_CASE, record.report_id) is False


def test_verify_detects_missing_markdown(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE)

    (engine.report_dir(REPORT_CASE, record.report_id) / "report.md").unlink()

    assert engine.verify(REPORT_CASE, record.report_id) is False


def test_verify_ignores_markdown_when_not_requested(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE, formats=("json",))

    assert engine.verify(REPORT_CASE, record.report_id) is True


def test_verify_ignores_reformatted_payload(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE)

    path = engine.report_dir(REPORT_CASE, record.report_id) / "report.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps(payload), encoding="utf-8")

    # Canonical hashing must be independent of on-disk formatting.
    assert engine.verify(REPORT_CASE, record.report_id) is True


def test_verify_rejects_unknown_report(populated):
    engine = populated["engine"]

    with pytest.raises(ReportNotFoundError):
        engine.verify(REPORT_CASE, "RPT-FFFFFFFFFFFFFFFF")


def test_verify_rejects_corrupt_payload(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE)

    (engine.report_dir(REPORT_CASE, record.report_id) / "report.json").write_text(
        "{broken", encoding="utf-8"
    )

    assert engine.verify(REPORT_CASE, record.report_id) is False


# ==============================================================
# Deletion
# ==============================================================

def test_delete_removes_record_and_artifacts(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE)

    removed = engine.delete(REPORT_CASE, record.report_id)

    assert removed.report_id == record.report_id
    assert engine.list(REPORT_CASE) == []
    assert not engine.report_dir(REPORT_CASE, record.report_id).exists()

    with pytest.raises(ReportNotFoundError):
        engine.get(REPORT_CASE, record.report_id)


def test_delete_preserves_other_reports(populated):
    engine = populated["engine"]

    first = engine.generate(REPORT_CASE, title="Keep me")
    second = engine.generate(REPORT_CASE, title="Remove me")

    engine.delete(REPORT_CASE, second.report_id)

    assert [item.report_id for item in engine.list(REPORT_CASE)] == [
        first.report_id
    ]
    assert engine.report_dir(REPORT_CASE, first.report_id).is_dir()


def test_delete_rejects_unknown_report(populated):
    engine = populated["engine"]

    with pytest.raises(ReportNotFoundError):
        engine.delete(REPORT_CASE, "RPT-FFFFFFFFFFFFFFFF")


def test_delete_refuses_to_escape_the_case_report_directory(
    populated, tmp_path
):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE)

    # A report directory name in the manifest must always match the
    # record being removed.
    tampered = ReportRecord.from_dict(record.to_dict())
    tampered.report_id = "RPT-EEEEEEEEEEEEEEEE"

    path = engine.manifest_path(REPORT_CASE)
    data = json.loads(path.read_text(encoding="utf-8"))
    data[0]["report_id"] = tampered.report_id
    path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(ReportError):
        engine.delete(REPORT_CASE, record.report_id)


# ==============================================================
# Case isolation and error distinctions
# ==============================================================

def test_reports_are_case_scoped(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE)

    assert engine.list(REPORT_CASE) == [record]
    assert engine.list(REPORT_OTHER_CASE) == []

    with pytest.raises(ReportNotFoundError):
        engine.get(REPORT_OTHER_CASE, record.report_id)


def test_generation_in_other_case_does_not_leak(populated):
    engine = populated["engine"]
    engine.generate(REPORT_CASE)

    other = engine.generate(REPORT_OTHER_CASE)

    assert other.report_id not in [
        item.report_id for item in engine.list(REPORT_CASE)
    ]
    assert [item.report_id for item in engine.list(REPORT_OTHER_CASE)] == [
        other.report_id
    ]

    payload = engine.payload(REPORT_OTHER_CASE, other.report_id)

    assert payload["findings"] == []
    assert payload["case"]["case_id"] == REPORT_OTHER_CASE


def test_missing_case_is_distinguishable(populated):
    engine = populated["engine"]

    with pytest.raises(ReportCaseNotFoundError):
        engine.generate("CASE-13-ABSENT")

    with pytest.raises(ReportCaseNotFoundError):
        engine.list("CASE-13-ABSENT")


def test_invalid_case_id_is_distinguishable(populated):
    engine = populated["engine"]

    with pytest.raises(InvalidReportError):
        engine.generate("not-a-case")

    with pytest.raises(InvalidReportError):
        engine.list("not-a-case")


def test_corrupt_manifest_is_not_reported_as_missing_report(populated):
    engine = populated["engine"]

    path = engine.manifest_path(REPORT_CASE)
    path.write_text("{broken", encoding="utf-8")

    with pytest.raises(ReportError) as error:
        engine.list(REPORT_CASE)

    assert not isinstance(error.value, ReportNotFoundError)


def test_non_list_manifest_is_rejected(populated):
    engine = populated["engine"]

    path = engine.manifest_path(REPORT_CASE)
    path.write_text('{"not": "a list"}', encoding="utf-8")

    with pytest.raises(ReportError):
        engine.list(REPORT_CASE)


def test_cross_case_manifest_records_rejected(populated):
    engine = populated["engine"]

    path = engine.manifest_path(REPORT_CASE)
    path.write_text(
        json.dumps(
            [
                {
                    "report_id": "RPT-AAAAAAAAAAAAAAAA",
                    "case_id": "CASE-13-FOREIGN",
                    "title": "Foreign",
                    "summary": "",
                    "generated_at": "2026-11-30T10:00:00Z",
                    "generator": GENERATOR,
                }
            ]
        ),
        encoding="utf-8",
    )

    with pytest.raises(ReportError):
        engine.list(REPORT_CASE)


def test_duplicate_report_ids_rejected(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE)

    path = engine.manifest_path(REPORT_CASE)
    data = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps(data + data), encoding="utf-8")

    with pytest.raises(ReportError):
        engine.list(REPORT_CASE)

    with pytest.raises(ReportError):
        engine.get(REPORT_CASE, record.report_id)


def test_canonical_case_id_is_used(populated):
    engine = populated["engine"]
    record = engine.generate("case-13-report")

    assert record.case_id == REPORT_CASE
    assert engine.get(REPORT_CASE, record.report_id).case_id == REPORT_CASE


# ==============================================================
# Markdown rendering
# ==============================================================

def test_markdown_contains_all_sections(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE)
    text = engine.markdown(REPORT_CASE, record.report_id)

    for section in (
        "# ",
        "## Summary",
        "## Record counts",
        "## Findings",
        "## Indicators of compromise",
        "## Timeline",
        "## Evidence",
        "## Unresolved references",
    ):
        assert section in text


def test_markdown_renders_stored_values(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE)
    text = engine.markdown(REPORT_CASE, record.report_id)

    assert populated["first_finding"].title in text
    assert populated["first_finding"].finding_id in text
    assert "192.0.2.10" in text
    assert populated["evidence"].name in text
    assert record.content_hash in text
    assert "Encoded PowerShell command executed." in text


def test_markdown_reports_absence_without_fabricating(populated):
    root = populated["root"]
    CaseManager(root).create("Barren Case", case_id="CASE-13-BARREN")

    engine = populated["engine"]
    record = engine.generate("CASE-13-BARREN")
    text = engine.markdown("CASE-13-BARREN", record.report_id)

    assert "_No findings are recorded for this case._" in text
    assert "_No indicators are recorded for this case._" in text
    assert "_No timeline events are recorded for this case._" in text
    assert "_No evidence is registered for this case._" in text
    assert (
        "_No unresolved references were detected in stored records._" in text
    )


def test_markdown_is_deterministic_for_identical_data(populated):
    engine = populated["engine"]

    first = engine.generate(REPORT_CASE, title="Determinism")
    second = engine.generate(REPORT_CASE, title="Determinism")

    first_text = engine.markdown(REPORT_CASE, first.report_id)
    second_text = engine.markdown(REPORT_CASE, second.report_id)

    # Only the generation timestamp and content hash differ.
    first_lines = first_text.splitlines()
    second_lines = second_text.splitlines()

    differing = [
        one
        for one, two in zip(first_lines, second_lines)
        if one != two
    ]

    assert differing
    assert all(
        "Generated:" in line or "Content hash:" in line
        for line in differing
    )

# ==============================================================
# Markdown injection (content integrity)
# ==============================================================


def test_title_newline_cannot_inject_a_heading(populated):
    """A title containing a newline must not create extra sections."""

    engine = populated["engine"]
    record = engine.generate(
        REPORT_CASE,
        title="Real title\n## Injected section",
    )

    text = engine.markdown(REPORT_CASE, record.report_id)
    heading_lines = [
        line for line in text.splitlines() if line.strip().startswith("#")
    ]

    # Only the report's own structural headings may appear.
    assert "# Real title ## Injected section" in text
    assert "## Injected section" not in [
        line.strip() for line in heading_lines
    ]


def test_title_leading_hash_markers_are_flattened(populated):
    engine = populated["engine"]
    record = engine.generate(REPORT_CASE, title="   ### Slipped heading")

    text = engine.markdown(REPORT_CASE, record.report_id)
    first_heading = text.splitlines()[0]

    assert first_heading == "# Slipped heading"


def test_timeline_summary_cannot_break_the_table(populated):
    """A newline inside a table cell must not start a new row."""

    engine = populated["engine"]
    record = engine.generate(REPORT_CASE)

    TimelineManager(populated["root"]).add(
        REPORT_CASE,
        "2026-11-22T08:00:00Z",
        "injection",
        "malicious",
        "cell\n| added | columns |\n## Injected",
    )

    refreshed = engine.generate(REPORT_CASE)
    text = engine.markdown(REPORT_CASE, refreshed.report_id)
    lines = text.splitlines()

    timeline_start = lines.index("## Timeline")
    rows = []

    index = timeline_start + 1
    while index < len(lines) and not lines[index].startswith("|"):
        index += 1

    while index < len(lines) and lines[index].startswith("|"):
        rows.append(lines[index])
        index += 1

    # Header, separator, and one row per stored event (two events now).
    assert len(rows) == 4

    # The row must stay a single line and its escaping must be intact.
    data_row = rows[-1]

    assert data_row.count("\n") == 0
    assert "| added | columns |" not in text
    assert r"added \| columns \|" in data_row
    assert "## Injected" in data_row
