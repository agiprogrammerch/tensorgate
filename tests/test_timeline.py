import json
from pathlib import Path
import pytest

from core.cases import CaseManager
from core.timeline import (
    InvalidTimelineEventError,
    TimelineCaseNotFoundError,
    TimelineError,
    TimelineEvent,
    TimelineEventNotFoundError,
    TimelineManager,
    normalize_timestamp,
)


def make_case(tmp_path, case_id="CASE-11A-TEST"):
    root = tmp_path / "cases"
    cases = CaseManager(root)
    case = cases.create("Timeline Test", case_id=case_id)
    return case, TimelineManager(root)


def add_test_event(manager, case_id, **overrides):
    values = {
        "event_timestamp": "2026-11-18T10:30:00+00:00",
        "event_type": "file_activity",
        "source": "EntitySieve",
        "summary": "Test forensic event",
    }
    values.update(overrides)
    return manager.add(case_id, **values)


def test_timeline_directory(tmp_path):
    case, manager = make_case(tmp_path)

    directory = manager.timeline_dir(case.case_id)

    assert directory.is_dir()
    assert directory.name == "timeline"


def test_missing_case_rejected(tmp_path):
    manager = TimelineManager(tmp_path / "cases")

    with pytest.raises(TimelineCaseNotFoundError):
        manager.timeline_dir("CASE-11A-MISSING")


def test_empty_timeline_returns_empty_list(tmp_path):
    case, manager = make_case(tmp_path)

    assert manager.list(case.case_id) == []


def test_add_event_persists_metadata(tmp_path):
    case, manager = make_case(tmp_path)

    event = add_test_event(
        manager,
        case.case_id,
        evidence_ids=["EVID-001"],
        metadata={"tool": "EntitySieve"},
    )

    assert event.case_id == case.case_id
    assert event.event_type == "file_activity"
    assert event.source == "EntitySieve"
    assert event.evidence_ids == ["EVID-001"]
    assert event.metadata == {"tool": "EntitySieve"}
    assert event.recorded_at

    storage = manager.events_path(case.case_id)
    assert storage.is_file()

    data = json.loads(storage.read_text(encoding="utf-8"))
    assert len(data) == 1
    assert data[0]["event_id"] == event.event_id


def test_event_survives_manager_reload(tmp_path):
    case, manager = make_case(tmp_path)

    original = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T12:30:00+02:00",
        evidence_ids=["EVID-001", "EVID-002"],
        metadata={
            "tool": "EntitySieve",
            "analysis": {
                "category": "file_activity",
                "confidence": 0.98,
            },
        },
    )

    # Simulate a fresh application-level manager instance.
    reloaded_manager = TimelineManager(tmp_path / "cases")

    restored = reloaded_manager.get(
        case.case_id,
        original.event_id,
    )

    assert restored == original
    assert restored.event_id == original.event_id
    assert restored.event_timestamp == original.event_timestamp
    assert restored.event_timestamp_utc == original.event_timestamp_utc
    assert restored.recorded_at == original.recorded_at
    assert restored.event_type == original.event_type
    assert restored.source == original.source
    assert restored.summary == original.summary
    assert restored.evidence_ids == original.evidence_ids
    assert restored.metadata == original.metadata



def test_get_event(tmp_path):
    case, manager = make_case(tmp_path)

    event = add_test_event(manager, case.case_id)
    loaded = manager.get(case.case_id, event.event_id)

    assert loaded == event


def test_missing_event_rejected(tmp_path):
    case, manager = make_case(tmp_path)

    with pytest.raises(TimelineEventNotFoundError):
        manager.get(case.case_id, "EVT-0000000000000000")


def test_list_preserves_insertion_order(tmp_path):
    case, manager = make_case(tmp_path)

    first = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T12:00:00+00:00",
        summary="First inserted",
    )

    second = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T08:00:00+00:00",
        summary="Second inserted",
    )

    events = manager.list(case.case_id)

    assert [event.event_id for event in events] == [
        first.event_id,
        second.event_id,
    ]


def test_evidence_ids_are_deduplicated(tmp_path):
    case, manager = make_case(tmp_path)

    event = add_test_event(
        manager,
        case.case_id,
        evidence_ids=["EVID-A", "EVID-A", "EVID-B"],
    )

    assert event.evidence_ids == ["EVID-A", "EVID-B"]


def test_event_metadata_must_be_json_serializable():
    with pytest.raises(InvalidTimelineEventError):
        TimelineEvent(
            event_id="EVT-0123456789ABCDEF",
            case_id="CASE-11A-TEST",
            event_timestamp="2026-11-18T10:00:00Z",
            recorded_at="2026-11-18T10:01:00Z",
            event_type="test",
            source="test",
            summary="Invalid metadata",
            metadata={"invalid": object()},
        )


def test_empty_event_fields_rejected():
    with pytest.raises(InvalidTimelineEventError):
        TimelineEvent(
            event_id="EVT-0123456789ABCDEF",
            case_id="CASE-11A-TEST",
            event_timestamp="2026-11-18T10:00:00Z",
            recorded_at="2026-11-18T10:01:00Z",
            event_type=" ",
            source="test",
            summary="Test",
        )


def test_malformed_timeline_json_rejected(tmp_path):
    case, manager = make_case(tmp_path)

    storage = manager.events_path(case.case_id)
    storage.write_text("{invalid json", encoding="utf-8")

    with pytest.raises(TimelineError):
        manager.list(case.case_id)


def test_non_list_timeline_json_rejected(tmp_path):
    case, manager = make_case(tmp_path)

    storage = manager.events_path(case.case_id)
    storage.write_text(
        json.dumps({"event_id": "EVT-0123456789ABCDEF"}),
        encoding="utf-8",
    )

    with pytest.raises(TimelineError, match="JSON list"):
        manager.list(case.case_id)


def test_non_dictionary_timeline_record_rejected(tmp_path):
    case, manager = make_case(tmp_path)

    storage = manager.events_path(case.case_id)
    storage.write_text(
        json.dumps(["invalid event record"]),
        encoding="utf-8",
    )

    with pytest.raises(TimelineError, match="Invalid timeline data"):
        manager.list(case.case_id)


def test_unreadable_timeline_storage_raises_error(
    tmp_path,
    monkeypatch,
):
    case, manager = make_case(tmp_path)

    storage = manager.events_path(case.case_id)
    storage.parent.mkdir(parents=True, exist_ok=True)
    storage.write_text("[]", encoding="utf-8")
    original_read_text = Path.read_text

    def mocked_read_text(self, *args, **kwargs):
        if self == storage:
            raise OSError("Simulated storage read failure")

        return original_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", mocked_read_text)

    with pytest.raises(TimelineError, match="Unable to read timeline"):
        manager.list(case.case_id)


def test_cross_case_event_rejected(tmp_path):
    first_case, manager = make_case(
        tmp_path,
        "CASE-11A-FIRST",
    )
    second_case, _ = make_case(
        tmp_path,
        "CASE-11A-SECOND",
    )

    event = add_test_event(manager, first_case.case_id)

    storage = manager.events_path(first_case.case_id)
    payload = json.loads(storage.read_text(encoding="utf-8"))

    payload[0]["case_id"] = second_case.case_id

    storage.write_text(
        json.dumps(payload),
        encoding="utf-8",
    )

    with pytest.raises(TimelineError):
        manager.list(first_case.case_id)

    assert event.case_id == first_case.case_id


def test_timestamp_z_normalizes_to_utc():
    assert normalize_timestamp(
        "2026-11-18T10:30:00Z"
    ) == "2026-11-18T10:30:00+00:00"


def test_timestamp_positive_offset_normalizes_to_utc():
    assert normalize_timestamp(
        "2026-11-18T15:30:00+05:00"
    ) == "2026-11-18T10:30:00+00:00"


def test_timestamp_negative_offset_normalizes_to_utc():
    assert normalize_timestamp(
        "2026-11-18T05:00:00-05:00"
    ) == "2026-11-18T10:00:00+00:00"


def test_invalid_timestamp_is_rejected():
    with pytest.raises(InvalidTimelineEventError):
        normalize_timestamp("not-a-timestamp")


def test_timestamp_without_timezone_is_rejected():
    with pytest.raises(InvalidTimelineEventError):
        normalize_timestamp("2026-11-18T10:30:00")


def test_original_timestamp_is_preserved(tmp_path):
    case, manager = make_case(tmp_path)

    original = "2026-11-18T15:30:00+05:00"

    event = manager.add(
        case.case_id,
        original,
        "test",
        "pytest",
        "Timestamp preservation test",
    )

    assert event.event_timestamp == original
    assert event.event_timestamp_utc == "2026-11-18T10:30:00+00:00"


    original = "2026-11-18T15:30:00+05:00"

    event = manager.add(
        case.case_id,
        original,
        "test",
        "pytest",
        "Timestamp preservation test",
    )

    assert event.event_timestamp == original
    assert event.event_timestamp_utc == "2026-11-18T10:30:00+00:00"


def test_mismatched_utc_timestamp_is_rejected(tmp_path):
    case, manager = make_case(tmp_path)

    with pytest.raises(InvalidTimelineEventError):
        TimelineEvent(
            event_id="EVT-0123456789ABCDEF",
            case_id=case.case_id,
            event_timestamp="2026-11-18T10:30:00Z",
            event_timestamp_utc="2026-11-18T11:30:00+00:00",
            recorded_at="2026-11-18T10:31:00+00:00",
            event_type="test",
            source="pytest",
            summary="Mismatch test",
        )


    with pytest.raises(InvalidTimelineEventError):
        TimelineEvent(
            event_id="EVT-0123456789ABCDEF",
            case_id=case.case_id,
            event_timestamp="2026-11-18T10:30:00Z",
            event_timestamp_utc="2026-11-18T11:30:00+00:00",
            recorded_at="2026-11-18T10:31:00+00:00",
            event_type="test",
            source="pytest",
            summary="Mismatch test",
        )


def test_legacy_event_without_utc_field_is_readable():
    data = {
        "event_id": "EVT-0123456789ABCDEF",
        "case_id": "CASE-LEGACY",
        "event_timestamp": "2026-11-18T15:30:00+05:00",
        "recorded_at": "2026-11-18T10:31:00+00:00",
        "event_type": "test",
        "source": "pytest",
        "summary": "Legacy compatibility test",
    }

    event = TimelineEvent.from_dict(data)

    assert event.event_timestamp_utc == "2026-11-18T10:30:00+00:00"


def test_legacy_event_manager_reload_preserves_original_json(tmp_path):
    case, manager = make_case(tmp_path)

    events_path = manager.events_path(case.case_id)

    legacy_data = {
        "event_id": "EVT-0123456789ABCDEF",
        "case_id": case.case_id,
        "event_timestamp": "2026-11-18T15:30:00+05:00",
        "recorded_at": "2026-11-18T10:31:00+00:00",
        "event_type": "test",
        "source": "pytest",
        "summary": "Legacy compatibility test",
    }

    events_path.parent.mkdir(parents=True, exist_ok=True)
    events_path.write_text(
        json.dumps([legacy_data], indent=2),
        encoding="utf-8",
    )

    original_json = events_path.read_text(encoding="utf-8")

    reloaded_manager = TimelineManager(tmp_path / "cases")
    restored = reloaded_manager.get(
        case.case_id,
        legacy_data["event_id"],
    )

    assert restored.event_timestamp_utc == "2026-11-18T10:30:00+00:00"
    assert restored.event_timestamp == legacy_data["event_timestamp"]
    assert restored.summary == legacy_data["summary"]

    # Reading legacy data must not rewrite the original forensic record.
    assert events_path.read_text(encoding="utf-8") == original_json


def test_chronological_ordering(tmp_path):
    case, manager = make_case(tmp_path)

    late = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T15:00:00Z",
    )

    early = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T09:00:00Z",
    )

    middle = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T12:00:00Z",
    )

    events = manager.list_chronological(case.case_id)

    assert [event.event_id for event in events] == [
        early.event_id,
        middle.event_id,
        late.event_id,
    ]


def test_chronological_ordering_handles_timezone_offsets(tmp_path):
    case, manager = make_case(tmp_path)

    later = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T16:00:00+05:30",
    )

    earlier = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T10:00:00Z",
    )

    events = manager.list_chronological(case.case_id)

    assert [event.event_id for event in events] == [
        earlier.event_id,
        later.event_id,
    ]


def test_equal_timestamps_use_event_id_as_tiebreaker(tmp_path):
    case, manager = make_case(tmp_path)

    first = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T10:00:00Z",
    )

    second = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T10:00:00Z",
    )

    events = manager.list_chronological(case.case_id)

    expected = sorted(
        [first.event_id, second.event_id]
    )

    assert [event.event_id for event in events] == expected


def test_chronological_retrieval_is_deterministic(tmp_path):
    case, manager = make_case(tmp_path)

    add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T15:00:00Z",
    )
    add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T09:00:00Z",
    )
    add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T12:00:00Z",
    )

    first = manager.list_chronological(case.case_id)
    second = manager.list_chronological(case.case_id)
    third = manager.list_chronological(case.case_id)

    first_ids = [event.event_id for event in first]

    assert [event.event_id for event in second] == first_ids
    assert [event.event_id for event in third] == first_ids


def test_chronological_retrieval_preserves_insertion_order(tmp_path):
    case, manager = make_case(tmp_path)

    late = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T15:00:00Z",
    )
    early = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T09:00:00Z",
    )
    middle = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T12:00:00Z",
    )

    insertion_order_before = [
        event.event_id for event in manager.list(case.case_id)
    ]

    manager.list_chronological(case.case_id)

    insertion_order_after = [
        event.event_id for event in manager.list(case.case_id)
    ]

    assert insertion_order_before == [
        late.event_id,
        early.event_id,
        middle.event_id,
    ]
    assert insertion_order_after == insertion_order_before


def test_filter_empty_timeline(tmp_path):
    case, manager = make_case(tmp_path)

    assert manager.filter(case.case_id) == []


def test_filter_without_arguments_returns_chronological(tmp_path):
    case, manager = make_case(tmp_path)

    later = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T12:00:00+00:00",
    )
    earlier = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T08:00:00+00:00",
    )

    events = manager.filter(case.case_id)

    assert [event.event_id for event in events] == [
        earlier.event_id,
        later.event_id,
    ]


def test_filter_by_event_type(tmp_path):
    case, manager = make_case(tmp_path)

    matching = add_test_event(
        manager,
        case.case_id,
        event_type="file_activity",
    )
    add_test_event(
        manager,
        case.case_id,
        event_type="network_activity",
    )

    events = manager.filter(
        case.case_id,
        event_type="file_activity",
    )

    assert [event.event_id for event in events] == [
        matching.event_id,
    ]


def test_filter_by_source(tmp_path):
    case, manager = make_case(tmp_path)

    matching = add_test_event(
        manager,
        case.case_id,
        source="EntitySieve",
    )
    add_test_event(
        manager,
        case.case_id,
        source="MemoryAnalyzer",
    )

    events = manager.filter(
        case.case_id,
        source="EntitySieve",
    )

    assert [event.event_id for event in events] == [
        matching.event_id,
    ]


def test_filter_timestamp_boundaries_are_inclusive(tmp_path):
    case, manager = make_case(tmp_path)

    before = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T07:59:59+00:00",
    )
    start = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T08:00:00+00:00",
    )
    end = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T10:00:00+00:00",
    )
    after = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T10:00:01+00:00",
    )

    events = manager.filter(
        case.case_id,
        start_timestamp="2026-11-18T08:00:00Z",
        end_timestamp="2026-11-18T10:00:00Z",
    )

    assert {event.event_id for event in events} == {
        start.event_id,
        end.event_id,
    }


def test_filter_combines_all_conditions(tmp_path):
    case, manager = make_case(tmp_path)

    matching = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T09:00:00+00:00",
        event_type="file_activity",
        source="EntitySieve",
    )

    add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T09:00:00+00:00",
        event_type="network_activity",
        source="EntitySieve",
    )

    add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T09:00:00+00:00",
        event_type="file_activity",
        source="MemoryAnalyzer",
    )

    events = manager.filter(
        case.case_id,
        event_type="file_activity",
        source="EntitySieve",
        start_timestamp="2026-11-18T08:00:00Z",
        end_timestamp="2026-11-18T10:00:00Z",
    )

    assert [event.event_id for event in events] == [
        matching.event_id,
    ]


def test_filter_normalizes_timezone_boundaries(tmp_path):
    case, manager = make_case(tmp_path)

    matching = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T08:00:00+00:00",
    )

    events = manager.filter(
        case.case_id,
        start_timestamp="2026-11-18T10:00:00+02:00",
        end_timestamp="2026-11-18T11:00:00+02:00",
    )

    assert [event.event_id for event in events] == [
        matching.event_id,
    ]


@pytest.mark.parametrize(
    "timestamp",
    [
        "",
        "not-a-timestamp",
        "2026-11-18T08:00:00",
    ],
)
def test_filter_rejects_invalid_timestamp_boundaries(
    tmp_path,
    timestamp,
):
    case, manager = make_case(tmp_path)

    with pytest.raises(InvalidTimelineEventError):
        manager.filter(
            case.case_id,
            start_timestamp=timestamp,
        )


def test_filter_rejects_reversed_timestamp_boundaries(tmp_path):
    case, manager = make_case(tmp_path)

    with pytest.raises(InvalidTimelineEventError):
        manager.filter(
            case.case_id,
            start_timestamp="2026-11-18T12:00:00Z",
            end_timestamp="2026-11-18T08:00:00Z",
        )


def test_filter_does_not_modify_insertion_order(tmp_path):
    case, manager = make_case(tmp_path)

    first = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T12:00:00Z",
    )
    second = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T08:00:00Z",
    )

    manager.filter(case.case_id)

    assert [event.event_id for event in manager.list(case.case_id)] == [
        first.event_id,
        second.event_id,
    ]



def test_search_matches_summary_case_insensitively(tmp_path):
    case, manager = make_case(tmp_path)

    matching = add_test_event(
        manager,
        case.case_id,
        summary="Suspicious File Activity Detected",
    )

    add_test_event(
        manager,
        case.case_id,
        summary="Normal system activity",
    )

    events = manager.search(case.case_id, "SUSPICIOUS FILE")

    assert [event.event_id for event in events] == [
        matching.event_id,
    ]


def test_search_matches_event_type(tmp_path):
    case, manager = make_case(tmp_path)

    matching = add_test_event(
        manager,
        case.case_id,
        event_type="network_connection",
    )

    events = manager.search(case.case_id, "NETWORK")

    assert [event.event_id for event in events] == [
        matching.event_id,
    ]


def test_search_matches_source(tmp_path):
    case, manager = make_case(tmp_path)

    matching = add_test_event(
        manager,
        case.case_id,
        source="EntitySieve",
    )

    events = manager.search(case.case_id, "entitysieve")

    assert [event.event_id for event in events] == [
        matching.event_id,
    ]


def test_search_combines_query_and_filters(tmp_path):
    case, manager = make_case(tmp_path)

    matching = add_test_event(
        manager,
        case.case_id,
        summary="Suspicious file discovered",
        event_type="file_activity",
        source="EntitySieve",
    )

    add_test_event(
        manager,
        case.case_id,
        summary="Suspicious network activity",
        event_type="network_activity",
        source="EntitySieve",
    )

    events = manager.search(
        case.case_id,
        "suspicious",
        event_type="file_activity",
        source="EntitySieve",
    )

    assert [event.event_id for event in events] == [
        matching.event_id,
    ]


@pytest.mark.parametrize("query", ["", "   "])
def test_search_rejects_empty_query(tmp_path, query):
    case, manager = make_case(tmp_path)

    with pytest.raises(InvalidTimelineEventError):
        manager.search(case.case_id, query)


def test_search_returns_chronological_results(tmp_path):
    case, manager = make_case(tmp_path)

    later = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T12:00:00Z",
        summary="Suspicious event later",
    )

    earlier = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T08:00:00Z",
        summary="Suspicious event earlier",
    )

    events = manager.search(case.case_id, "suspicious")

    assert [event.event_id for event in events] == [
        earlier.event_id,
        later.event_id,
    ]


def test_search_does_not_modify_storage(tmp_path):
    case, manager = make_case(tmp_path)

    first = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T12:00:00Z",
        summary="Suspicious event",
    )

    second = add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T08:00:00Z",
        summary="Another event",
    )

    storage = manager.events_path(case.case_id)
    original_content = storage.read_bytes()

    manager.search(case.case_id, "suspicious")

    assert storage.read_bytes() == original_content
    assert [event.event_id for event in manager.list(case.case_id)] == [
        first.event_id,
        second.event_id,
    ]

def test_all_retrieval_apis_preserve_storage(tmp_path):
    case, manager = make_case(tmp_path)

    add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T12:00:00Z",
        summary="Suspicious file activity",
    )

    add_test_event(
        manager,
        case.case_id,
        event_timestamp="2026-11-18T08:00:00Z",
        summary="Normal system activity",
    )

    storage = manager.events_path(case.case_id)
    original_content = storage.read_bytes()

    manager.list(case.case_id)
    manager.list_chronological(case.case_id)
    manager.filter(case.case_id)
    manager.search(case.case_id, "suspicious")
    manager.get(
        case.case_id,
        manager.list(case.case_id)[0].event_id,
    )

    assert storage.read_bytes() == original_content
