"""TensorGate Phase 16 — job manager tests."""

import json
import logging

import pytest

from core.cases import CaseManager
from core.jobs import (
    CANCELLED,
    FAILED,
    PENDING,
    RUNNING,
    SUCCEEDED,
    TERMINAL_STATES,
    TIMED_OUT,
    InvalidJobError,
    InvalidJobStateError,
    JobCaseNotFoundError,
    JobError,
    JobManager,
    JobNotFoundError,
    JobRecord,
)
from core.jobs import PENDING as PENDING_STATE


JOB_CASE = "CASE-16-JOBS"
OTHER_CASE = "CASE-16-JOBS-OTHER"

ECHO = ["python3", "-c", "print('job output')"]
FAILING = ["python3", "-c", "import sys; sys.exit(3)"]
SLEEPING = ["python3", "-c", "import time; time.sleep(30)"]


class CapturingHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record):
        self.messages.append(record.getMessage())


@pytest.fixture
def job_logger():
    logger = logging.getLogger("tensorgate-tests.jobs")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    handler = CapturingHandler()
    logger.addHandler(handler)
    yield logger, handler
    logger.removeHandler(handler)


@pytest.fixture
def manager(tmp_path, job_logger):
    logger, _ = job_logger
    root = tmp_path / "cases"
    cases = CaseManager(root)
    cases.create("Job Case", case_id=JOB_CASE)
    cases.create("Other Job Case", case_id=OTHER_CASE)
    return JobManager(root, logger=logger)


def make_job(**overrides):
    data = {
        "job_id": "JOB-0123456789ABCDEF",
        "case_id": JOB_CASE,
        "name": "Sample job",
        "kind": "process",
        "state": PENDING_STATE,
        "command": ECHO,
        "created_at": "2026-11-30T10:00:00Z",
        "updated_at": "2026-11-30T10:30:00Z",
    }

    data.update(overrides)
    return JobRecord(**data)


# ==============================================================
# JobRecord model
# ==============================================================

def test_valid_job_record():
    job = make_job()

    assert job.state == PENDING
    assert job.kind == "process"


@pytest.mark.parametrize(
    "field,value",
    [
        ("job_id", "INVALID-ID"),
        ("job_id", "JOB-0123456789ABCDEG"),
        ("case_id", "INVALID-CASE"),
        ("name", ""),
        ("name", "   "),
        ("name", 12),
        ("kind", "unknown-kind"),
        ("kind", 12),
        ("state", "unknown-state"),
        ("state", 12),
        ("command", "python3 -c 'print(1)'"),
        ("command", []),
        ("command", [""]),
        ("command", "not a list"),
        ("created_at", "not-a-timestamp"),
        ("created_at", "2026-11-30T10:00:00"),
        ("started_at", "bad"),
        ("finished_at", "bad"),
        ("exit_code", "0"),
        ("exit_code", True),
        ("duration_seconds", -1),
        ("duration_seconds", "1"),
        ("duration_seconds", True),
        ("error", 12),
        ("artifacts", "stdout.txt"),
        ("artifacts", [""]),
    ],
)
def test_invalid_job_record(field, value):
    with pytest.raises(InvalidJobError):
        make_job(**{field: value})


def test_kind_and_state_are_normalized():
    job = make_job(kind="  Analysis  ", state="  PENDING  ")

    assert job.kind == "analysis"
    assert job.state == "pending"


def test_job_record_round_trip():
    job = make_job()

    assert JobRecord.from_dict(job.to_dict()).to_dict() == job.to_dict()


def test_job_record_to_dict_copies_command():
    job = make_job()
    command = job.to_dict()["command"]
    command.append("extra")

    assert job.command == ECHO


def test_from_dict_rejects_non_dictionary():
    with pytest.raises(InvalidJobError):
        JobRecord.from_dict(["not", "a", "dict"])


def test_from_dict_rejects_missing_fields():
    data = make_job().to_dict()
    data.pop("name")

    with pytest.raises(InvalidJobError):
        JobRecord.from_dict(data)


def test_transition_rules():
    job = make_job()

    assert job.can_transition_to(RUNNING) is True
    assert job.can_transition_to(SUCCEEDED) is False

    finished = make_job(state=SUCCEEDED)

    assert finished.can_transition_to(RUNNING) is False
    assert finished.is_terminal is True
    assert make_job().is_terminal is False


def test_terminal_states_have_no_transitions():
    for state in TERMINAL_STATES:
        job = make_job(state=state)

        assert job.can_transition_to(RUNNING) is False
        assert job.can_transition_to(FAILED) is False


# ==============================================================
# Submission
# ==============================================================

def test_submit_creates_a_pending_job(manager):
    job = manager.submit(JOB_CASE, "Sample", ECHO, kind="analysis")

    assert job.state == PENDING
    assert job.command == ECHO
    assert job.case_id == JOB_CASE
    assert job.job_id.startswith("JOB-")
    assert manager.get(JOB_CASE, job.job_id).job_id == job.job_id


def test_submit_persists_to_the_manifest(manager):
    manager.submit(JOB_CASE, "Sample", ECHO)

    path = manager.manifest_path(JOB_CASE)
    data = json.loads(path.read_text(encoding="utf-8"))

    assert len(data) == 1
    assert data[0]["name"] == "Sample"


def test_submit_creates_jobs_directory(manager):
    directory = manager.jobs_dir(JOB_CASE)

    assert directory.is_dir()
    assert directory.name == "jobs"


def test_submit_rejects_shell_strings(manager):
    with pytest.raises(InvalidJobError):
        manager.submit(JOB_CASE, "Shell", "python3 -c 'print(1)'")


def test_submit_rejects_empty_commands(manager):
    with pytest.raises(InvalidJobError):
        manager.submit(JOB_CASE, "Empty", [])

    with pytest.raises(InvalidJobError):
        manager.submit(JOB_CASE, "Blank executable", ["", "arg"])


@pytest.mark.parametrize("name", ["", "   ", 12, [], {}])
def test_submit_rejects_invalid_names(manager, name):
    with pytest.raises(InvalidJobError):
        manager.submit(JOB_CASE, name, ECHO)


@pytest.mark.parametrize("kind", ["unknown", "", "  ", 12])
def test_submit_rejects_invalid_kinds(manager, kind):
    with pytest.raises(InvalidJobError):
        manager.submit(JOB_CASE, "Sample", ECHO, kind=kind)


@pytest.mark.parametrize("timeout", [-1, 0, True, "5", [], {}])
def test_submit_rejects_invalid_timeouts(manager, timeout):
    with pytest.raises(InvalidJobError):
        manager.submit(JOB_CASE, "Sample", ECHO, timeout=timeout)


def test_submit_rejects_missing_case(manager):
    with pytest.raises(JobCaseNotFoundError):
        manager.submit("CASE-16-ABSENT", "Sample", ECHO)


def test_submit_rejects_invalid_case_id(manager):
    with pytest.raises(InvalidJobError):
        manager.submit("not-a-case", "Sample", ECHO)


def test_submit_uses_canonical_case_id(manager):
    job = manager.submit("case-16-jobs", "Sample", ECHO)

    assert job.case_id == JOB_CASE


def test_submit_preserves_insertion_order(manager):
    first = manager.submit(JOB_CASE, "First", ECHO)
    second = manager.submit(JOB_CASE, "Second", ECHO)

    assert [job.job_id for job in manager.list(JOB_CASE)] == [
        first.job_id,
        second.job_id,
    ]


# ==============================================================
# Execution
# ==============================================================

def test_execute_runs_a_successful_job(manager):
    job = manager.submit(JOB_CASE, "Success", ECHO)
    result = manager.execute(JOB_CASE, job.job_id)

    assert result.state == SUCCEEDED
    assert result.exit_code == 0
    assert result.duration_seconds > 0
    assert result.started_at
    assert result.finished_at
    assert result.error == ""


def test_execute_captures_output_to_artifacts(manager):
    job = manager.submit(JOB_CASE, "Output", ECHO)
    manager.execute(JOB_CASE, job.job_id)

    assert "job output" in manager.output(JOB_CASE, job.job_id, "stdout")
    assert manager.output(JOB_CASE, job.job_id, "stderr") == ""


def test_execute_records_a_failure(manager):
    job = manager.submit(JOB_CASE, "Failure", FAILING, kind="analysis")
    result = manager.execute(JOB_CASE, job.job_id)

    assert result.state == FAILED
    assert result.exit_code == 3
    assert "exit code 3" in result.error


def test_execute_records_a_timeout(manager):
    job = manager.submit(JOB_CASE, "Timeout", SLEEPING, kind="maintenance")
    result = manager.execute(JOB_CASE, job.job_id, timeout=0.3)

    assert result.state == TIMED_OUT
    assert "timeout" in result.error.lower()
    assert result.finished_at


def test_execute_rejects_non_pending_jobs(manager):
    job = manager.submit(JOB_CASE, "Sample", ECHO)
    manager.execute(JOB_CASE, job.job_id)

    with pytest.raises(InvalidJobStateError):
        manager.execute(JOB_CASE, job.job_id)


def test_execute_rejects_unknown_job(manager):
    manager.submit(JOB_CASE, "Sample", ECHO)

    with pytest.raises(JobNotFoundError):
        manager.execute(JOB_CASE, "JOB-FFFFFFFFFFFFFFFF")


def test_execute_rejects_invalid_timeout(manager):
    job = manager.submit(JOB_CASE, "Sample", ECHO)

    with pytest.raises(InvalidJobError):
        manager.execute(JOB_CASE, job.job_id, timeout=-1)


def test_execute_does_not_execute_cancelled_jobs(manager):
    job = manager.submit(JOB_CASE, "Sample", ECHO)
    manager.cancel(JOB_CASE, job.job_id)

    with pytest.raises(InvalidJobStateError):
        manager.execute(JOB_CASE, job.job_id)


def test_execute_leaves_no_temporary_files(manager):
    job = manager.submit(JOB_CASE, "Sample", ECHO)
    manager.execute(JOB_CASE, job.job_id)

    job_directory = manager.job_dir(JOB_CASE, job.job_id)

    assert sorted(item.name for item in job_directory.iterdir()) == [
        "stderr.txt",
        "stdout.txt",
    ]

    jobs_directory = manager.jobs_dir(JOB_CASE)

    assert "manifest.json.tmp" not in {
        item.name for item in jobs_directory.iterdir()
    }


# ==============================================================
# Logging safety
# ==============================================================

def test_logging_records_lifecycle_without_arguments(manager, job_logger):
    _, handler = job_logger

    job = manager.submit(JOB_CASE, "Logged", ECHO)
    manager.execute(JOB_CASE, job.job_id)

    assert handler.messages
    assert any("submitted" in message for message in handler.messages)
    assert any("started" in message for message in handler.messages)
    assert any("finished" in message for message in handler.messages)

    joined = " ".join(handler.messages)

    # No command element may ever reach the log.
    for argument in job.command:
        assert argument not in joined

    assert job.job_id in joined


def test_exceptions_never_include_command_arguments(manager):
    job = manager.submit(JOB_CASE, "Sample", ["python3", "-c", "SENTINEL"])

    try:
        manager.execute(JOB_CASE, job.job_id)
        manager.execute(JOB_CASE, job.job_id)
    except InvalidJobStateError as exc:
        assert "SENTINEL" not in str(exc)


# ==============================================================
# Retrieval and filters
# ==============================================================

def test_get_and_list(manager):
    job = manager.submit(JOB_CASE, "Sample", ECHO)

    assert manager.get(JOB_CASE, job.job_id).name == "Sample"


def test_get_rejects_unknown_job(manager):
    with pytest.raises(JobNotFoundError):
        manager.get(JOB_CASE, "JOB-FFFFFFFFFFFFFFFF")


def test_list_returns_empty_for_new_case(manager):
    assert manager.list(JOB_CASE) == []


def test_filters_combine_with_logical_and(manager):
    process = manager.submit(JOB_CASE, "One", ECHO, kind="process")
    analysis = manager.submit(JOB_CASE, "Two", ECHO, kind="analysis")

    manager.execute(JOB_CASE, process.job_id)

    assert [job.job_id for job in manager.list(JOB_CASE, state=SUCCEEDED)] == [
        process.job_id
    ]
    assert [job.job_id for job in manager.list(JOB_CASE, kind="analysis")] == [
        analysis.job_id
    ]
    assert [
        job.job_id
        for job in manager.list(JOB_CASE, state=PENDING, kind="analysis")
    ] == [analysis.job_id]
    assert manager.list(JOB_CASE, state=FAILED, kind="analysis") == []


def test_search(manager):
    process = manager.submit(JOB_CASE, "Malware scan", ECHO)
    manager.submit(JOB_CASE, "Unrelated", ECHO)

    assert [job.job_id for job in manager.list(JOB_CASE, search="malware")] == [
        process.job_id
    ]
    assert [
        job.job_id for job in manager.list(JOB_CASE, search=process.job_id)
    ] == [process.job_id]


@pytest.mark.parametrize("state", ["", "unknown", 12, [], {}])
def test_list_rejects_invalid_state_filter(manager, state):
    with pytest.raises(InvalidJobError):
        manager.list(JOB_CASE, state=state)


@pytest.mark.parametrize("kind", ["unknown", "", 12])
def test_list_rejects_invalid_kind_filter(manager, kind):
    with pytest.raises(InvalidJobError):
        manager.list(JOB_CASE, kind=kind)


@pytest.mark.parametrize("search", ["", "   ", 12, [], {}, True])
def test_list_rejects_invalid_search(manager, search):
    with pytest.raises(InvalidJobError):
        manager.list(JOB_CASE, search=search)


def test_history(manager):
    job = manager.submit(JOB_CASE, "Sample", ECHO)
    manager.execute(JOB_CASE, job.job_id)

    events = manager.history(JOB_CASE, job.job_id)

    assert [event["event"] for event in events] == [
        "submitted",
        "started",
        "finished",
    ]
    assert events[0]["state"] == PENDING
    assert events[1]["state"] == RUNNING
    assert events[2]["state"] == SUCCEEDED
    assert events[2]["exit_code"] == 0


def test_history_rejects_unknown_job(manager):
    with pytest.raises(JobNotFoundError):
        manager.history(JOB_CASE, "JOB-FFFFFFFFFFFFFFFF")


def test_output_rejects_invalid_stream(manager):
    job = manager.submit(JOB_CASE, "Sample", ECHO)

    with pytest.raises(InvalidJobError):
        manager.output(JOB_CASE, job.job_id, "network")


def test_output_rejects_missing_artifact(manager):
    job = manager.submit(JOB_CASE, "Sample", ECHO)

    with pytest.raises(JobNotFoundError):
        manager.output(JOB_CASE, job.job_id, "stdout")


# ==============================================================
# Cancellation and reporting
# ==============================================================

def test_cancel_a_pending_job(manager):
    job = manager.submit(JOB_CASE, "Sample", ECHO)
    cancelled = manager.cancel(JOB_CASE, job.job_id)

    assert cancelled.state == CANCELLED
    assert cancelled.finished_at
    assert cancelled.is_terminal is True


def test_cancel_rejects_terminal_jobs(manager):
    job = manager.submit(JOB_CASE, "Sample", ECHO)
    manager.execute(JOB_CASE, job.job_id)

    with pytest.raises(InvalidJobStateError):
        manager.cancel(JOB_CASE, job.job_id)


def test_cancel_rejects_unknown_job(manager):
    with pytest.raises(JobNotFoundError):
        manager.cancel(JOB_CASE, "JOB-FFFFFFFFFFFFFFFF")


def test_report_counts_states(manager):
    good = manager.submit(JOB_CASE, "Good", ECHO, kind="process")
    manager.execute(JOB_CASE, good.job_id)
    manager.submit(JOB_CASE, "Bad", FAILING, kind="analysis")
    manager.submit(JOB_CASE, "Slow", SLEEPING, kind="maintenance")

    report = manager.report(JOB_CASE)

    assert report["case_id"] == JOB_CASE
    assert report["jobs"] == 3
    assert report["states"][PENDING] == 2
    assert report["states"][SUCCEEDED] == 1
    assert report["kinds"] == {"process": 1, "analysis": 1, "maintenance": 1}


def test_report_lists_failures_without_output(manager):
    bad = manager.submit(JOB_CASE, "Bad", FAILING)
    manager.execute(JOB_CASE, bad.job_id)

    failures = manager.report(JOB_CASE)["failures"]

    assert len(failures) == 1
    assert failures[0]["job_id"] == bad.job_id
    assert failures[0]["exit_code"] == 3


def test_describe_masks_command_arguments(manager):
    job = manager.submit(JOB_CASE, "Sample", ECHO)
    described = manager.describe(JOB_CASE, job.job_id)

    assert described["command"][0] == "python3"
    assert "job output" not in json.dumps(described)
    assert described["name"] == "Sample"


def test_describe_rejects_unknown_job(manager):
    with pytest.raises(JobNotFoundError):
        manager.describe(JOB_CASE, "JOB-FFFFFFFFFFFFFFFF")


# ==============================================================
# Integrity and isolation
# ==============================================================

def test_jobs_are_case_scoped(manager):
    job = manager.submit(JOB_CASE, "Sample", ECHO)
    manager.submit(OTHER_CASE, "Other", ECHO)

    assert [item.job_id for item in manager.list(JOB_CASE)] == [
        job.job_id
    ]
    assert len(manager.list(OTHER_CASE)) == 1

    with pytest.raises(JobNotFoundError):
        manager.get(OTHER_CASE, job.job_id)


def test_reading_does_not_create_job_directories(tmp_path, manager):
    root = tmp_path / "cases"
    CaseManager(root).create("Empty Case", case_id="CASE-16-EMPTY")

    assert manager.list("CASE-16-EMPTY") == []
    assert not (root / "CASE-16-EMPTY" / "jobs").exists()


def test_corrupt_manifest_is_distinguishable(manager):
    manager.submit(JOB_CASE, "Sample", ECHO)
    manager.manifest_path(JOB_CASE).write_text("{broken", encoding="utf-8")

    with pytest.raises(JobError):
        manager.list(JOB_CASE)

    with pytest.raises(JobError):
        manager.submit(JOB_CASE, "Another", ECHO)


def test_corrupt_manifest_is_not_missing_job(manager):
    manager.manifest_path(JOB_CASE).parent.mkdir(
        parents=True, exist_ok=True
    )
    manager.manifest_path(JOB_CASE).write_text("{broken", encoding="utf-8")

    with pytest.raises(JobError) as error:
        manager.list(JOB_CASE)

    assert not isinstance(error.value, JobNotFoundError)


def test_non_list_manifest_is_rejected(manager):
    manager.manifest_path(JOB_CASE).parent.mkdir(
        parents=True, exist_ok=True
    )
    manager.manifest_path(JOB_CASE).write_text(
        '{"not": "a list"}', encoding="utf-8"
    )

    with pytest.raises(JobError):
        manager.list(JOB_CASE)


def test_cross_case_manifest_records_rejected(manager):
    path = manager.manifest_path(JOB_CASE)
    path.parent.mkdir(parents=True, exist_ok=True)

    path.write_text(
        json.dumps(
            [
                {
                    "job_id": "JOB-AAAAAAAAAAAAAAAA",
                    "case_id": "CASE-16-FOREIGN",
                    "name": "Foreign",
                    "kind": "process",
                    "state": PENDING,
                }
            ]
        ),
        encoding="utf-8",
    )

    with pytest.raises(JobError):
        manager.list(JOB_CASE)


def test_duplicate_job_ids_rejected(manager):
    job = manager.submit(JOB_CASE, "Sample", ECHO)
    data = json.loads(manager.manifest_path(JOB_CASE).read_text(encoding="utf-8"))
    manager.manifest_path(JOB_CASE).write_text(
        json.dumps(data + data), encoding="utf-8"
    )

    with pytest.raises(JobError):
        manager.get(JOB_CASE, job.job_id)


def test_job_manifests_do_not_store_output(manager):
    job = manager.submit(JOB_CASE, "Sample", ECHO)
    manager.execute(JOB_CASE, job.job_id)

    stored = json.loads(
        manager.manifest_path(JOB_CASE).read_text(encoding="utf-8")
    )
    entry = stored[0]

    # Output lives in artifacts, never inline in the manifest.
    assert "stdout.txt" in entry["artifacts"]
    assert "stderr.txt" in entry["artifacts"]

    for forbidden in ("stdout", "stderr", "output", "result"):
        assert forbidden not in entry

    # The captured output exists only as an artifact.
    assert "job output" in manager.output(JOB_CASE, job.job_id, "stdout")


def test_manifest_records_are_independent_copies(manager):
    job = manager.submit(JOB_CASE, "Sample", ECHO)

    retrieved = manager.get(JOB_CASE, job.job_id)
    retrieved.command.append("extra")
    retrieved.state = FAILED

    fresh = manager.get(JOB_CASE, job.job_id)

    assert fresh.command == ECHO
    assert fresh.state == PENDING


# ==============================================================
# Dependency discipline
# ==============================================================

def test_jobs_module_uses_only_standard_library():
    import ast
    import sys
    from pathlib import Path

    path = Path(__file__).resolve().parent.parent / "core" / "jobs.py"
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



# ==============================================================
# Spawn failures must never strand a job in the running state
# ==============================================================


def test_missing_executable_marks_the_job_failed(manager):
    """A command that cannot spawn must fail the job, not strand it."""

    job = manager.submit(JOB_CASE, "Missing tool", ["no-such-binary-xyz"])
    result = manager.execute(JOB_CASE, job.job_id)

    assert result.state == "failed"
    assert result.finished_at
    assert "could not be run" in result.error
    assert manager.report(JOB_CASE)["states"]["running"] == 0


def test_spawn_failure_is_listed_in_the_report(manager):
    job = manager.submit(JOB_CASE, "Missing tool", ["no-such-binary-xyz"])
    manager.execute(JOB_CASE, job.job_id)

    failures = manager.report(JOB_CASE)["failures"]

    assert len(failures) == 1
    assert failures[0]["job_id"] == job.job_id
    assert failures[0]["exit_code"] == -1


def test_failed_job_cannot_be_re_executed(manager):
    job = manager.submit(JOB_CASE, "Missing tool", ["no-such-binary-xyz"])
    manager.execute(JOB_CASE, job.job_id)

    with pytest.raises(InvalidJobStateError):
        manager.execute(JOB_CASE, job.job_id)


def test_spawn_failure_records_output_artifacts(manager):
    job = manager.submit(JOB_CASE, "Missing tool", ["no-such-binary-xyz"])
    manager.execute(JOB_CASE, job.job_id)

    assert manager.output(JOB_CASE, job.job_id, "stderr") != ""
