from pathlib import Path


def test_evidence_manager_is_integrated():
    import tensorgate

    assert hasattr(tensorgate, "EVIDENCE_MANAGER")
    assert tensorgate.EVIDENCE_MANAGER is not None


def test_active_case_evidence_api_exists():
    import tensorgate

    assert hasattr(tensorgate, "register_active_case_evidence")
    assert callable(tensorgate.register_active_case_evidence)


def test_no_active_case_is_safe(tmp_path):
    import tensorgate

    original_case = tensorgate.current_case_id

    try:
        tensorgate.current_case_id = None

        source = tmp_path / "artifact.txt"
        source.write_text("10D-B")

        result = tensorgate.register_active_case_evidence(source)

        assert result is None

    finally:
        tensorgate.current_case_id = original_case


def test_open_case_registers_evidence(tmp_path):
    import tensorgate

    original_case = tensorgate.current_case_id

    try:
        case = tensorgate.CASE_MANAGER.create(
            "10D-B Integration Test",
            case_id="CASE-10D-B-TEST",
        )

        tensorgate.current_case_id = case.case_id

        source = tmp_path / "artifact.txt"
        source.write_text("TensorGate 10D-B")

        record = tensorgate.register_active_case_evidence(
            source,
            category="integration",
        )

        assert record is not None
        assert record.case_id == case.case_id
        assert record.category == "integration"
        assert Path(record.path).is_file()

    finally:
        tensorgate.current_case_id = original_case

        case_dir = tensorgate.CASE_MANAGER.case_dir(
            "CASE-10D-B-TEST"
        )

        if case_dir.exists():
            import shutil
            shutil.rmtree(case_dir)


def test_closed_case_is_safe(tmp_path):
    import tensorgate

    original_case = tensorgate.current_case_id

    try:
        case = tensorgate.CASE_MANAGER.create(
            "10D-B Closed Case Test",
            case_id="CASE-10D-B-CLOSED",
        )

        tensorgate.CASE_MANAGER.close(case.case_id)
        tensorgate.current_case_id = case.case_id

        source = tmp_path / "artifact.txt"
        source.write_text("should not register")

        result = tensorgate.register_active_case_evidence(source)

        assert result is None

    finally:
        tensorgate.current_case_id = original_case

        case_dir = tensorgate.CASE_MANAGER.case_dir(
            "CASE-10D-B-CLOSED"
        )

        if case_dir.exists():
            import shutil
            shutil.rmtree(case_dir)
