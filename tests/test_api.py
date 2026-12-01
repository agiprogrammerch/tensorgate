"""TensorGate Phase 19 — dashboard API tests."""

import json
import threading
import urllib.error
import urllib.request

import pytest

from core.api import (
    API_VERSION,
    AccessPolicy,
    AuthorizationError,
    DashboardAPI,
    DashboardService,
    InvalidRequestError,
    ResourceNotFoundError,
)
from core.cases import CaseManager
from core.evidence import EvidenceManager
from core.findings import FindingsManager
from core.iocs import IOCManager
from core.secrets import SecretManager
from core.timeline import TimelineManager


API_CASE = "CASE-19-API"
HIDDEN_CASE = "CASE-19-HIDDEN"
TOKEN = "test-token-value"


@pytest.fixture
def workspace(tmp_path):
    root = tmp_path / "cases"
    cases = CaseManager(root)
    cases.create("API Case", case_id=API_CASE)
    cases.create("Hidden Case", case_id=HIDDEN_CASE)
    return tmp_path


@pytest.fixture
def secrets(workspace):
    return SecretManager(workspace / "secrets.json")


@pytest.fixture
def api(workspace, secrets):
    return DashboardAPI(
        workspace / "cases",
        policy=AccessPolicy(allow=[API_CASE]),
        secret_manager=secrets,
    )


@pytest.fixture
def strict_api(workspace):
    return DashboardAPI(
        workspace / "cases",
        policy=AccessPolicy(
            allow=[API_CASE],
            tokens=[TOKEN],
            require_token=True,
        ),
    )


@pytest.fixture
def default_api(workspace):
    return DashboardAPI(workspace / "cases")


@pytest.fixture
def service(api):
    service = DashboardService(api)
    host, port = service.start()
    yield service, host, port
    service.stop()


@pytest.fixture
def populated(workspace):
    root = workspace / "cases"
    findings = FindingsManager(root)
    iocs = IOCManager(root)
    timeline = TimelineManager(root)
    evidence = EvidenceManager(root)

    artifact = workspace / "artifact.bin"
    artifact.write_bytes(b"api fixture payload")
    evidence_record = evidence.register(API_CASE, artifact)

    event = timeline.add(
        API_CASE,
        "2026-11-20T09:00:00Z",
        "execution",
        "sysmon",
        "Encoded command.",
        evidence_ids=[evidence_record.evidence_id],
    )

    finding = findings.add(
        API_CASE,
        "API finding",
        "A finding exposed over HTTP.",
        "malware",
        "critical",
        0.95,
        evidence_ids=[evidence_record.evidence_id],
        timeline_event_ids=[event.event_id],
        metadata={"source": "edr"},
    )

    ioc = iocs.add(
        API_CASE,
        "ipv4",
        "192.0.2.10",
        0.8,
        finding_ids=[finding.finding_id],
    )

    hidden_ioc = iocs.add(
        HIDDEN_CASE,
        "domain",
        "hidden.example.com",
        0.9,
    )

    return {
        "root": root,
        "finding": finding,
        "ioc": ioc,
        "event": event,
        "evidence": evidence_record,
        "hidden_ioc": hidden_ioc,
    }


def request(service, path, *, method="GET", headers=None):
    service_instance, host, port = service

    url = f"http://{host}:{port}{path}"
    request_obj = urllib.request.Request(
        url, method=method, headers=headers or {}
    )

    try:
        with urllib.request.urlopen(request_obj, timeout=10) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def payload_of(status, body):
    if status == 200:
        return json.loads(body)
    return None


# ==============================================================
# Access policy
# ==============================================================

def test_policy_permits_only_listed_cases():
    policy = AccessPolicy(allow=[API_CASE])

    assert policy.permits_case(API_CASE) is True
    assert policy.permits_case(HIDDEN_CASE) is False


def test_default_policy_denies_everything():
    policy = AccessPolicy()

    assert policy.permits_case(API_CASE) is False


@pytest.mark.parametrize(
    "allow",
    [
        ["not-a-case"],
        ["CASE-19-API", "lowercase-case"],
        [""],
        ["   "],
        [12],
        "CASE-19-API",
        b"CASE-19-API",
        12,
        {},
    ],
)
def test_policy_validates_allow_list(allow):
    with pytest.raises(InvalidRequestError):
        AccessPolicy(allow=allow)


def test_policy_token_authorization():
    policy = AccessPolicy(tokens=[TOKEN], require_token=True)

    assert policy.authorizes(TOKEN) is True
    assert policy.authorizes(None) is False
    assert policy.authorizes("wrong") is False

    open_policy = AccessPolicy()

    assert open_policy.authorizes(None) is True
    assert open_policy.authorizes("anything") is True


@pytest.mark.parametrize("tokens", [12, "token", [""], [None], b"x", {}])
def test_policy_validates_tokens(tokens):
    with pytest.raises(InvalidRequestError):
        AccessPolicy(tokens=tokens, require_token=True)


def test_policy_validates_require_token():
    with pytest.raises(InvalidRequestError):
        AccessPolicy(require_token="yes")


# ==============================================================
# Dispatch
# ==============================================================

def test_health_endpoint(api):
    response = api.handle("GET", "/health")

    assert response.status == 200
    assert response.payload == {"status": "ok"}


def test_version_endpoint(api):
    response = api.handle("GET", "/version")

    assert response.status == 200
    assert response.payload == {"api_version": API_VERSION}


def test_case_listing_is_policy_scoped(api):
    response = api.handle("GET", "/v1/cases")

    cases = [item["case_id"] for item in response.payload["cases"]]

    assert cases == [API_CASE]
    assert HIDDEN_CASE not in cases


def test_default_policy_hides_every_case(default_api):
    response = default_api.handle("GET", "/v1/cases")

    assert response.payload["cases"] == []
    assert response.payload["count"] == 0


def test_case_detail(api):
    response = api.handle("GET", f"/v1/cases/{API_CASE}")

    assert response.status == 200
    assert response.payload["case"]["case_id"] == API_CASE


def test_findings_collection(api, populated):
    response = api.handle("GET", f"/v1/cases/{API_CASE}/findings")

    findings = response.payload["findings"]

    assert response.payload["count"] == 1
    assert findings[0]["finding_id"] == populated["finding"].finding_id


def test_ioc_collection(api, populated):
    response = api.handle("GET", f"/v1/cases/{API_CASE}/iocs")

    assert response.payload["count"] == 1
    assert response.payload["iocs"][0]["ioc_id"] == populated["ioc"].ioc_id


def test_analytics_endpoint(api, populated):
    response = api.handle("GET", f"/v1/cases/{API_CASE}/analytics")

    assert response.payload["facts"]["findings"]["total"] == 1
    assert response.payload["derived_from"]["iocs"] == 1


def test_empty_collections(api):
    response = api.handle("GET", f"/v1/cases/{API_CASE}/findings")

    assert response.status == 200
    assert response.payload["count"] == 0


def test_unauthorized_case_is_not_distinguishable(api):
    response = api.handle("GET", f"/v1/cases/{HIDDEN_CASE}")

    assert response.status == 404
    assert response.payload["error"] == "not_found"

    collection = api.handle("GET", f"/v1/cases/{HIDDEN_CASE}/findings")

    assert collection.status == 404
    assert populated_hidden_not_leaked(populated=None, response=collection)


def populated_hidden_not_leaked(populated, response):
    body = json.dumps(response.payload)

    return "hidden.example.com" not in body


def test_invalid_case_id_is_rejected(api):
    response = api.handle("GET", "/v1/cases/not-a-case/findings")

    assert response.status == 400
    assert response.payload["error"] == "invalid_request"


def test_unknown_collection_is_404(api):
    assert api.handle("GET", f"/v1/cases/{API_CASE}/unknown").status == 404


def test_unknown_path_is_404(api):
    assert api.handle("GET", "/nope").status == 404


def test_unsupported_method_is_rejected(api):
    assert api.handle("POST", "/health").status == 400
    assert api.handle("DELETE", "/v1/cases").status == 400


def test_trailing_slash_is_normalized(api):
    response = api.handle("GET", f"/v1/cases/{API_CASE}/")

    assert response.status == 200
    assert response.payload["case"]["case_id"] == API_CASE


# ==============================================================
# Query validation
# ==============================================================

def test_filters_are_passed_to_the_manager(api, populated):
    response = api.handle(
        "GET",
        f"/v1/cases/{API_CASE}/findings",
        {"severity": ["critical"]},
    )

    assert response.payload["count"] == 1


def test_no_match_returns_an_empty_collection(api, populated):
    response = api.handle(
        "GET",
        f"/v1/cases/{API_CASE}/findings",
        {"severity": ["low"]},
    )

    assert response.status == 200
    assert response.payload["count"] == 0


def test_invalid_filter_value_is_a_client_error(api, populated):
    response = api.handle(
        "GET",
        f"/v1/cases/{API_CASE}/findings",
        {"severity": ["bogus"]},
    )

    assert response.status == 400
    assert response.payload["error"] == "invalid_request"


def test_blank_filter_value_is_a_client_error(api, populated):
    response = api.handle(
        "GET",
        f"/v1/cases/{API_CASE}/findings",
        {"search": [""]},
    )

    assert response.status == 400


def test_unknown_parameter_is_rejected(api, populated):
    response = api.handle(
        "GET",
        f"/v1/cases/{API_CASE}/findings",
        {"bogus": ["value"]},
    )

    assert response.status == 400
    assert "bogus" in response.payload["message"]


def test_repeated_parameter_is_rejected(api, populated):
    response = api.handle(
        "GET",
        f"/v1/cases/{API_CASE}/findings",
        {"severity": ["critical", "low"]},
    )

    assert response.status == 400


def test_too_many_parameters_are_rejected(api):
    query = {str(index): ["value"] for index in range(40)}

    response = api.handle("GET", f"/v1/cases/{API_CASE}/findings", query)

    assert response.status == 400


# ==============================================================
# Authorization
# ==============================================================

def test_missing_token_is_401(strict_api):
    response = strict_api.handle("GET", f"/v1/cases/{API_CASE}/findings")

    assert response.status == 401
    assert response.payload["error"] == "unauthorized"


def test_wrong_token_is_401(strict_api):
    response = strict_api.handle(
        "GET", f"/v1/cases/{API_CASE}/findings", token="wrong"
    )

    assert response.status == 401


def test_valid_token_is_accepted(strict_api, populated):
    response = strict_api.handle(
        "GET",
        f"/v1/cases/{API_CASE}/findings",
        token=TOKEN,
    )

    assert response.status == 200
    assert response.payload["count"] == 1


def test_health_requires_no_token(strict_api):
    assert strict_api.handle("GET", "/health").status == 200


def test_version_requires_no_token(strict_api):
    assert strict_api.handle("GET", "/version").status == 200


# ==============================================================
# Secret redaction
# ==============================================================

def test_stored_secrets_never_reach_responses(api, secrets, populated):
    secret_value = "test-telegram-bot-token"
    secrets.set("telegram_bot_token", secret_value)

    # The secret does not exist in the case data, but the same response
    # path is used for any payload.
    response = api.handle("GET", f"/v1/cases/{API_CASE}/findings")

    assert secret_value not in json.dumps(response.payload)


def test_secrets_are_redacted_from_record_metadata(api, secrets, populated):
    secret_value = "integration-token-abc123"
    secrets.set("telegram_bot_token", secret_value)

    FindingsManager(populated["root"]).add(
        API_CASE,
        "Finding with token",
        f"References {secret_value} directly.",
        "test",
        "low",
        0.5,
    )

    payload = json.dumps(
        api.handle("GET", f"/v1/cases/{API_CASE}/findings").payload
    )

    assert secret_value not in payload
    assert "[REDACTED]" in payload


def test_redaction_failure_does_not_leak_data(api, monkeypatch, populated):
    class BrokenManager:
        def redact(self, text):
            raise RuntimeError("redaction failed")

    monkeypatch.setattr(api, "secret_manager", BrokenManager())

    response = api.handle("GET", f"/v1/cases/{API_CASE}/findings")

    assert response.status == 500
    assert response.payload["error"] == "internal_error"
    assert "finding_id" not in json.dumps(response.payload)


# ==============================================================
# Error safety
# ==============================================================

def test_errors_never_include_internal_detail(api):
    response = api.handle("GET", "/v1/cases/CASE-19-ABSENT/findings")

    assert response.status == 404
    assert "Traceback" not in json.dumps(response.payload)
    assert "case.json" not in json.dumps(response.payload)


def test_response_body_is_json(api):
    response = api.handle("GET", "/health")

    assert json.loads(response.body.decode("utf-8")) == {"status": "ok"}


def test_head_and_get_share_status(api):
    get_response = api.handle("GET", "/health")
    head_response = api.handle("HEAD", "/health")

    assert get_response.status == head_response.status


# ==============================================================
# HTTP service
# ==============================================================

def test_http_service_serves_health(service):
    status, body = request(service, "/health")
    data = json.loads(body)

    assert status == 200
    assert data == {"status": "ok"}


def test_http_serves_collections(service, populated):
    status, body = request(service, f"/v1/cases/{API_CASE}/findings")

    assert status == 200
    assert json.loads(body)["count"] == 1


def test_http_hides_unauthorized_cases(service, populated):
    status, body = request(service, f"/v1/cases/{HIDDEN_CASE}/findings")

    assert status == 404
    assert "hidden.example.com" not in body.decode("utf-8")


def test_http_rejects_post(service):
    status, _body = request(service, "/health", method="POST")

    assert status == 400


def test_http_sets_safe_headers(service):
    _service, host, port = service
    response = urllib.request.urlopen(
        f"http://{host}:{port}/health", timeout=10
    )

    assert response.headers["Content-Type"] == "application/json"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    response.close()


def test_http_head_has_no_body(service):
    _service, host, port = service
    request_obj = urllib.request.Request(
        f"http://{host}:{port}/health", method="HEAD"
    )

    with urllib.request.urlopen(request_obj, timeout=10) as response:
        assert response.status == 200
        assert response.read() == b""


def test_http_requires_token(strict_api):
    service = DashboardService(strict_api)
    host, port = service.start()

    try:
        anonymous = urllib.request.Request(
            f"http://{host}:{port}/v1/cases/{API_CASE}/findings"
        )

        try:
            urllib.request.urlopen(anonymous, timeout=10)
            raised = False
        except urllib.error.HTTPError as error:
            raised = error.code == 401

        assert raised is True

        authorized = urllib.request.Request(
            f"http://{host}:{port}/v1/cases/{API_CASE}/findings",
            headers={"Authorization": f"Bearer {TOKEN}"},
        )

        with urllib.request.urlopen(authorized, timeout=10) as response:
            assert response.status == 200
    finally:
        service.stop()


def test_service_stop_releases_the_socket(api):
    service = DashboardService(api)
    host, port = service.start()

    assert service.is_running is True

    service.stop()

    assert service.is_running is False
    assert service.address is None


def test_service_double_start_is_rejected(api):
    service = DashboardService(api)
    service.start()

    try:
        with pytest.raises(Exception):
            service.start()
    finally:
        service.stop()


def test_service_reports_its_address(service):
    instance, host, port = service

    assert instance.address == (host, port)


def test_concurrent_requests_are_served(service, populated):
    results = []
    lock = threading.Lock()

    def worker():
        status, body = request(service, f"/v1/cases/{API_CASE}/findings")

        with lock:
            results.append((status, json.loads(body)["count"]))

    threads = [threading.Thread(target=worker) for _ in range(8)]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join(timeout=20)

    assert len(results) == 8
    assert all(status == 200 for status, _count in results)


# ==============================================================
# Dependency discipline
# ==============================================================

def test_api_module_uses_only_standard_library():
    import ast
    import sys
    from pathlib import Path

    path = Path(__file__).resolve().parent.parent / "core" / "api.py"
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

