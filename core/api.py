"""TensorGate dashboard API.

Phase 19:
- Exposes read-only, case-scoped project capabilities over HTTP.
- Uses only the Python standard library (`http.server`), so no new
  dependency is introduced.
- Authorization is explicit and deny-by-default: a caller must name the
  case IDs it may access.
- Never returns stack traces, secret values, or data from unauthorized
  cases. Responses are passed through secret redaction when a secret
  manager is configured.
- All handlers are thin adapters over the existing managers, which keep
  performing their own validation and case isolation.

This is a deliberately small surface. It is not a production-hardened
web service: it provides no transport security, request signing,
auditing, or rate limiting.
"""

from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import parse_qs, unquote, urlsplit

from core.analytics import AnalyticsError, AnalyticsEngine
from core.cases import CaseManager, InvalidCaseError
from core.evidence import EvidenceManager, InvalidEvidenceError
from core.findings import FindingsManager, InvalidFindingError
from core.iocs import IOCManager, InvalidIOCError
from core.paths import CASES_DIR
from core.reports import InvalidReportError, ReportEngine
from core.secrets import SecretError, SecretManager
from core.timeline import InvalidTimelineEventError, TimelineManager


# Validation failures coming from the managers mean the client supplied
# an unacceptable value, so they map to HTTP 400 rather than a 500.
_CLIENT_ERRORS = (
    InvalidFindingError,
    InvalidIOCError,
    InvalidEvidenceError,
    InvalidTimelineEventError,
    InvalidReportError,
)


API_VERSION = "1.0"
BASE_PATH = f"/v1"
MAX_BODY_BYTES = 64 * 1024
MAX_QUERY_PARAMS = 32

_CASE_ID_PATTERN = re.compile(r"^CASE-[A-Z0-9_-]+$")

_HEALTH_PATH = "/health"
_VERSION_PATH = "/version"
_CASES_PATH = f"{BASE_PATH}/cases"

# Endpoint name -> (manager attribute, filter parameter names allowed)
_COLLECTION_FILTERS: dict[str, tuple[str, tuple[str, ...]]] = {
    "findings": ("findings_manager", ("severity", "status", "category", "search")),
    "iocs": ("ioc_manager", ("indicator_type", "status", "search")),
    "timeline": ("timeline_manager", ()),
    "evidence": ("evidence_manager", ()),
    "reports": ("report_engine", ("search",)),
}


class APIError(Exception):
    """Base exception for API errors."""


class InvalidRequestError(APIError):
    """Raised when a request is malformed."""


class AuthorizationError(APIError):
    """Raised when a caller is not authorized for a case."""


class ResourceNotFoundError(APIError):
    """Raised when a requested resource does not exist."""


@dataclass
class AccessPolicy:
    """Explicit, deny-by-default case access policy.

    `allow` controls which case IDs a client may read. When `allow` is
    empty, no case is readable. `tokens` optionally restricts which
    bearer tokens may reach the API at all.
    """

    allow: frozenset[str] = field(default_factory=frozenset)
    tokens: frozenset[str] = field(default_factory=frozenset)
    require_token: bool = False

    def __post_init__(self) -> None:
        self.allow = self._validated_set(
            self.allow, "allow", case_ids=True
        )
        self.tokens = self._validated_set(self.tokens, "tokens")

        if not isinstance(self.require_token, bool):
            raise InvalidRequestError("require_token must be a boolean.")

    @staticmethod
    def _validated_set(
        values: Any,
        name: str,
        *,
        case_ids: bool = False,
    ) -> frozenset[str]:
        """Validate a collection of strings and return it as a set."""

        if isinstance(values, (str, bytes)) or not isinstance(
            values, (set, frozenset, list, tuple)
        ):
            raise InvalidRequestError(
                f"{name} must be a collection of strings."
            )

        if not all(isinstance(item, str) for item in values):
            raise InvalidRequestError(
                f"{name} must contain only strings."
            )

        for item in values:
            if not item.strip():
                raise InvalidRequestError(
                    f"{name} must not contain empty strings."
                )

            if case_ids and not _CASE_ID_PATTERN.fullmatch(item):
                raise InvalidRequestError(
                    f"Invalid case ID in {name}: {item!r}"
                )

        return frozenset(values)

    def permits_case(self, case_id: str) -> bool:
        """Return whether a case is readable under this policy."""

        return case_id in self.allow

    def authorizes(self, token: str | None) -> bool:
        """Return whether a bearer token may use the API."""

        if not self.require_token:
            return True

        return token is not None and token in self.tokens


class Response:
    """A normalized API response."""

    def __init__(
        self,
        status: int,
        payload: Any,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        self.status = status
        self.payload = payload
        self.headers = dict(headers or {})

    @property
    def body(self) -> bytes:
        return json.dumps(
            self.payload,
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")


def _error_response(status: int, code: str, message: str) -> Response:
    """Build a safe error response with no internal detail."""

    return Response(
        status,
        {
            "error": code,
            "message": message,
            "api_version": API_VERSION,
        },
    )


class DashboardAPI:
    """Read-only HTTP API over the TensorGate case managers."""

    def __init__(
        self,
        root: str | Path | None = None,
        *,
        policy: AccessPolicy | None = None,
        secret_manager: SecretManager | None = None,
    ) -> None:
        self.root = Path(root) if root is not None else Path(CASES_DIR)
        self.policy = policy if policy is not None else AccessPolicy()
        self.secret_manager = secret_manager

        self.case_manager = CaseManager(self.root)
        self.evidence_manager = EvidenceManager(self.root)
        self.timeline_manager = TimelineManager(self.root)
        self.findings_manager = FindingsManager(self.root)
        self.ioc_manager = IOCManager(self.root)
        self.report_engine = ReportEngine(self.root)
        self.analytics_engine = AnalyticsEngine(self.root)

    # --------------------------------------------------------------
    # Safety helpers
    # --------------------------------------------------------------

    def _redact(self, payload: Any) -> Any:
        """Remove stored secret values from a response payload."""

        if self.secret_manager is None:
            return payload

        try:
            text = json.dumps(payload, sort_keys=True)
            redacted = self.secret_manager.redact(text)
            return json.loads(redacted)
        except (SecretError, ValueError, TypeError):
            # A redaction failure must never block a safe response; the
            # payload is dropped rather than returned unredacted.
            return None

    def _require_authorization(self, token: str | None) -> None:
        if not self.policy.authorizes(token):
            raise AuthorizationError("A valid access token is required.")

    def _require_case(self, case_id: str, token: str | None) -> str:
        """Validate a case ID and check policy and existence."""

        self._require_authorization(token)

        if not isinstance(case_id, str) or not _CASE_ID_PATTERN.fullmatch(
            case_id
        ):
            raise InvalidRequestError("Invalid case ID.")

        if not self.policy.permits_case(case_id):
            # An unauthorized case is indistinguishable from a missing
            # one so case existence is not leaked.
            raise ResourceNotFoundError("Case not found.")

        if not (self.root / case_id / "case.json").is_file():
            raise ResourceNotFoundError("Case not found.")

        return case_id

    # --------------------------------------------------------------
    # Query handling
    # --------------------------------------------------------------

    @staticmethod
    def _filters(
        collection: str,
        query: Mapping[str, list[str]],
    ) -> dict[str, Any]:
        """Validate and convert query parameters into manager filters."""

        _manager_attribute, allowed = _COLLECTION_FILTERS[collection]

        filters: dict[str, Any] = {}

        for name, values in query.items():
            if name not in allowed:
                raise InvalidRequestError(
                    f"Unsupported query parameter: {name}"
                )

            if len(values) != 1:
                raise InvalidRequestError(
                    f"Query parameter {name} may be supplied only once."
                )

            filters[name] = values[0]

        return filters

    # --------------------------------------------------------------
    # Handlers
    # --------------------------------------------------------------

    def handle(
        self,
        method: str,
        path: str,
        query: Mapping[str, list[str]] | None = None,
        token: str | None = None,
    ) -> Response:
        """Dispatch one API request and return a normalized response."""

        try:
            return self._dispatch(method, path, query or {}, token)
        except AuthorizationError:
            return _error_response(401, "unauthorized", "Access denied.")
        except _CLIENT_ERRORS as exc:
            return _error_response(400, "invalid_request", str(exc))
        except InvalidRequestError as exc:
            return _error_response(400, "invalid_request", str(exc))
        except ResourceNotFoundError:
            return _error_response(404, "not_found", "Resource not found.")
        except (
            AnalyticsError,
            SecretError,
            InvalidCaseError,
        ):
            return _error_response(500, "internal_error", "Request failed.")
        except Exception:  # pragma: no cover - defensive catch-all
            return _error_response(
                500, "internal_error", "Request failed."
            )

    def _dispatch(
        self,
        method: str,
        path: str,
        query: Mapping[str, list[str]],
        token: str | None,
    ) -> Response:
        if len(query) > MAX_QUERY_PARAMS:
            raise InvalidRequestError("Too many query parameters.")

        if method not in {"GET", "HEAD"}:
            raise InvalidRequestError("Only GET and HEAD are supported.")

        normalized = path.rstrip("/") or "/"

        if normalized == _HEALTH_PATH:
            return Response(200, {"status": "ok"})

        if normalized == _VERSION_PATH:
            return Response(200, {"api_version": API_VERSION})

        if normalized == _CASES_PATH:
            return self._list_cases(token)

        if not normalized.startswith(f"{_CASES_PATH}/"):
            raise ResourceNotFoundError("Resource not found.")

        parts = [
            unquote(part)
            for part in normalized[len(_CASES_PATH) + 1:].split("/")
            if part
        ]

        if not parts:
            raise InvalidRequestError("A case ID is required.")

        case_id = parts[0]

        self._require_case(case_id, token)

        if len(parts) == 1:
            return self._show_case(case_id)

        collection = parts[1]

        if len(parts) == 2:
            if collection == "analytics":
                return self._show_analytics(case_id)

            if collection in _COLLECTION_FILTERS:
                return self._list_collection(
                    case_id, collection, query
                )

            raise ResourceNotFoundError("Resource not found.")

        raise ResourceNotFoundError("Resource not found.")

    def _list_cases(self, token: str | None) -> Response:
        self._require_authorization(token)

        cases = []

        for case_id in sorted(self.policy.allow):
            if not (self.root / case_id / "case.json").is_file():
                continue

            try:
                record = self.case_manager.get(case_id)
            except Exception:
                continue

            cases.append(
                {
                    "case_id": record.case_id,
                    "name": record.name,
                    "status": record.status,
                }
            )

        return Response(200, {"cases": cases, "count": len(cases)})

    def _show_case(self, case_id: str) -> Response:
        record = self.case_manager.get(case_id)
        payload = {"case": record.to_dict()}

        redacted = self._redact(payload)

        if redacted is None:
            return _error_response(
                500, "internal_error", "Response could not be produced."
            )

        return Response(200, redacted)

    def _list_collection(
        self,
        case_id: str,
        collection: str,
        query: Mapping[str, list[str]],
    ) -> Response:
        attribute, _allowed = _COLLECTION_FILTERS[collection]
        manager = getattr(self, attribute)

        filters = self._filters(collection, query)

        try:
            records = manager.list(case_id, **filters)
        except TypeError:
            # The manager declined the supplied filter names.
            raise InvalidRequestError("Unsupported query parameter.")

        payload = {
            "case_id": case_id,
            collection: [record.to_dict() for record in records],
            "count": len(records),
        }

        redacted = self._redact(payload)

        if redacted is None:
            return _error_response(
                500, "internal_error", "Response could not be produced."
            )

        return Response(200, redacted)

    def _show_analytics(self, case_id: str) -> Response:
        result = self.analytics_engine.analyze(case_id)
        redacted = self._redact(result.to_dict())

        if redacted is None:
            return _error_response(
                500, "internal_error", "Response could not be produced."
            )

        return Response(200, redacted)

    # --------------------------------------------------------------
    # HTTP server
    # --------------------------------------------------------------

    def make_server(self, host: str = "127.0.0.1", port: int = 0):
        """Return a threaded HTTP server bound to the API."""

        api = self

        class Handler(BaseHTTPRequestHandler):
            server_version = f"TensorGateAPI/{API_VERSION}"

            def log_message(self, format: str, *args: Any) -> None:
                """Silence default request logging.

                Request paths and query strings are not logged because
                they can carry case identifiers or search terms.
                """

            def _respond(self) -> None:
                parsed = urlsplit(self.path)
                query = parse_qs(parsed.query, keep_blank_values=True)
                token = None

                authorization = self.headers.get("Authorization")

                if authorization and authorization.lower().startswith("bearer "):
                    token = authorization[7:].strip()

                response = api.handle(
                    self.command,
                    parsed.path,
                    query,
                    token,
                )

                body = b"" if self.command == "HEAD" else response.body

                self.send_response(response.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()

                if body:
                    self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802 - stdlib naming
                self._respond()

            def do_HEAD(self) -> None:  # noqa: N802 - stdlib naming
                self._respond()

            def do_POST(self) -> None:  # noqa: N802 - stdlib naming
                length = int(self.headers.get("Content-Length") or 0)

                if length > MAX_BODY_BYTES:
                    self._respond()
                    return

                if length:
                    self.rfile.read(length)

                self._respond()

        return ThreadingHTTPServer((host, port), Handler)


class DashboardService:
    """Run the dashboard API as a background service."""

    def __init__(self, api: DashboardAPI, host: str = "127.0.0.1", port: int = 0):
        self.api = api
        self.host = host
        self.port = port
        self._server = None
        self._thread: threading.Thread | None = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def address(self) -> tuple[str, int] | None:
        if self._server is None:
            return None

        return self._server.server_address[:2]

    def start(self) -> tuple[str, int]:
        """Start the service and return its socket address."""

        if self.is_running:
            raise APIError("The service is already running.")

        self._server = self.api.make_server(self.host, self.port)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="tensorgate-dashboard",
            daemon=True,
        )
        self._thread.start()

        return self._server.server_address[:2]

    def stop(self) -> None:
        """Stop the service and release its socket."""

        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None


__all__ = [
    "API_VERSION",
    "AccessPolicy",
    "APIError",
    "AuthorizationError",
    "DashboardAPI",
    "DashboardService",
    "InvalidRequestError",
    "ResourceNotFoundError",
    "Response",
]

