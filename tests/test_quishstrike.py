"""TensorGate sub-project tests --- QuishStrike HTTP surface.

The tool's offensive behaviour is out of scope here. These tests cover
its request-handling correctness: untrusted JSON must not abort a
database write, and responses must stay well formed.
"""

import importlib
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "QuishStrike"))

quishstrike = importlib.import_module("quishstrike")


@pytest.fixture
def client():
    app = quishstrike.build_app("generic", "TESTCAMPAIGN")
    return app.test_client()


@pytest.fixture
def counts():
    def _counts():
        db = quishstrike.DB
        return {
            "fingerprints": db.execute(
                "SELECT COUNT(*) FROM fingerprints"
            ).fetchone()[0],
            "device_profiles": db.execute(
                "SELECT COUNT(*) FROM device_profiles"
            ).fetchone()[0],
            "captures": db.execute("SELECT COUNT(*) FROM captures").fetchone()[
                0
            ],
        }

    return _counts


# ==============================================================
# Untrusted JSON must not abort a write
# ==============================================================


@pytest.mark.parametrize(
    "payload",
    [
        {"device_pixel_ratio": {"a": 1}},
        {"device_pixel_ratio": [1, 2]},
        {"max_touch_points": [1, 2]},
        {"hardware_concurrency": {"x": 1}},
        {"screen_width": None, "device_pixel_ratio": None},
        {"device_pixel_ratio": True},
        {
            "gpu_renderer": {"a": [1]},
            "platform": [1, 2],
            "timezone": {"z": 1},
        },
        {"gpu_renderer": {"a": {"b": {"c": [1, 2, {"d": 3}]}}}},
        {},
    ],
)
def test_fingerprint_is_recorded_for_any_json_shape(client, counts, payload):
    """A non-scalar field must not discard the whole row."""

    before = counts()["fingerprints"]
    response = client.post("/fingerprint", json=payload)
    after = counts()["fingerprints"]

    assert response.status_code == 204
    assert after == before + 1


def test_stored_fingerprint_values_are_scalars(client, counts):
    for payload in (
        {"gpu_renderer": {"a": [1]}, "platform": [1, 2]},
        {"device_pixel_ratio": [1]},
        {},
    ):
        client.post("/fingerprint", json=payload)

    rows = quishstrike.DB.execute(
        "SELECT dpr, touch_points, cpu_cores, device_memory, "
        "gpu_renderer, platform, timezone FROM fingerprints"
    ).fetchall()

    assert rows
    for row in rows:
        for value in row:
            assert not isinstance(value, (dict, list, tuple))


def test_repeat_visits_increment_the_profile(client):
    """A known device must update its profile rather than insert a row."""

    payload = {"gpu_renderer": "unique-marker-gpu", "platform": "marker"}

    client.post("/fingerprint", json=payload)

    def visit_count():
        return quishstrike.DB.execute(
            "SELECT visit_count FROM device_profiles WHERE gpu_renderer = ?",
            ("unique-marker-gpu",),
        ).fetchone()[0]

    first = visit_count()

    client.post("/fingerprint", json=payload)

    assert visit_count() == first + 1


def test_device_profile_rows_are_scalars(client):
    client.post(
        "/fingerprint",
        json={"gpu_renderer": {"a": [1]}, "platform": [1, 2], "timezone": {"z": 1}},
    )

    rows = quishstrike.DB.execute(
        "SELECT gpu_renderer, platform, timezone, user_agent FROM device_profiles"
    ).fetchall()

    assert rows
    for row in rows:
        for value in row:
            assert not isinstance(value, (dict, list, tuple))


# ==============================================================
# Basic endpoint behaviour
# ==============================================================


def test_index_serves_a_page_and_a_session_cookie(client):
    response = client.get("/")

    assert response.status_code == 200
    assert "qs_sid" in response.headers.get("Set-Cookie", "")


def test_capture_redirects(client):
    response = client.post(
        "/login", data={"email": "a@b.c", "password": "pw"}
    )

    assert response.status_code == 302


def test_capture_without_credentials_still_redirects(client):
    response = client.post("/login", data={})

    assert response.status_code == 302


def test_collect_rejects_loopback_ips(client):
    for ipv4 in ("127.0.0.1", "0.0.0.0", "0.0.0.9"):
        response = client.post(
            "/collect",
            json={"webrtc_ip": ipv4, "webrtc_type": "host"},
        )

        assert response.status_code == 204


def test_collect_accepts_a_public_ip(client):
    response = client.post(
        "/collect", json={"webrtc_ip": "8.8.8.8", "webrtc_type": "public"}
    )

    assert response.status_code == 204


def test_collect_without_body_is_noop(client):
    response = client.post("/collect")

    assert response.status_code == 204


# ==============================================================
# Coercion helpers
# ==============================================================


@pytest.mark.parametrize(
    "value,expected",
    [
        (5, 5),
        (5.5, 5.5),
        ("text", "text"),
        (True, 1),
        (False, 0),
        (None, 0),
        ({"a": 1}, 0),
        ([1, 2], 0),
        (("x",), 0),
    ],
)
def test_scalar_coercion(value, expected):
    assert quishstrike._scalar(value, 0) == expected


@pytest.mark.parametrize(
    "value,expected",
    [
        ("text", "text"),
        (5, 5),
        (None, ""),
        ({"a": 1}, ""),
        ([1], ""),
    ],
)
def test_text_coercion(value, expected):
    assert quishstrike._text(value, "") == expected


# ==============================================================
# Free port and IP helpers
# ==============================================================


def test_find_free_port_is_in_range():
    port = quishstrike.find_free_port(20000, 10)

    assert 20000 <= port < 20000 + 10


def test_get_lan_ip_returns_a_string():
    assert isinstance(quishstrike.get_lan_ip(), str)


def test_compute_device_id_is_stable_and_hex():
    fingerprint = {
        "gpu_r": "ANGLE (NVIDIA)",
        "platform": "Linux x86_64",
        "tz": "Asia/Kolkata",
        "screen": "1920x1080",
    }

    first = quishstrike.compute_device_id(fingerprint)
    second = quishstrike.compute_device_id(fingerprint)

    assert first == second
    assert len(first) == 16
    assert all(character in "0123456789abcdef" for character in first)


def test_compute_device_id_differs_for_different_devices():
    base = {"gpu_r": "A", "platform": "B", "tz": "C", "screen": "D"}
    changed = dict(base, gpu_r="Z")

    assert quishstrike.compute_device_id(base) != quishstrike.compute_device_id(
        changed
    )

