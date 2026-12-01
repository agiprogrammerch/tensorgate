"""TensorGate sub-project tests --- DARKVECTOR modules."""

import importlib
import sys
import zipfile
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "darkvector" / "modules"))

apk_analyzer = importlib.import_module("apk_analyzer")
adb_manager = importlib.import_module("adb_manager")
network_scanner = importlib.import_module("network_scanner")


# ==============================================================
# APK static analyzer helpers
# ==============================================================


def test_extract_strings_ignores_short_runs():
    data = b"abc\x00this-is-a-long-enough-string\x00def"

    assert apk_analyzer._extract_strings_from_bytes(data) == [
        "this-is-a-long-enough-string"
    ]


def test_extract_strings_handles_empty_input():
    assert apk_analyzer._extract_strings_from_bytes(b"") == []


def test_parse_manifest_permissions():
    manifest = (
        'uses-permission android:name="android.permission.INTERNET" '
        'android.permission.CAMERA'
    )

    permissions = apk_analyzer._parse_manifest_permissions(manifest)

    assert sorted(permissions) == [
        "android.permission.CAMERA",
        "android.permission.INTERNET",
    ]


def test_analyze_apk_reports_missing_file(tmp_path):
    result = apk_analyzer.analyze_apk(str(tmp_path / "absent.apk"))

    assert result["path"].endswith("absent.apk")
    assert result["hashes"] == {}
    assert result["manifest"] == {}


def test_analyze_apk_rejects_non_zip(tmp_path):
    target = tmp_path / "broken.apk"
    target.write_bytes(b"this is not a zip archive")

    result = apk_analyzer.analyze_apk(str(target))

    assert set(result["hashes"]) == {"MD5", "SHA1", "SHA256"}
    assert result["manifest"] == {}
    assert result["libs"] == []


def test_analyze_apk_reads_manifest_and_components(tmp_path):
    archive = tmp_path / "sample.apk"

    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr(
            "AndroidManifest.xml",
            '<?xml version="1.0"?><manifest package="com.example.app">'
            '<uses-permission android:name="android.permission.INTERNET"/>'
            '<uses-permission android:name="android.permission.CAMERA"/>'
            '<activity android:name=".Exported" android:exported="true"/>'
            "</manifest>",
        )
        handle.writestr("classes.dex", b"dex035\x00")
        handle.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF")

    result = apk_analyzer.analyze_apk(str(archive))

    assert result["manifest"]["package"] == "com.example.app"
    assert sorted(result["permissions"]) == [
        "android.permission.CAMERA",
        "android.permission.INTERNET",
    ]
    assert result["exported_components"]["activities"] == [".Exported"]
    assert "lib/arm64-v8a/libnative.so" in result["libs"]


def test_analyze_apk_marks_dangerous_permissions(tmp_path):
    archive = tmp_path / "perm.apk"

    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr(
            "AndroidManifest.xml",
            '<manifest package="com.x"><uses-permission '
            'android:name="android.permission.READ_SMS"/></manifest>',
        )

    dangerous = apk_analyzer.analyze_apk(str(archive))["dangerous_permissions"]

    assert any(
        item["permission"] == "android.permission.READ_SMS"
        for item in dangerous
    )


def test_file_hash_is_stable(tmp_path):
    target = tmp_path / "data.bin"
    target.write_bytes(b"darkvector fixture payload")

    import hashlib

    hashes = apk_analyzer._file_hash(str(target))

    assert hashes["SHA256"] == hashlib.sha256(b"darkvector fixture payload").hexdigest()


def test_file_hash_returns_all_algorithms(tmp_path):
    target = tmp_path / "d.bin"
    target.write_bytes(b"x")

    assert sorted(apk_analyzer._file_hash(str(target))) == ["MD5", "SHA1", "SHA256"]


# ==============================================================
# ADB manager
# ==============================================================


def test_run_adb_returns_a_tuple():
    stdout, returncode = adb_manager.run_adb(["version"])

    assert isinstance(stdout, str)
    assert isinstance(returncode, int)


def test_run_adb_reports_a_missing_executable(monkeypatch):
    def raising_run(*args, **kwargs):
        raise FileNotFoundError("adb missing")

    monkeypatch.setattr(adb_manager.subprocess, "run", raising_run)

    stdout, returncode = adb_manager.run_adb(["devices"])

    assert stdout is None
    assert returncode == -1


def test_run_adb_reports_a_timeout(monkeypatch):
    import subprocess

    def raising_run(*args, **kwargs):
        raise subprocess.TimeoutExpired("adb", 30)

    monkeypatch.setattr(adb_manager.subprocess, "run", raising_run)

    stdout, returncode = adb_manager.run_adb(["devices"])

    assert stdout == "TIMEOUT"
    assert returncode == -2


def test_check_adb_rejects_an_unusable_executable(monkeypatch):
    monkeypatch.setattr(adb_manager, "run_adb", lambda args: ("", 0))

    assert adb_manager.check_adb() is False


def test_check_adb_accepts_a_working_executable(monkeypatch):
    monkeypatch.setattr(adb_manager, "run_adb", lambda args: ("version 1.0", 0))

    assert adb_manager.check_adb() is True


def test_check_adb_reports_a_missing_binary(monkeypatch):
    monkeypatch.setattr(adb_manager, "run_adb", lambda args: (None, -1))

    assert adb_manager.check_adb() is False


def test_get_device_ip_returns_none_without_adb(monkeypatch):
    monkeypatch.setattr(network_scanner, "_run_adb", lambda args, device_id=None: "")

    assert network_scanner.get_device_ip("emulator-5554") is None


def test_get_device_ip_parses_ip_addr(monkeypatch):
    payload = "3: wlan0: <UP> mtu 1500\n    inet 192.168.1.42/24 brd 192.168.1.255"
    monkeypatch.setattr(
        network_scanner, "_run_adb", lambda args, device_id=None: payload
    )

    assert network_scanner.get_device_ip("device") == "192.168.1.42"


# ==============================================================
# Network scanner: discovery must discard nothing
# ==============================================================


class FakeFuture:
    def __init__(self, host, result):
        self._host = host
        self._result = result

    def result(self):
        return self._result


def test_discover_devices_probes_the_whole_range_and_returns_it_all(monkeypatch):
    """No probed host may be discarded from the reported result."""

    probed = []

    class FakeExecutor:
        def __init__(self, max_workers=None):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def submit(self, function, host):
            probed.append(host)
            return FakeFuture(host, int(host.rsplit(".", 1)[1]) % 3 == 0)

    fake_futures = type(
        "FakeConcurrent",
        (),
        {
            "ThreadPoolExecutor": FakeExecutor,
            "as_completed": staticmethod(lambda futures: list(futures.keys())),
        },
    )

    monkeypatch.setattr(
        network_scanner.concurrent, "futures", fake_futures
    )
    monkeypatch.setattr(network_scanner.subprocess, "run", lambda *a, **k: None)

    hosts = network_scanner.discover_devices("10.0.0.0")

    assert len(probed) == 254
    assert hosts == sorted(hosts)
    assert len(hosts) == 84  # 254 / 3


def test_discover_devices_survives_bad_input(monkeypatch):
    monkeypatch.setattr(network_scanner.subprocess, "run", lambda *a, **k: None)

    for bad in ("", "abc", "1.2.3", "not a subnet"):
        assert network_scanner.discover_devices(bad) == []
