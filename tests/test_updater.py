#!/usr/bin/env python3
"""Tests for updater.py -- GitHub release check."""

import json
import unittest
import unittest.mock as _mock
from io import BytesIO
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from updater import (
    compare_versions, parse_semver, pick_asset_for_platform,
    detect_platform, check_latest, format_check_result,
)


class ParseSemverTests(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(parse_semver("1.2.3"), (1, 2, 3, ""))

    def test_v_prefix(self):
        self.assertEqual(parse_semver("v1.2.3"), (1, 2, 3, ""))

    def test_prerelease(self):
        self.assertEqual(parse_semver("1.2.3-rc.1"), (1, 2, 3, "rc.1"))

    def test_build_metadata_ignored(self):
        # +build suffix is allowed by regex but we drop it from the tuple
        self.assertEqual(parse_semver("1.2.3+sha.abcd"), (1, 2, 3, ""))

    def test_rejects_garbage(self):
        self.assertIsNone(parse_semver("not-a-version"))
        self.assertIsNone(parse_semver(""))
        self.assertIsNone(parse_semver("1.2"))
        self.assertIsNone(parse_semver(None))
        self.assertIsNone(parse_semver(123))


class CompareVersionsTests(unittest.TestCase):
    def test_equal(self):
        self.assertEqual(compare_versions("1.2.3", "1.2.3"), 0)
        self.assertEqual(compare_versions("v1.2.3", "1.2.3"), 0)

    def test_lesser(self):
        self.assertEqual(compare_versions("1.2.3", "1.2.4"), -1)
        self.assertEqual(compare_versions("1.2.3", "1.3.0"), -1)
        self.assertEqual(compare_versions("1.2.3", "2.0.0"), -1)

    def test_greater(self):
        self.assertEqual(compare_versions("1.3.0", "1.2.9"), 1)
        self.assertEqual(compare_versions("2.0.0", "1.99.0"), 1)

    def test_prerelease_is_lower_than_release(self):
        # 1.2.3-rc.1 < 1.2.3
        self.assertEqual(compare_versions("1.2.3-rc.1", "1.2.3"), -1)
        self.assertEqual(compare_versions("1.2.3", "1.2.3-rc.1"), 1)

    def test_non_semver_equals_non_semver(self):
        self.assertEqual(compare_versions("garbage", "more-garbage"), 0)

    def test_semver_beats_non_semver(self):
        self.assertEqual(compare_versions("1.0.0", "garbage"), 1)
        self.assertEqual(compare_versions("garbage", "1.0.0"), -1)


class PickAssetTests(unittest.TestCase):
    def _assets(self):
        return [
            {"name": "lab.exe", "size": 12000000,
             "download_url": "https://x/lab.exe"},
            {"name": "lab-linux-x86_64", "size": 12000000,
             "download_url": "https://x/lab-linux-x86_64"},
            {"name": "lab-macos-arm64", "size": 12000000,
             "download_url": "https://x/lab-macos-arm64"},
            {"name": "source.tar.gz", "size": 5000000,
             "download_url": "https://x/source"},
        ]

    def test_windows_picks_exe(self):
        asset = pick_asset_for_platform(self._assets(), "windows")
        self.assertEqual(asset["name"], "lab.exe")

    def test_linux_picks_linux(self):
        asset = pick_asset_for_platform(self._assets(), "linux")
        self.assertEqual(asset["name"], "lab-linux-x86_64")

    def test_macos_picks_macos(self):
        asset = pick_asset_for_platform(self._assets(), "macos")
        self.assertEqual(asset["name"], "lab-macos-arm64")

    def test_unknown_platform_returns_none(self):
        self.assertIsNone(pick_asset_for_platform(self._assets(), "solaris"))

    def test_no_matching_asset_returns_none(self):
        assets = [{"name": "source.tar.gz", "size": 1,
                   "download_url": "https://x/"}]
        self.assertIsNone(pick_asset_for_platform(assets, "linux"))


class CheckLatestTests(unittest.TestCase):
    """End-to-end check_latest with a fake HTTP response."""

    def _opener_returning(self, status, body, headers=None):
        """Build a fake opener whose .open() returns a context-mgr with
        .read() that serves the given body."""

        class FakeResponse:
            def __init__(self):
                self.buf = BytesIO(body)

            def read(self, n=-1):
                return self.buf.read(n) if n > 0 else self.buf.read()

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        class FakeOpener:
            def open(self, req, timeout=None):
                if status != 200:
                    import urllib.error
                    raise urllib.error.HTTPError(
                        "u", status, "x", {}, None)
                return FakeResponse()

        return FakeOpener()

    def test_newer_release_reported(self):
        body = json.dumps({
            "tag_name": "v1.13.0",
            "html_url": "https://github.com/Tone730/WickedVmSandbox/releases/tag/v1.13.0",
            "published_at": "2027-01-15T00:00:00Z",
            "body": "release notes",
            "assets": [{"name": "lab.exe", "size": 12000000,
                        "browser_download_url": "https://x/lab.exe"}],
        }).encode()
        opener = self._opener_returning(200, body)
        result = check_latest("1.12.0", _opener=opener)
        self.assertTrue(result["ok"])
        self.assertTrue(result["is_newer"])
        self.assertEqual(result["latest"], "1.13.0")
        self.assertEqual(result["tag_name"], "v1.13.0")

    def test_same_version_not_newer(self):
        body = json.dumps({
            "tag_name": "v1.12.0",
            "html_url": "https://x/rel",
            "assets": [],
        }).encode()
        opener = self._opener_returning(200, body)
        result = check_latest("1.12.0", _opener=opener)
        self.assertTrue(result["ok"])
        self.assertFalse(result["is_newer"])

    def test_older_remote_not_newer(self):
        # Local 1.12.0, remote 1.11.0 (user has a dev build ahead)
        body = json.dumps({
            "tag_name": "v1.11.0",
            "html_url": "https://x/rel",
            "assets": [],
        }).encode()
        opener = self._opener_returning(200, body)
        result = check_latest("1.12.0", _opener=opener)
        self.assertTrue(result["ok"])
        self.assertFalse(result["is_newer"])

    def test_404_reports_no_releases_yet(self):
        opener = self._opener_returning(404, b"")
        result = check_latest("1.12.0", _opener=opener)
        self.assertTrue(result["ok"])
        self.assertIsNone(result["latest"])
        self.assertIn("no releases", result.get("note", ""))

    def test_other_http_error_reports_ok_false(self):
        opener = self._opener_returning(500, b"oops")
        result = check_latest("1.12.0", _opener=opener)
        self.assertFalse(result["ok"])
        self.assertIn("500", result["error"])

    def test_non_json_response_reports_ok_false(self):
        opener = self._opener_returning(200, b"not json")
        result = check_latest("1.12.0", _opener=opener)
        self.assertFalse(result["ok"])

    def test_rejects_invalid_owner(self):
        result = check_latest("1.12.0", owner="bad;owner",
                              _opener=self._opener_returning(200, b"{}"))
        self.assertFalse(result["ok"])

    def test_body_truncated(self):
        long_body = "x" * 5000
        body = json.dumps({
            "tag_name": "v1.13.0",
            "html_url": "https://x",
            "body": long_body,
            "assets": [],
        }).encode()
        opener = self._opener_returning(200, body)
        result = check_latest("1.12.0", _opener=opener)
        self.assertLessEqual(len(result["body"]), 503)  # 500 + '...'


class FormatResultTests(unittest.TestCase):
    def test_format_up_to_date(self):
        result = {"ok": True, "current": "1.12.0", "latest": "1.12.0",
                  "is_newer": False}
        text = format_check_result(result)
        self.assertIn("Up to date", text)

    def test_format_newer_available(self):
        result = {
            "ok": True, "current": "1.12.0", "latest": "1.13.0",
            "is_newer": True,
            "release_url": "https://x/rel",
            "published_at": "2027-01-15T00:00:00Z",
            "platform": "linux",
            "platform_asset": {
                "name": "lab-linux-x86_64", "size": 12345678,
                "download_url": "https://x/lab-linux",
            },
        }
        text = format_check_result(result)
        self.assertIn("newer", text.lower())
        self.assertIn("1.13.0", text)
        self.assertIn("lab-linux-x86_64", text)

    def test_format_failure(self):
        result = {"ok": False, "error": "network down"}
        text = format_check_result(result)
        self.assertIn("failed", text.lower())
        self.assertIn("network down", text)

    def test_format_no_releases_yet(self):
        result = {"ok": True, "current": "1.12.0",
                  "latest": None, "note": "no releases published yet"}
        text = format_check_result(result)
        self.assertIn("1.12.0", text)
        self.assertIn("no releases", text)


class DownloadAssetTests(unittest.TestCase):
    """download_asset: stream asset bytes to a file with size cap +
    HTTPS-only redirect policy."""

    def _opener_returning_bytes(self, body: bytes):
        from io import BytesIO

        class FakeResponse:
            def __init__(self):
                self.buf = BytesIO(body)

            def read(self, n=-1):
                return self.buf.read(n) if n > 0 else self.buf.read()

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        class FakeOpener:
            def open(self, req, timeout=None):
                return FakeResponse()

        return FakeOpener()

    def test_download_writes_file_and_reports_sha256(self):
        from updater import download_asset
        import tempfile
        import hashlib
        payload = b"fake binary contents " * 1000
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "sub" / "lab.exe"
            result = download_asset(
                "https://example.com/lab.exe", dest,
                _opener=self._opener_returning_bytes(payload))
            self.assertTrue(result["ok"])
            self.assertEqual(result["bytes"], len(payload))
            self.assertEqual(result["sha256"],
                             hashlib.sha256(payload).hexdigest())
            self.assertEqual(dest.read_bytes(), payload)
            # .part temp file cleaned up
            self.assertFalse(dest.with_suffix(dest.suffix + ".part").exists())

    def test_download_refuses_non_https_url(self):
        from updater import download_asset
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            result = download_asset(
                "http://example.com/lab.exe", Path(tmp) / "out")
            self.assertFalse(result["ok"])
            self.assertIn("HTTPS", result["error"])

    def test_download_enforces_size_cap(self):
        from updater import download_asset
        import tempfile
        # 1 MB body; cap at 100 bytes
        payload = b"x" * (1024 * 1024)
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "out"
            result = download_asset(
                "https://example.com/lab.exe", dest,
                max_bytes=100,
                _opener=self._opener_returning_bytes(payload))
            self.assertFalse(result["ok"])
            self.assertIn("exceeded", result["error"])
            # .part file cleaned up on cap-exceeded
            self.assertFalse(dest.exists())


class DetectPlatformTests(unittest.TestCase):
    def test_detects_linux(self):
        with _mock.patch("sys.platform", "linux"):
            self.assertEqual(detect_platform(), "linux")

    def test_detects_windows(self):
        with _mock.patch("sys.platform", "win32"):
            self.assertEqual(detect_platform(), "windows")

    def test_detects_macos(self):
        with _mock.patch("sys.platform", "darwin"):
            self.assertEqual(detect_platform(), "macos")

    def test_unknown_falls_through(self):
        with _mock.patch("sys.platform", "sunos5"):
            self.assertEqual(detect_platform(), "unknown")


if __name__ == "__main__":
    unittest.main()
