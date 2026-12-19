from __future__ import annotations

import io
import json
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vt_lookup


class LookupHashNoKeyTests(unittest.TestCase):
    def test_no_key_configured_short_circuits_without_network(self):
        with patch("vt_lookup._open_no_redirect") as mock_urlopen:
            result = vt_lookup.lookup_hash("a" * 64, None)
        mock_urlopen.assert_not_called()
        self.assertFalse(result["configured"])
        self.assertFalse(result["found"])


def _fake_response(payload: dict):
    body = json.dumps(payload).encode("utf-8")

    class _Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    return _Resp(body)


class LookupHashTests(unittest.TestCase):
    def test_found_with_malicious_hits(self):
        payload = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 40, "suspicious": 2, "undetected": 20, "harmless": 10,
                    },
                    "names": ["evil.exe", "trojan.bin"],
                }
            }
        }
        with patch("vt_lookup._open_no_redirect", return_value=_fake_response(payload)):
            result = vt_lookup.lookup_hash("a" * 64, "fake-key")
        self.assertTrue(result["configured"])
        self.assertTrue(result["found"])
        self.assertIsNone(result["error"])
        self.assertEqual(result["malicious"], 40)
        self.assertEqual(result["total_engines"], 72)
        self.assertEqual(result["names"], ["evil.exe", "trojan.bin"])
        self.assertIn("a" * 64, result["permalink"])

    def test_404_means_not_found_not_an_error(self):
        err = urllib.error.HTTPError("url", 404, "Not Found", {}, None)
        with patch("vt_lookup._open_no_redirect", side_effect=err):
            result = vt_lookup.lookup_hash("b" * 64, "fake-key")
        self.assertTrue(result["configured"])
        self.assertFalse(result["found"])
        self.assertIsNone(result["error"])

    def test_401_reports_bad_key_without_raising(self):
        err = urllib.error.HTTPError("url", 401, "Unauthorized", {}, None)
        with patch("vt_lookup._open_no_redirect", side_effect=err):
            result = vt_lookup.lookup_hash("c" * 64, "bad-key")
        self.assertTrue(result["configured"])
        self.assertIn("401", result["error"])

    def test_429_reports_rate_limit_without_raising(self):
        err = urllib.error.HTTPError("url", 429, "Too Many Requests", {}, None)
        with patch("vt_lookup._open_no_redirect", side_effect=err):
            result = vt_lookup.lookup_hash("d" * 64, "fake-key")
        self.assertIn("rate-limited", result["error"])

    def test_network_error_does_not_raise(self):
        err = urllib.error.URLError("no route to host")
        with patch("vt_lookup._open_no_redirect", side_effect=err):
            result = vt_lookup.lookup_hash("e" * 64, "fake-key")
        self.assertTrue(result["configured"])
        self.assertFalse(result["found"])
        self.assertIn("network error", result["error"])

    def test_malformed_json_does_not_raise(self):
        class _Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        with patch("vt_lookup._open_no_redirect", return_value=_Resp(b"not json")):
            result = vt_lookup.lookup_hash("f" * 64, "fake-key")
        self.assertIn("unexpected response shape", result["error"])

    def test_missing_stats_key_does_not_raise(self):
        with patch("vt_lookup._open_no_redirect", return_value=_fake_response({"data": {"attributes": {}}})):
            result = vt_lookup.lookup_hash("0" * 64, "fake-key")
        self.assertIn("unexpected response shape", result["error"])


if __name__ == "__main__":
    unittest.main()
