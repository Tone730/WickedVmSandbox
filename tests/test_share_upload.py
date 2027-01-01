#!/usr/bin/env python3
"""Tests for share_upload.py -- the gofile.io safety-gated uploader.

Focus on the SAFETY GATES (not on the network transport, which is
hard to test without a real endpoint and which the unit-test
opener hook covers separately)."""

import json
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from share_upload import preflight_check, share_file, MAX_SIZE_BYTES


class PreflightTests(unittest.TestCase):
    """Safety checks: all the reasons we refuse an upload."""

    def test_refuses_without_confirm_third_party(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "report.txt"
            p.write_text("clean report")
            check = preflight_check(p, Path(tmp), confirm_third_party=False)
            self.assertFalse(check["ok"])
            self.assertIn("confirm_third_party", check["error"])

    def test_refuses_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            check = preflight_check(
                Path("/nope/missing"), Path(tmp),
                confirm_third_party=True)
            self.assertFalse(check["ok"])
            self.assertIn("not a file", check["error"])

    def test_refuses_oversize_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "big.bin"
            # Truncate to just over the cap without actually writing all
            # those bytes (sparse file via seek)
            with p.open("wb") as f:
                f.seek(MAX_SIZE_BYTES + 1)
                f.write(b"\x00")
            check = preflight_check(p, Path(tmp), confirm_third_party=True)
            self.assertFalse(check["ok"])
            self.assertIn("too large", check["error"])

    def test_refuses_evidence_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "evidence").mkdir()
            sample = root / "evidence" / "sample.bin"
            sample.write_bytes(b"\x00\x00\x00\x00")  # not exe magic
            check = preflight_check(sample, root, confirm_third_party=True)
            self.assertFalse(check["ok"])
            self.assertIn("evidence/", check["error"])

    def test_refuses_pe_executable(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "app.exe"
            p.write_bytes(b"MZ" + b"\x00" * 100)
            check = preflight_check(
                p, Path(tmp), confirm_third_party=True,
                allow_executable=False)
            self.assertFalse(check["ok"])
            self.assertIn("executable", check["error"])

    def test_refuses_elf_executable(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "app"
            p.write_bytes(b"\x7fELF" + b"\x00" * 100)
            check = preflight_check(
                p, Path(tmp), confirm_third_party=True,
                allow_executable=False)
            self.assertFalse(check["ok"])

    def test_refuses_macho_executable(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "app"
            p.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 100)
            check = preflight_check(
                p, Path(tmp), confirm_third_party=True,
                allow_executable=False)
            self.assertFalse(check["ok"])

    def test_allows_executable_with_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "app.exe"
            p.write_bytes(b"MZ" + b"\x00" * 100)
            check = preflight_check(
                p, Path(tmp), confirm_third_party=True,
                allow_executable=True)
            self.assertTrue(check["ok"])

    def test_allows_plain_text_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "triage-report.html"
            p.write_bytes(b"<html>triage verdict: SUSPICIOUS</html>")
            check = preflight_check(p, Path(tmp), confirm_third_party=True)
            self.assertTrue(check["ok"])

    def test_allows_ova_archive(self):
        # OVA is tar, doesn't start with PE/ELF/Mach-O magic -> allowed
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "case.ova"
            # tar ustar magic at offset 257, but we only check first 8 bytes
            # for exe magics -- a zeroed header is fine
            p.write_bytes(b"\x00" * 512)
            check = preflight_check(p, Path(tmp), confirm_third_party=True)
            self.assertTrue(check["ok"])


class ShareFileTests(unittest.TestCase):
    """End-to-end share_file flow with the network hooks mocked out."""

    def _fake_opener(self, upload_response: dict):
        """Build a fake opener that returns a single upload response.
        Tests pass `_server="store1"` to skip the server-pick call."""
        body = json.dumps(upload_response).encode()

        class FakeResp:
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
                return FakeResp()

        return FakeOpener()

    def test_safety_gate_stops_before_network_call(self):
        # Without confirm_third_party=True, the upload never touches
        # the network -- no _opener required
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.txt"
            p.write_text("safe")
            result = share_file(p, Path(tmp), confirm_third_party=False)
            self.assertFalse(result["ok"])
            self.assertIn("confirm_third_party", result["error"])

    def test_successful_upload_returns_download_page(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "report.html"
            p.write_text("<html>report</html>")
            opener = self._fake_opener(
                {"status": "ok", "data": {
                    "downloadPage": "https://gofile.io/d/AbC123",
                    "directLink": "https://store1.gofile.io/download/.../report.html",
                }})
            # Skip the _pick_server network call by passing _server
            result = share_file(
                p, Path(tmp),
                confirm_third_party=True,
                _opener=opener,
                _server="store1")
            self.assertTrue(result["ok"])
            self.assertEqual(result["download_page"],
                             "https://gofile.io/d/AbC123")
            self.assertTrue(result["sha256"])

    def test_upload_handles_gofile_error_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "report.html"
            p.write_text("<html>report</html>")
            opener = self._fake_opener(
                {"status": "error-authenticated", "data": {}})
            result = share_file(
                p, Path(tmp),
                confirm_third_party=True,
                _opener=opener,
                _server="store1")
            self.assertFalse(result["ok"])
            self.assertIn("status=", result["error"])


if __name__ == "__main__":
    unittest.main()
