from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import clamav_scan


def _fake_completed(stdout: str = "", stderr: str = "", returncode: int = 0):
    return subprocess.CompletedProcess(args=["clamscan"], returncode=returncode,
                                        stdout=stdout, stderr=stderr)


class ResolveClamscanTests(unittest.TestCase):
    def test_returns_none_when_not_on_path(self):
        with patch("shutil.which", return_value=None):
            self.assertIsNone(clamav_scan.resolve_clamscan())

    def test_returns_path_when_installed(self):
        with patch("shutil.which", return_value="/usr/bin/clamscan"):
            self.assertEqual(clamav_scan.resolve_clamscan(), "/usr/bin/clamscan")


class ScanFileTests(unittest.TestCase):
    def test_not_installed_returns_available_false(self):
        with patch("shutil.which", return_value=None):
            result = clamav_scan.scan_file(Path("/any/file"))
        self.assertFalse(result["available"])
        self.assertIn("not installed", result["error"])

    def test_missing_file_reports_without_running_clamscan(self):
        with patch("shutil.which", return_value="/usr/bin/clamscan"):
            result = clamav_scan.scan_file(Path("/no/such/file/anywhere"))
        self.assertTrue(result["available"])
        self.assertIn("no such file", result["error"])

    def test_clean_file_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "safe.txt"
            sample.write_text("hello")
            with patch("shutil.which", return_value="/usr/bin/clamscan"), \
                 patch("subprocess.run", return_value=_fake_completed(
                     stdout=f"{sample}: OK\n", returncode=0)):
                result = clamav_scan.scan_file(sample)
        self.assertTrue(result["available"])
        self.assertIsNone(result["error"])
        self.assertFalse(result["infected"])
        self.assertIsNone(result["signature"])

    def test_infected_file_parses_signature_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "bad.exe"
            sample.write_bytes(b"MZ")
            with patch("shutil.which", return_value="/usr/bin/clamscan"), \
                 patch("subprocess.run", return_value=_fake_completed(
                     stdout=f"{sample}: Win.Trojan.FakeAV-7 FOUND\n", returncode=1)):
                result = clamav_scan.scan_file(sample)
        self.assertTrue(result["infected"])
        self.assertEqual(result["signature"], "Win.Trojan.FakeAV-7")

    def test_infected_with_path_containing_colon_still_parses(self):
        # clamscan prints "<path>: SIG FOUND"; a colon in the path (common
        # on Windows and in URL-like test paths) must not be mistaken for
        # the signature separator.
        path_with_colon = "C:/weird: path/sample.bin"
        with patch("shutil.which", return_value="/usr/bin/clamscan"), \
             patch("pathlib.Path.is_file", return_value=True), \
             patch("subprocess.run", return_value=_fake_completed(
                 stdout=f"{path_with_colon}: Signature.X FOUND\n", returncode=1)):
            result = clamav_scan.scan_file(Path(path_with_colon))
        self.assertTrue(result["infected"])
        self.assertEqual(result["signature"], "Signature.X")

    def test_timeout_reports_error_not_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "x"
            sample.write_text("x")
            with patch("shutil.which", return_value="/usr/bin/clamscan"), \
                 patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd=["clamscan"], timeout=60)):
                result = clamav_scan.scan_file(sample)
        self.assertTrue(result["available"])
        self.assertIn("timed out", result["error"])

    def test_oserror_reports_without_raising(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "x"
            sample.write_text("x")
            with patch("shutil.which", return_value="/usr/bin/clamscan"), \
                 patch("subprocess.run", side_effect=OSError("permission denied")):
                result = clamav_scan.scan_file(sample)
        self.assertTrue(result["available"])
        self.assertIn("permission denied", result["error"])

    def test_exit_code_2_is_a_scanner_error_not_an_infection(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "x"
            sample.write_text("x")
            with patch("shutil.which", return_value="/usr/bin/clamscan"), \
                 patch("subprocess.run", return_value=_fake_completed(
                     stdout="", stderr="LibClamAV Error: nonsense", returncode=2)):
                result = clamav_scan.scan_file(sample)
        self.assertTrue(result["available"])
        self.assertIn("exited 2", result["error"])
        self.assertIsNone(result["infected"])


if __name__ == "__main__":
    unittest.main()
