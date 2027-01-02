"""Tests for html_report.py — HTML report generator."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import html_report


class HtmlReportTests(unittest.TestCase):
    def setUp(self):
        self._paths = []

    def tearDown(self):
        for p in self._paths:
            try:
                os.unlink(p)
            except OSError:
                pass

    def _file(self, content: bytes, suffix=".bin") -> str:
        fd, path = tempfile.mkstemp(suffix=suffix)
        os.write(fd, content)
        os.close(fd)
        self._paths.append(path)
        return path

    def test_minimal_report_renders(self):
        path = self._file(b"hello world")
        html = html_report.render_report(path)
        self.assertIn("<!DOCTYPE html>", html)
        self.assertIn("Analysis report", html)
        self.assertIn(os.path.basename(path), html)
        self.assertIn("</html>", html)

    def test_detects_pe_file(self):
        path = self._file(b"MZ\x90\x00" + b"\x00" * 60)
        html = html_report.render_report(path)
        self.assertIn("Windows PE", html)

    def test_detects_elf_file(self):
        path = self._file(b"\x7fELF" + b"\x00" * 60)
        html = html_report.render_report(path)
        self.assertIn("ELF", html)

    def test_detects_png(self):
        path = self._file(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16, suffix=".png")
        html = html_report.render_report(path)
        self.assertIn("PNG image", html)

    def test_includes_sha256(self):
        path = self._file(b"")
        html = html_report.render_report(path)
        # SHA-256 of empty is e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        self.assertIn("e3b0c442", html)

    def test_escapes_html_in_path(self):
        # Pass a (nonexistent) path with angle brackets to the renderer.
        # We don't create the file -- Windows forbids < and > in filenames,
        # so this would fail on the Windows CI runners. The renderer handles
        # missing files fine (test_missing_file_still_renders covers that),
        # and we're testing HTML escaping here, not file I/O.
        path = "/tmp/nonexistent-<script>alert(1)</script>.bin"
        html = html_report.render_report(path)
        # The literal <script> must NOT appear in the output
        self.assertNotIn("<script>alert(1)</script>", html)
        # The escaped form must
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)

    def test_renders_iocs_section(self):
        path = self._file(b"x")
        ioc_data = {
            "path": path,
            "size_bytes": 1,
            "ips": [{"ip": "1.2.3.4", "scope": "public"}],
            "domains": ["evil.com"],
            "urls": ["https://evil.com/path"],
            "emails": [],
            "bitcoin": [],
            "ethereum": [],
            "monero": [],
            "registry_keys": [],
            "file_paths": [],
            "mutexes": [],
        }
        html = html_report.render_report(path, ioc_data=ioc_data)
        self.assertIn("Indicators of compromise", html)
        self.assertIn("1.2.3.4", html)
        self.assertIn("evil.com", html)
        self.assertIn("https://evil.com/path", html)

    def test_renders_strings_section(self):
        path = self._file(b"x")
        html = html_report.render_report(
            path, strings_data=["Hello World", "Test String"])
        self.assertIn("Hello World", html)
        self.assertIn("Test String", html)

    def test_renders_entropy_section(self):
        path = self._file(b"x")
        entropy_data = {
            "block_size": 4096,
            "blocks": [
                {"offset": 0, "entropy": 3.2, "rating": "medium"},
                {"offset": 4096, "entropy": 7.9, "rating": "packed"},
            ],
            "high_ranges": [{"offset": 4096, "length": 4096}],
        }
        html = html_report.render_report(path, entropy_data=entropy_data)
        self.assertIn("Entropy map", html)
        self.assertIn("packed", html)
        self.assertIn("High-entropy regions", html)

    def test_renders_yara_section(self):
        path = self._file(b"x")
        yara_results = [{
            "rule": "TestRule",
            "tags": ["malware"],
            "meta": {"author": "dj"},
            "string_matches": {"s1": [0, 16, 32]},
        }]
        html = html_report.render_report(path, yara_results=yara_results)
        self.assertIn("YARA-lite matches", html)
        self.assertIn("TestRule", html)
        self.assertIn("malware", html)
        self.assertIn("author", html)

    def test_triage_verdict_styling(self):
        path = self._file(b"x")
        html = html_report.render_report(path, triage_data={
            "verdict": "malicious",
            "detail": "packed PE, junk imports",
        })
        self.assertIn("verdict-malicious", html)

    def test_save_report_writes_file(self):
        path = self._file(b"x")
        out_fd, out_path = tempfile.mkstemp(suffix=".html")
        os.close(out_fd)
        self._paths.append(out_path)
        html = html_report.render_report(path)
        html_report.save_report(out_path, html)
        with open(out_path, encoding="utf-8") as f:
            content = f.read()
        self.assertIn("<!DOCTYPE html>", content)

    def test_missing_file_still_renders(self):
        # Even for a nonexistent file, the report shell renders
        html = html_report.render_report("/nonexistent/path")
        self.assertIn("<!DOCTYPE html>", html)
        self.assertIn("unknown", html)


if __name__ == "__main__":
    unittest.main()
