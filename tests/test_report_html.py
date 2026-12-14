import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from report_html import render_html, write_html


SAMPLE_SUMMARY = {
    "task_id": 42,
    "score": 8.4,
    "category": "file",
    "duration_seconds": 120,
    "signature_count": 1,
    "signatures": [{"name": "persistence_autorun", "severity": 3, "description": "Adds autorun key"}],
    "network_hosts": ["203.0.113.5"],
    "network_domains": ["bad.example"],
}


class RenderHtmlTests(unittest.TestCase):
    def test_includes_task_id_and_score(self):
        page = render_html(SAMPLE_SUMMARY)
        self.assertIn("42", page)
        self.assertIn("8.4", page)

    def test_includes_signature_name(self):
        page = render_html(SAMPLE_SUMMARY)
        self.assertIn("persistence_autorun", page)

    def test_includes_network_indicators(self):
        page = render_html(SAMPLE_SUMMARY)
        self.assertIn("203.0.113.5", page)
        self.assertIn("bad.example", page)

    def test_escapes_html_in_signature_description(self):
        malicious = dict(SAMPLE_SUMMARY, signatures=[
            {"name": "x", "severity": 1, "description": "<script>alert(1)</script>"}
        ])
        page = render_html(malicious)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_handles_empty_summary_gracefully(self):
        page = render_html({})
        self.assertIn("No signatures triggered", page)
        self.assertIn("none", page)

    def test_is_self_contained_html(self):
        page = render_html(SAMPLE_SUMMARY)
        self.assertTrue(page.strip().startswith("<!DOCTYPE html>"))
        self.assertNotIn("<script src=", page)
        self.assertNotIn('rel="stylesheet"', page)


class WriteHtmlTests(unittest.TestCase):
    def test_writes_file_and_creates_parent_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "reports" / "summary.html"
            result = write_html(SAMPLE_SUMMARY, dest)
            self.assertEqual(result, dest)
            self.assertTrue(dest.exists())
            self.assertIn("persistence_autorun", dest.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
