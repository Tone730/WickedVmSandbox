import json
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from report_summary import ReportSummaryError, summarize


SAMPLE_REPORT = {
    "info": {"id": 42, "score": 8.4, "category": "file", "duration": 120},
    "signatures": [
        {"name": "persistence_autorun", "severity": 3, "description": "Adds autorun key"},
        {"name": "network_http", "severity": 1, "description": "Makes an HTTP request"},
    ],
    "network": {
        "hosts": [{"ip": "203.0.113.5"}, {"ip": "203.0.113.5"}, {"ip": "198.51.100.2"}],
        "domains": [{"domain": "bad.example"}, {"domain": "bad.example"}],
    },
    "dropped": [{"name": "payload.exe", "sha256": "deadbeef"}],
}


class SummarizeTests(unittest.TestCase):
    def test_missing_report_raises(self):
        with self.assertRaises(ReportSummaryError):
            summarize(Path("/no/such/report.json"))

    def test_invalid_json_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text("not json {{{", encoding="utf-8")
            with self.assertRaises(ReportSummaryError):
                summarize(path)

    def test_extracts_score_and_signatures(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cape-42.json"
            path.write_text(json.dumps(SAMPLE_REPORT), encoding="utf-8")
            summary = summarize(path)
            self.assertEqual(summary["task_id"], 42)
            self.assertEqual(summary["score"], 8.4)
            self.assertEqual(summary["signature_count"], 2)
            self.assertEqual(summary["signatures"][0]["name"], "persistence_autorun")  # higher severity first

    def test_dedupes_and_sorts_network_indicators(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cape-42.json"
            path.write_text(json.dumps(SAMPLE_REPORT), encoding="utf-8")
            summary = summarize(path)
            self.assertEqual(summary["network_hosts"], ["198.51.100.2", "203.0.113.5"])
            self.assertEqual(summary["network_domains"], ["bad.example"])

    def test_never_surfaces_dropped_file_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cape-42.json"
            path.write_text(json.dumps(SAMPLE_REPORT), encoding="utf-8")
            summary = summarize(path)
            self.assertNotIn("dropped", summary)
            self.assertNotIn("deadbeef", json.dumps(summary))

    def test_tolerates_missing_sections(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cape-1.json"
            path.write_text(json.dumps({"info": {"id": 1}}), encoding="utf-8")
            summary = summarize(path)
            self.assertEqual(summary["signature_count"], 0)
            self.assertEqual(summary["network_hosts"], [])


if __name__ == "__main__":
    unittest.main()
