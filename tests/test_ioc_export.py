import json
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ioc_export import IocExportError, export, to_flat_list, to_misp_event


SAMPLE_SUMMARY = {
    "task_id": 42,
    "score": 8.4,
    "network_hosts": ["203.0.113.5", "198.51.100.2"],
    "network_domains": ["bad.example"],
}


class ToMispEventTests(unittest.TestCase):
    def test_builds_attributes_for_hosts_and_domains(self):
        event = to_misp_event(SAMPLE_SUMMARY)
        attrs = event["Event"]["Attribute"]
        types = {(a["type"], a["value"]) for a in attrs}
        self.assertIn(("ip-dst", "203.0.113.5"), types)
        self.assertIn(("ip-dst", "198.51.100.2"), types)
        self.assertIn(("domain", "bad.example"), types)

    def test_info_defaults_to_task_id(self):
        event = to_misp_event(SAMPLE_SUMMARY)
        self.assertIn("42", event["Event"]["info"])

    def test_empty_summary_yields_no_attributes(self):
        event = to_misp_event({})
        self.assertEqual(event["Event"]["Attribute"], [])


class ToFlatListTests(unittest.TestCase):
    def test_combines_hosts_then_domains(self):
        self.assertEqual(
            to_flat_list(SAMPLE_SUMMARY),
            ["203.0.113.5", "198.51.100.2", "bad.example"],
        )


class ExportTests(unittest.TestCase):
    def test_misp_format_writes_valid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "iocs.json"
            export(SAMPLE_SUMMARY, dest, fmt="misp")
            data = json.loads(dest.read_text(encoding="utf-8"))
            self.assertIn("Event", data)

    def test_flat_format_writes_one_per_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "iocs.txt"
            export(SAMPLE_SUMMARY, dest, fmt="flat")
            lines = dest.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 3)

    def test_unknown_format_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "iocs.json"
            with self.assertRaises(IocExportError):
                export(SAMPLE_SUMMARY, dest, fmt="stix-ng")

    def test_never_includes_non_network_fields(self):
        summary_with_extra = dict(SAMPLE_SUMMARY, dropped_file_hash="deadbeef")
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "iocs.json"
            export(summary_with_extra, dest, fmt="misp")
            self.assertNotIn("deadbeef", dest.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
