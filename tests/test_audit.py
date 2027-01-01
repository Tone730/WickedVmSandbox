import json
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from audit import AuditLog


class AuditLogTests(unittest.TestCase):
    def test_log_creates_dir_and_appends_json_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp) / "logs"
            log = AuditLog(log_dir)
            log.log("create", name="SL-demo", network="isolated")
            log.log("destroy", name="SL-demo")
            self.assertTrue(log.path.exists())
            lines = log.path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            first = json.loads(lines[0])
            self.assertEqual(first["action"], "create")
            self.assertEqual(first["name"], "SL-demo")
            self.assertIn("utc", first)

    def test_scrubs_secret_looking_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp) / "logs")
            entry = log.log("cape_submit", task_id=5, api_key="super-secret", password="hunter2",
                             auth_token="abc", note="fine")
            self.assertNotIn("api_key", entry)
            self.assertNotIn("password", entry)
            self.assertNotIn("auth_token", entry)
            self.assertEqual(entry["note"], "fine")
            # Also verify nothing leaked into the file on disk.
            on_disk = log.path.read_text(encoding="utf-8")
            self.assertNotIn("super-secret", on_disk)
            self.assertNotIn("hunter2", on_disk)

    def test_tail_returns_most_recent_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp) / "logs")
            for i in range(5):
                log.log("start", name=f"SL-{i}")
            recent = log.tail(limit=2)
            self.assertEqual(len(recent), 2)
            self.assertEqual(recent[-1]["name"], "SL-4")

    def test_tail_on_missing_log_returns_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp) / "logs")
            self.assertEqual(log.tail(), [])

    def test_rotates_when_over_max_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp) / "logs"
            log = AuditLog(log_dir, max_bytes=200)
            for i in range(30):
                log.log("start", name=f"SL-{i}", note="padding-to-grow-the-line")
            rotated = log_dir / "audit.jsonl.1"
            self.assertTrue(rotated.exists(), "expected a rotated .1 file once over max_bytes")
            # The live file should never be allowed to grow past roughly one
            # rotation's worth past the threshold.
            self.assertLess(log.path.stat().st_size, 2000)

    def test_rotation_disabled_when_max_bytes_non_positive(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp) / "logs"
            log = AuditLog(log_dir, max_bytes=0)
            for i in range(20):
                log.log("start", name=f"SL-{i}")
            self.assertFalse((log_dir / "audit.jsonl.1").exists())


class AuditSearchTests(unittest.TestCase):
    """Filter audit records by action / VM / time range."""

    def _populate(self, log):
        # Craft records with controlled utc strings so time-range tests
        # are deterministic. log.log() overrides utc with now(), so
        # write raw JSONL instead.
        records = [
            {"utc": "2027-01-01T08:00:00+00:00", "action": "create", "name": "SL-a"},
            {"utc": "2027-01-01T08:15:00+00:00", "action": "start", "name": "SL-a"},
            {"utc": "2027-01-01T09:00:00+00:00", "action": "create", "name": "SL-b"},
            {"utc": "2027-01-01T09:30:00+00:00", "action": "destroy", "name": "SL-a"},
            {"utc": "2027-01-01T10:00:00+00:00", "action": "panic"},
        ]
        log.log_dir.mkdir(parents=True, exist_ok=True)
        log.path.write_text(
            "\n".join(json.dumps(r, sort_keys=True) for r in records) + "\n",
            encoding="utf-8")

    def test_search_by_action(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp))
            self._populate(log)
            results = log.search(action="create")
            self.assertEqual(len(results), 2)
            self.assertTrue(all(r["action"] == "create" for r in results))

    def test_search_by_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp))
            self._populate(log)
            results = log.search(name="SL-a")
            self.assertEqual(len(results), 3)
            self.assertTrue(all(r.get("name") == "SL-a" for r in results))

    def test_search_by_time_range(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp))
            self._populate(log)
            results = log.search(
                since_utc="2027-01-01T09:00:00+00:00",
                until_utc="2027-01-01T09:45:00+00:00")
            self.assertEqual(len(results), 2)
            actions = sorted(r["action"] for r in results)
            self.assertEqual(actions, ["create", "destroy"])

    def test_search_combined_filters(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp))
            self._populate(log)
            results = log.search(action="create", name="SL-a")
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["name"], "SL-a")
            self.assertEqual(results[0]["action"], "create")

    def test_search_newest_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp))
            self._populate(log)
            results = log.search()
            # Newest first
            self.assertEqual(results[0]["action"], "panic")
            self.assertEqual(results[-1]["action"], "create")

    def test_search_no_matches_returns_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp))
            self._populate(log)
            self.assertEqual(log.search(action="never-existed"), [])

    def test_search_rejects_bad_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp))
            with self.assertRaises(ValueError):
                log.search(limit=-1)
            with self.assertRaises(ValueError):
                log.search(limit="not-a-number")

    def test_search_reads_rotated_tier(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp)
            log = AuditLog(log_dir)
            # Populate rotated tier
            log_dir.mkdir(parents=True, exist_ok=True)
            (log_dir / "audit.jsonl.1").write_text(
                json.dumps({"utc": "2027-01-01T07:00:00+00:00",
                            "action": "old-rotated"}) + "\n",
                encoding="utf-8")
            # And populate current
            log.log("new-current", name="SL-a")
            results = log.search()
            actions = [r["action"] for r in results]
            self.assertIn("old-rotated", actions)
            self.assertIn("new-current", actions)


class AuditStatsTests(unittest.TestCase):
    """Audit-log aggregation for `audit-stats`."""

    def _populate(self, log):
        records = [
            {"utc": "2027-01-01T08:00:00+00:00", "action": "create", "name": "SL-a"},
            {"utc": "2027-01-01T08:05:00+00:00", "action": "start", "name": "SL-a"},
            {"utc": "2027-01-01T08:15:00+00:00", "action": "create", "name": "SL-b"},
            {"utc": "2027-01-01T08:30:00+00:00", "action": "panic"},
            {"utc": "2027-01-01T09:00:00+00:00", "action": "create", "name": "SL-c"},
            {"utc": "2027-01-01T09:15:00+00:00", "action": "destroy", "name": "SL-a"},
        ]
        log.log_dir.mkdir(parents=True, exist_ok=True)
        log.path.write_text(
            "\n".join(json.dumps(r, sort_keys=True) for r in records) + "\n",
            encoding="utf-8")

    def test_total_and_by_action(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp))
            self._populate(log)
            stats = log.stats()
            self.assertEqual(stats["total"], 6)
            self.assertEqual(stats["by_action"]["create"], 3)
            self.assertEqual(stats["by_action"]["panic"], 1)

    def test_by_name_skips_records_without_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp))
            self._populate(log)
            stats = log.stats()
            # panic had no name, so only 5 records contribute to by_name
            self.assertEqual(sum(stats["by_name"].values()), 5)
            self.assertEqual(stats["by_name"]["SL-a"], 3)

    def test_first_last_utc(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp))
            self._populate(log)
            stats = log.stats()
            self.assertEqual(stats["first_utc"], "2027-01-01T08:00:00+00:00")
            self.assertEqual(stats["last_utc"], "2027-01-01T09:15:00+00:00")

    def test_rate_per_hour(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp))
            self._populate(log)
            stats = log.stats()
            # 6 records across 75 min = 4.8/hour
            self.assertGreater(stats["rate_per_hour"], 4.0)
            self.assertLess(stats["rate_per_hour"], 6.0)

    def test_by_hour_buckets(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp))
            self._populate(log)
            stats = log.stats()
            # 4 records in 08:xx hour, 2 in 09:xx
            self.assertEqual(stats["by_hour_utc"]["2027-01-01T08"], 4)
            self.assertEqual(stats["by_hour_utc"]["2027-01-01T09"], 2)

    def test_filters_narrow_stats(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp))
            self._populate(log)
            stats = log.stats(name="SL-a")
            self.assertEqual(stats["total"], 3)

    def test_empty_log_returns_zero_total(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp))
            stats = log.stats()
            self.assertEqual(stats["total"], 0)
            self.assertIsNone(stats["first_utc"])


class AuditExportTests(unittest.TestCase):
    def _populate(self, log):
        records = [
            {"utc": "2027-01-01T08:00:00+00:00", "action": "create",
             "name": "SL-a", "network": "isolated"},
            {"utc": "2027-01-01T09:00:00+00:00", "action": "destroy",
             "name": "SL-a"},
        ]
        log.log_dir.mkdir(parents=True, exist_ok=True)
        log.path.write_text(
            "\n".join(json.dumps(r, sort_keys=True) for r in records) + "\n",
            encoding="utf-8")

    def test_export_jsonl_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp))
            self._populate(log)
            out = Path(tmp) / "out.jsonl"
            result = log.export_jsonl(out)
            self.assertEqual(result["records"], 2)
            lines = out.read_text().splitlines()
            self.assertEqual(len(lines), 2)
            for line in lines:
                self.assertIn("action", json.loads(line))

    def test_export_jsonl_filtered(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp))
            self._populate(log)
            out = Path(tmp) / "out.jsonl"
            result = log.export_jsonl(out, action="destroy")
            self.assertEqual(result["records"], 1)

    def test_export_csv_has_header_and_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp))
            self._populate(log)
            out = Path(tmp) / "out.csv"
            result = log.export_csv(out)
            self.assertEqual(result["records"], 2)
            csv_text = out.read_text().splitlines()
            # First two columns are always utc,action
            self.assertTrue(csv_text[0].startswith("utc,action"))
            # Data rows
            self.assertEqual(len(csv_text), 3)

    def test_export_csv_serializes_nested_values(self):
        import csv as _csv
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp))
            log_dir = Path(tmp)
            log_dir.mkdir(exist_ok=True)
            # A record with nested data
            log.path.write_text(
                json.dumps({"utc": "2027-01-01T08:00:00+00:00",
                            "action": "x", "nested": {"a": 1}}) + "\n",
                encoding="utf-8")
            out = Path(tmp) / "out.csv"
            log.export_csv(out)
            # Read back through csv: the nested cell is a JSON string
            with out.open() as handle:
                rows = list(_csv.DictReader(handle))
            self.assertEqual(len(rows), 1)
            self.assertEqual(json.loads(rows[0]["nested"]), {"a": 1})


if __name__ == "__main__":
    unittest.main()
