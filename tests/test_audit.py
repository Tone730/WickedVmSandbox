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


if __name__ == "__main__":
    unittest.main()
