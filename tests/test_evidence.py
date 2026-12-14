import hashlib
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from evidence import (
    EvidenceConfig, EvidenceStore, EvidenceError, sha256_file, stage_iso_readonly,
    run_canary, quarantine_file,
)


class Sha256Tests(unittest.TestCase):
    def test_matches_hashlib(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.bin"
            payload = b"not actually malware, just test bytes" * 1000
            path.write_bytes(payload)
            self.assertEqual(sha256_file(path), hashlib.sha256(payload).hexdigest())

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            sha256_file(Path("/no/such/file"))


class EvidenceStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = EvidenceStore(EvidenceConfig(root=Path(self.tmp.name) / "evidence"))

    def tearDown(self):
        self.tmp.cleanup()

    def _submit(self, content: bytes, name: str = "sample.bin"):
        path = Path(self.tmp.name) / name
        path.write_bytes(content)
        return self.store.record_submission(path)

    def test_record_submission_never_copies_file_bytes(self):
        record = self._submit(b"hello world")
        run_dir = self.store.config.root / record["run_id"]
        files = list(run_dir.iterdir())
        self.assertEqual([f.name for f in files], ["record.json"])

    def test_record_submission_missing_file_raises(self):
        with self.assertRaises(EvidenceError):
            self.store.record_submission(Path(self.tmp.name) / "nope.bin")

    def test_hash_is_correct_in_record(self):
        record = self._submit(b"abc123")
        self.assertEqual(record["sha256"], hashlib.sha256(b"abc123").hexdigest())
        self.assertEqual(record["size_bytes"], len(b"abc123"))
        self.assertFalse(record["host_copy_made"])

    def test_quota_prunes_oldest_runs_by_count(self):
        store = EvidenceStore(EvidenceConfig(root=self.store.config.root, max_runs=2, max_total_bytes=10**9))
        for i in range(4):
            path = Path(self.tmp.name) / f"s{i}.bin"
            path.write_bytes(f"payload-{i}".encode())
            store.record_submission(path)
        self.assertEqual(len(store.run_ids()), 2)

    def test_quota_prunes_by_total_bytes(self):
        store = EvidenceStore(EvidenceConfig(root=self.store.config.root, max_runs=1000, max_total_bytes=1))
        path = Path(self.tmp.name) / "big.bin"
        path.write_bytes(b"x" * 100)
        store.record_submission(path)
        # record.json itself exceeds 1 byte, so enforcement should have pruned it immediately.
        self.assertLessEqual(store.total_bytes(), 1 or store.total_bytes() == 0)


class StageIsoTests(unittest.TestCase):
    def test_copies_and_marks_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "sample.iso"
            source.write_bytes(b"iso bytes")
            staging = Path(tmp) / "staging"
            dest = stage_iso_readonly(source, staging)
            self.assertTrue(dest.exists())
            self.assertEqual(dest.read_bytes(), b"iso bytes")
            self.assertFalse(dest.stat().st_mode & 0o222, "destination should not be writable")

    def test_refuses_to_overwrite_existing(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "sample.iso"
            source.write_bytes(b"iso bytes")
            staging = Path(tmp) / "staging"
            stage_iso_readonly(source, staging)
            with self.assertRaises(EvidenceError):
                stage_iso_readonly(source, staging)

    def test_missing_source_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(EvidenceError):
                stage_iso_readonly(Path(tmp) / "nope.iso", Path(tmp) / "staging")


class QuarantineFileTests(unittest.TestCase):
    def test_moves_file_appends_vir_and_makes_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "suspicious.exe"
            source.write_bytes(b"not actually malware, just test bytes")
            quarantine_root = Path(tmp) / "quarantine"
            record = quarantine_file(source, quarantine_root)
            self.assertFalse(source.exists(), "original should be moved, not left in place")
            dest = Path(record["quarantined_path"])
            self.assertTrue(dest.name.endswith(".vir"))
            self.assertTrue(dest.exists())
            self.assertFalse(dest.stat().st_mode & 0o222, "quarantined file should not be writable")
            self.assertEqual(record["sha256"], hashlib.sha256(b"not actually malware, just test bytes").hexdigest())
            self.assertTrue(record["original_removed"])
            # A sidecar record is written next to the quarantined file.
            self.assertTrue((quarantine_root / (dest.name + ".json")).exists())

    def test_keep_original_copies_instead_of_moving(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "suspicious.exe"
            source.write_bytes(b"payload")
            record = quarantine_file(source, Path(tmp) / "quarantine", keep_original=True)
            self.assertTrue(source.exists(), "original should remain when keep_original=True")
            self.assertFalse(record["original_removed"])

    def test_missing_source_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(EvidenceError):
                quarantine_file(Path(tmp) / "nope.exe", Path(tmp) / "quarantine")

    def test_degrades_gracefully_with_no_archiver(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "suspicious.exe"
            source.write_bytes(b"payload")
            # A nonexistent "archiver" forces the FileNotFoundError path --
            # quarantine must still succeed, just without a zip copy.
            record = quarantine_file(source, Path(tmp) / "quarantine",
                                      zip_tool=str(Path(tmp) / "no-such-zip-tool"))
            self.assertIsNone(record["zip_path"])
            self.assertIsNone(record["zip_tool_used"])
            self.assertTrue(Path(record["quarantined_path"]).exists())

    def test_creates_password_protected_zip_when_tool_available(self):
        import shutil as _shutil
        if not _shutil.which("zip") and not _shutil.which("7z"):
            self.skipTest("no zip/7z CLI available in this environment")
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "suspicious.exe"
            source.write_bytes(b"payload")
            record = quarantine_file(source, Path(tmp) / "quarantine")
            self.assertIsNotNone(record["zip_path"])
            self.assertTrue(Path(record["zip_path"]).exists())
            self.assertEqual(record["zip_password"], "infected")

    def test_name_collision_does_not_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            quarantine_root = Path(tmp) / "quarantine"
            first_source = Path(tmp) / "suspicious.exe"
            first_source.write_bytes(b"first payload")
            first = quarantine_file(first_source, quarantine_root)

            second_source = Path(tmp) / "suspicious.exe"
            second_source.write_bytes(b"second, different payload")
            second = quarantine_file(second_source, quarantine_root)

            self.assertNotEqual(first["quarantined_path"], second["quarantined_path"])
            self.assertTrue(Path(first["quarantined_path"]).exists())
            self.assertTrue(Path(second["quarantined_path"]).exists())


class CanaryTests(unittest.TestCase):
    def test_canary_passes_and_leaves_a_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(EvidenceConfig(root=Path(tmp) / "evidence"))
            record = run_canary(store)
            self.assertTrue(record["canary_passed"])
            self.assertEqual(record["note"], "canary")
            self.assertEqual(len(store.run_ids()), 1)


if __name__ == "__main__":
    unittest.main()
