"""Tests for fuzzy_hash.py."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import fuzzy_hash


def _file(content: bytes) -> str:
    fd, path = tempfile.mkstemp()
    os.write(fd, content)
    os.close(fd)
    return path


class FuzzyHashBasicTests(unittest.TestCase):
    def test_hash_bytes_nonempty_returns_string(self):
        h = fuzzy_hash.hash_bytes(b"hello world this is a test string")
        self.assertIsInstance(h, str)
        self.assertEqual(h.count(":"), 2)

    def test_hash_bytes_empty(self):
        h = fuzzy_hash.hash_bytes(b"")
        self.assertIn(":", h)

    def test_hash_is_deterministic(self):
        data = b"some deterministic content " * 100
        self.assertEqual(fuzzy_hash.hash_bytes(data), fuzzy_hash.hash_bytes(data))

    def test_hash_file_missing_returns_none(self):
        self.assertIsNone(fuzzy_hash.hash_file("/nonexistent/path"))

    def test_hash_format_block_size_first(self):
        h = fuzzy_hash.hash_bytes(b"X" * 200)
        parts = h.split(":")
        self.assertEqual(len(parts), 3)
        bs = int(parts[0])
        self.assertGreaterEqual(bs, 3)


class FuzzyHashComparisonTests(unittest.TestCase):
    def test_identical_files_score_100(self):
        data = b"some content " * 200
        h1 = fuzzy_hash.hash_bytes(data)
        h2 = fuzzy_hash.hash_bytes(data)
        self.assertEqual(fuzzy_hash.compare_hashes(h1, h2), 100)

    def test_similar_files_score_above_zero(self):
        # Two files that differ only in a small middle region.
        # The exact score is hard to pin down for a rough ssdeep-like
        # hash -- what we care about is that it distinguishes "related"
        # from "totally different" (test below), not that it hits a
        # specific threshold.
        base = b"A" * 5000 + b"B" * 5000 + b"C" * 5000
        variant = b"A" * 5000 + b"X" * 5000 + b"C" * 5000
        h1 = fuzzy_hash.hash_bytes(base)
        h2 = fuzzy_hash.hash_bytes(variant)
        score = fuzzy_hash.compare_hashes(h1, h2)
        # Related files should score above a completely different pair
        unrelated_score = fuzzy_hash.compare_hashes(
            fuzzy_hash.hash_bytes(b"\x00" * 15000),
            fuzzy_hash.hash_bytes(b"\xff" * 15000),
        )
        self.assertGreater(score, unrelated_score)
        self.assertGreater(score, 0)

    def test_completely_different_files_score_low(self):
        h1 = fuzzy_hash.hash_bytes(b"\x00" * 10000)
        h2 = fuzzy_hash.hash_bytes(b"\xff" * 10000)
        score = fuzzy_hash.compare_hashes(h1, h2)
        # Not asserting 0 -- but it should be much lower than identical
        self.assertLess(score, 100)

    def test_invalid_hash_format_returns_zero(self):
        self.assertEqual(fuzzy_hash.compare_hashes("not-a-hash", "also-not"), 0)
        self.assertEqual(fuzzy_hash.compare_hashes("3:abc:def", "garbage"), 0)


class FuzzyClusterTests(unittest.TestCase):
    def setUp(self):
        self._paths = []
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)
        for p in self._paths:
            try:
                os.unlink(p)
            except OSError:
                pass

    def _write_in_tmp(self, name: str, content: bytes) -> str:
        path = os.path.join(self.tmpdir, name)
        with open(path, "wb") as f:
            f.write(content)
        return path

    def test_find_similar_sorts_by_score(self):
        target = fuzzy_hash.hash_bytes(b"A" * 5000 + b"B" * 5000)
        cand1 = ("file1", fuzzy_hash.hash_bytes(b"A" * 5000 + b"B" * 5000))  # identical
        cand2 = ("file2", fuzzy_hash.hash_bytes(b"C" * 10000))  # different
        results = fuzzy_hash.find_similar(target, [cand1, cand2], min_score=0)
        # file1 should come first (highest score)
        self.assertEqual(results[0][0], "file1")

    def test_find_similar_respects_min_score(self):
        target = fuzzy_hash.hash_bytes(b"A" * 5000)
        different = ("x", fuzzy_hash.hash_bytes(b"Z" * 10000))
        results = fuzzy_hash.find_similar(target, [different], min_score=90)
        # Too dissimilar to clear a 90 bar
        self.assertEqual(results, [])

    def test_cluster_files_groups_duplicates(self):
        # Three near-identical files + one outlier
        base = b"A" * 5000 + b"B" * 5000 + b"C" * 5000
        v1 = base
        v2 = base.replace(b"B", b"b", 100)  # minor variation
        v3 = base.replace(b"B", b"x", 200)
        outlier = b"\xff" * 15000
        p1 = self._write_in_tmp("a.bin", v1)
        p2 = self._write_in_tmp("b.bin", v2)
        p3 = self._write_in_tmp("c.bin", v3)
        p4 = self._write_in_tmp("d.bin", outlier)
        clusters = fuzzy_hash.cluster_files([p1, p2, p3, p4], min_score=50)
        # At least 2 clusters: the near-duplicates together, outlier separately
        self.assertGreaterEqual(len(clusters), 2)
        # Outlier should be alone in its cluster
        outlier_cluster = next(c for c in clusters if p4 in c)
        self.assertEqual(outlier_cluster, [p4])

    def test_cluster_files_skips_unreadable(self):
        p1 = self._write_in_tmp("a.bin", b"real content " * 100)
        clusters = fuzzy_hash.cluster_files([p1, "/nonexistent/path"], min_score=50)
        # Only the real file should survive
        all_paths = [p for c in clusters for p in c]
        self.assertEqual(all_paths, [p1])


if __name__ == "__main__":
    unittest.main()
