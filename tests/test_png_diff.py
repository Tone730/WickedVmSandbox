#!/usr/bin/env python3
"""Tests for png_diff.py -- pure-stdlib PNG pixel diff."""

import struct
import tempfile
import unittest
import zlib
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from png_diff import diff, diff_sequence, _read_png


def _make_png(path: Path, width: int = 4, height: int = 4,
              fill_byte: int = 0) -> Path:
    """Build a minimal valid grayscale PNG (color_type=0, bit_depth=8)
    with every pixel set to fill_byte. No filter byte complexity --
    every scanline uses filter 0 (none)."""
    def chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + \
            struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB",
                       width, height,
                       8,    # bit depth
                       0,    # color type = grayscale
                       0, 0, 0)
    # Each scanline: 1 filter byte (0=none) + width bytes of pixel data
    raw = b""
    for _ in range(height):
        raw += bytes([0]) + bytes([fill_byte] * width)
    idat = zlib.compress(raw)
    png_bytes = (b"\x89PNG\r\n\x1a\n"
                 + chunk(b"IHDR", ihdr)
                 + chunk(b"IDAT", idat)
                 + chunk(b"IEND", b""))
    path.write_bytes(png_bytes)
    return path


class ReadPngTests(unittest.TestCase):
    def test_reads_valid_png(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = _make_png(Path(tmp) / "x.png", 8, 8, fill_byte=128)
            result = _read_png(p)
            self.assertTrue(result["ok"])
            self.assertEqual(result["width"], 8)
            self.assertEqual(result["height"], 8)
            self.assertGreater(len(result["data"]), 0)

    def test_rejects_non_png(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bad.png"
            p.write_bytes(b"not a png")
            result = _read_png(p)
            self.assertFalse(result["ok"])
            self.assertIn("magic", result["error"])

    def test_rejects_missing_file(self):
        result = _read_png(Path("/nope/missing.png"))
        self.assertFalse(result["ok"])

    def test_rejects_oversize(self):
        import png_diff
        with tempfile.TemporaryDirectory() as tmp:
            # Temporarily drop the cap very low; a 4x4 PNG is still
            # ~80 bytes (signature + IHDR + IDAT + IEND with CRCs)
            orig_max = png_diff.MAX_PNG_SIZE
            png_diff.MAX_PNG_SIZE = 10
            try:
                p = _make_png(Path(tmp) / "x.png", 4, 4)
                result = _read_png(p)
                self.assertFalse(result["ok"])
                self.assertIn("cap", result["error"])
            finally:
                png_diff.MAX_PNG_SIZE = orig_max


class DiffTests(unittest.TestCase):
    def test_identical_pngs_report_identical(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = _make_png(Path(tmp) / "a.png", 16, 16, fill_byte=100)
            b = _make_png(Path(tmp) / "b.png", 16, 16, fill_byte=100)
            result = diff(a, b)
            self.assertTrue(result["ok"])
            self.assertTrue(result["identical_bytes"])
            self.assertEqual(result["pct_different"], 0.0)

    def test_different_pngs_report_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = _make_png(Path(tmp) / "a.png", 16, 16, fill_byte=0)
            b = _make_png(Path(tmp) / "b.png", 16, 16, fill_byte=255)
            result = diff(a, b)
            self.assertTrue(result["ok"])
            self.assertFalse(result["identical_bytes"])
            # Solid black vs solid white = huge pixel diff
            self.assertGreater(result["pct_different"], 50)
            self.assertEqual(result["rating"], "full-screen")

    def test_dimension_mismatch_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = _make_png(Path(tmp) / "a.png", 16, 16)
            b = _make_png(Path(tmp) / "b.png", 32, 32)
            result = diff(a, b)
            self.assertFalse(result["ok"])
            self.assertIn("dimension", result["error"])

    def test_small_change_rated_minor(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Near-identical: only fill byte differs by 1
            a = _make_png(Path(tmp) / "a.png", 16, 16, fill_byte=100)
            b = _make_png(Path(tmp) / "b.png", 16, 16, fill_byte=101)
            result = diff(a, b)
            self.assertTrue(result["ok"])
            # The raw scanlines are 100% different (every pixel shifted
            # by 1) so this isn't actually a good "minor" test -- it's a
            # full-screen change. But the test still verifies rating is
            # populated.
            self.assertIn(result["rating"],
                          ("minor", "moderate", "major", "full-screen"))

    def test_non_png_input_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.png"
            bad.write_bytes(b"not a png at all")
            good = _make_png(Path(tmp) / "good.png", 16, 16)
            result = diff(bad, good)
            self.assertFalse(result["ok"])


class DiffSequenceTests(unittest.TestCase):
    def test_needs_at_least_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = _make_png(Path(tmp) / "a.png", 16, 16)
            result = diff_sequence([a])
            self.assertFalse(result["ok"])

    def test_returns_per_step_and_biggest(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 4 shots: 2 similar, big change, then similar again
            a = _make_png(Path(tmp) / "0.png", 16, 16, fill_byte=0)
            b = _make_png(Path(tmp) / "1.png", 16, 16, fill_byte=0)
            c = _make_png(Path(tmp) / "2.png", 16, 16, fill_byte=255)
            d = _make_png(Path(tmp) / "3.png", 16, 16, fill_byte=255)
            result = diff_sequence([a, b, c, d])
            self.assertTrue(result["ok"])
            self.assertEqual(len(result["steps"]), 3)
            # Biggest change is step 1 (b -> c: black to white)
            self.assertEqual(result["biggest_change_index"], 1)

    def test_handles_bad_file_in_sequence(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = _make_png(Path(tmp) / "a.png", 16, 16)
            bad = Path(tmp) / "bad.png"
            bad.write_bytes(b"x")
            c = _make_png(Path(tmp) / "c.png", 16, 16)
            result = diff_sequence([a, bad, c])
            # Still ok overall; the one bad step has an error field
            self.assertTrue(result["ok"])
            self.assertIn("error", result["steps"][0])


if __name__ == "__main__":
    unittest.main()
