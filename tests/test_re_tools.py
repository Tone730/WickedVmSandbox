#!/usr/bin/env python3
"""Tests for re_tools.py -- strings, hexdump, entropy-map."""

import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from re_tools import extract_strings, hexdump, entropy_map


class ExtractStringsTests(unittest.TestCase):
    def test_finds_ascii_strings(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.bin"
            p.write_bytes(b"\x00\x00hello world\x00more text here\xff\xff")
            result = extract_strings(p, min_length=5, encoding="ascii")
            self.assertTrue(result["ok"])
            self.assertIn("hello world", result["strings"])
            self.assertIn("more text here", result["strings"])

    def test_respects_min_length(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.bin"
            p.write_bytes(b"\x00short\x00much longer string here\x00")
            result = extract_strings(p, min_length=10)
            self.assertNotIn("short", result["strings"])
            self.assertIn("much longer string here", result["strings"])

    def test_finds_utf16le_strings(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.bin"
            # "hello" in UTF-16LE: h\x00e\x00l\x00l\x00o\x00
            utf16_hello = "hello".encode("utf-16le")
            p.write_bytes(b"\xff\xff" + utf16_hello + b"\xff\xff")
            result = extract_strings(p, min_length=5, encoding="utf-16le")
            self.assertIn("hello", result["strings"])

    def test_both_encoding_dedupes(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.bin"
            p.write_bytes(b"hello ASCII text")
            result = extract_strings(p, min_length=5, encoding="both")
            # Only one "hello ASCII text" even though it could match both
            # (it'll only match ASCII; UTF-16 pass won't find it)
            ascii_count = sum(
                1 for s in result["strings"] if s == "hello ASCII text")
            self.assertEqual(ascii_count, 1)

    def test_rejects_bad_min_length(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.bin"
            p.write_bytes(b"xx")
            self.assertFalse(extract_strings(p, min_length=0)["ok"])
            self.assertFalse(extract_strings(p, min_length=1000)["ok"])

    def test_rejects_bad_encoding(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.bin"
            p.write_bytes(b"xx")
            self.assertFalse(extract_strings(p, encoding="ebcdic")["ok"])

    def test_missing_file_reported(self):
        self.assertFalse(extract_strings(Path("/nope/missing"))["ok"])

    def test_max_results_caps(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.bin"
            # 1000 distinct 5-char strings each followed by NUL
            body = b"\x00".join(f"AAA{i:04d}".encode() for i in range(1000))
            p.write_bytes(body)
            result = extract_strings(p, min_length=5, encoding="ascii",
                                     max_results=50)
            self.assertLessEqual(len(result["strings"]), 50)
            self.assertTrue(result["truncated"])


class HexdumpTests(unittest.TestCase):
    def test_basic_dump(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.bin"
            p.write_bytes(b"ABCDEFGHIJKLMNOP")  # exactly 16 bytes
            result = hexdump(p, offset=0, length=16)
            self.assertTrue(result["ok"])
            self.assertEqual(len(result["lines"]), 1)
            self.assertIn("41 42 43", result["lines"][0])  # A B C in hex
            self.assertIn("|ABCDEFGHIJKLMNOP|", result["lines"][0])

    def test_offset_seek(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.bin"
            p.write_bytes(b"first16bytes..." + b"second16bytes..")
            result = hexdump(p, offset=15, length=16)
            self.assertTrue(result["ok"])
            self.assertEqual(result["offset"], 15)

    def test_rejects_offset_past_eof(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.bin"
            p.write_bytes(b"x" * 16)
            result = hexdump(p, offset=1000, length=16)
            self.assertFalse(result["ok"])
            self.assertIn("past file size", result["error"])

    def test_rejects_negative_offset(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.bin"
            p.write_bytes(b"x")
            self.assertFalse(hexdump(p, offset=-1)["ok"])

    def test_rejects_oversize_length(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.bin"
            p.write_bytes(b"x")
            self.assertFalse(hexdump(p, length=20 * 1024 * 1024)["ok"])

    def test_width_choices(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.bin"
            p.write_bytes(b"A" * 32)
            # width 8 -> 4 lines; width 32 -> 1 line
            r8 = hexdump(p, length=32, width=8)
            r32 = hexdump(p, length=32, width=32)
            self.assertEqual(len(r8["lines"]), 4)
            self.assertEqual(len(r32["lines"]), 1)

    def test_rejects_bad_width(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.bin"
            p.write_bytes(b"x")
            self.assertFalse(hexdump(p, width=13)["ok"])

    def test_missing_file(self):
        self.assertFalse(hexdump(Path("/nope"))["ok"])


class EntropyMapTests(unittest.TestCase):
    def test_uniform_data_is_low_entropy(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.bin"
            p.write_bytes(b"\x00" * 8192)
            result = entropy_map(p, block_size=4096)
            self.assertTrue(result["ok"])
            for block in result["blocks"]:
                self.assertEqual(block["rating"], "low")

    def test_random_data_is_high_entropy(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.bin"
            p.write_bytes(os.urandom(8192))
            result = entropy_map(p, block_size=4096)
            self.assertTrue(result["ok"])
            for block in result["blocks"]:
                self.assertIn(block["rating"], ("high", "packed"))

    def test_mixed_reports_high_ranges(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.bin"
            # low + high + low
            p.write_bytes(
                b"\x00" * 4096 + os.urandom(4096) + b"\x00" * 4096)
            result = entropy_map(p, block_size=4096)
            self.assertTrue(result["ok"])
            self.assertEqual(len(result["high_ranges"]), 1)
            self.assertEqual(result["high_ranges"][0]["start"], 4096)

    def test_missing_file(self):
        self.assertFalse(entropy_map(Path("/nope"))["ok"])

    def test_rejects_bad_block_size(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.bin"
            p.write_bytes(b"x")
            self.assertFalse(entropy_map(p, block_size=0)["ok"])
            self.assertFalse(entropy_map(p, block_size=10 * 1024 * 1024)["ok"])


if __name__ == "__main__":
    unittest.main()
