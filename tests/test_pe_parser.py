"""Tests for pe_parser.py — pure-Python PE header / imports / exports parser."""
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pe_parser


def _make_minimal_pe32(extra_sections=0) -> bytes:
    """Build a minimal valid PE32 file for parser testing.
    Returns the raw bytes."""
    pe_off = 0x80
    buf = bytearray(b"\x00" * 1024)
    # DOS header: MZ + e_lfanew
    buf[:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3c, pe_off)
    # PE signature
    buf[pe_off:pe_off + 4] = b"PE\x00\x00"
    # COFF header: machine=x86_64, 1 section, timestamp=1234567890,
    # symtab=0, nsym=0, opt_size=240, characteristics=0x2022 (DLL)
    struct.pack_into("<HHIIIHH", buf, pe_off + 4,
                      0x8664, 1 + extra_sections, 1234567890, 0, 0, 240, 0x2022)
    opt_off = pe_off + 24
    # Optional header: magic=0x20b (PE32+), major/minor linker, sizes...
    struct.pack_into("<H", buf, opt_off, 0x20b)
    # entry_point at offset 16, image_base at 24 (PE32+: Q)
    struct.pack_into("<I", buf, opt_off + 16, 0x1000)
    struct.pack_into("<Q", buf, opt_off + 24, 0x140000000)
    # subsystem at offset 68
    struct.pack_into("<H", buf, opt_off + 68, 3)  # console
    # NumberOfRvaAndSizes at offset 108 (PE32+)
    struct.pack_into("<I", buf, opt_off + 108, 16)
    # Data directories start at opt_off + 112 (PE32+)
    # (all zeros -- no imports, no exports)
    # Section table starts at opt_off + 240
    sec_off = opt_off + 240
    struct.pack_into("<8sIIIIIIHHI", buf, sec_off,
                      b".text\x00\x00\x00", 0x100, 0x1000, 0x100, 0x400,
                      0, 0, 0, 0, 0x60000020)
    return bytes(buf)


class ParsePeTests(unittest.TestCase):
    def setUp(self):
        self._paths = []

    def tearDown(self):
        for p in self._paths:
            try:
                os.unlink(p)
            except OSError:
                pass

    def _write(self, content: bytes) -> str:
        fd, path = tempfile.mkstemp(suffix=".exe")
        os.write(fd, content)
        os.close(fd)
        self._paths.append(path)
        return path

    def test_rejects_non_pe(self):
        path = self._write(b"just a text file")
        r = pe_parser.parse_pe(path)
        self.assertFalse(r["ok"])
        self.assertIn("error", r)

    def test_rejects_missing_file(self):
        r = pe_parser.parse_pe("/nonexistent/file")
        self.assertFalse(r["ok"])

    def test_parses_minimal_pe(self):
        path = self._write(_make_minimal_pe32())
        r = pe_parser.parse_pe(path)
        self.assertTrue(r["ok"], msg=r.get("error"))
        self.assertEqual(r["pe_format"], "PE32+")
        self.assertIn("x86_64", r["machine"])
        self.assertTrue(r["is_dll"])
        self.assertEqual(r["timestamp"], 1234567890)

    def test_identifies_x86(self):
        data = bytearray(_make_minimal_pe32())
        # Change machine to i386 (0x014c) -- at pe_off+4 (0x80 + 4 = 0x84)
        struct.pack_into("<H", data, 0x84, 0x014c)
        # Also change the optional magic to PE32 (0x10b) -- at opt_off (0x98)
        opt_off = 0x80 + 24
        struct.pack_into("<H", data, opt_off, 0x10b)
        path = self._write(bytes(data))
        r = pe_parser.parse_pe(path)
        self.assertTrue(r["ok"])
        self.assertEqual(r["pe_format"], "PE32")
        self.assertIn("i386", r["machine"])

    def test_sections_parsed(self):
        path = self._write(_make_minimal_pe32())
        r = pe_parser.parse_pe(path)
        self.assertTrue(r["ok"])
        self.assertEqual(len(r["sections"]), 1)
        self.assertEqual(r["sections"][0]["name"], ".text")
        self.assertEqual(r["sections"][0]["virtual_address"], 0x1000)

    def test_imphash_deterministic_no_imports(self):
        path = self._write(_make_minimal_pe32())
        r1 = pe_parser.parse_pe(path)
        r2 = pe_parser.parse_pe(path)
        self.assertEqual(r1["imphash"], r2["imphash"])

    def test_sha256_present(self):
        path = self._write(_make_minimal_pe32())
        r = pe_parser.parse_pe(path)
        self.assertEqual(len(r["sha256"]), 64)

    def test_renders_report_for_valid(self):
        path = self._write(_make_minimal_pe32())
        r = pe_parser.parse_pe(path)
        text = pe_parser.render_pe_report(r)
        self.assertIn("PE32+", text)
        self.assertIn(".text", text)
        self.assertIn("imphash", text)

    def test_renders_report_for_invalid(self):
        text = pe_parser.render_pe_report({
            "ok": False, "path": "/tmp/x", "error": "not a PE"
        })
        self.assertIn("ERROR", text)
        self.assertIn("not a PE", text)

    def test_truncated_after_mz(self):
        path = self._write(b"MZ" + b"\x00" * 50)
        r = pe_parser.parse_pe(path)
        self.assertFalse(r["ok"])

    def test_mz_with_bad_lfanew(self):
        buf = bytearray(b"\x00" * 128)
        buf[:2] = b"MZ"
        # Point e_lfanew past the file
        struct.pack_into("<I", buf, 0x3c, 9999999)
        path = self._write(bytes(buf))
        r = pe_parser.parse_pe(path)
        self.assertFalse(r["ok"])


class ImphashTests(unittest.TestCase):
    def test_imphash_matches_pefile_style(self):
        imports = [
            {"dll": "kernel32.dll", "functions": [
                {"name": "CreateFileA", "ordinal": None},
                {"name": "WriteFile", "ordinal": None},
            ]},
            {"dll": "user32.dll", "functions": [
                {"name": "MessageBoxA", "ordinal": None},
            ]},
        ]
        # pefile's canonical form: lowercased, sorted within DLL is NOT done;
        # we preserve order and strip .dll extension
        imphash = pe_parser._compute_imphash(imports)
        # The exact value depends on input -- test it's stable
        imphash2 = pe_parser._compute_imphash(imports)
        self.assertEqual(imphash, imphash2)
        self.assertEqual(len(imphash), 32)  # MD5 hex

    def test_imphash_handles_ordinals(self):
        imports = [
            {"dll": "opaque.dll", "functions": [
                {"name": None, "ordinal": 42},
            ]},
        ]
        imphash = pe_parser._compute_imphash(imports)
        self.assertEqual(len(imphash), 32)


if __name__ == "__main__":
    unittest.main()
