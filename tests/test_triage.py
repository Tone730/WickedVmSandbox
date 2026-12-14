import struct
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from triage import (
    TriageError, compute_hashes, extract_indicators, parse_pe_overview,
    shannon_entropy, sniff_file_type, triage_file,
)


def _build_minimal_pe(dll_name: bytes = b"KERNEL32.DLL\x00") -> bytes:
    """A hand-built, minimal-but-valid 32-bit PE with one section and one
    imported DLL, for exercising parse_pe_overview without needing a real
    binary on disk."""
    e_lfanew = 0x80
    section_off = e_lfanew + 4 + 20 + 224  # PE sig + COFF header + optional header (PE32)
    section_va, section_ptr = 0x1000, 0x400
    import_dir_rva = 0x2000
    name_rva = 0x2100
    import_desc_off = section_ptr + (import_dir_rva - section_va)
    name_off = section_ptr + (name_rva - section_va)
    file_size = name_off + len(dll_name) + 16

    buf = bytearray(file_size)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
    coff_off = e_lfanew + 4
    struct.pack_into("<HHIIIHH", buf, coff_off, 0x14C, 1, 0, 0, 0, 224, 0x0102)
    opt_hdr_off = coff_off + 20
    struct.pack_into("<H", buf, opt_hdr_off, 0x10B)  # PE32 magic
    struct.pack_into("<II", buf, opt_hdr_off + 96 + 8, import_dir_rva, 40)  # data dir[1]
    name = b".text\x00\x00\x00"
    struct.pack_into("<8sIIIIIIHHI", buf, section_off, name,
                      0x3000, section_va, 0x3000, section_ptr, 0, 0, 0, 0, 0)
    struct.pack_into("<IIIII", buf, import_desc_off, 0, 0, 0, name_rva, 0)
    # terminator entry already zero from bytearray init
    buf[name_off:name_off + len(dll_name)] = dll_name
    return bytes(buf)


class SniffFileTypeTests(unittest.TestCase):
    def test_pe_header(self):
        self.assertEqual(sniff_file_type(b"MZ\x90\x00\x03"), "pe_exe_or_dll")

    def test_elf_header(self):
        self.assertEqual(sniff_file_type(b"\x7fELF\x02\x01"), "elf")

    def test_pdf_header(self):
        self.assertEqual(sniff_file_type(b"%PDF-1.7 ..."), "pdf")

    def test_unknown(self):
        self.assertEqual(sniff_file_type(b"plain text, nothing special"), "unknown")


class ShannonEntropyTests(unittest.TestCase):
    def test_empty_is_zero(self):
        self.assertEqual(shannon_entropy(b""), 0.0)

    def test_single_repeated_byte_is_zero_entropy(self):
        self.assertEqual(shannon_entropy(b"A" * 1000), 0.0)

    def test_random_bytes_have_high_entropy(self):
        import os
        data = os.urandom(4096)
        self.assertGreater(shannon_entropy(data), 7.5)


class ExtractIndicatorsTests(unittest.TestCase):
    def test_finds_urls_and_ips(self):
        data = b"beacon to http://example.com/c2 and 10.0.0.5 then https://bad.test/x"
        result = extract_indicators(data)
        self.assertIn("http://example.com/c2", result["urls"])
        self.assertIn("https://bad.test/x", result["urls"])
        self.assertIn("10.0.0.5", result["ips"])

    def test_no_indicators_in_plain_text(self):
        result = extract_indicators(b"nothing network-shaped here")
        self.assertEqual(result["urls"], [])
        self.assertEqual(result["ips"], [])


class TriageFileTests(unittest.TestCase):
    def test_missing_file_raises(self):
        with self.assertRaises(TriageError):
            triage_file(Path("/no/such/file.bin"))

    def test_reports_expected_fields_without_yara(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.bin"
            path.write_bytes(b"MZ" + b"not actually malware" * 50)
            result = triage_file(path, yara_rules_dir=None)
            self.assertEqual(result["sniffed_type"], "pe_exe_or_dll")
            self.assertFalse(result["truncated"])
            self.assertFalse(result["yara"]["available"])
            self.assertIn("entropy", result)
            self.assertIn("indicators", result)

    def test_never_executes_the_file(self):
        # A "file" that isn't even a valid executable for this platform should
        # triage cleanly -- proof nothing here tries to run or parse it as code.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.bin"
            path.write_bytes(b"\x00\x01\x02\x03" * 10)
            result = triage_file(path)
            self.assertEqual(result["size_bytes"], 40)


class ComputeHashesTests(unittest.TestCase):
    def test_matches_hashlib_on_known_content(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.bin"
            content = b"hello sandbox-lab" * 1000
            path.write_bytes(content)
            hashes = compute_hashes(path)
            self.assertEqual(hashes["md5"], hashlib.md5(content).hexdigest())
            self.assertEqual(hashes["sha1"], hashlib.sha1(content).hexdigest())
            self.assertEqual(hashes["sha256"], hashlib.sha256(content).hexdigest())


class ParsePeOverviewTests(unittest.TestCase):
    def test_non_pe_returns_none(self):
        self.assertIsNone(parse_pe_overview(b"not a pe at all"))

    def test_mz_without_pe_signature_returns_none(self):
        self.assertIsNone(parse_pe_overview(b"MZ" + b"\x00" * 100))

    def test_parses_section_and_imported_dll(self):
        pe_bytes = _build_minimal_pe()
        overview = parse_pe_overview(pe_bytes)
        self.assertIsNotNone(overview)
        self.assertFalse(overview["is_64bit"])
        self.assertEqual(overview["number_of_sections"], 1)
        self.assertEqual(overview["sections"][0]["name"], ".text")
        self.assertIn("entropy", overview["sections"][0])
        self.assertEqual(overview["imported_dlls"], ["KERNEL32.DLL"])

    def test_wired_into_triage_file_for_pe_samples(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.exe"
            path.write_bytes(_build_minimal_pe())
            result = triage_file(path)
            self.assertIn("pe", result)
            self.assertEqual(result["pe"]["imported_dlls"], ["KERNEL32.DLL"])
            self.assertIn("hashes", result)
            self.assertIn("sha256", result["hashes"])


if __name__ == "__main__":
    unittest.main()
