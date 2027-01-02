"""Tests for iocs.py — IOC extractor."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import iocs


def _write(content: bytes) -> str:
    fd, path = tempfile.mkstemp(suffix=".bin")
    os.write(fd, content)
    os.close(fd)
    return path


class IOCExtractionTests(unittest.TestCase):
    def tearDown(self):
        for p in getattr(self, "_paths", []):
            try:
                os.unlink(p)
            except OSError:
                pass

    def _make(self, content: bytes) -> str:
        p = _write(content)
        self._paths = getattr(self, "_paths", []) + [p]
        return p

    def test_extracts_public_and_private_ipv4(self):
        path = self._make(b"contact 8.8.8.8 or 192.168.1.1 or 127.0.0.1")
        report = iocs.extract_iocs(path)
        ip_map = {i["ip"]: i["scope"] for i in report["ips"]}
        self.assertEqual(ip_map["8.8.8.8"], "public")
        self.assertEqual(ip_map["192.168.1.1"], "private")
        self.assertEqual(ip_map["127.0.0.1"], "loopback")

    def test_rejects_invalid_ipv4(self):
        path = self._make(b"nope 999.999.999.999 and 1.2.3.999")
        report = iocs.extract_iocs(path)
        self.assertEqual(report["ips"], [])

    def test_extracts_urls(self):
        path = self._make(b"see https://example.com/path and http://evil.ru/x")
        report = iocs.extract_iocs(path)
        self.assertIn("https://example.com/path", report["urls"])
        self.assertIn("http://evil.ru/x", report["urls"])

    def test_extracts_domains(self):
        path = self._make(b"visit bad-domain.com and another.example.org")
        report = iocs.extract_iocs(path)
        self.assertIn("bad-domain.com", report["domains"])
        self.assertIn("another.example.org", report["domains"])

    def test_rejects_garbage_domains(self):
        path = self._make(b"foo.notatld and 1.2.3 and x.y.z")
        report = iocs.extract_iocs(path)
        self.assertEqual(report["domains"], [])

    def test_extracts_emails(self):
        path = self._make(b"write to Admin@Example.COM or user@site.io")
        report = iocs.extract_iocs(path)
        self.assertIn("admin@example.com", report["emails"])
        self.assertIn("user@site.io", report["emails"])

    def test_extracts_bitcoin_legacy(self):
        # Real-looking legacy P2PKH address
        addr = b"1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"
        path = self._make(b"pay " + addr + b" now")
        report = iocs.extract_iocs(path)
        self.assertIn(addr.decode(), report["bitcoin"])

    def test_extracts_bitcoin_bech32(self):
        addr = b"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
        path = self._make(b"addr: " + addr)
        report = iocs.extract_iocs(path)
        self.assertIn(addr.decode(), report["bitcoin"])

    def test_extracts_ethereum(self):
        addr = b"0xAB5801a7D398351b8bE11C439e05C5B3259aeC9B"
        path = self._make(b"send to " + addr)
        report = iocs.extract_iocs(path)
        self.assertIn(addr.decode().lower(), report["ethereum"])

    def test_extracts_registry_key(self):
        path = self._make(rb"HKLM\Software\Microsoft\Windows\CurrentVersion\Run")
        report = iocs.extract_iocs(path)
        self.assertTrue(any("HKLM" in k for k in report["registry_keys"]))

    def test_extracts_windows_path(self):
        path = self._make(rb"drop C:\Users\victim\AppData\bad.exe")
        report = iocs.extract_iocs(path)
        self.assertTrue(any("bad.exe" in p for p in report["file_paths"]))

    def test_extracts_mutex(self):
        path = self._make(rb"CreateMutexA(Global\MyBotMutex12345)")
        report = iocs.extract_iocs(path)
        self.assertTrue(any("MyBotMutex" in m for m in report["mutexes"]))

    def test_derives_domain_from_url(self):
        path = self._make(b"url https://subdomain.badcorp.net/malware.php")
        report = iocs.extract_iocs(path)
        self.assertIn("subdomain.badcorp.net", report["domains"])

    def test_empty_file_returns_empty_report(self):
        path = self._make(b"")
        report = iocs.extract_iocs(path)
        self.assertEqual(report["ips"], [])
        self.assertEqual(report["domains"], [])
        self.assertEqual(report["urls"], [])

    def test_missing_file_returns_error(self):
        report = iocs.extract_iocs("/nonexistent/file")
        self.assertIn("error", report)

    def test_utf16le_extraction(self):
        # Encode "evil.com" as UTF-16LE (Windows wide string). Pad with
        # real zeros on both sides so the chunk is detected.
        utf16 = "wideevil.com".encode("utf-16-le")  # 12 chars * 2 = 24 bytes
        path = self._make(b"\x00\x00" + utf16 + b"\x00\x00")
        report = iocs.extract_iocs(path)
        self.assertIn("wideevil.com", report["domains"])

    def test_report_string_not_empty(self):
        path = self._make(b"connect to bad.com")
        report = iocs.extract_iocs(path)
        text = iocs.ioc_report(report)
        self.assertIn("IOC report", text)
        self.assertIn("bad.com", text)

    def test_report_limits_per_section(self):
        # Make 100 unique IPs
        blob = b" ".join(f"10.0.0.{i}".encode() for i in range(1, 101))
        path = self._make(blob)
        report = iocs.extract_iocs(path)
        text = iocs.ioc_report(report, limit_per_section=10)
        # Should mention "and 90 more" or similar
        self.assertIn("more", text)

    def test_dedup_preserves_first_seen(self):
        path = self._make(b"1.1.1.1 1.1.1.1 1.1.1.1")
        report = iocs.extract_iocs(path)
        ips = [i["ip"] for i in report["ips"]]
        self.assertEqual(ips.count("1.1.1.1"), 1)


if __name__ == "__main__":
    unittest.main()
