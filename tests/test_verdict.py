import json
import os
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verdict import build_verdict, render_html, render_markdown, write_report_bundle

IDENTITY = {"name": "sample.exe", "size_bytes": 12345,
            "sha256": "a" * 64, "md5": "b" * 32, "type": "pe_exe_or_dll"}

BENIGN_TRIAGE = {
    "file_name": "sample.exe", "size_bytes": 12345,
    "sniffed_type": "pe_exe_or_dll", "entropy": 5.1, "high_entropy": False,
    "indicators": {"urls": [], "ips": []},
    "hashes": {"sha256": "a" * 64, "md5": "b" * 32, "sha1": "c" * 40},
    "yara": {"available": False, "reason": "not installed"},
}

CLAMAV_CLEAN = {"available": True, "error": None, "infected": False,
                "signature": None}
CLAMAV_HIT = {"available": True, "error": None, "infected": True,
              "signature": "Win.Trojan.Agent-123"}
VT_NOT_CONFIGURED = {"configured": False, "found": False,
                     "error": "vt_api_key not set in config.json"}
VT_NOT_FOUND = {"configured": True, "found": False, "error": None}
VT_CLEAN = {"configured": True, "found": True, "error": None, "malicious": 0,
            "suspicious": 0, "undetected": 60, "harmless": 5,
            "total_engines": 65}
MB_NOT_FOUND = {"found": False, "error": None, "status": "hash_not_found"}
MB_HIT = {"found": True, "error": None, "status": "ok",
          "signature": "AgentTesla", "tags": ["exe", "stealer"]}


def vt(malicious, suspicious=0):
    return {"configured": True, "found": True, "error": None,
            "malicious": malicious, "suspicious": suspicious,
            "undetected": 60, "harmless": 0, "total_engines": 65}


class VerdictMatrixTests(unittest.TestCase):
    def test_clamav_detection_is_malicious(self):
        report = build_verdict(IDENTITY, BENIGN_TRIAGE, {"clamav": CLAMAV_HIT})
        self.assertEqual(report["verdict"], "malicious")
        self.assertTrue(any("ClamAV" in r for r in report["reasons"]))

    def test_malwarebazaar_hit_is_malicious(self):
        report = build_verdict(IDENTITY, BENIGN_TRIAGE,
                               {"malwarebazaar": MB_HIT})
        self.assertEqual(report["verdict"], "malicious")

    def test_vt_many_engines_malicious_few_suspicious(self):
        self.assertEqual(build_verdict(
            IDENTITY, BENIGN_TRIAGE, {"virustotal": vt(12)})["verdict"],
            "malicious")
        self.assertEqual(build_verdict(
            IDENTITY, BENIGN_TRIAGE, {"virustotal": vt(1)})["verdict"],
            "suspicious")
        self.assertEqual(build_verdict(
            IDENTITY, BENIGN_TRIAGE, {"virustotal": vt(0, suspicious=2)})["verdict"],
            "suspicious")

    def test_no_scanners_no_findings_is_unknown_never_clean(self):
        report = build_verdict(IDENTITY, BENIGN_TRIAGE, None)
        self.assertEqual(report["verdict"], "unknown")
        report = build_verdict(IDENTITY, BENIGN_TRIAGE,
                               {"virustotal": VT_NOT_CONFIGURED,
                                "malwarebazaar": MB_NOT_FOUND,
                                "clamav": {"available": False,
                                           "error": "clamscan not installed"}})
        self.assertEqual(report["verdict"], "unknown")

    def test_hash_unknown_to_corpora_is_not_a_pass(self):
        # VT/MB have simply never seen this hash: that must not read as
        # no_findings even with a benign triage.
        report = build_verdict(IDENTITY, BENIGN_TRIAGE,
                               {"virustotal": VT_NOT_FOUND,
                                "malwarebazaar": MB_NOT_FOUND})
        self.assertEqual(report["verdict"], "unknown")

    def test_scanner_examined_and_nothing_flagged_is_no_findings(self):
        self.assertEqual(build_verdict(
            IDENTITY, BENIGN_TRIAGE, {"clamav": CLAMAV_CLEAN})["verdict"],
            "no_findings")
        self.assertEqual(build_verdict(
            IDENTITY, BENIGN_TRIAGE, {"virustotal": VT_CLEAN})["verdict"],
            "no_findings")

    def test_scanner_errors_are_unknown(self):
        report = build_verdict(IDENTITY, BENIGN_TRIAGE,
                               {"clamav": {"available": True,
                                           "error": "clamscan timed out",
                                           "infected": None}})
        self.assertEqual(report["verdict"], "unknown")

    def test_yara_match_is_suspicious(self):
        triage = dict(BENIGN_TRIAGE,
                      yara={"available": True, "matches": ["suspicious_rule"]})
        report = build_verdict(IDENTITY, triage, {"clamav": CLAMAV_CLEAN})
        self.assertEqual(report["verdict"], "suspicious")

    def test_strong_triage_combination_is_suspicious(self):
        triage = dict(BENIGN_TRIAGE, high_entropy=True, entropy=7.9,
                      indicators={"urls": ["http://bad.example/x"], "ips": []})
        report = build_verdict(IDENTITY, triage, None)
        self.assertEqual(report["verdict"], "suspicious")

    def test_weak_indicator_alone_with_clean_scan_is_no_findings(self):
        triage = dict(BENIGN_TRIAGE, high_entropy=True, entropy=7.5)
        report = build_verdict(IDENTITY, triage, {"clamav": CLAMAV_CLEAN})
        self.assertEqual(report["verdict"], "no_findings")
        self.assertTrue(any(f["severity"] == "low"
                            for f in report["findings"]))

    def test_extension_mismatch_is_suspicious(self):
        identity = dict(IDENTITY, name="invoice.pdf")
        report = build_verdict(identity, BENIGN_TRIAGE,
                               {"clamav": CLAMAV_CLEAN})
        self.assertEqual(report["verdict"], "suspicious")

    def test_bare_ip_http_in_capture_is_suspicious(self):
        pcap = {"packet_count": 10, "malformed": 0,
                "domains": [], "ips": ["203.0.113.9"],
                "dns_queries": [], "tls_sni": [],
                "http_requests": [{"method": "POST", "host": "203.0.113.9",
                                   "uri": "/gate", "src": "10.0.0.2",
                                   "dst": "203.0.113.9", "sport": 1,
                                   "dport": 80}]}
        report = build_verdict(IDENTITY, BENIGN_TRIAGE,
                               {"clamav": CLAMAV_CLEAN}, pcap_summary=pcap)
        self.assertEqual(report["verdict"], "suspicious")

    def test_generic_scanner_status_and_aliases(self):
        report = build_verdict(IDENTITY, BENIGN_TRIAGE,
                               {"vt": {"status": "detected",
                                       "detail": "generic hit"}})
        self.assertEqual(report["verdict"], "malicious")
        report = build_verdict(IDENTITY, BENIGN_TRIAGE,
                               {"clamav": {"status": "skipped"}})
        self.assertEqual(report["verdict"], "unknown")

    def test_identity_filled_from_triage(self):
        report = build_verdict(None, BENIGN_TRIAGE, {"clamav": CLAMAV_CLEAN})
        self.assertEqual(report["file"]["name"], "sample.exe")
        self.assertEqual(report["file"]["sha256"], "a" * 64)
        self.assertEqual(report["file"]["md5"], "b" * 32)


class RenderTests(unittest.TestCase):
    def _evil_report(self):
        identity = dict(IDENTITY, name='<script>alert(1)</script>.exe')
        triage = dict(BENIGN_TRIAGE, yara={
            "available": True, "matches": ["<img src=x onerror=alert(2)>"]})
        return build_verdict(identity, triage, {"clamav": CLAMAV_HIT},
                             run_metadata={"vm": "<b>vm</b>"})

    def test_html_escapes_everything(self):
        page = render_html(self._evil_report())
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertNotIn("<img src=x", page)
        self.assertNotIn("<b>vm</b>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("malicious", page)

    def test_markdown_escapes_html_and_pipes(self):
        text = render_markdown(self._evil_report())
        self.assertNotIn("<script>", text)
        self.assertIn("&lt;script&gt;", text)
        self.assertIn("malicious", text)
        self.assertIn("a" * 64, text)

    def test_renderers_handle_sparse_report(self):
        self.assertIn("unknown", render_html({}))
        self.assertIn("unknown", render_markdown({}))


class BundleTests(unittest.TestCase):
    def test_write_bundle_creates_three_files(self):
        report = build_verdict(IDENTITY, BENIGN_TRIAGE,
                               {"clamav": CLAMAV_CLEAN},
                               run_metadata={"vm": "sandbox-1"})
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "reports" / "run1"
            paths = write_report_bundle(report, out_dir)
            self.assertEqual(set(paths), {"json", "html", "markdown"})
            for path in paths.values():
                self.assertTrue(path.is_file())
            loaded = json.loads(paths["json"].read_text(encoding="utf-8"))
            self.assertEqual(loaded["verdict"], "no_findings")
            self.assertIn("no_findings",
                          paths["html"].read_text(encoding="utf-8"))
            self.assertIn("no_findings",
                          paths["markdown"].read_text(encoding="utf-8"))

    @unittest.skipUnless(hasattr(os, "symlink"), "no symlink support")
    def test_bundle_refuses_symlink_dir_and_file(self):
        report = build_verdict(IDENTITY, BENIGN_TRIAGE, None)
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real"
            real.mkdir()
            link = Path(tmp) / "link"
            try:
                link.symlink_to(real, target_is_directory=True)
            except OSError:
                self.skipTest("cannot create symlinks here")
            with self.assertRaises(ValueError):
                write_report_bundle(report, link)

            out_dir = Path(tmp) / "out"
            out_dir.mkdir()
            victim = Path(tmp) / "victim.txt"
            victim.write_text("original", encoding="utf-8")
            (out_dir / "report.json").symlink_to(victim)
            with self.assertRaises(ValueError):
                write_report_bundle(report, out_dir)
            self.assertEqual(victim.read_text(encoding="utf-8"), "original")


if __name__ == "__main__":
    unittest.main()
