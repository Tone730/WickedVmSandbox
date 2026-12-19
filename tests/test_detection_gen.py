import re
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from detection_gen import (extract_iocs, sigma_rule, suricata_rules,
                           write_detection_bundle, yara_rule)

SHA256 = "a" * 64
REPORT = {
    "verdict": "malicious",
    "score": 150,
    "file": {"name": "evil sample.exe", "sha256": SHA256,
             "md5": "b" * 32},
    "network": {
        "domains": ["bad.example", "c2.evil.example"],
        "ips": ["203.0.113.5"],
        "http_requests": [{"method": "GET", "host": "bad.example",
                           "uri": "/x"}],
    },
    "triage": {"indicators": {
        "urls": ["http://bad.example/payload.exe"],
        "ips": ["198.51.100.9"],
        "domains": ["bad.example"],
    }},
    "attack_techniques": [
        {"id": "T1059.001", "name": "PowerShell"},
        {"id": "T1071", "name": "Application Layer Protocol"},
    ],
    "findings": [{"title": "x", "attack": [{"id": "T1105",
                                            "name": "Ingress Tool Transfer"}]}],
}


class ExtractIocsTests(unittest.TestCase):
    def test_extracts_and_dedupes(self):
        iocs = extract_iocs(REPORT)
        self.assertEqual(iocs["domains"],
                         ["bad.example", "c2.evil.example"])
        self.assertEqual(iocs["ips"], ["203.0.113.5", "198.51.100.9"])
        self.assertEqual(iocs["urls"], ["http://bad.example/payload.exe"])
        self.assertEqual(iocs["hashes"]["sha256"], SHA256)
        self.assertEqual([t["id"] for t in iocs["attack"]],
                         ["T1059.001", "T1071", "T1105"])

    def test_invalid_and_hostile_indicators_rejected(self):
        report = {"network": {
            "domains": ["not a domain", 'x"; evil', "ok.example"],
            "ips": ["999.1.1.1", "203.0.113.7"],
        }}
        iocs = extract_iocs(report)
        self.assertEqual(iocs["domains"], ["ok.example"])
        self.assertEqual(iocs["ips"], ["203.0.113.7"])

    def test_defanged_indicators_refanged_for_rules(self):
        report = {"triage": {"indicators": {
            "domains": ["bad[.]example"],
            "urls": ["hxxp://bad[.]example/x"],
        }}}
        iocs = extract_iocs(report)
        self.assertIn("bad.example", iocs["domains"])
        self.assertEqual(iocs["urls"], ["http://bad.example/x"])


class SigmaTests(unittest.TestCase):
    def test_sigma_rule_shape(self):
        rule = sigma_rule(REPORT)
        self.assertIn("title:", rule)
        self.assertIn("status: test", rule)
        self.assertIn("logsource:", rule)
        self.assertIn("condition: 1 of selection_*", rule)
        self.assertIn("level: high", rule)  # malicious verdict
        self.assertIn("bad.example", rule)
        self.assertIn("203.0.113.5", rule)
        self.assertIn(SHA256, rule)
        # ATT&CK references + tags.
        self.assertIn("https://attack.mitre.org/techniques/T1059/001/", rule)
        self.assertIn("attack.t1071", rule)
        # id is a real UUID.
        match = re.search(r"^id: (\S+)$", rule, re.MULTILINE)
        self.assertIsNotNone(match)
        uuid.UUID(match.group(1))

    def test_sigma_level_follows_verdict(self):
        report = dict(REPORT, verdict="suspicious")
        self.assertIn("level: medium", sigma_rule(report))
        report = dict(REPORT, verdict="no_findings")
        self.assertIn("level: low", sigma_rule(report))

    def test_sigma_no_iocs_is_comment_only(self):
        rule = sigma_rule({"verdict": "unknown"})
        self.assertIn("no IOCs", rule)
        self.assertNotIn("detection:", rule)


class YaraTests(unittest.TestCase):
    def test_yara_rule_shape(self):
        rule = yara_rule(REPORT)
        # Rule name sanitized (space/dot removed).
        self.assertIn("rule WickedVmSandbox_evil_sample", rule)
        self.assertIn('$domain1 = "bad.example"', rule)
        self.assertIn('$ip1 = "203.0.113.5"', rule)
        self.assertIn('$url1 = "http://bad.example/payload.exe"', rule)
        self.assertIn("any of them", rule)
        # Hash matched via hash module, never as a string.
        self.assertIn('import "hash"', rule)
        self.assertIn(f'hash.sha256(0, filesize) == "{SHA256}"', rule)
        self.assertNotIn(f'= "{SHA256}" ascii', rule)
        self.assertIn("T1059.001", rule)  # meta

    def test_yara_hash_only_report(self):
        rule = yara_rule({"verdict": "suspicious",
                          "file": {"name": "x.bin", "sha256": SHA256}})
        self.assertIn("hash.sha256", rule)
        self.assertNotIn("any of them", rule)
        self.assertNotIn("strings:", rule)

    def test_yara_no_iocs_is_comment_only(self):
        rule = yara_rule({})
        self.assertIn("no IOCs", rule)
        self.assertNotIn("\nrule ", "\n" + rule)


class SuricataTests(unittest.TestCase):
    def test_suricata_reuses_ioc_export(self):
        rules = suricata_rules(REPORT)
        self.assertIn("alert dns", rules)
        self.assertIn("bad.example", rules)
        self.assertIn("203.0.113.5", rules)
        self.assertIn("sid:", rules)

    def test_suricata_no_network_iocs(self):
        rules = suricata_rules({"file": {"sha256": SHA256}})
        self.assertIn("no network IOCs", rules)
        self.assertNotIn("alert ", rules)


class BundleTests(unittest.TestCase):
    def test_write_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = write_detection_bundle(REPORT, Path(tmp) / "bundle")
            self.assertEqual(set(paths), {"sigma", "yara", "suricata"})
            self.assertEqual(paths["sigma"].name, "sigma.yml")
            self.assertEqual(paths["yara"].name, "yara.yar")
            self.assertEqual(paths["suricata"].name, "suricata.rules")
            self.assertIn("status: test",
                          paths["sigma"].read_text(encoding="utf-8"))
            self.assertIn("rule WickedVmSandbox",
                          paths["yara"].read_text(encoding="utf-8"))
            self.assertIn("alert dns",
                          paths["suricata"].read_text(encoding="utf-8"))

    def test_write_bundle_empty_report_still_writes_comments(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = write_detection_bundle({}, Path(tmp))
            for path in paths.values():
                self.assertIn("no", path.read_text(encoding="utf-8").lower())

    def test_write_bundle_refuses_symlinked_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real"
            real.mkdir()
            link = Path(tmp) / "link"
            try:
                link.symlink_to(real, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            with self.assertRaises(ValueError):
                write_detection_bundle(REPORT, link)


if __name__ == "__main__":
    unittest.main()
