"""Tests for the bundled yara_rules/ starter ruleset + resolve_yara_rules.

The bundled rules themselves aren't compiled here (that requires the yara
binary or yara-python, and we keep the test suite dependency-free). What we
test is:

  1. The .yar files exist, are non-empty, and parse to a reasonable number
     of `rule <NAME> {` declarations.
  2. resolve_yara_rules picks the bundle when nothing is explicitly
     passed, honors an explicit path when one is, and returns None when
     neither is available.

Point (2) is what the user-visible wiring depends on, so it's covered
mechanically here even though the underlying rules are text files."""
from __future__ import annotations

import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lab as lab_module

RULE_HEADER = re.compile(r"^\s*rule\s+[A-Za-z_][A-Za-z0-9_]*\s*(:\s*\w+\s*)?\{", re.MULTILINE)


class YaraRulesBundleFilesTests(unittest.TestCase):
    def setUp(self):
        self.bundle = Path(__file__).resolve().parents[1] / "yara_rules"

    def test_bundle_directory_exists(self):
        self.assertTrue(self.bundle.is_dir(), f"missing: {self.bundle}")

    def test_bundle_has_at_least_three_rule_files(self):
        yar_files = sorted(self.bundle.glob("*.yar"))
        self.assertGreaterEqual(len(yar_files), 3,
                                 f"expected >=3 .yar files, got {[f.name for f in yar_files]}")

    def test_every_rule_file_declares_at_least_one_rule(self):
        for yar in sorted(self.bundle.glob("*.yar")):
            text = yar.read_text(encoding="utf-8")
            self.assertGreater(len(RULE_HEADER.findall(text)), 0,
                                f"{yar.name} declares no rules")

    def test_bundle_has_readme(self):
        self.assertTrue((self.bundle / "README.md").is_file())

    def test_total_rule_count_is_in_reasonable_range(self):
        # Not asserting an exact number so additions don't flap the test,
        # but a hard floor so an accidentally-emptied file is caught.
        total = 0
        for yar in self.bundle.glob("*.yar"):
            total += len(RULE_HEADER.findall(yar.read_text(encoding="utf-8")))
        self.assertGreaterEqual(total, 15,
                                 f"starter ruleset shrunk to {total} rules; expected ~20")


class ResolveYaraRulesTests(unittest.TestCase):
    def test_explicit_path_is_returned_as_given(self):
        # Even a nonsense path -- the YARA runner itself will surface the
        # usual "No such rules directory" error, which is what we want:
        # a user who passes a wrong --yara-rules should get a clear error,
        # not silently fall back to the bundle.
        p = Path("/definitely/not/a/real/path/anywhere")
        self.assertEqual(lab_module.resolve_yara_rules(p), p)

    def test_none_falls_back_to_bundled_rules_when_present(self):
        bundle = lab_module.ROOT / "yara_rules"
        if bundle.is_dir() and any(bundle.glob("*.yar")):
            self.assertEqual(lab_module.resolve_yara_rules(None), bundle)
        else:
            self.assertIsNone(lab_module.resolve_yara_rules(None))

    def test_none_returns_none_when_bundle_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Temporarily swap ROOT to a directory with no yara_rules/
            original_root = lab_module.ROOT
            lab_module.ROOT = Path(tmp)
            try:
                self.assertIsNone(lab_module.resolve_yara_rules(None))
            finally:
                lab_module.ROOT = original_root

    def test_none_returns_none_when_bundle_is_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            # yara_rules/ exists but has no .yar files -- treat as missing.
            (Path(tmp) / "yara_rules").mkdir()
            (Path(tmp) / "yara_rules" / "README.md").write_text("empty")
            original_root = lab_module.ROOT
            lab_module.ROOT = Path(tmp)
            try:
                self.assertIsNone(lab_module.resolve_yara_rules(None))
            finally:
                lab_module.ROOT = original_root


if __name__ == "__main__":
    unittest.main()
