"""Tests for triage_html.render_triage.

Pure rendering over a plain dict -- no filesystem, no network. These tests
cover the hero (score + verdict + identity), the scanner cards, the YARA
section, PE structure, and the graceful-degradation paths when fields are
missing or malformed."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import triage_html


def _base_result(**over):
    r = {
        "file_name": "sample.exe",
        "size_bytes": 1024,
        "bytes_scanned": 1024,
        "truncated": False,
        "sniffed_type": "pe_exe_or_dll",
        "entropy": 6.5,
        "high_entropy": False,
        "sha256": "a" * 64,
        "hashes": {"md5": "d" * 32, "sha1": "s" * 40, "sha256": "a" * 64},
        "indicators": {"urls": [], "ips": []},
        "yara": {"available": False, "reason": "not configured"},
    }
    r.update(over)
    return r


class RenderBasicsTests(unittest.TestCase):
    def test_renders_a_complete_html_document(self):
        out = triage_html.render_triage(_base_result())
        self.assertTrue(out.strip().startswith("<!DOCTYPE html>"))
        self.assertIn("</html>", out)

    def test_includes_file_name_in_hero_and_identity_panel(self):
        out = triage_html.render_triage(_base_result(file_name="payload.bin"))
        # Twice: once in the hero, once in the identity panel.
        self.assertGreaterEqual(out.count("payload.bin"), 2)

    def test_hostile_file_name_is_escaped(self):
        out = triage_html.render_triage(_base_result(file_name="<script>alert(1)</script>"))
        self.assertNotIn("<script>alert(1)</script>", out)
        self.assertIn("&lt;script&gt;", out)

    def test_empty_result_does_not_crash(self):
        # A render of nothing-known is still a valid document with the
        # fallback "<unnamed>" identity and a zero score.
        out = triage_html.render_triage({})
        self.assertTrue(out.startswith("<!DOCTYPE html>"))
        self.assertIn("&lt;unnamed&gt;", out)

    def test_non_dict_result_coerced_to_empty(self):
        out = triage_html.render_triage(None)  # type: ignore[arg-type]
        self.assertTrue(out.startswith("<!DOCTYPE html>"))

    def test_includes_shared_design_system_tokens(self):
        # The point of report_style is that every page shares its theme.
        out = triage_html.render_triage(_base_result())
        self.assertIn("--accent:", out)
        self.assertIn('data-theme="dark"', out)


class HeroScoreTests(unittest.TestCase):
    def test_external_verdict_wins_over_inferred_score(self):
        out = triage_html.render_triage(
            _base_result(),
            verdict={"verdict": "malicious", "score": 150, "confidence": "high"},
        )
        self.assertIn(">150<", out)
        self.assertIn("MALICIOUS", out.upper())

    def test_inferred_score_climbs_with_clamav_hit(self):
        # ClamAV infection alone pushes to malicious territory in the
        # inferred scorer.
        out = triage_html.render_triage(_base_result(clamav={
            "available": True, "infected": True, "signature": "X.Y.Z",
        }))
        # 100 is the base contribution; ensure it shows up and the verdict
        # pill flips to malicious.
        self.assertIn(">100<", out)
        self.assertIn("MALICIOUS", out.upper())

    def test_inferred_score_zero_when_no_signals(self):
        out = triage_html.render_triage(_base_result())
        self.assertIn(">0<", out)

    def test_ring_pct_is_clamped_to_100(self):
        out = triage_html.render_triage(
            _base_result(),
            verdict={"verdict": "malicious", "score": 999},
        )
        # Raw number is shown uncapped; the CSS --pct variable is clamped.
        self.assertIn(">999<", out)
        # The ring percentage should be <= 100.
        import re as _re
        m = _re.search(r"--pct:\s*(\d+)", out)
        self.assertIsNotNone(m)
        self.assertLessEqual(int(m.group(1)), 100)


class ScannerCardsTests(unittest.TestCase):
    def test_no_scanner_runs_shows_empty_hint(self):
        out = triage_html.render_triage(_base_result())
        self.assertIn("--all-scanners", out)

    def test_clamav_infected_renders_bad_pill(self):
        out = triage_html.render_triage(_base_result(clamav={
            "available": True, "infected": True, "signature": "Win.Trojan.X",
        }))
        self.assertIn("INFECTED", out)
        self.assertIn("Win.Trojan.X", out)
        self.assertIn("pill-bad", out)

    def test_clamav_clean_renders_ok(self):
        out = triage_html.render_triage(_base_result(clamav={
            "available": True, "infected": False,
        }))
        self.assertIn("CLEAN", out)

    def test_vt_found_renders_engine_ratio(self):
        out = triage_html.render_triage(_base_result(virustotal={
            "found": True, "configured": True, "malicious": 30,
            "suspicious": 2, "undetected": 15, "total_engines": 47,
            "permalink": "https://www.virustotal.com/gui/file/abc",
        }))
        self.assertIn("30 / 47", out)
        self.assertIn("virustotal.com", out)

    def test_vt_not_configured_shows_notice(self):
        out = triage_html.render_triage(_base_result(virustotal={
            "found": False, "configured": False, "error": None,
        }))
        self.assertIn("vt_api_key not configured", out)

    def test_mb_found_shows_signature_and_dates(self):
        out = triage_html.render_triage(_base_result(malware_bazaar={
            "found": True, "signature": "Trickbot",
            "first_seen": "2024-01-04", "last_seen": "2024-09-21",
            "permalink": "https://bazaar.abuse.ch/sample/abc/",
        }))
        self.assertIn("Trickbot", out)
        self.assertIn("2024-01-04", out)
        self.assertIn("abuse.ch", out)


class YaraSectionTests(unittest.TestCase):
    def test_yara_not_available_shows_reason(self):
        out = triage_html.render_triage(_base_result())
        self.assertIn("YARA not run", out)

    def test_yara_no_matches_shows_clean_message(self):
        out = triage_html.render_triage(_base_result(yara={
            "available": True, "matches": [], "returncode": 0,
        }))
        self.assertIn("YARA ran; no rules matched", out)

    def test_yara_matches_render_as_table_rows(self):
        out = triage_html.render_triage(_base_result(yara={
            "available": True, "matches": ["PACKER_UPX", "SUS_POWERSHELL_ENCODED_COMMAND"],
        }))
        self.assertIn("PACKER_UPX", out)
        self.assertIn("SUS_POWERSHELL_ENCODED_COMMAND", out)


class PeStructureTests(unittest.TestCase):
    def test_no_pe_data_hides_section(self):
        out = triage_html.render_triage(_base_result())
        self.assertNotIn("PE sections", out)

    def test_pe_sections_render(self):
        out = triage_html.render_triage(_base_result(pe={
            "is_64bit": True, "number_of_sections": 2,
            "sections": [
                {"name": ".text", "virtual_size": 4096, "raw_size": 4096, "entropy": 6.2},
                {"name": "UPX1", "virtual_size": 32768, "raw_size": 32256, "entropy": 7.95},
            ],
            "imported_dlls": ["KERNEL32.DLL"],
        }))
        self.assertIn("PE sections", out)
        self.assertIn("64-bit", out)
        self.assertIn(".text", out)
        self.assertIn("UPX1", out)
        self.assertIn("KERNEL32.DLL", out)


class IndicatorsTests(unittest.TestCase):
    def test_no_indicators_omits_section(self):
        out = triage_html.render_triage(_base_result())
        # Don't look for the raw word "indicators" (CSS text uses it) --
        # check that the URLs/IPs panel isn't drawn.
        self.assertNotIn("<h3>URLs", out)
        self.assertNotIn("<h3>IPs", out)

    def test_urls_and_ips_render_in_lists(self):
        out = triage_html.render_triage(_base_result(indicators={
            "urls": ["http://evil.example.com/pay.bin"],
            "ips": ["185.220.101.42"],
        }))
        self.assertIn("evil.example.com", out)
        self.assertIn("185.220.101.42", out)


if __name__ == "__main__":
    unittest.main()
