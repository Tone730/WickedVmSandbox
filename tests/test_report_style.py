"""Tests for report_style.py -- the shared HTML design system.

The shared pieces (CSS tokens, header, footer, pill, icon, esc) are used
by dashboard_html, triage_html, and (once migrated) verdict.render_html,
so a regression here would break the look of every report page. These
tests cover the public surface + a couple of defensive cases."""
from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import report_style


class GetStyleTests(unittest.TestCase):
    def test_returns_css_declaring_both_themes(self):
        css = report_style.get_style()
        # Light + dark switching has to be present for prefers-color-scheme
        # and the manual toggle to work at all.
        self.assertIn("prefers-color-scheme: light", css)
        self.assertIn('[data-theme="dark"]', css)
        self.assertIn('[data-theme="light"]', css)
        # Shared tokens the other modules reference.
        self.assertIn("--accent:", css)
        self.assertIn("--ok:", css)
        self.assertIn("--warn:", css)
        self.assertIn("--bad:", css)

    def test_theme_script_is_self_contained(self):
        script = report_style.get_theme_script()
        self.assertIn("localStorage.getItem", script)
        self.assertIn("setTheme", script)
        # No external URL fetches, no dynamic eval.
        self.assertNotIn("fetch(", script)
        self.assertNotIn("eval(", script)


class EscTests(unittest.TestCase):
    def test_escapes_angle_brackets_and_quotes(self):
        self.assertEqual(report_style.esc('<script>alert("x")</script>'),
                          "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;")

    def test_none_becomes_empty_string(self):
        self.assertEqual(report_style.esc(None), "")

    def test_non_strings_are_stringified_then_escaped(self):
        self.assertEqual(report_style.esc(42), "42")
        self.assertEqual(report_style.esc(True), "True")


class PillTests(unittest.TestCase):
    def test_known_kind_uses_requested_class(self):
        self.assertIn('pill-ok', report_style.pill("hi", "ok"))
        self.assertIn('pill-bad', report_style.pill("hi", "bad"))
        self.assertIn('pill-warn', report_style.pill("hi", "warn"))

    def test_unknown_kind_falls_back_to_muted(self):
        rendered = report_style.pill("hi", "totally-made-up-kind")
        self.assertIn("pill-muted", rendered)
        self.assertNotIn("totally-made-up-kind", rendered)

    def test_with_dot_includes_the_dot_element(self):
        self.assertIn('<span class="dot">', report_style.pill("live", "ok", with_dot=True))
        self.assertNotIn('<span class="dot">', report_style.pill("live", "ok"))

    def test_content_is_escaped(self):
        self.assertIn("&lt;img", report_style.pill("<img src=x>", "ok"))


class IconTests(unittest.TestCase):
    def test_known_icon_returns_svg_string(self):
        for name in ("server", "network", "shield", "clock", "refresh", "theme",
                      "activity", "overview", "file", "scan", "flag", "bug"):
            svg = report_style.icon(name)
            self.assertIn("<svg", svg, f"icon {name!r} missing svg")
            self.assertIn("currentColor", svg, f"icon {name!r} not themable")

    def test_unknown_icon_returns_empty_string(self):
        self.assertEqual(report_style.icon("no-such-icon"), "")


class HeaderFooterFullPageTests(unittest.TestCase):
    def test_header_contains_title_and_subtitle(self):
        h = report_style.header_html("Hello", "2026-12-22", show_theme_toggle=True)
        self.assertIn("Hello", h)
        self.assertIn("2026-12-22", h)
        self.assertIn('id="theme-toggle"', h)

    def test_header_without_toggle(self):
        h = report_style.header_html("Hello", "", show_theme_toggle=False)
        self.assertNotIn('id="theme-toggle"', h)

    def test_header_escapes_hostile_title(self):
        h = report_style.header_html("<script>", "", show_theme_toggle=False)
        self.assertNotIn("<script>", h)
        self.assertIn("&lt;script&gt;", h)

    def test_full_page_is_valid_html5(self):
        page = report_style.full_page("test", "<p>body</p>")
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        self.assertIn("</html>", page)
        self.assertIn('<meta charset="utf-8">', page)
        self.assertIn('<meta name="viewport"', page)

    def test_full_page_inlines_style_and_script(self):
        page = report_style.full_page("test", "<p>body</p>")
        self.assertIn("<style>", page)
        self.assertIn("<script>", page)
        self.assertIn("--accent:", page)  # core CSS is embedded

    def test_full_page_appends_extra_css_after_core(self):
        page = report_style.full_page(
            "test", "<p>body</p>", extra_css=".my-page { color: red; }"
        )
        core_pos = page.find("--accent:")
        extra_pos = page.find(".my-page")
        self.assertGreater(extra_pos, core_pos,
                            "extra_css must come after core tokens so page overrides them")

    def test_full_page_includes_footer_note(self):
        page = report_style.full_page("test", "<p>body</p>", footer_note="my note")
        self.assertIn("my note", page)


class ShadeWithDashboardTests(unittest.TestCase):
    """The dashboard uses a copy-paste of the design tokens; these tests
    warn if the two drift. Not a strict equality check (dashboard may have
    reasonable extensions) -- just a sanity check on the common tokens."""

    def test_dashboard_still_imports_or_shares_core_tokens(self):
        dashboard_py = (Path(__file__).resolve().parents[1] / "dashboard_html.py").read_text(encoding="utf-8")
        for token in ("--accent", "--ok", "--warn", "--bad", "--surface", "--border"):
            self.assertIn(token, dashboard_py,
                          f"dashboard_html.py no longer references {token}")


if __name__ == "__main__":
    unittest.main()
