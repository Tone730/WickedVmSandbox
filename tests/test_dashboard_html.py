import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dashboard_html


def _sample_data(**overrides):
    data = {
        "generated_utc": "2026-12-14T00:00:00+00:00",
        "vboxmanage_found": True, "vboxmanage_path": "/usr/bin/VBoxManage",
        "default_network": "isolated-intnet", "default_network_risk": "low",
        "cape_host": None, "notify_configured": False, "inetsim_host": None,
        "yara_found": False, "yara_path": None,
        "evidence_runs": 3, "evidence_runs_quota": 100,
        "evidence_mb": 12.5, "evidence_mb_quota": 1000,
        "vms": [{
            "name": "SL-demo", "state": "running", "base_vm": "Win11Base",
            "purpose": "testing", "network_profile": "isolated-intnet",
            "data_channels": {"clipboard": True, "drag_and_drop": False},
            "created_utc": "2026-12-13T21:40:00+00:00",
        }],
        "network_profiles": [
            {"name": "air-gapped", "risk": "none", "requires_capture": False, "description": "No NIC."},
            {"name": "monitored-nat", "risk": "high", "requires_capture": True, "description": "Real egress."},
        ],
        "recent_activity": [{"utc": "2026-12-14T00:00:00+00:00", "action": "create"}],
    }
    data.update(overrides)
    return data


class RenderDashboardTests(unittest.TestCase):
    def test_is_a_complete_html_document(self):
        html = dashboard_html.render_dashboard(_sample_data())
        self.assertTrue(html.strip().startswith("<!DOCTYPE html>"))
        self.assertIn("</html>", html)

    def test_includes_vm_name_and_fields(self):
        html = dashboard_html.render_dashboard(_sample_data())
        self.assertIn("SL-demo", html)
        self.assertIn("Win11Base", html)
        self.assertIn("running", html)

    def test_includes_network_profiles_and_risk_labels(self):
        html = dashboard_html.render_dashboard(_sample_data())
        self.assertIn("air-gapped", html)
        self.assertIn("monitored-nat", html)
        self.assertIn("high", html)

    def test_includes_recent_activity(self):
        html = dashboard_html.render_dashboard(_sample_data())
        self.assertIn("create", html)

    def test_escapes_hostile_vm_names(self):
        data = _sample_data()
        data["vms"][0]["name"] = "<script>alert(1)</script>"
        html = dashboard_html.render_dashboard(data)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_handles_no_vms_gracefully(self):
        html = dashboard_html.render_dashboard(_sample_data(vms=[]))
        self.assertIn("lab.py create", html)

    def test_handles_empty_activity_gracefully(self):
        html = dashboard_html.render_dashboard(_sample_data(recent_activity=[]))
        self.assertIn("No activity recorded yet", html)

    def test_missing_optional_keys_do_not_crash(self):
        # render_dashboard should tolerate a minimal/partial dict -- callers
        # degrade gracefully (e.g. no VBoxManage, no CAPE configured).
        html = dashboard_html.render_dashboard({})
        self.assertIn("<!DOCTYPE html>", html)


class ActivitySparklineTests(unittest.TestCase):
    """The sparkline is a small SVG histogram of audit events-per-hour for
    the last 24 hours. These tests cover the pure bucketing logic and the
    rendering's edge cases; precise visual output isn't pinned (bar widths
    could change) -- what matters is correct bucketing and graceful
    degradation."""

    def _now_iso(self, hours_ago: int = 0) -> str:
        import datetime as _dt
        t = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(hours=hours_ago)
        return t.isoformat(timespec="seconds")

    def test_empty_entries_returns_nothing(self):
        # No sparkline for a completely quiet 24h window -- a flat zero row
        # would be visual noise.
        self.assertEqual(dashboard_html._render_activity_sparkline([]), "")

    def test_entries_older_than_24h_do_not_render_the_sparkline(self):
        # Same reasoning: everything beyond the window is "nothing recent."
        entries = [{"utc": self._now_iso(hours_ago=48), "action": "triage"}]
        self.assertEqual(dashboard_html._render_activity_sparkline(entries), "")

    def test_recent_events_produce_an_svg_with_a_bar(self):
        entries = [
            {"utc": self._now_iso(hours_ago=0), "action": "create"},
            {"utc": self._now_iso(hours_ago=1), "action": "triage"},
            {"utc": self._now_iso(hours_ago=1), "action": "triage"},
        ]
        rendered = dashboard_html._render_activity_sparkline(entries)
        self.assertIn("<svg", rendered)
        self.assertIn("<rect", rendered)
        # 3 events total across 2 populated bars.
        self.assertIn("3</b> event(s)", rendered)

    def test_non_parseable_timestamps_do_not_raise(self):
        entries = [
            {"utc": "not a date at all", "action": "triage"},
            {"utc": None, "action": "triage"},
            {},  # no utc at all
            {"utc": self._now_iso(hours_ago=0), "action": "create"},
        ]
        rendered = dashboard_html._render_activity_sparkline(entries)
        self.assertIn("1</b> event(s)", rendered)  # only the one with a real ts

    def test_histogram_bucketing_is_24_hours_oldest_to_newest(self):
        # Spread one event per hour across the window; expect the counts
        # list to be exactly 24 long with every slot >= 1.
        now_entries = []
        for h in range(24):
            now_entries.append({"utc": self._now_iso(hours_ago=h),
                                 "action": "check"})
        counts = dashboard_html._activity_last_24h_hist(now_entries)
        self.assertEqual(len(counts), 24)
        # Depending on wall-clock rounding across the hour boundary a
        # single slot can be empty, so allow one; the bulk must be filled.
        self.assertGreaterEqual(sum(1 for c in counts if c >= 1), 23)

    def test_sparkline_is_included_in_full_dashboard_when_activity_present(self):
        data = _sample_data(recent_activity=[
            {"utc": self._now_iso(hours_ago=0), "action": "create"},
        ])
        html = dashboard_html.render_dashboard(data)
        self.assertIn('class="sparkline"', html)
        self.assertIn("<svg", html)


if __name__ == "__main__":
    unittest.main()
