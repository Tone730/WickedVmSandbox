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


if __name__ == "__main__":
    unittest.main()
