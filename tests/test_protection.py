import math
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from protection import (
    DEFAULT_TRIPWIRE, describe_level, dga_like, dga_score, evaluate_layers,
    evaluate_signals, level_name, merge_tripwire_config,
)

DGA_SAMPLES = [
    "xkjqzwvbnmprstuv.com",
    "a8f3k9d2z7q1x5w4e6r.com",
    "qzxvbnmkjhgfdsa123.net",
    "xj4k9zq2wv8bnm3p7r5t.xyz",
    "zqxjkvbnmpqrstwxyz12.info",
    "xkcdpwzqjvbnmrtyslkj.com",
    "bcdfghjklmnpqrstvwxz.com",
    "x9k2m7q4z8w1v6b3n5p0.top",
]

LEGIT_SAMPLES = [
    "google.com", "microsoft.com", "windowsupdate.com", "github.com",
    "example.com", "www.google.com", "update.microsoft.com",
    "stackoverflow.com", "cloudflare.com", "wikipedia.org", "amazon.com",
    "youtube.com", "facebook.com", "apple.com", "mozilla.org",
    "international.com", "login.microsoftonline.com",
    "en.wikipedia.org", "news.ycombinator.com",
]


def good_info(**overrides):
    info = {
        "name": "SL-demo",
        "VMState": "poweroff",
        "nic1": "intnet",
        "intnet1": "labnet",
        "clipboard-mode": "disabled",
        "drag-and-drop": "disabled",
        "vrde": "off",
        "usb-ohci": "off",
        "usb-ehci": "off",
        "usb-xhci": "off",
        "audio-enabled": "off",
        "accelerate3d": "off",
        "audio-in": "off",
        "webcam": "off",
        "serial1": "off",
        "passthrough": "off",
        "GuestAdditionsVersion": "none",
        "SnapshotName": "clean",
        "memory": "4096",
        "cpus": "2",
        "macaddress1": "080027AABBCC",
        "paravirtprovider": "default",
        "firmware": "BIOS",
    }
    info.update(overrides)
    return info


class LayerTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.iso = Path(self._tmp.name) / "sample.iso"
        self.iso.write_bytes(b"fake iso")
        self.iso.chmod(0o444)

    def tearDown(self):
        # Restore write bits so cleanup also works on Windows.
        try:
            self.iso.chmod(0o644)
        except OSError:
            pass
        self._tmp.cleanup()

    def good_kwargs(self, **overrides):
        kwargs = dict(
            vm_name="SL-demo",
            expected_profile="isolated-intnet",
            manifest={"name": "SL-demo"},
            iso_path=self.iso,
            capture_armed=True,
            evidence_writable=True,
            host_free_disk_mb=50_000,
            host_free_ram_mb=8_000,
            secrets_in_audit=False,
        )
        kwargs.update(overrides)
        return kwargs

    def evaluate(self, info=None, **kwargs):
        if info is None:
            info = good_info()
        merged = self.good_kwargs()
        merged.update(kwargs)
        return evaluate_layers(info, **merged)

    @staticmethod
    def layer(result, name):
        for entry in result["layers"]:
            if entry["name"] == name:
                return entry
        raise AssertionError(f"no layer {name!r} in {result['layers']}")

    def status(self, result, name):
        return self.layer(result, name)["status"]


class EvaluateLayersOverallTests(LayerTestCase):
    def test_fully_good_vm_grades_a(self):
        result = self.evaluate()
        self.assertEqual(result["grade"], "A")
        self.assertEqual(result["fails"], 0)
        self.assertEqual(result["warns"], 0)
        self.assertEqual(result["unknowns"], 0)
        self.assertEqual(result["passes"], 21)
        self.assertTrue(result["ok"])
        self.assertTrue(all(l["status"] == "pass" for l in result["layers"]))

    def test_layer_order_and_shape(self):
        result = self.evaluate()
        self.assertEqual(
            [l["name"] for l in result["layers"]],
            ["lab_prefix", "network_profile", "shared_folders", "clipboard",
             "drag_and_drop", "vrde", "usb", "audio", "accel_3d",
             "audio_input", "webcam", "legacy_devices", "cd_passthrough",
             "guest_additions", "snapshot",
             "sample_disc", "capture", "evidence_writable",
             "host_resources", "secrets_in_audit", "manifest"])
        for entry in result["layers"]:
            self.assertEqual(set(entry), {"name", "status", "detail", "fix"})
            self.assertIn(entry["status"], {"pass", "warn", "fail", "unknown"})
            self.assertTrue(entry["detail"])

    def test_non_pass_layers_carry_a_fix_hint(self):
        result = evaluate_layers(None)
        for entry in result["layers"]:
            self.assertTrue(entry["fix"], entry)

    def test_no_information_grades_unknown_not_a(self):
        result = evaluate_layers(None)
        self.assertEqual(result["grade"], "unknown")
        self.assertEqual(result["unknowns"], 21)
        self.assertEqual(result["fails"], 0)
        self.assertTrue(result["ok"])  # ok is defined as fails == 0

    def test_unknowns_do_not_lower_grade(self):
        result = evaluate_layers(None, vm_name="SL-demo")
        self.assertEqual(result["grade"], "A")
        self.assertEqual(result["unknowns"], 20)
        self.assertEqual(result["passes"], 1)

    def test_grade_b_for_one_or_two_warns(self):
        one = self.evaluate(capture_armed=False)
        self.assertEqual((one["grade"], one["warns"], one["ok"]), ("B", 1, True))
        two = self.evaluate(good_info(**{"audio-enabled": "on"}),
                            capture_armed=False)
        self.assertEqual((two["grade"], two["warns"]), ("B", 2))

    def test_grade_c_for_more_than_two_warns(self):
        result = self.evaluate(
            good_info(**{"audio-enabled": "on", "usb-ohci": "on"}),
            capture_armed=False)
        self.assertEqual((result["grade"], result["warns"], result["ok"]),
                         ("C", 3, True))

    def test_grade_d_for_one_fail_and_not_ok(self):
        result = self.evaluate(good_info(**{"clipboard-mode": "bidirectional"}))
        self.assertEqual((result["grade"], result["fails"], result["ok"]),
                         ("D", 1, False))

    def test_grade_f_for_two_or_more_fails(self):
        result = self.evaluate(good_info(**{
            "clipboard-mode": "bidirectional", "drag-and-drop": "bidirectional"}))
        self.assertEqual((result["grade"], result["fails"], result["ok"]),
                         ("F", 2, False))


class LabPrefixTests(LayerTestCase):
    def test_matching_prefix_passes(self):
        self.assertEqual(self.status(self.evaluate(), "lab_prefix"), "pass")

    def test_wrong_prefix_fails(self):
        result = self.evaluate(vm_name="prod-server",
                               manifest={"name": "prod-server"})
        self.assertEqual(self.status(result, "lab_prefix"), "fail")

    def test_no_name_is_unknown(self):
        result = evaluate_layers({})
        self.assertEqual(self.status(result, "lab_prefix"), "unknown")

    def test_name_falls_back_to_info_name_key(self):
        result = evaluate_layers(good_info())
        self.assertEqual(self.status(result, "lab_prefix"), "pass")

    def test_custom_prefix(self):
        result = self.evaluate(vm_name="LAB-demo", vm_prefix="LAB-",
                               manifest={"name": "LAB-demo"})
        self.assertEqual(self.status(result, "lab_prefix"), "pass")


class NetworkProfileTests(LayerTestCase):
    def test_each_profile_matches_its_nic_mode(self):
        for profile, nic in [("air-gapped", "none"),
                             ("isolated-intnet", "intnet"),
                             ("simulated-internet", "intnet"),
                             ("monitored-nat", "nat"),
                             ("isolated", "intnet"),
                             ("none", "none"),
                             ("nat", "nat")]:
            with self.subTest(profile=profile):
                result = self.evaluate(good_info(nic1=nic),
                                       expected_profile=profile)
                self.assertEqual(self.status(result, "network_profile"), "pass")

    def test_bridged_and_hostonly_always_fail(self):
        for nic in ("bridged", "hostonly", "HostOnly"):
            for profile in ("air-gapped", "isolated-intnet", "monitored-nat", None):
                with self.subTest(nic=nic, profile=profile):
                    result = self.evaluate(good_info(nic1=nic),
                                           expected_profile=profile)
                    self.assertEqual(
                        self.status(result, "network_profile"), "fail")

    def test_nat_when_isolated_or_air_gapped_fails(self):
        for profile in ("air-gapped", "isolated-intnet", "simulated-internet"):
            with self.subTest(profile=profile):
                result = self.evaluate(good_info(nic1="nat"),
                                       expected_profile=profile)
                self.assertEqual(self.status(result, "network_profile"), "fail")

    def test_intnet_when_air_gapped_fails(self):
        result = self.evaluate(good_info(nic1="intnet"),
                               expected_profile="air-gapped")
        self.assertEqual(self.status(result, "network_profile"), "fail")

    def test_less_exposure_than_expected_only_warns(self):
        for nic, profile in [("none", "monitored-nat"),
                             ("intnet", "monitored-nat"),
                             ("none", "isolated-intnet")]:
            with self.subTest(nic=nic, profile=profile):
                result = self.evaluate(good_info(nic1=nic),
                                       expected_profile=profile)
                self.assertEqual(
                    self.status(result, "network_profile"), "warn")

    def test_nat_without_expected_profile_warns(self):
        result = self.evaluate(good_info(nic1="nat"), expected_profile=None)
        self.assertEqual(self.status(result, "network_profile"), "warn")

    def test_isolated_nic_without_expected_profile_passes(self):
        for nic in ("none", "intnet"):
            with self.subTest(nic=nic):
                result = self.evaluate(good_info(nic1=nic),
                                       expected_profile=None)
                self.assertEqual(self.status(result, "network_profile"), "pass")

    def test_unknown_profile_warns(self):
        result = self.evaluate(expected_profile="dmz-party")
        self.assertEqual(self.status(result, "network_profile"), "warn")

    def test_missing_nic_is_unknown_and_weird_nic_warns(self):
        info = good_info()
        del info["nic1"]
        self.assertEqual(self.status(self.evaluate(info), "network_profile"),
                         "unknown")
        result = self.evaluate(good_info(nic1="cloud"))
        self.assertEqual(self.status(result, "network_profile"), "warn")

    def test_natnetwork_grades_as_nat(self):
        result = self.evaluate(good_info(nic1="natnetwork"),
                               expected_profile="isolated-intnet")
        self.assertEqual(self.status(result, "network_profile"), "fail")


class SharedFolderAndChannelTests(LayerTestCase):
    def test_shared_folder_fails(self):
        info = good_info(SharedFolderNameMachineMapping1="hostshare")
        self.assertEqual(self.status(self.evaluate(info), "shared_folders"),
                         "fail")

    def test_no_shared_folders_passes_and_missing_info_unknown(self):
        self.assertEqual(self.status(self.evaluate(), "shared_folders"), "pass")
        result = evaluate_layers(None, vm_name="SL-demo")
        self.assertEqual(self.status(result, "shared_folders"), "unknown")

    def test_empty_shared_folder_value_is_ignored(self):
        info = good_info(SharedFolderNameMachineMapping1="")
        self.assertEqual(self.status(self.evaluate(info), "shared_folders"),
                         "pass")

    def test_clipboard_key_spellings_and_values(self):
        for key in ("clipboard-mode", "clipboardMode", "clipboard"):
            for value in ("bidirectional", "hosttoguest", "guesttohost",
                          "host-to-guest"):
                with self.subTest(key=key, value=value):
                    info = good_info()
                    del info["clipboard-mode"]
                    info[key] = value
                    self.assertEqual(
                        self.status(self.evaluate(info), "clipboard"), "fail")
            with self.subTest(key=key, value="disabled"):
                info = good_info()
                del info["clipboard-mode"]
                info[key] = "disabled"
                self.assertEqual(
                    self.status(self.evaluate(info), "clipboard"), "pass")

    def test_drag_and_drop_key_spellings(self):
        for key in ("drag-and-drop", "dragAndDrop"):
            with self.subTest(key=key):
                info = good_info()
                del info["drag-and-drop"]
                info[key] = "bidirectional"
                self.assertEqual(
                    self.status(self.evaluate(info), "drag_and_drop"), "fail")

    def test_missing_channel_is_unknown_weird_value_warns(self):
        info = good_info()
        del info["clipboard-mode"]
        self.assertEqual(self.status(self.evaluate(info), "clipboard"),
                         "unknown")
        result = self.evaluate(good_info(**{"clipboard-mode": "sometimes"}))
        self.assertEqual(self.status(result, "clipboard"), "warn")


class VrdeUsbAudioTests(LayerTestCase):
    def test_vrde_off_passes_missing_unknown(self):
        self.assertEqual(self.status(self.evaluate(), "vrde"), "pass")
        info = good_info()
        del info["vrde"]
        self.assertEqual(self.status(self.evaluate(info), "vrde"), "unknown")

    def test_vrde_on_loopback_warns(self):
        for address in ("127.0.0.1", "localhost", "::1"):
            with self.subTest(address=address):
                info = good_info(vrde="on", vrdeaddress=address,
                                 vrdeport="3389")
                self.assertEqual(self.status(self.evaluate(info), "vrde"),
                                 "warn")

    def test_vrde_on_external_or_unbound_fails(self):
        info = good_info(vrde="on", vrdeaddress="0.0.0.0", vrdeport="3389")
        self.assertEqual(self.status(self.evaluate(info), "vrde"), "fail")
        info = good_info(vrde="on")  # no bind address = all interfaces
        self.assertEqual(self.status(self.evaluate(info), "vrde"), "fail")

    def test_usb_all_off_passes_any_on_warns(self):
        self.assertEqual(self.status(self.evaluate(), "usb"), "pass")
        for key in ("usb-ohci", "usb-ehci", "usb-xhci"):
            with self.subTest(key=key):
                info = good_info(**{key: "on"})
                self.assertEqual(self.status(self.evaluate(info), "usb"),
                                 "warn")

    def test_usb_generic_key_and_missing(self):
        info = good_info()
        for key in ("usb-ohci", "usb-ehci", "usb-xhci"):
            del info[key]
        self.assertEqual(self.status(self.evaluate(info), "usb"), "unknown")
        info["USB"] = "on"
        self.assertEqual(self.status(self.evaluate(info), "usb"), "warn")
        info["USB"] = "off"
        self.assertEqual(self.status(self.evaluate(info), "usb"), "pass")

    def test_audio_off_pass_on_or_driver_warn_missing_unknown(self):
        self.assertEqual(self.status(self.evaluate(), "audio"), "pass")
        for value in ("on", "dsound", "alsa"):
            with self.subTest(value=value):
                info = good_info(**{"audio-enabled": value})
                self.assertEqual(self.status(self.evaluate(info), "audio"),
                                 "warn")
        info = good_info()
        del info["audio-enabled"]
        self.assertEqual(self.status(self.evaluate(info), "audio"), "unknown")
        info["audio"] = "none"
        self.assertEqual(self.status(self.evaluate(info), "audio"), "pass")


class SnapshotAndDiscTests(LayerTestCase):
    def test_snapshot_explicit_true_false(self):
        self.assertEqual(
            self.status(self.evaluate(snapshot_exists=True), "snapshot"),
            "pass")
        self.assertEqual(
            self.status(self.evaluate(snapshot_exists=False), "snapshot"),
            "warn")

    def test_snapshot_inferred_from_info_keys(self):
        self.assertEqual(self.status(self.evaluate(), "snapshot"), "pass")
        info = good_info()
        del info["SnapshotName"]
        info["SnapshotName-1"] = "clean"
        self.assertEqual(self.status(self.evaluate(info), "snapshot"), "pass")

    def test_snapshot_no_evidence_is_unknown(self):
        info = good_info()
        del info["SnapshotName"]
        self.assertEqual(self.status(self.evaluate(info), "snapshot"),
                         "unknown")

    def test_readonly_iso_passes_writable_warns(self):
        self.assertEqual(self.status(self.evaluate(), "sample_disc"), "pass")
        self.iso.chmod(0o644)
        self.assertEqual(self.status(self.evaluate(), "sample_disc"), "warn")

    def test_missing_iso_fails_and_none_unknown(self):
        result = self.evaluate(iso_path=Path(self._tmp.name) / "nope.iso")
        self.assertEqual(self.status(result, "sample_disc"), "fail")
        result = self.evaluate(iso_path=None)
        self.assertEqual(self.status(result, "sample_disc"), "unknown")

    def test_non_iso_warns_and_directory_fails(self):
        other = Path(self._tmp.name) / "sample.img"
        other.write_bytes(b"x")
        other.chmod(0o444)
        status = self.status(self.evaluate(iso_path=other), "sample_disc")
        other.chmod(0o644)  # before tearDown removes the temp dir (Windows)
        self.assertEqual(status, "warn")
        self.assertEqual(
            self.status(self.evaluate(iso_path=self._tmp.name), "sample_disc"),
            "fail")

    def test_uppercase_iso_suffix_passes(self):
        # Distinct name: on case-insensitive filesystems (Windows)
        # "SAMPLE.ISO" would be the read-only setUp file "sample.iso".
        upper = Path(self._tmp.name) / "UPPER-CASE.ISO"
        upper.write_bytes(b"x")
        upper.chmod(0o444)
        status = self.status(self.evaluate(iso_path=str(upper)), "sample_disc")
        upper.chmod(0o644)  # before tearDown removes the temp dir (Windows)
        self.assertEqual(status, "pass")


class HostSideLayerTests(LayerTestCase):
    def test_capture_states(self):
        self.assertEqual(self.status(self.evaluate(), "capture"), "pass")
        self.assertEqual(
            self.status(self.evaluate(capture_armed=False), "capture"), "warn")
        self.assertEqual(
            self.status(self.evaluate(capture_armed=None), "capture"),
            "unknown")

    def test_capture_off_under_monitored_nat_fails(self):
        info = good_info(nic1="nat")
        result = self.evaluate(info, expected_profile="monitored-nat",
                               capture_armed=False)
        self.assertEqual(self.status(result, "capture"), "fail")

    def test_evidence_writable_states(self):
        self.assertEqual(
            self.status(self.evaluate(), "evidence_writable"), "pass")
        self.assertEqual(
            self.status(self.evaluate(evidence_writable=False),
                        "evidence_writable"), "fail")
        self.assertEqual(
            self.status(self.evaluate(evidence_writable=None),
                        "evidence_writable"), "unknown")

    def test_secrets_in_audit_states(self):
        self.assertEqual(
            self.status(self.evaluate(), "secrets_in_audit"), "pass")
        self.assertEqual(
            self.status(self.evaluate(secrets_in_audit=True),
                        "secrets_in_audit"), "fail")
        self.assertEqual(
            self.status(self.evaluate(secrets_in_audit=None),
                        "secrets_in_audit"), "unknown")

    def test_host_disk_thresholds(self):
        for free, expected in [(100, "fail"), (2047, "fail"), (2048, "warn"),
                               (10239, "warn"), (10240, "pass")]:
            with self.subTest(free=free):
                result = self.evaluate(host_free_disk_mb=free)
                self.assertEqual(
                    self.status(result, "host_resources"), expected)

    def test_host_ram_thresholds(self):
        for free, expected in [(512, "fail"), (1023, "fail"), (1024, "warn"),
                               (2047, "warn"), (2048, "pass")]:
            with self.subTest(free=free):
                result = self.evaluate(host_free_ram_mb=free)
                self.assertEqual(
                    self.status(result, "host_resources"), expected)

    def test_host_resources_unknown_and_disk_only(self):
        result = self.evaluate(host_free_disk_mb=None, host_free_ram_mb=None)
        self.assertEqual(self.status(result, "host_resources"), "unknown")
        result = self.evaluate(host_free_ram_mb=None)
        self.assertEqual(self.status(result, "host_resources"), "pass")
        result = self.evaluate(host_free_disk_mb=None, host_free_ram_mb=100)
        self.assertEqual(self.status(result, "host_resources"), "fail")

    def test_manifest_match_mismatch_and_absent(self):
        self.assertEqual(self.status(self.evaluate(), "manifest"), "pass")
        result = self.evaluate(manifest={"name": "SL-other"})
        self.assertEqual(self.status(result, "manifest"), "fail")
        result = self.evaluate(manifest=None)
        self.assertEqual(self.status(result, "manifest"), "unknown")
        result = self.evaluate(manifest={})
        self.assertEqual(self.status(result, "manifest"), "warn")
        result = self.evaluate(manifest="not-a-dict")
        self.assertEqual(self.status(result, "manifest"), "warn")


class MalformedLayerInputTests(LayerTestCase):
    def test_weird_info_types_never_crash(self):
        info = {"nic1": 123, "clipboard-mode": None, "vrde": ["on"],
                "usb-ohci": object(), 5: [], "SnapshotName": 42,
                "SharedFolderNameMachineMapping1": None}
        result = evaluate_layers(info, vm_name=123, manifest=[1, 2],
                                 iso_path=12345, host_free_disk_mb="lots",
                                 host_free_ram_mb=math.nan,
                                 snapshot_exists="false",
                                 capture_armed="yes",
                                 evidence_writable=1,
                                 secrets_in_audit="maybe")
        self.assertEqual(len(result["layers"]), 21)
        self.assertIn(result["grade"], {"A", "B", "C", "D", "F", "unknown"})
        self.assertEqual(self.status(result, "snapshot"), "warn")
        self.assertEqual(self.status(result, "capture"), "pass")
        self.assertEqual(self.status(result, "evidence_writable"), "pass")
        self.assertEqual(self.status(result, "secrets_in_audit"), "unknown")
        self.assertEqual(self.status(result, "host_resources"), "unknown")
        self.assertEqual(self.status(result, "sample_disc"), "fail")

    def test_non_dict_info_never_crashes(self):
        for info in ("junk", 42, ["nic1"], object()):
            with self.subTest(info=type(info).__name__):
                result = evaluate_layers(info, vm_name="SL-demo")
                self.assertEqual(self.status(result, "network_profile"),
                                 "unknown")
                self.assertEqual(self.status(result, "shared_folders"),
                                 "unknown")

    def test_bool_is_not_a_host_resource_number(self):
        result = self.evaluate(host_free_disk_mb=True, host_free_ram_mb=False)
        self.assertEqual(self.status(result, "host_resources"), "unknown")


class TripwireConfigTests(unittest.TestCase):
    def test_defaults_exact(self):
        self.assertEqual(DEFAULT_TRIPWIRE, {
            "enabled": True, "malicious_verdict_action": "block",
            "max_domains": 50, "max_external_ips": 50,
            "network_threshold_level": 2, "dga_min_count": 5, "dga_level": 2,
            "isolated_egress_level": 3, "capture_growth_mb_per_min": 100.0,
            "capture_growth_level": 2, "state_change_level": 2,
            "timeout_level": 1, "poll_interval_s": 5,
        })
        self.assertEqual(merge_tripwire_config(None), DEFAULT_TRIPWIRE)
        self.assertEqual(merge_tripwire_config({}), DEFAULT_TRIPWIRE)

    def test_returned_config_is_a_fresh_copy(self):
        merged = merge_tripwire_config({"max_domains": 3})
        merged["max_domains"] = 999
        self.assertEqual(DEFAULT_TRIPWIRE["max_domains"], 50)
        self.assertEqual(merge_tripwire_config(None)["max_domains"], 50)

    def test_partial_merge_keeps_other_defaults(self):
        merged = merge_tripwire_config(
            {"enabled": False, "malicious_verdict_action": "WARN",
             "poll_interval_s": 10, "capture_growth_mb_per_min": 25})
        self.assertFalse(merged["enabled"])
        self.assertEqual(merged["malicious_verdict_action"], "warn")
        self.assertEqual(merged["poll_interval_s"], 10)
        self.assertEqual(merged["capture_growth_mb_per_min"], 25.0)
        self.assertEqual(merged["max_domains"], 50)

    def test_unknown_key_raises_naming_it(self):
        with self.assertRaises(ValueError) as ctx:
            merge_tripwire_config({"max_domain": 3})
        self.assertIn("max_domain", str(ctx.exception))

    def test_non_dict_config_raises(self):
        for bad in ("fast", 42, [("enabled", True)]):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    merge_tripwire_config(bad)

    def test_level_validation(self):
        for key in ("network_threshold_level", "dga_level",
                    "isolated_egress_level", "capture_growth_level",
                    "state_change_level", "timeout_level"):
            for bad in (0, 4, "2", 2.0, True, None):
                with self.subTest(key=key, bad=bad):
                    with self.assertRaises(ValueError) as ctx:
                        merge_tripwire_config({key: bad})
                    self.assertIn(key, str(ctx.exception))
            for good in (1, 2, 3):
                self.assertEqual(merge_tripwire_config({key: good})[key], good)

    def test_positive_int_threshold_validation(self):
        for key in ("max_domains", "max_external_ips", "dga_min_count"):
            for bad in (0, -1, 1.5, "50", True, None):
                with self.subTest(key=key, bad=bad):
                    with self.assertRaises(ValueError) as ctx:
                        merge_tripwire_config({key: bad})
                    self.assertIn(key, str(ctx.exception))

    def test_action_enabled_poll_and_growth_validation(self):
        for bad_config in (
                {"malicious_verdict_action": "explode"},
                {"malicious_verdict_action": 3},
                {"enabled": "yes"},
                {"enabled": 1},
                {"poll_interval_s": 0},
                {"poll_interval_s": 61},
                {"poll_interval_s": "5"},
                {"capture_growth_mb_per_min": 0},
                {"capture_growth_mb_per_min": -5},
                {"capture_growth_mb_per_min": "fast"},
                {"capture_growth_mb_per_min": math.inf},
        ):
            with self.subTest(bad_config=bad_config):
                with self.assertRaises(ValueError):
                    merge_tripwire_config(bad_config)
        self.assertEqual(
            merge_tripwire_config({"poll_interval_s": 60})["poll_interval_s"],
            60)
        self.assertEqual(
            merge_tripwire_config({"poll_interval_s": 2.5})["poll_interval_s"],
            2.5)


class DgaTests(unittest.TestCase):
    def test_legit_domains_are_not_dga_like(self):
        for domain in LEGIT_SAMPLES:
            with self.subTest(domain=domain):
                self.assertFalse(dga_like(domain), dga_score(domain))

    def test_generated_looking_domains_are_dga_like(self):
        for domain in DGA_SAMPLES:
            with self.subTest(domain=domain):
                self.assertTrue(dga_like(domain), dga_score(domain))

    def test_score_range_and_ordering(self):
        for domain in LEGIT_SAMPLES + DGA_SAMPLES:
            score = dga_score(domain)
            self.assertGreaterEqual(score, 0.0)
            self.assertLessEqual(score, 1.0)
        self.assertGreater(dga_score(DGA_SAMPLES[0]),
                           dga_score("stackoverflow.com"))

    def test_allowlisted_subdomains_score_zero(self):
        for domain in ("mail.google.com", "update.microsoft.com",
                       "ctldl.windowsupdate.com", "api.github.com"):
            with self.subTest(domain=domain):
                self.assertEqual(dga_score(domain), 0.0)

    def test_malformed_and_short_inputs_are_not_dga_like(self):
        for domain in ("", "   ", None, 123, [], "192.168.1.1", "[::1]",
                       "a.com", "xkqz.com"):
            with self.subTest(domain=domain):
                self.assertFalse(dga_like(domain))
                self.assertEqual(dga_score(domain), 0.0)
        self.assertFalse(dga_like("localhost"))

    def test_url_forms_are_graded_by_host(self):
        self.assertTrue(dga_like(
            "https://xkjqzwvbnmprstuv.com:8443/path?q=1"))
        self.assertFalse(dga_like("https://www.google.com/search?q=x"))


class EvaluateSignalsTests(unittest.TestCase):
    @staticmethod
    def triggers(events):
        return {e["trigger"]: e["level"] for e in events}

    def test_no_signals_no_events(self):
        self.assertEqual(evaluate_signals({}), [])
        self.assertEqual(evaluate_signals(
            {"verdict": "benign", "network_profile": "monitored-nat",
             "domains": ["example.com"], "packet_count": 10,
             "vm_state": "running", "expected_state": "running"}), [])

    def test_user_panic_is_level_3(self):
        events = evaluate_signals({"user_panic": True})
        self.assertEqual(self.triggers(events), {"user_panic": 3})
        self.assertTrue(events[0]["reason"])

    def test_disabled_config_only_user_panic_passes(self):
        signals = {"user_panic": True, "verdict": "malicious",
                   "timeout_exceeded": True,
                   "network_profile": "air-gapped", "packet_count": 99}
        events = evaluate_signals(signals, {"enabled": False})
        self.assertEqual(self.triggers(events), {"user_panic": 3})
        del signals["user_panic"]
        self.assertEqual(evaluate_signals(signals, {"enabled": False}), [])

    def test_malicious_verdict_actions(self):
        self.assertEqual(
            self.triggers(evaluate_signals({"verdict": "malicious"})),
            {"malicious_verdict": 2})
        self.assertEqual(
            self.triggers(evaluate_signals(
                {"verdict": "Malicious"},
                {"malicious_verdict_action": "warn"})),
            {"malicious_verdict": 1})
        self.assertEqual(evaluate_signals(
            {"verdict": "malicious"}, {"malicious_verdict_action": "allow"}),
            [])

    def test_malicious_verdict_override_and_benign(self):
        self.assertEqual(evaluate_signals(
            {"verdict": "malicious", "override_malicious": True}), [])
        self.assertEqual(evaluate_signals({"verdict": "suspicious"}), [])

    def test_air_gapped_any_activity_trips_egress(self):
        for signals in ({"packet_count": 1},
                        {"domains": ["example.com"]},
                        {"external_ips": ["203.0.113.7"]}):
            with self.subTest(signals=signals):
                events = evaluate_signals(
                    {"network_profile": "air-gapped", **signals})
                self.assertEqual(self.triggers(events),
                                 {"isolated_egress": 3})
        self.assertEqual(evaluate_signals(
            {"network_profile": "air-gapped", "packet_count": 0}), [])

    def test_isolated_external_ips_trip_but_domains_alone_do_not(self):
        for profile in ("isolated-intnet", "isolated"):
            with self.subTest(profile=profile):
                events = evaluate_signals(
                    {"network_profile": profile,
                     "external_ips": ["203.0.113.7"], "packet_count": 5})
                self.assertEqual(self.triggers(events),
                                 {"isolated_egress": 3})
                self.assertEqual(evaluate_signals(
                    {"network_profile": profile,
                     "domains": ["example.com"], "packet_count": 5}), [])

    def test_simulated_and_monitored_never_egress_trip(self):
        for profile in ("simulated-internet", "monitored-nat"):
            with self.subTest(profile=profile):
                self.assertEqual(evaluate_signals(
                    {"network_profile": profile, "packet_count": 500,
                     "domains": ["example.com"],
                     "external_ips": ["203.0.113.7"]}), [])

    def test_network_volume_thresholds(self):
        cfg = {"max_domains": 3, "max_external_ips": 2}
        self.assertEqual(evaluate_signals(
            {"domains": ["a.com", "b.com", "c.com"]}, cfg), [])
        events = evaluate_signals(
            {"domains": ["a.com", "b.com", "c.com", "d.com"]}, cfg)
        self.assertEqual(self.triggers(events), {"network_threshold": 2})
        events = evaluate_signals(
            {"external_ips": ["203.0.113.1", "203.0.113.2", "203.0.113.3"]},
            cfg)
        self.assertEqual(self.triggers(events), {"network_threshold": 2})

    def test_network_threshold_dedupes_to_one_event(self):
        cfg = {"max_domains": 1, "max_external_ips": 1}
        events = evaluate_signals(
            {"domains": ["a.com", "b.com"],
             "external_ips": ["203.0.113.1", "203.0.113.2"]}, cfg)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["trigger"], "network_threshold")

    def test_dga_count_threshold(self):
        self.assertEqual(evaluate_signals(
            {"dns_names": DGA_SAMPLES[:4]}), [])
        events = evaluate_signals({"dns_names": DGA_SAMPLES[:5]})
        self.assertEqual(self.triggers(events), {"dga_domains": 2})
        events = evaluate_signals(
            {"dns_names": DGA_SAMPLES[:3], "domains": DGA_SAMPLES[3:5]})
        self.assertEqual(self.triggers(events), {"dga_domains": 2})

    def test_dga_count_dedupes_same_name_across_sources(self):
        events = evaluate_signals(
            {"dns_names": DGA_SAMPLES[:3], "domains": DGA_SAMPLES[:3]})
        self.assertEqual(events, [])

    def test_capture_growth_rate(self):
        mib = 1024 * 1024
        events = evaluate_signals(
            {"capture_bytes": 200 * mib, "capture_elapsed_s": 60})
        self.assertEqual(self.triggers(events), {"capture_growth": 2})
        self.assertEqual(evaluate_signals(
            {"capture_bytes": 100 * mib, "capture_elapsed_s": 60}), [])
        self.assertEqual(evaluate_signals(
            {"capture_bytes": 50 * mib, "capture_elapsed_s": 60}), [])
        # No elapsed time: no rate, no trip, no division by zero.
        self.assertEqual(evaluate_signals(
            {"capture_bytes": 10_000 * mib, "capture_elapsed_s": 0}), [])

    def test_state_stuck_and_aborted_always_trip(self):
        for state in ("stuck", "aborted"):
            with self.subTest(state=state):
                events = evaluate_signals({"vm_state": state})
                self.assertEqual(self.triggers(events), {"state_change": 2})

    def test_state_unexpected_stop_or_pause_trips(self):
        for state in ("poweroff", "paused", "saved"):
            with self.subTest(state=state):
                events = evaluate_signals(
                    {"vm_state": state, "expected_state": "running"})
                self.assertEqual(self.triggers(events), {"state_change": 2})

    def test_user_pause_does_not_trip(self):
        self.assertEqual(evaluate_signals(
            {"vm_state": "paused", "expected_state": "running",
             "user_paused": True}), [])

    def test_vm_running_when_it_should_be_off_trips(self):
        events = evaluate_signals(
            {"vm_state": "running", "expected_state": "poweroff"})
        self.assertEqual(self.triggers(events), {"state_change": 2})

    def test_transient_and_matching_states_do_not_trip(self):
        for state, expected in [("running", "running"),
                                ("teleporting", "running"),
                                ("livesnapshotting", "running"),
                                ("poweroff", "poweroff")]:
            with self.subTest(state=state, expected=expected):
                self.assertEqual(evaluate_signals(
                    {"vm_state": state, "expected_state": expected}), [])

    def test_timeout_trips_at_configured_level(self):
        events = evaluate_signals({"timeout_exceeded": True})
        self.assertEqual(self.triggers(events), {"timeout": 1})
        events = evaluate_signals({"timeout_exceeded": True},
                                  {"timeout_level": 3})
        self.assertEqual(self.triggers(events), {"timeout": 3})

    def test_custom_levels_are_used(self):
        events = evaluate_signals(
            {"network_profile": "air-gapped", "packet_count": 1},
            {"isolated_egress_level": 1})
        self.assertEqual(self.triggers(events), {"isolated_egress": 1})

    def test_events_sorted_level_descending(self):
        events = evaluate_signals(
            {"user_panic": True, "verdict": "malicious",
             "timeout_exceeded": True})
        self.assertEqual([e["trigger"] for e in events],
                         ["user_panic", "malicious_verdict", "timeout"])
        self.assertEqual([e["level"] for e in events], [3, 2, 1])

    def test_event_shape(self):
        for event in evaluate_signals({"user_panic": True}):
            self.assertEqual(set(event), {"trigger", "level", "reason"})
            self.assertIn(event["level"], (1, 2, 3))
            self.assertTrue(event["reason"])

    def test_invalid_cfg_raises(self):
        with self.assertRaises(ValueError):
            evaluate_signals({}, {"dga_level": 9})

    def test_malformed_signals_never_crash(self):
        for signals in (None, "junk", 42, ["user_panic"]):
            with self.subTest(signals=signals):
                self.assertEqual(evaluate_signals(signals), [])
        events = evaluate_signals({
            "verdict": 42, "domains": "example.com",
            "external_ips": None, "dns_names": [None, 7, ""],
            "packet_count": "many", "capture_bytes": "lots",
            "capture_elapsed_s": None, "vm_state": 9,
            "timeout_exceeded": "maybe", "user_panic": "no",
            "network_profile": ["air-gapped"],
        })
        self.assertEqual(events, [])

    def test_string_domains_counts_as_one_not_characters(self):
        # A bare string is one domain, not len(string) domains.
        self.assertEqual(evaluate_signals(
            {"domains": "a-very-long-single-domain-name.example.com"},
            {"max_domains": 3}), [])


class LevelTests(unittest.TestCase):
    def test_level_names(self):
        self.assertEqual(level_name(1), "warn")
        self.assertEqual(level_name(2), "contain")
        self.assertEqual(level_name(3), "self-destruct")

    def test_describe_level_plain_text(self):
        for level in (1, 2, 3):
            text = describe_level(level)
            self.assertIsInstance(text, str)
            self.assertGreater(len(text), 20)
        self.assertIn("pause", describe_level(2).lower())
        self.assertIn("power", describe_level(3).lower())

    def test_invalid_levels_raise(self):
        for bad in (0, 4, "2", None, True, 2.0):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    level_name(bad)
                with self.assertRaises(ValueError):
                    describe_level(bad)


if __name__ == "__main__":
    unittest.main()
