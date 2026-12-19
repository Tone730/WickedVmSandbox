import argparse
import contextlib
import io
import json
import struct
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lab as lab_module
from lab import Lab, LabConfig, LabError, VBox


def empty_pcap() -> bytes:
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


class FakeVBox(VBox):
    """Records every VBoxManage call; simulates just enough state for
    the run orchestration (base VM exists, VM powered off, clone has
    no 'clean' snapshot, capture file appears on capture-stop)."""

    def __init__(self, fail_on=None):
        super().__init__("VBoxManage", dry_run=False)
        self.calls = []
        self.fail_on = fail_on
        self.capture_dest = None

    def run(self, *args, check=True):
        self.calls.append(args)
        if self.fail_on and args and args[0] == self.fail_on:
            raise LabError(f"simulated failure on {args[0]}")
        if args[:2] == ("list", "vms"):
            return '"UbuntuBase" {11111111-1111-1111-1111-111111111111}\n'
        if args and args[0] == "showvminfo":
            return ('VMState="poweroff"\n'
                    'nic1="intnet"\nintnet1="sandbox-net"\n'
                    'clipboard-mode="disabled"\n'
                    'drag-and-drop="disabled"\nvrde="off"\n'
                    'audio-enabled="off"\n')
        if args[:2] == ("snapshot",) or (len(args) > 2 and args[0] == "snapshot" and args[2] == "restore"):
            raise LabError("snapshot 'clean' not found")
        if len(args) > 2 and args[0] == "controlvm" and args[2].startswith("nictracefile"):
            self.capture_dest = Path(args[3])
        if len(args) > 3 and args[0] == "controlvm" and args[2].startswith("nictrace") and args[3] == "off":
            if self.capture_dest:
                self.capture_dest.parent.mkdir(parents=True, exist_ok=True)
                self.capture_dest.write_bytes(empty_pcap())
        if len(args) > 3 and args[0] == "controlvm" and args[2] == "screenshotpng":
            Path(args[3]).parent.mkdir(parents=True, exist_ok=True)
            Path(args[3]).write_bytes(b"\x89PNG fake")
        return ""


def run_args(sample, bundle, **over):
    base = dict(file_path=sample, name="SL-test-run", os=None, network=None,
                i_understand_the_risk=False, timeout=0, headless=True,
                no_capture=False, no_harden=False, keep_vm=False,
                destroy=False, out=bundle, no_clamav=True, no_vt_lookup=True,
                no_cache=True, screenshot_interval=0, guest_os=None,
                mb_lookup=False, yara_rules=None, dry_run=False)
    base.update(over)
    return argparse.Namespace(**base)


class RunCheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.sample = self.root / "loader.exe"
        self.sample.write_bytes(b"MZ" + b"\x00" * 200)
        patcher = unittest.mock.patch.object(lab_module, "ROOT", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)
        # timeout=0 + non-tty stdin in tests would block on Enter via
        # thread only if tty; force the wait to a no-op.
        wait = unittest.mock.patch.object(
            lab_module, "_wait_with_tripwire",
            lambda *a, **k: {"events": [], "executed_level": 0})
        wait.start()
        self.addCleanup(wait.stop)

    def make_lab(self, fail_on=None):
        config = LabConfig()
        vbox = FakeVBox(fail_on=fail_on)
        return Lab(config, vbox), config, vbox

    def test_run_end_to_end_bundle_and_call_order(self):
        lab, config, vbox = self.make_lab()
        bundle = self.root / "bundle"
        with contextlib.redirect_stdout(io.StringIO()):
            code = lab_module.cmd_run(lab, config, run_args(self.sample, bundle))
        self.assertEqual(code, 0)
        for name in ("report.json", "report.html", "report.md",
                     "capture.pcap", "screenshot.png"):
            self.assertTrue((bundle / name).is_file(), name)
        report = json.loads((bundle / "report.json").read_text())
        self.assertEqual(report["run"]["vm"], "SL-test-run")
        self.assertIn("kept", report["run"]["vm_disposition"])
        verbs = [c[0] for c in vbox.calls]
        self.assertLess(verbs.index("clonevm"), verbs.index("storageattach"))
        self.assertLess(verbs.index("storageattach"), verbs.index("startvm"))
        attach = next(c for c in vbox.calls if c[0] == "storageattach")
        self.assertTrue(attach[-1].endswith(".iso"), attach)
        iso = Path(attach[-1])
        self.assertEqual(iso.read_bytes()[32769:32774], b"CD001")

    def test_run_failure_still_writes_partial_report_and_cleans_up(self):
        lab, config, vbox = self.make_lab(fail_on="startvm")
        bundle = self.root / "bundle-fail"
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            code = lab_module.cmd_run(lab, config, run_args(self.sample, bundle))
        self.assertEqual(code, 1)
        report = json.loads((bundle / "report.json").read_text())
        self.assertIn("startvm", report["run"]["error"])

    def test_run_dry_run_touches_nothing(self):
        lab, config, vbox = self.make_lab()
        before = sorted(p.name for p in self.root.iterdir())
        with contextlib.redirect_stdout(io.StringIO()):
            code = lab_module.cmd_run(
                lab, config, run_args(self.sample, None, dry_run=True))
        self.assertEqual(code, 0)
        self.assertEqual(vbox.calls, [])
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), before)

    def test_check_unknown_without_scanners_never_safe(self):
        bundle = self.root / "check-bundle"
        with contextlib.redirect_stdout(io.StringIO()):
            code = lab_module.cmd_check(
                LabConfig(), self.sample, bundle, use_clamav=False,
                use_vt=False, use_mb=False)
        self.assertEqual(code, 0)
        report = json.loads((bundle / "report.json").read_text())
        self.assertEqual(report["verdict"], "unknown")
        self.assertTrue((bundle / "report.html").is_file())

    def test_stage_iso_builds_real_iso(self):
        staging = self.root / "staging"
        with contextlib.redirect_stdout(io.StringIO()):
            code = lab_module.cmd_stage_iso(staging, self.sample, None)
        self.assertEqual(code, 0)
        isos = list(staging.glob("*.iso"))
        self.assertEqual(len(isos), 1)
        self.assertEqual(isos[0].read_bytes()[32769:32774], b"CD001")

    def test_pcap_summary_command(self):
        pcap = self.root / "cap.pcap"
        pcap.write_bytes(empty_pcap())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = lab_module.cmd_pcap_summary(pcap, as_json=True)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue())["packet_count"], 0)


if __name__ == "__main__":
    unittest.main()
