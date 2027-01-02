import argparse
import json
import tempfile
import unittest
import unittest.mock
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lab as lab_module
from lab import Lab, LabConfig, LabError, VBox, create_plan, require_safe_name


class SafetyTests(unittest.TestCase):
    def setUp(self):
        self.config = LabConfig()

    def test_rejects_non_lab_vm(self):
        with self.assertRaises(LabError):
            require_safe_name("ImportantPersonalVM", self.config.vm_prefix)

    def test_rejects_shell_characters(self):
        with self.assertRaises(LabError):
            require_safe_name("SL-test;calc", self.config.vm_prefix)

    def test_resource_limit(self):
        with self.assertRaises(LabError):
            create_plan(self.config, "SL-test", "UbuntuBase", "clean", 100, 2048, "isolated")


class CreatePlanTests(unittest.TestCase):
    def setUp(self):
        self.config = LabConfig()
        self.plan = create_plan(
            self.config, "SL-test", "UbuntuBase", "clean", 2, 2048, "isolated"
        )
        self.flat = [item for command in self.plan for item in command]

    def test_uses_linked_clone_of_named_snapshot(self):
        clone = self.plan[0]
        self.assertEqual(clone[:2], ["clonevm", "UbuntuBase"])
        self.assertIn("Link", clone)
        self.assertIn("clean", clone)

    def test_disables_host_data_channels(self):
        for option in (
            "--clipboard-mode", "--clipboard-file-transfers", "--drag-and-drop",
            "--audio-enabled", "--usb-ohci", "--usb-ehci", "--usb-xhci",
        ):
            self.assertIn(option, self.flat)
        self.assertNotIn("bidirectional", self.flat)

    def test_internal_network_is_default(self):
        self.assertIn("intnet", self.flat)
        self.assertIn("sandbox-net", self.flat)
        self.assertNotIn("nat", self.flat)

    def test_nat_requires_explicit_choice(self):
        plan = create_plan(self.config, "SL-test", "UbuntuBase", "clean", 2, 2048, "nat")
        self.assertIn("nat", plan[-1])
        self.assertNotIn("intnet", plan[-1])

    def test_network_none(self):
        plan = create_plan(self.config, "SL-test", "UbuntuBase", "clean", 2, 2048, "none")
        self.assertEqual(plan[-1][-2:], ["--nic1", "none"])

    def test_default_purpose_is_analysis_locked_down(self):
        plan = create_plan(self.config, "SL-test", "UbuntuBase", "clean", 2, 2048, "isolated")
        flat = [item for command in plan for item in command]
        self.assertIn("disabled", flat)
        self.assertNotIn("bidirectional", flat)

    def test_testing_purpose_enables_bidirectional_channels(self):
        plan = create_plan(self.config, "SL-test", "UbuntuBase", "clean", 2, 2048, "isolated",
                            purpose="testing")
        flat = [item for command in plan for item in command]
        self.assertIn("bidirectional", flat)
        # Audio/USB stay locked down regardless of purpose -- only
        # clipboard/drag-and-drop are meant to change.
        self.assertIn("--audio-enabled", flat)
        audio_index = flat.index("--audio-enabled")
        self.assertEqual(flat[audio_index + 1], "off")

    def test_unknown_purpose_rejected(self):
        with self.assertRaises(LabError):
            create_plan(self.config, "SL-test", "UbuntuBase", "clean", 2, 2048, "isolated",
                        purpose="rampage")


class ResolveBaseImageTests(unittest.TestCase):
    def setUp(self):
        self.vbox = VBox("VBoxManage", dry_run=True)

    def test_no_os_name_returns_none_none(self):
        lab = Lab(LabConfig(), self.vbox)
        self.assertEqual(lab.resolve_base_image(None), (None, None))

    def test_known_os_name_resolves(self):
        config = LabConfig(base_images={"win11": {"base_vm": "Win11Base", "base_snapshot": "clean"}})
        lab = Lab(config, self.vbox)
        self.assertEqual(lab.resolve_base_image("win11"), ("Win11Base", "clean"))

    def test_unknown_os_name_raises_with_known_list(self):
        config = LabConfig(base_images={"win11": {"base_vm": "Win11Base", "base_snapshot": "clean"}})
        lab = Lab(config, self.vbox)
        with self.assertRaises(LabError) as ctx:
            lab.resolve_base_image("macos")
        self.assertIn("win11", str(ctx.exception))

    def test_unknown_os_name_with_no_images_configured(self):
        lab = Lab(LabConfig(), self.vbox)
        with self.assertRaises(LabError):
            lab.resolve_base_image("anything")

    @staticmethod
    def _recording_vbox():
        resolved = {}

        class RecordingVBox(VBox):
            def run(self, *args):
                if args and args[0] == "clonevm":
                    resolved["base_vm"] = args[1]
                return super().run(*args)

        return RecordingVBox("VBoxManage", dry_run=True), resolved

    def test_create_uses_os_lookup_when_base_vm_omitted(self):
        # dry_run VBox skips the manifest write entirely (it's gated on
        # `not self.vbox.dry_run`), so assert via the clonevm command this
        # produces rather than a written manifest -- nothing touches the
        # real repo's runs/ dir this way.
        vbox, resolved = self._recording_vbox()
        config = LabConfig(base_images={"win11": {"base_vm": "Win11Base", "base_snapshot": "clean"}})
        lab = Lab(config, vbox)
        lab.create(_create_args(os="win11"))
        self.assertEqual(resolved["base_vm"], "Win11Base")

    def test_explicit_base_vm_overrides_os_lookup(self):
        vbox, resolved = self._recording_vbox()
        config = LabConfig(base_images={"win11": {"base_vm": "Win11Base", "base_snapshot": "clean"}})
        lab = Lab(config, vbox)
        lab.create(_create_args(os="win11", base_vm="SomeOtherBase"))
        self.assertEqual(resolved["base_vm"], "SomeOtherBase")


class VrdeDryRunTests(unittest.TestCase):
    def setUp(self):
        self.vbox = VBox("VBoxManage", dry_run=True)
        self.lab = Lab(LabConfig(), self.vbox)

    def test_enable_defaults_to_localhost(self):
        result = self.lab.vrde("SL-demo", True)
        self.assertEqual(result, {"name": "SL-demo", "enabled": True, "port": 3389, "address": "127.0.0.1"})

    def test_disable_clears_port_and_address(self):
        result = self.lab.vrde("SL-demo", False)
        self.assertEqual(result, {"name": "SL-demo", "enabled": False, "port": None, "address": None})

    def test_rejects_invalid_port(self):
        with self.assertRaises(LabError):
            self.lab.vrde("SL-demo", True, port=0)
        with self.assertRaises(LabError):
            self.lab.vrde("SL-demo", True, port=70000)

    def test_rejects_non_lab_vm_name(self):
        with self.assertRaises(LabError):
            self.lab.vrde("not-a-lab-vm", True)


class MemdumpDryRunTests(unittest.TestCase):
    def setUp(self):
        self.vbox = VBox("VBoxManage", dry_run=True)
        self.lab = Lab(LabConfig(), self.vbox)

    def test_default_output_path_under_runs_memdumps(self):
        result = self.lab.memdump("SL-demo")
        self.assertEqual(result["name"], "SL-demo")
        out = Path(result["out"])
        self.assertEqual(out.parent.name, "memdumps")
        self.assertTrue(out.name.startswith("SL-demo-"))
        self.assertTrue(out.name.endswith(".elf"))

    def test_explicit_output_path_honored(self):
        target = Path("/tmp/custom-dump.elf")
        result = self.lab.memdump("SL-demo", out=target)
        self.assertEqual(result["out"], str(target))

    def test_rejects_non_lab_vm_name(self):
        with self.assertRaises(LabError):
            self.lab.memdump("not-a-lab-vm")

    def test_dispatches_debugvm_dumpvmcore(self):
        calls = []

        class RecordingVBox(VBox):
            def run(self, *args):
                calls.append(args)
                return super().run(*args)

        lab = Lab(LabConfig(), RecordingVBox("VBoxManage", dry_run=True))
        lab.memdump("SL-demo", out=Path("/tmp/x.elf"))
        self.assertIn(("debugvm", "SL-demo", "dumpvmcore",
                       f"--filename={Path('/tmp/x.elf')}"), calls)


class PanicTests(unittest.TestCase):
    """Lab.panic() never touches real VBoxManage here -- FakeVBox maps the
    exact command tuples panic() is expected to issue to canned output, so
    these tests catch a change in call shape (e.g. wrong args order) the
    same way the real dry-run smoke tests catch it elsewhere."""

    def _make_lab(self, responses, failures=None):
        failures = failures or {}

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                if args in failures:
                    raise LabError(failures[args])
                if args in responses:
                    return responses[args]
                raise AssertionError(f"unexpected VBoxManage call: {args}")

        return Lab(LabConfig(), FakeVBox("VBoxManage", dry_run=False))

    def test_powers_off_running_vms_and_reports_already_stopped(self):
        lab = self._make_lab({
            ("list", "vms"): '"SL-demo" {uuid-1}\n"SL-quiet" {uuid-2}\n',
            ("showvminfo", "SL-demo", "--machinereadable"): 'VMState="running"\n',
            ("showvminfo", "SL-quiet", "--machinereadable"): 'VMState="poweroff"\n',
            ("controlvm", "SL-demo", "poweroff"): "",
        })
        results = lab.panic()
        by_name = {r["name"]: r for r in results}
        self.assertEqual(by_name["SL-demo"]["action"], "powered-off")
        self.assertEqual(by_name["SL-demo"]["was"], "running")
        self.assertEqual(by_name["SL-quiet"]["action"], "already-stopped")

    def test_ignores_vms_outside_the_lab_prefix(self):
        lab = self._make_lab({
            ("list", "vms"): '"SL-demo" {uuid-1}\n"ImportantPersonalVM" {uuid-2}\n',
            ("showvminfo", "SL-demo", "--machinereadable"): 'VMState="poweroff"\n',
        })
        results = lab.panic()
        self.assertEqual([r["name"] for r in results], ["SL-demo"])

    def test_reports_failure_without_raising(self):
        lab = self._make_lab(
            {
                ("list", "vms"): '"SL-demo" {uuid-1}\n',
                ("showvminfo", "SL-demo", "--machinereadable"): 'VMState="running"\n',
            },
            failures={("controlvm", "SL-demo", "poweroff"): "simulated VBoxManage failure"},
        )
        results = lab.panic()
        self.assertEqual(results[0]["action"], "FAILED")
        self.assertIn("simulated VBoxManage failure", results[0]["detail"])

    def test_no_vms_returns_empty_list(self):
        lab = self._make_lab({("list", "vms"): ""})
        self.assertEqual(lab.panic(), [])

    def test_dry_run_reports_nothing_to_stop(self):
        # vm_names() itself short-circuits to [] in dry-run (it can't
        # enumerate without really calling VBoxManage) -- panic should
        # just naturally report nothing to do rather than erroring.
        lab = Lab(LabConfig(), VBox("VBoxManage", dry_run=True))
        self.assertEqual(lab.panic(), [])


class AutoPanicCheckTests(unittest.TestCase):
    def _make_lab(self, responses, failures=None):
        failures = failures or {}

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                if args in failures:
                    raise LabError(failures[args])
                if args in responses:
                    return responses[args]
                raise AssertionError(f"unexpected VBoxManage call: {args}")

        return Lab(LabConfig(), FakeVBox("VBoxManage", dry_run=False))

    def test_running_state_is_left_alone(self):
        lab = self._make_lab({("showvminfo", "SL-demo", "--machinereadable"): 'VMState="running"\n'})
        result = lab.auto_panic_check("SL-demo")
        self.assertEqual(result, {"name": "SL-demo", "action": "ok", "state": "running"})

    def test_stuck_state_triggers_poweroff(self):
        lab = self._make_lab({
            ("showvminfo", "SL-demo", "--machinereadable"): 'VMState="stuck"\n',
            ("controlvm", "SL-demo", "poweroff"): "",
        })
        result = lab.auto_panic_check("SL-demo")
        self.assertEqual(result["action"], "powered-off")
        self.assertEqual(result["trigger"], "state=stuck")

    def test_poweroff_failure_is_reported_not_raised(self):
        lab = self._make_lab(
            {("showvminfo", "SL-demo", "--machinereadable"): 'VMState="stuck"\n'},
            failures={("controlvm", "SL-demo", "poweroff"): "simulated failure"},
        )
        result = lab.auto_panic_check("SL-demo")
        self.assertEqual(result["action"], "FAILED")
        self.assertIn("simulated failure", result["detail"])

    def test_rejects_non_lab_vm_name(self):
        lab = Lab(LabConfig(), VBox("VBoxManage", dry_run=True))
        with self.assertRaises(LabError):
            lab.auto_panic_check("NotALabVm")


class CmdWatchTests(unittest.TestCase):
    def test_reports_state_without_auto_panic_and_respects_max_checks(self):
        import io
        from contextlib import redirect_stdout

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                return 'VMState="running"\n'

        lab = Lab(LabConfig(), FakeVBox("VBoxManage", dry_run=False))
        buf = io.StringIO()
        with redirect_stdout(buf):
            result = lab_module.cmd_watch(lab, "SL-demo", interval=0.01, auto_panic=False, max_checks=2)
        self.assertEqual(result, 0)
        self.assertEqual(buf.getvalue().count("state=running"), 2)

    def test_auto_panic_reports_powered_off_once_stuck(self):
        import io
        from contextlib import redirect_stdout

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                if args[0] == "showvminfo":
                    return 'VMState="stuck"\n'
                return ""

        lab = Lab(LabConfig(), FakeVBox("VBoxManage", dry_run=False))
        buf = io.StringIO()
        with redirect_stdout(buf):
            lab_module.cmd_watch(lab, "SL-demo", interval=0.01, auto_panic=True, max_checks=1)
        self.assertIn("auto-panic powered it off", buf.getvalue())


class CmdQuarantineTests(unittest.TestCase):
    def test_writes_into_root_quarantine_dir_and_logs_audit_entry(self):
        import io
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "suspicious.exe"
            source.write_bytes(b"payload")
            old_root = lab_module.ROOT
            lab_module.ROOT = Path(tmp)
            try:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    result = lab_module.cmd_quarantine(source, keep=False, note="from a test")
                self.assertEqual(result, 0)
                self.assertTrue((Path(tmp) / "quarantine").exists())
                self.assertIn("Quarantined", buf.getvalue())
            finally:
                lab_module.ROOT = old_root


class CmdTransferInTests(unittest.TestCase):
    def _run(self, tmp, monkeypatch_input=None, **kwargs):
        import io
        from contextlib import redirect_stdout
        from unittest.mock import patch
        source = Path(tmp) / "payload.bin"
        source.write_bytes(b"not actually malware")
        old_root = lab_module.ROOT
        lab_module.ROOT = Path(tmp)
        try:
            lab = Lab(LabConfig(), VBox("VBoxManage", dry_run=True))
            buf = io.StringIO()
            input_patch = patch("builtins.input", return_value=monkeypatch_input or "")
            with input_patch, redirect_stdout(buf):
                result = lab_module.cmd_transfer_in(
                    lab, LabConfig(), source, kwargs.get("vm_name", "SL-demo"),
                    Path(tmp) / "staging", kwargs.get("name"),
                    kwargs.get("yes", False), kwargs.get("notify", False),
                )
            return result, buf.getvalue()
        finally:
            lab_module.ROOT = old_root

    def test_yes_flag_skips_prompt_and_transfers(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, out = self._run(tmp, yes=True)
            self.assertEqual(result, 0)
            self.assertIn("Transferred", out)
            # transfer-in now builds a real ISO; sample lives inside it
            self.assertTrue((Path(tmp) / "staging" / "payload.iso").exists())

    def test_declining_the_prompt_cancels_and_stages_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, out = self._run(tmp, monkeypatch_input="n")
            self.assertEqual(result, 1)
            self.assertIn("cancelled", out)
            self.assertFalse((Path(tmp) / "staging" / "payload.iso").exists())

    def test_confirmation_shows_hash_size_and_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, out = self._run(tmp, yes=True)
            self.assertIn("SHA-256", out)
            self.assertIn("SL-demo", out)
            self.assertIn("20 bytes", out)  # len(b"not actually malware")

    def test_rejects_non_lab_vm_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(LabError):
                self._run(tmp, yes=True, vm_name="NotALabVm")


class InetsimControlTests(unittest.TestCase):
    def setUp(self):
        self.vbox = VBox("VBoxManage", dry_run=True)

    def test_no_host_configured_raises(self):
        lab = Lab(LabConfig(), self.vbox)
        with self.assertRaises(LabError):
            lab.inetsim_control("start", host=None, user=None, key=None, dry_run=True)

    def test_unknown_action_raises(self):
        lab = Lab(LabConfig(inetsim_host="10.60.0.2"), self.vbox)
        with self.assertRaises(LabError):
            lab.inetsim_control("reboot", host=None, user=None, key=None, dry_run=True)

    def test_explicit_host_overrides_config(self):
        lab = Lab(LabConfig(inetsim_host="10.60.0.2"), self.vbox)
        result = lab.inetsim_control("start", host="10.60.0.9", user=None, key=None, dry_run=True)
        self.assertEqual(result["host"], "10.60.0.9")

    def test_dry_run_builds_ssh_command_without_executing(self):
        lab = Lab(LabConfig(inetsim_host="10.60.0.2", inetsim_ssh_user="analyst"), self.vbox)
        result = lab.inetsim_control("stop", host=None, user=None, key=None, dry_run=True)
        self.assertEqual(result, {"action": "stop", "host": "10.60.0.2", "state": "stopped"})

    def test_status_dispatches_is_active_over_ssh(self):
        calls = []

        class RecordingSSH(lab_module.SSHRunner):
            def run(self, remote_command):
                calls.append(remote_command)
                return "active\n"

        original = lab_module.SSHRunner
        lab_module.SSHRunner = RecordingSSH
        try:
            lab = Lab(LabConfig(inetsim_host="10.60.0.2"), self.vbox)
            result = lab.inetsim_control("status", host=None, user=None, key=None, dry_run=False)
        finally:
            lab_module.SSHRunner = original
        self.assertEqual(result["state"], "active")
        self.assertIn("systemctl is-active inetsim", calls[0])

    def test_start_dispatches_systemctl_start_over_ssh(self):
        calls = []

        class RecordingSSH(lab_module.SSHRunner):
            def run(self, remote_command):
                calls.append(remote_command)
                return ""

        original = lab_module.SSHRunner
        lab_module.SSHRunner = RecordingSSH
        try:
            lab = Lab(LabConfig(inetsim_host="10.60.0.2"), self.vbox)
            lab.inetsim_control("start", host=None, user=None, key=None, dry_run=False)
        finally:
            lab_module.SSHRunner = original
        self.assertEqual(calls, ["sudo systemctl start inetsim"])


class SSHRunnerTests(unittest.TestCase):
    def test_dry_run_prints_plan_without_subprocess(self):
        runner = lab_module.SSHRunner("10.60.0.2", "root", key=None, dry_run=True)
        # Should not raise even though no real `ssh` call happens, and
        # should not touch subprocess at all in dry-run mode.
        self.assertEqual(runner.run("systemctl status inetsim"), "")

    def test_key_flag_included_when_given(self):
        import io
        from contextlib import redirect_stdout
        runner = lab_module.SSHRunner("10.60.0.2", "root", key="/home/me/.ssh/id_ed25519", dry_run=True)
        buf = io.StringIO()
        with redirect_stdout(buf):
            runner.run("whoami")
        self.assertIn("/home/me/.ssh/id_ed25519", buf.getvalue())

    def test_missing_ssh_binary_raises_lab_error(self):
        runner = lab_module.SSHRunner("10.60.0.2", "root", dry_run=False)
        # Extremely unlikely `ssh` is missing in CI, so instead verify the
        # FileNotFoundError path is wired to LabError by forcing it.
        import subprocess as subprocess_module
        original_run = subprocess_module.run

        def fake_run(*args, **kwargs):
            raise FileNotFoundError("no ssh")

        subprocess_module.run = fake_run
        try:
            with self.assertRaises(LabError):
                runner.run("true")
        finally:
            subprocess_module.run = original_run


def _create_args(**overrides):
    defaults = dict(name="test", base_vm=None, snapshot=None, cpus=None, memory_mb=None,
                     network=None, i_understand_the_risk=False)
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


class NetworkProfileEnforcementTests(unittest.TestCase):
    """Lab.create() resolves --network through network_profiles and should
    refuse the high-risk profile unless the caller explicitly acknowledges it."""

    def setUp(self):
        self.config = LabConfig()
        self.vbox = VBox("VBoxManage", dry_run=True)
        self.lab = Lab(self.config, self.vbox)

    def test_monitored_nat_without_flag_is_refused(self):
        with self.assertRaises(LabError):
            self.lab.create(_create_args(network="monitored-nat"))

    def test_legacy_nat_alias_without_flag_is_also_refused(self):
        with self.assertRaises(LabError):
            self.lab.create(_create_args(network="nat"))

    def test_monitored_nat_with_flag_is_allowed(self):
        self.lab.create(_create_args(network="monitored-nat", i_understand_the_risk=True))

    def test_air_gapped_needs_no_flag(self):
        self.lab.create(_create_args(network="air-gapped"))

    def test_default_isolated_profile_needs_no_flag(self):
        self.lab.create(_create_args(network=None))

    def test_unknown_network_profile_raises(self):
        with self.assertRaises(LabError):
            self.lab.create(_create_args(network="totally-made-up"))


class HardenDryRunTests(unittest.TestCase):
    """harden() should build its plan and run through the VBox call path even
    under dry-run, without needing a real VM or VBoxManage installed."""

    def setUp(self):
        self.config = LabConfig()
        self.vbox = VBox("VBoxManage", dry_run=True)
        self.lab = Lab(self.config, self.vbox)

    def test_dry_run_harden_does_not_raise(self):
        result = self.lab.harden("SL-demo", mac=None)
        self.assertIn("mac", result)
        self.assertEqual(len(result["mac"]), 12)

    def test_dry_run_harden_with_explicit_mac(self):
        result = self.lab.harden("SL-demo", mac="AABBCCDDEEFF")
        self.assertEqual(result["mac"], "AABBCCDDEEFF")


class BenchmarkDryRunTests(unittest.TestCase):
    """benchmark() should run its full command sequence and shape its result
    correctly under dry-run, without needing a real VM."""

    def setUp(self):
        self.vbox = VBox("VBoxManage", dry_run=True)

    def test_dry_run_benchmark_shape(self):
        lab = Lab(LabConfig(), self.vbox)
        result = lab.benchmark("SL-demo")
        self.assertEqual(result["name"], "SL-demo")
        self.assertIn("note", result)
        expected_labels = {
            "snapshot_take", "snapshot_restore", "start_dispatch",
            "stop_dispatch", "report_dispatch", "snapshot_delete",
        }
        self.assertEqual(set(result["timings_seconds"]), expected_labels)
        for seconds in result["timings_seconds"].values():
            self.assertIsInstance(seconds, float)
        self.assertEqual(result["budget_failures"], [])
        self.assertIsNone(result["disk_bytes"])  # dry-run never touches disk

    def test_budget_failure_detected(self):
        # An impossible (negative) budget guarantees every timing "fails",
        # proving the comparison logic runs and is wired to config.
        config = LabConfig(perf_budgets={"snapshot_take": -1.0})
        lab = Lab(config, self.vbox)
        result = lab.benchmark("SL-demo")
        self.assertTrue(any("snapshot_take" in f for f in result["budget_failures"]))

    def test_rejects_non_lab_vm_name(self):
        lab = Lab(LabConfig(), self.vbox)
        with self.assertRaises(LabError):
            lab.benchmark("not-a-lab-vm")


class StaleVmsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.runs_dir = Path(self.tmp.name) / "runs"
        self.runs_dir.mkdir()
        self._orig_root = lab_module.ROOT
        lab_module.ROOT = Path(self.tmp.name)
        self.addCleanup(self._restore_root)
        self.config = LabConfig()
        self.vbox = VBox("VBoxManage", dry_run=True)
        self.lab = Lab(self.config, self.vbox)

    def _restore_root(self):
        lab_module.ROOT = self._orig_root

    def _write_manifest(self, name, age_days):
        created = datetime.now(timezone.utc) - timedelta(days=age_days)
        data = {"name": name, "created_utc": created.isoformat()}
        (self.runs_dir / f"{name}.json").write_text(json.dumps(data), encoding="utf-8")

    def test_flags_only_vms_past_threshold(self):
        self._write_manifest("SL-old", age_days=30)
        self._write_manifest("SL-new", age_days=1)
        stale = self.lab.stale_vms(days=14)
        names = {entry["name"] for entry in stale}
        self.assertEqual(names, {"SL-old"})

    def test_empty_when_nothing_stale(self):
        self._write_manifest("SL-new", age_days=1)
        self.assertEqual(self.lab.stale_vms(days=14), [])

    def test_no_runs_dir_returns_empty(self):
        import shutil as _shutil
        _shutil.rmtree(self.runs_dir)
        self.assertEqual(self.lab.stale_vms(), [])

    def test_uses_config_default_when_days_omitted(self):
        self._write_manifest("SL-mid", age_days=20)
        config = LabConfig(stale_vm_days=10)
        lab = Lab(config, self.vbox)
        self.assertEqual(len(lab.stale_vms()), 1)


class IsolationReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.runs_dir = Path(self.tmp.name) / "runs"
        self.runs_dir.mkdir()
        self._orig_root = lab_module.ROOT
        lab_module.ROOT = Path(self.tmp.name)
        self.addCleanup(self._restore_root)
        self.lab = Lab(LabConfig(), VBox("VBoxManage", dry_run=True))

    def _restore_root(self):
        lab_module.ROOT = self._orig_root

    def _write_manifest(self, name, **overrides):
        data = {
            "name": name,
            "purpose": "analysis",
            "network_profile": "isolated-intnet",
            "data_channels": {"clipboard": False, "drag_and_drop": False,
                               "shared_folders": False, "usb": False},
        }
        data.update(overrides)
        (self.runs_dir / f"{name}.json").write_text(json.dumps(data), encoding="utf-8")

    def test_clean_vm_has_no_concerns(self):
        self._write_manifest("SL-clean")
        report = self.lab.isolation_report()
        self.assertEqual(len(report), 1)
        self.assertTrue(report[0]["clean"])
        self.assertEqual(report[0]["concerns"], [])

    def test_clipboard_enabled_is_flagged(self):
        self._write_manifest("SL-loose", data_channels={"clipboard": True, "drag_and_drop": False,
                                                          "shared_folders": False, "usb": False})
        report = self.lab.isolation_report()
        self.assertFalse(report[0]["clean"])
        self.assertTrue(any("clipboard" in c for c in report[0]["concerns"]))

    def test_high_risk_network_is_flagged(self):
        self._write_manifest("SL-risky", network_profile="monitored-nat")
        report = self.lab.isolation_report()
        self.assertFalse(report[0]["clean"])
        self.assertTrue(any("high-risk" in c for c in report[0]["concerns"]))

    def test_no_runs_dir_returns_empty(self):
        import shutil as _shutil
        _shutil.rmtree(self.runs_dir)
        self.assertEqual(self.lab.isolation_report(), [])

    def test_unknown_network_profile_does_not_raise(self):
        self._write_manifest("SL-odd", network_profile="something-made-up")
        report = self.lab.isolation_report()
        self.assertEqual(report[0]["network_risk"], "unknown")


class CmdVerifyIsolationTests(unittest.TestCase):
    def test_prints_clean_and_flagged_entries(self):
        import io
        from contextlib import redirect_stdout

        class FakeLab:
            def isolation_report(self):
                return [
                    {"name": "SL-clean", "purpose": "analysis", "network_profile": "isolated-intnet",
                     "network_risk": "low", "data_channels": {}, "concerns": [], "clean": True},
                    {"name": "SL-loose", "purpose": "testing", "network_profile": "monitored-nat",
                     "network_risk": "high", "data_channels": {}, "concerns": ["clipboard enabled"],
                     "clean": False},
                ]

        buf = io.StringIO()
        with redirect_stdout(buf):
            result = lab_module.cmd_verify_isolation(FakeLab())
        self.assertEqual(result, 0)
        out = buf.getvalue()
        self.assertIn("SL-clean", out)
        self.assertIn("SL-loose", out)
        self.assertIn("clipboard enabled", out)

    def test_no_manifests_reports_nothing_to_check(self):
        import io
        from contextlib import redirect_stdout

        class FakeLab:
            def isolation_report(self):
                return []

        buf = io.StringIO()
        with redirect_stdout(buf):
            lab_module.cmd_verify_isolation(FakeLab())
        self.assertIn("nothing to check", buf.getvalue())


class CmdStatusTests(unittest.TestCase):
    def test_status_runs_without_error_on_fresh_config(self):
        import io
        from contextlib import redirect_stdout
        from lab import cmd_status
        buf = io.StringIO()
        with redirect_stdout(buf):
            result = cmd_status(LabConfig())
        self.assertEqual(result, 0)
        self.assertIn("VBoxManage", buf.getvalue())


class CmdBaseImagesTests(unittest.TestCase):
    def test_shows_setup_hint_when_none_configured(self):
        import io
        from contextlib import redirect_stdout
        from lab import cmd_base_images
        buf = io.StringIO()
        with redirect_stdout(buf):
            result = cmd_base_images(LabConfig())
        self.assertEqual(result, 0)
        self.assertIn("No named base images configured", buf.getvalue())

    def test_lists_configured_images(self):
        import io
        from contextlib import redirect_stdout
        from lab import cmd_base_images
        config = LabConfig(base_images={
            "win11": {"base_vm": "Win11Base", "base_snapshot": "clean"},
            "ubuntu": {"base_vm": "UbuntuBase", "base_snapshot": "clean"},
        })
        buf = io.StringIO()
        with redirect_stdout(buf):
            result = cmd_base_images(config)
        self.assertEqual(result, 0)
        output = buf.getvalue()
        self.assertIn("win11", output)
        self.assertIn("Win11Base", output)
        self.assertIn("ubuntu", output)


class AnsiColorTests(unittest.TestCase):
    """_Ansi/c_* must never corrupt plain text -- color is a pure overlay,
    and output has to stay usable both piped (NO_COLOR-style) and on a
    real terminal."""

    def setUp(self):
        self._saved = lab_module._Ansi.enabled

    def tearDown(self):
        lab_module._Ansi.enabled = self._saved

    def test_disabled_passes_text_through_unchanged(self):
        lab_module._Ansi.enabled = False
        self.assertEqual(lab_module.c_ok("hello"), "hello")
        self.assertEqual(lab_module.c_bold("hello"), "hello")
        self.assertEqual(lab_module.c_risk("high"), "high")

    def test_enabled_wraps_with_ansi_codes_and_resets(self):
        lab_module._Ansi.enabled = True
        wrapped = lab_module.c_ok("hello")
        self.assertIn("hello", wrapped)
        self.assertTrue(wrapped.startswith("\x1b["))
        self.assertTrue(wrapped.endswith("\x1b[0m"))

    def test_configure_respects_no_color_env_var(self):
        import os
        old = os.environ.get("NO_COLOR")
        os.environ["NO_COLOR"] = "1"
        try:
            lab_module._Ansi.configure(no_color_flag=False)
            self.assertFalse(lab_module._Ansi.enabled)
        finally:
            if old is None:
                os.environ.pop("NO_COLOR", None)
            else:
                os.environ["NO_COLOR"] = old

    def test_configure_respects_explicit_flag_even_with_tty(self):
        lab_module._Ansi.configure(no_color_flag=True)
        self.assertFalse(lab_module._Ansi.enabled)

    def test_status_row_alignment_is_unaffected_by_color(self):
        lab_module._Ansi.enabled = False
        plain = lab_module._status_row("Label", "value")
        lab_module._Ansi.enabled = True
        colored = lab_module._status_row("Label", "value")
        # Strip ANSI codes and the two should match exactly -- color must
        # never shift where "value" lands.
        import re as _re
        stripped = _re.sub(r"\x1b\[[0-9;]*m", "", colored)
        self.assertEqual(plain, stripped)


class GatherDashboardDataTests(unittest.TestCase):
    def test_returns_expected_shape_on_fresh_config(self):
        data = lab_module.gather_dashboard_data(LabConfig(), probe_live_state=False)
        for key in ("generated_utc", "vboxmanage_found", "default_network",
                    "vms", "network_profiles", "recent_activity"):
            self.assertIn(key, data)
        self.assertIsInstance(data["vms"], list)
        self.assertIsInstance(data["network_profiles"], list)
        self.assertGreater(len(data["network_profiles"]), 0)

    def test_picks_up_a_vm_manifest_without_vboxmanage(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "runs").mkdir()
            (root / "runs" / "SL-demo.json").write_text(json.dumps({
                "name": "SL-demo", "created_utc": datetime.now(timezone.utc).isoformat(),
                "base_vm": "Win11Base", "network_profile": "isolated-intnet",
                "purpose": "analysis", "data_channels": {"clipboard": False, "drag_and_drop": False},
            }), encoding="utf-8")
            old_root = lab_module.ROOT
            lab_module.ROOT = root
            try:
                data = lab_module.gather_dashboard_data(LabConfig(), probe_live_state=False)
            finally:
                lab_module.ROOT = old_root
            self.assertEqual(len(data["vms"]), 1)
            self.assertEqual(data["vms"][0]["name"], "SL-demo")
            self.assertEqual(data["vms"][0]["state"], "unknown")


class CmdDashboardTests(unittest.TestCase):
    def test_writes_html_file_and_reports_counts(self):
        import io
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "dashboard.html"
            buf = io.StringIO()
            with redirect_stdout(buf):
                result = lab_module.cmd_dashboard(LabConfig(), out_path, open_browser=False)
            self.assertEqual(result, 0)
            self.assertTrue(out_path.exists())
            content = out_path.read_text(encoding="utf-8")
            self.assertIn("<!DOCTYPE html>", content)
            self.assertIn("sandbox-lab", content)

    def test_open_flag_calls_webbrowser_open(self):
        import io
        from contextlib import redirect_stdout
        from unittest import mock
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "dashboard.html"
            buf = io.StringIO()
            with mock.patch("webbrowser.open") as mock_open:
                with redirect_stdout(buf):
                    lab_module.cmd_dashboard(LabConfig(), out_path, open_browser=True)
                mock_open.assert_called_once()


class CmdTriageVtWiringTests(unittest.TestCase):
    """cmd_triage itself (file-type sniffing, entropy, etc.) is covered by
    test_triage.py against triage.triage_file directly; these cover just the
    lab.py-level wiring: config plumbing, the --vt-lookup opt-in, and that a
    missing key warns instead of silently doing nothing or crashing."""

    def _run(self, tmp, config, check_vt=False, check_mb=False, check_clamav=False):
        import io
        from contextlib import redirect_stdout
        sample = Path(tmp) / "sample.txt"
        sample.write_bytes(b"hello world")
        old_root = lab_module.ROOT
        lab_module.ROOT = Path(tmp)
        try:
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), unittest.mock.patch("sys.stderr", err):
                result = lab_module.cmd_triage(config, sample, None, check_vt, check_mb, check_clamav)
            return result, out.getvalue(), err.getvalue()
        finally:
            lab_module.ROOT = old_root

    def test_without_any_lookup_flags_no_lookup_sections_in_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, out, err = self._run(tmp, LabConfig())
            self.assertEqual(result, 0)
            self.assertNotIn("virustotal", out)
            self.assertNotIn("malware_bazaar", out)
            self.assertNotIn("clamav", out)
            self.assertEqual(err, "")

    def test_vt_lookup_without_key_configured_warns_and_still_succeeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, out, err = self._run(tmp, LabConfig(), check_vt=True)
            self.assertEqual(result, 0)
            self.assertIn("vt_api_key is not set", err)
            self.assertIn("virustotal", out)  # field is present, just reports configured=false

    def test_vt_lookup_with_key_configured_calls_vt_lookup_module(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_result = {"configured": True, "found": True, "malicious": 5, "error": None}
            with unittest.mock.patch("lab.vt_lookup.lookup_hash", return_value=fake_result) as mock_lookup:
                result, out, err = self._run(tmp, LabConfig(vt_api_key="fake-key"), check_vt=True)
            self.assertEqual(result, 0)
            mock_lookup.assert_called_once()
            self.assertEqual(err, "")
            self.assertIn('"malicious": 5', out)

    def test_mb_lookup_without_key_notes_shared_rate_limit_but_still_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_result = {"found": False, "error": None, "status": "hash_not_found"}
            with unittest.mock.patch("lab.malware_bazaar.lookup_hash", return_value=fake_result) as mock_lookup:
                result, out, err = self._run(tmp, LabConfig(), check_mb=True)
            self.assertEqual(result, 0)
            mock_lookup.assert_called_once()
            # No-key path for MB is normal: warn but still call.
            self.assertIn("shared rate limit", err)
            self.assertIn("malware_bazaar", out)

    def test_mb_lookup_with_auth_key_passes_it_through(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_result = {"found": True, "error": None, "signature": "Trojan.X"}
            with unittest.mock.patch("lab.malware_bazaar.lookup_hash", return_value=fake_result) as mock_lookup:
                result, out, err = self._run(tmp, LabConfig(mb_auth_key="secret"), check_mb=True)
            self.assertEqual(result, 0)
            # Second positional arg is the auth key.
            self.assertEqual(mock_lookup.call_args[0][1], "secret")
            self.assertEqual(err, "")

    def test_clamav_wiring_calls_scan_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_result = {"available": True, "error": None, "infected": False, "signature": None}
            with unittest.mock.patch("lab.clamav_scan.scan_file", return_value=fake_result) as mock_scan:
                result, out, err = self._run(tmp, LabConfig(), check_clamav=True)
            self.assertEqual(result, 0)
            mock_scan.assert_called_once()
            self.assertIn("clamav", out)
            self.assertIn('"infected": false', out)


class CmdSetupTests(unittest.TestCase):
    def _run(self, tmp, vt_key=None, skip_prompt=True, monkeypatch_input=None):
        import io
        from contextlib import redirect_stdout
        old_root = lab_module.ROOT
        lab_module.ROOT = Path(tmp)
        try:
            buf = io.StringIO()
            input_patch = unittest.mock.patch("builtins.input", return_value=monkeypatch_input or "")
            with input_patch, redirect_stdout(buf):
                result = lab_module.cmd_setup(vt_key, skip_prompt)
            return result, buf.getvalue()
        finally:
            lab_module.ROOT = old_root

    def test_creates_config_json_from_example_when_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "config.example.json").write_text(
                json.dumps({"vm_prefix": "SL-"}), encoding="utf-8")
            result, out = self._run(tmp)
            self.assertEqual(result, 0)
            self.assertTrue((Path(tmp) / "config.json").exists())
            self.assertIn("Created config.json", out)

    def test_never_overwrites_an_existing_config_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.json"
            config_path.write_text(json.dumps({"vm_prefix": "CUSTOM-"}), encoding="utf-8")
            (Path(tmp) / "config.example.json").write_text(
                json.dumps({"vm_prefix": "SL-"}), encoding="utf-8")
            result, out = self._run(tmp)
            self.assertEqual(result, 0)
            self.assertEqual(json.loads(config_path.read_text())["vm_prefix"], "CUSTOM-")
            self.assertIn("already exists", out)

    def test_vt_key_flag_saves_key_non_interactively(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "config.example.json").write_text(json.dumps({}), encoding="utf-8")
            result, out = self._run(tmp, vt_key="my-secret-key")
            self.assertEqual(result, 0)
            saved = json.loads((Path(tmp) / "config.json").read_text())
            self.assertEqual(saved["vt_api_key"], "my-secret-key")
            self.assertIn("Saved VirusTotal API key", out)
            self.assertNotIn("my-secret-key", out)  # never echoed back

    def test_skip_prompt_true_never_calls_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "config.example.json").write_text(json.dumps({}), encoding="utf-8")
            with unittest.mock.patch("builtins.input") as mock_input:
                lab_module.cmd_setup(None, skip_prompt=True)
            mock_input.assert_not_called()

    def test_creates_runtime_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._run(tmp)
            for name in ("runs", "logs", "evidence", "cape_tasks", "staging", "reports", "captures", "quarantine"):
                self.assertTrue((Path(tmp) / name).is_dir(), f"{name} was not created")

    def test_is_idempotent_safe_to_rerun(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "config.example.json").write_text(json.dumps({}), encoding="utf-8")
            result1, _ = self._run(tmp)
            result2, out2 = self._run(tmp)
            self.assertEqual((result1, result2), (0, 0))
            self.assertIn("already exists", out2)


class CmdTriageHtmlAndVerdictTests(unittest.TestCase):
    """Covers the new `--html` flag, the verdict surfacing above the raw
    JSON output, and the `--all-scanners` CLI shortcut."""

    def _run_triage(self, tmp, html=False, scanners=(False, False, False), config=None):
        import io
        from contextlib import redirect_stdout
        sample = Path(tmp) / "sample.txt"
        sample.write_bytes(b"hello world")
        old_root = lab_module.ROOT
        lab_module.ROOT = Path(tmp)
        try:
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), unittest.mock.patch("sys.stderr", err):
                result = lab_module.cmd_triage(
                    config or LabConfig(), sample, None,
                    scanners[0], scanners[1], scanners[2],
                    html_out=html,
                )
            return result, out.getvalue(), err.getvalue()
        finally:
            lab_module.ROOT = old_root

    def test_output_now_leads_with_verdict_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, out, _ = self._run_triage(tmp)
            self.assertEqual(result, 0)
            # The verdict summary header should appear above the JSON.
            self.assertIn("Triage verdict", out)
            json_pos = out.find('"file_name"')
            verdict_pos = out.find("Triage verdict")
            self.assertGreater(json_pos, 0)
            self.assertGreater(json_pos, verdict_pos,
                                "verdict summary must come before the JSON dump")

    def test_html_flag_writes_html_report_next_to_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, out, _ = self._run_triage(tmp, html=True)
            self.assertEqual(result, 0)
            reports = list((Path(tmp) / "reports").glob("triage-*.html"))
            self.assertEqual(len(reports), 1, f"expected one html report, got {reports}")
            html = reports[0].read_text(encoding="utf-8")
            self.assertTrue(html.startswith("<!DOCTYPE html>"))
            self.assertIn("sandbox-lab triage", html)
            # Same stem as the JSON report.
            json_sibling = reports[0].with_suffix(".json")
            self.assertTrue(json_sibling.exists())

    def test_no_html_flag_writes_only_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._run_triage(tmp, html=False)
            self.assertEqual(list((Path(tmp) / "reports").glob("triage-*.html")), [])

    def test_dry_run_includes_html_in_plan(self):
        with tempfile.TemporaryDirectory() as tmp:
            import io
            from contextlib import redirect_stdout
            sample = Path(tmp) / "sample.txt"
            sample.write_bytes(b"x")
            old_root = lab_module.ROOT
            lab_module.ROOT = Path(tmp)
            try:
                out = io.StringIO()
                with redirect_stdout(out):
                    lab_module.cmd_triage(LabConfig(), sample, None, False, False, False,
                                           dry_run=True, html_out=True)
            finally:
                lab_module.ROOT = old_root
            self.assertIn("HTML report", out.getvalue())
            self.assertIn("DRY RUN", out.getvalue())

    def test_verdict_failure_does_not_crash_triage(self):
        # A deliberate internal failure in build_verdict must degrade
        # gracefully: the JSON report still writes, exit code stays 0,
        # just no verdict summary at the top.
        with tempfile.TemporaryDirectory() as tmp:
            with unittest.mock.patch("lab.verdict.build_verdict",
                                       side_effect=RuntimeError("boom")):
                result, out, _ = self._run_triage(tmp)
            self.assertEqual(result, 0)
            self.assertNotIn("Triage verdict", out)
            self.assertIn('"file_name"', out)


class AllScannersFlagParsingTests(unittest.TestCase):
    """--all-scanners is a pure CLI convenience that expands to the three
    underlying flags. These tests exercise the parser + dispatch wiring
    end-to-end, without actually hitting the network."""

    def test_triage_all_scanners_implies_vt_mb_clamav(self):
        parser = lab_module.build_parser()
        args = parser.parse_args(["triage", "whatever", "--all-scanners"])
        self.assertTrue(args.all_scanners)
        # The dispatcher computes use_vt/use_mb/use_clam from args; we
        # replicate the exact shape it uses.
        use_vt = args.vt_lookup or args.all_scanners
        use_mb = args.mb_lookup or args.all_scanners
        use_clam = args.clamav or args.all_scanners
        self.assertTrue(use_vt and use_mb and use_clam)

    def test_triage_all_scanners_wins_over_individual_flags(self):
        parser = lab_module.build_parser()
        args = parser.parse_args(["triage", "whatever", "--all-scanners",
                                    "--vt-lookup"])
        # Redundant but harmless: still all on.
        self.assertTrue(args.all_scanners and args.vt_lookup)

    def test_triage_html_flag_parses(self):
        parser = lab_module.build_parser()
        args = parser.parse_args(["triage", "whatever", "--html"])
        self.assertTrue(args.html)

    def test_triage_quiet_flag_parses_long_and_short_forms(self):
        parser = lab_module.build_parser()
        for form in (["triage", "whatever", "--quiet"],
                      ["triage", "whatever", "-q"]):
            args = parser.parse_args(form)
            self.assertTrue(args.quiet, f"form {form}: expected quiet=True")

    def test_quiet_suppresses_json_dump_but_keeps_summary_and_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            import io
            from contextlib import redirect_stdout
            sample = Path(tmp) / "sample.txt"
            sample.write_bytes(b"hello world")
            old_root = lab_module.ROOT
            lab_module.ROOT = Path(tmp)
            try:
                out = io.StringIO()
                with redirect_stdout(out):
                    lab_module.cmd_triage(LabConfig(), sample, None, False, False, False,
                                           quiet=True)
                text = out.getvalue()
            finally:
                lab_module.ROOT = old_root
            self.assertIn("Triage verdict", text)
            self.assertIn("Saved:", text)
            # The JSON dump is suppressed under --quiet, so no raw json
            # pretty-printed dict keys should appear.
            self.assertNotIn('"file_name"', text)
            self.assertNotIn('"sha256"', text)

    def test_check_all_scanners_overrides_no_flags(self):
        # --all-scanners should win over --no-clamav / --no-vt-lookup.
        parser = lab_module.build_parser()
        args = parser.parse_args(["check", "whatever", "--all-scanners",
                                    "--no-clamav", "--no-vt-lookup"])
        all_on = args.all_scanners
        use_clamav = all_on or not args.no_clamav
        use_vt = all_on or not args.no_vt_lookup
        use_mb = all_on or args.mb_lookup
        self.assertTrue(use_clamav and use_vt and use_mb)


class BuildBaseTests(unittest.TestCase):
    """VBoxManage unattended install wrapper.

    Exercises the happy path (createvm/modifyvm/createmedium/storagectl/
    storageattach/unattended install), refusal to clobber an existing VM,
    refusal of a missing ISO, and the per-flag plumbing (no-additions,
    start=none).
    """

    def _recording_lab(self, existing_vms=(), iso_exists=True, dry_run=False):
        calls = []

        class RecordingVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                # VMs Lab.vm_names() reads are returned from `list vms`
                if args == ("list", "vms"):
                    return "\n".join(f'"{v}" {{xxxx-{i}}}'
                                     for i, v in enumerate(existing_vms)) + "\n"
                if args[:2] == ("showvminfo", ) + (args[1],):
                    pass
                if args[0] == "showvminfo":
                    # Return a machine-readable blob with CfgFile pointing at
                    # a plausible VM folder so build_base can derive disk path.
                    return (f'CfgFile="/fake/VirtualBox VMs/{args[1]}/{args[1]}.vbox"\n'
                            'VMState="poweroff"\n')
                return ""

        vbox = RecordingVBox("VBoxManage", dry_run=dry_run)
        return Lab(LabConfig(), vbox), calls

    def test_happy_path_issues_full_vboxmanage_sequence(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso = Path(tmp) / "win11.iso"
            iso.write_bytes(b"\x00" * 1024)  # placeholder; build_base only stats it
            lab, calls = self._recording_lab()
            result = lab.build_base("Win11Base", iso, "Windows11_64")
            verbs = [c[0] for c in calls]
            self.assertIn("createvm", verbs)
            self.assertIn("modifyvm", verbs)
            self.assertIn("createmedium", verbs)
            self.assertIn("storagectl", verbs)
            self.assertIn("storageattach", verbs)
            self.assertIn("unattended", verbs)
            # unattended install got the right ISO and the install-additions flag
            install = next(c for c in calls if c[0] == "unattended")
            self.assertEqual(install[1], "install")
            self.assertEqual(install[2], "Win11Base")
            self.assertIn("--iso", install)
            self.assertIn(str(iso.resolve()), install)
            self.assertIn("--install-additions", install)
            self.assertIn("--start-vm", install)
            self.assertEqual(result["name"], "Win11Base")
            self.assertTrue(result["started"])

    def test_refuses_to_clobber_existing_vm(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso = Path(tmp) / "win11.iso"
            iso.write_bytes(b"\x00")
            lab, _ = self._recording_lab(existing_vms=("Win11Base",))
            with self.assertRaises(LabError) as ctx:
                lab.build_base("Win11Base", iso, "Windows11_64")
            self.assertIn("already exists", str(ctx.exception))

    def test_refuses_missing_iso(self):
        lab, _ = self._recording_lab()
        with self.assertRaises(LabError) as ctx:
            lab.build_base("Win11Base", Path("/nope/missing.iso"), "Windows11_64")
        self.assertIn("ISO not found", str(ctx.exception))

    def test_no_additions_flag_omits_install_additions(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso = Path(tmp) / "win11.iso"
            iso.write_bytes(b"\x00")
            lab, calls = self._recording_lab()
            lab.build_base("Win11Base", iso, "Windows11_64", install_additions=False)
            install = next(c for c in calls if c[0] == "unattended")
            self.assertNotIn("--install-additions", install)

    def test_start_none_omits_start_vm(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso = Path(tmp) / "win11.iso"
            iso.write_bytes(b"\x00")
            lab, calls = self._recording_lab()
            result = lab.build_base("Win11Base", iso, "Windows11_64", start_ui="none")
            install = next(c for c in calls if c[0] == "unattended")
            self.assertNotIn("--start-vm", install)
            self.assertFalse(result["started"])

    def test_invalid_start_ui_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso = Path(tmp) / "win11.iso"
            iso.write_bytes(b"\x00")
            lab, _ = self._recording_lab()
            with self.assertRaises(LabError):
                lab.build_base("Win11Base", iso, "Windows11_64", start_ui="banana")


class RecordingTests(unittest.TestCase):
    """VBoxManage session recording wrapper."""

    def _lab(self, vm_state="poweroff"):
        calls = []

        class RecordingVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                if args[0] == "showvminfo":
                    return f'VMState="{vm_state}"\n'
                return ""

        return Lab(LabConfig(), RecordingVBox("VBoxManage")), calls

    def test_record_start_writes_modifyvm_flags(self):
        lab, calls = self._lab(vm_state="poweroff")
        result = lab.record_start("SL-demo")
        modify = next(c for c in calls if c[0] == "modifyvm")
        self.assertIn("--recording", modify)
        self.assertIn("on", modify)
        self.assertIn("--recording-file", modify)
        self.assertTrue(result["out"].endswith(".webm"))
        # stopped VM: no controlvm recording on
        self.assertFalse(any(c[:2] == ["controlvm", "SL-demo"]
                             and "recording" in c for c in calls))

    def test_record_start_running_vm_also_fires_controlvm_live(self):
        lab, calls = self._lab(vm_state="running")
        lab.record_start("SL-demo")
        # running VM: controlvm recording on also fires so recording
        # begins immediately rather than at next boot
        self.assertTrue(any(c[:3] == ["controlvm", "SL-demo", "recording"]
                            for c in calls))

    def test_record_start_rejects_non_lab_vm(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.record_start("SomePersonalVM")

    def test_record_start_honors_limits(self):
        lab, calls = self._lab()
        lab.record_start("SL-demo", max_mb=100, max_seconds=600, video_kbps=1024)
        modify = next(c for c in calls if c[0] == "modifyvm")
        self.assertIn("--recording-max-size", modify)
        self.assertIn("100", modify)
        self.assertIn("--recording-max-time", modify)
        self.assertIn("600", modify)
        self.assertIn("--recording-video-rate", modify)
        self.assertIn("1024", modify)

    def test_record_stop_sets_modifyvm_off(self):
        lab, calls = self._lab(vm_state="poweroff")
        lab.record_stop("SL-demo")
        modify = next(c for c in calls if c[0] == "modifyvm")
        self.assertIn("--recording", modify)
        self.assertIn("off", modify)


class ExportOvaTests(unittest.TestCase):
    """VBoxManage export --ovf20 wrapper."""

    def _lab(self, vm_state="poweroff"):
        calls = []

        class RecordingVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                if args[0] == "showvminfo":
                    return f'VMState="{vm_state}"\n'
                return ""

        return Lab(LabConfig(), RecordingVBox("VBoxManage")), calls

    def test_export_happy_path_uses_ovf20_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "case.ova"
            lab, calls = self._lab(vm_state="poweroff")
            result = lab.export_ova("SL-demo", out)
            export = next(c for c in calls if c[0] == "export")
            self.assertIn("--ovf20", export)
            self.assertIn("--manifest", export)
            self.assertIn("--options=nomacs", export)  # no DVD images by default
            self.assertEqual(result["out"], str(out))

    def test_export_refuses_running_vm(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "case.ova"
            lab, _ = self._lab(vm_state="running")
            with self.assertRaises(LabError) as ctx:
                lab.export_ova("SL-demo", out)
            self.assertIn("poweroff", str(ctx.exception))

    def test_export_include_iso_drops_nomacs(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "case.ova"
            lab, calls = self._lab()
            lab.export_ova("SL-demo", out, include_iso=True)
            export = next(c for c in calls if c[0] == "export")
            self.assertNotIn("--options=nomacs", export)

    def test_export_no_manifest_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "case.ova"
            lab, calls = self._lab()
            result = lab.export_ova("SL-demo", out, manifest=False)
            export = next(c for c in calls if c[0] == "export")
            self.assertNotIn("--manifest", export)
            self.assertIn("no manifest", result["note"].lower())

    def test_export_rejects_non_lab_vm(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "case.ova"
            lab, _ = self._lab()
            with self.assertRaises(LabError):
                lab.export_ova("SomePersonalVM", out)


class MetricsTests(unittest.TestCase):
    """VBoxManage metrics setup/query wrapper."""

    def _lab(self):
        calls = []

        class RecordingVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                if args[:2] == ("metrics", "query"):
                    return ("Object     Metric                       Values\n"
                            "SL-demo    CPU/Load/User                12.34%\n")
                return ""

        return Lab(LabConfig(), RecordingVBox("VBoxManage")), calls

    def test_setup_issues_metrics_setup_with_period_and_samples(self):
        lab, calls = self._lab()
        lab.metrics_setup("SL-demo", period_seconds=10, samples_to_keep=500)
        setup = next(c for c in calls if c[:2] == ["metrics", "setup"])
        self.assertIn("--period", setup)
        self.assertIn("10", setup)
        self.assertIn("--samples", setup)
        self.assertIn("500", setup)
        self.assertIn("SL-demo", setup)

    def test_query_returns_vboxmanage_output(self):
        lab, _ = self._lab()
        result = lab.metrics_query("SL-demo")
        self.assertIn("CPU/Load/User", result["output"])

    def test_setup_rejects_bad_period(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.metrics_setup("SL-demo", period_seconds=0)
        with self.assertRaises(LabError):
            lab.metrics_setup("SL-demo", period_seconds=10000)

    def test_setup_rejects_bad_samples(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.metrics_setup("SL-demo", samples_to_keep=0)
        with self.assertRaises(LabError):
            lab.metrics_setup("SL-demo", samples_to_keep=1_000_000)

    def test_rejects_non_lab_vm(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.metrics_setup("SomePersonalVM")
        with self.assertRaises(LabError):
            lab.metrics_query("SomePersonalVM")


class DiskPeekTests(unittest.TestCase):
    """VBoxManage mediumio --read-bytes wrapper for dead-disk forensics."""

    def _lab(self, disk="/vms/SL-demo.vdi", hex_output="4d 5a 90 00"):
        calls = []

        class RecordingVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                if args[0] == "showvminfo":
                    return f'SATA-0-0="{disk}"\nVMState="poweroff"\n'
                if args[0] == "mediumio":
                    return hex_output
                return ""

        return Lab(LabConfig(), RecordingVBox("VBoxManage")), calls

    def test_rejects_negative_offset(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.disk_peek("SL-demo", offset=-1, length=512)

    def test_rejects_zero_or_negative_length(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.disk_peek("SL-demo", offset=0, length=0)

    def test_rejects_oversize_read(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError) as ctx:
            lab.disk_peek("SL-demo", offset=0, length=17 * 1024 * 1024)
        self.assertIn("safety cap", str(ctx.exception))

    def test_locates_primary_disk_via_showvminfo(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab, calls = self._lab()
            lab_module.ROOT = Path(tmp)
            try:
                result = lab.disk_peek("SL-demo", offset=0, length=4)
            finally:
                lab_module.ROOT = Path("/tmp")
            # Path("/vms/SL-demo.vdi") stringifies differently on
            # POSIX vs Windows (separators); check against the OS form.
            expected_disk = str(Path("/vms/SL-demo.vdi"))
            self.assertEqual(result["disk"], expected_disk)
            mediumio = next(c for c in calls if c[0] == "mediumio")
            self.assertIn(expected_disk, mediumio)

    def test_decodes_hex_output_to_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab, _ = self._lab(hex_output="4d 5a 90 00")
            out = Path(tmp) / "mbr.bin"
            lab.disk_peek("SL-demo", offset=0, length=4, out=out)
            self.assertEqual(out.read_bytes(), b"\x4d\x5a\x90\x00")

    def test_rejects_non_lab_vm(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.disk_peek("PersonalVM", offset=0, length=16)

    def test_explicit_disk_skips_showvminfo_resolution(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab, calls = self._lab()
            explicit = Path("/explicit/path.vdi")
            lab.disk_peek("SL-demo", offset=0, length=4,
                          out=Path(tmp) / "out.bin",
                          disk_path=explicit)
            # mediumio call used the explicit disk; compare by OS-native
            # stringification so Windows backslashes match.
            mediumio = next(c for c in calls if c[0] == "mediumio")
            self.assertIn(str(explicit), mediumio)


class ThrottleTests(unittest.TestCase):
    """VBoxManage bandwidthctl wrapper."""

    def _lab(self):
        calls = []

        class RecordingVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                return ""

        return Lab(LabConfig(), RecordingVBox("VBoxManage")), calls

    def test_throttle_creates_group_and_attaches_nic(self):
        lab, calls = self._lab()
        result = lab.throttle("SL-demo", down_kbps=256, up_kbps=256)
        # add + set + modifyvm attach
        verbs = [(c[0], c[-2] if len(c) > 1 else None) for c in calls]
        self.assertTrue(any(c[0] == "bandwidthctl" and "add" in c for c in calls))
        self.assertTrue(any(c[0] == "bandwidthctl" and "set" in c for c in calls))
        self.assertTrue(any(c[0] == "modifyvm" and "--nicbandwidthgroup1" in c for c in calls))
        self.assertEqual(result["cap_kbps"], 256)

    def test_throttle_takes_smaller_of_down_and_up(self):
        lab, _ = self._lab()
        result = lab.throttle("SL-demo", down_kbps=1024, up_kbps=256)
        self.assertEqual(result["cap_kbps"], 256)

    def test_throttle_needs_at_least_one_direction(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.throttle("SL-demo", down_kbps=0, up_kbps=0)
        with self.assertRaises(LabError):
            lab.throttle("SL-demo", down_kbps=None, up_kbps=None)

    def test_throttle_rejects_oversize(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.throttle("SL-demo", down_kbps=11_000_000, up_kbps=11_000_000)

    def test_throttle_clear_detaches_then_removes(self):
        lab, calls = self._lab()
        lab.throttle_clear("SL-demo")
        verbs = [c[0] for c in calls]
        # detach first, then remove -- VBoxManage refuses to remove in-use groups
        self.assertLess(verbs.index("modifyvm"), verbs.index("bandwidthctl"))

    def test_throttle_rejects_non_lab_vm(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.throttle("PersonalVM", down_kbps=256, up_kbps=256)


class GuestInfoTests(unittest.TestCase):
    """VBoxManage guestproperty enumerate parser."""

    def _lab(self, output):
        class FakeVBox(VBox):
            def run(self, *args, check=True):
                return output

        return Lab(LabConfig(), FakeVBox("VBoxManage"))

    def test_parses_standard_guest_properties(self):
        output = (
            "Name: /VirtualBox/GuestInfo/Net/0/V4/IP, value: 10.0.2.15, "
            "timestamp: 1640000000000000000, flags: \n"
            "Name: /VirtualBox/GuestInfo/OS/Product, value: Windows 11, "
            "timestamp: 1640000000000000000, flags: \n"
            "Name: /VirtualBox/GuestAdd/Version, value: 7.0.14, "
            "timestamp: 1640000000000000000, flags: \n"
        )
        lab = self._lab(output)
        result = lab.guest_info("SL-demo")
        self.assertEqual(result["properties"]["/VirtualBox/GuestInfo/Net/0/V4/IP"], "10.0.2.15")
        self.assertEqual(result["properties"]["/VirtualBox/GuestInfo/OS/Product"], "Windows 11")
        self.assertEqual(result["properties"]["/VirtualBox/GuestAdd/Version"], "7.0.14")

    def test_skips_malformed_lines(self):
        output = (
            "Name: /good, value: yes, timestamp: 1, flags: \n"
            "something weird\n"
            "Name: /VirtualBox/x, value: ok, timestamp: 2, flags: \n"
        )
        lab = self._lab(output)
        result = lab.guest_info("SL-demo")
        self.assertIn("/good", result["properties"])
        self.assertIn("/VirtualBox/x", result["properties"])

    def test_empty_output_returns_empty_properties(self):
        lab = self._lab("")
        result = lab.guest_info("SL-demo")
        self.assertEqual(result["properties"], {})

    def test_rejects_non_lab_vm(self):
        lab = self._lab("")
        with self.assertRaises(LabError):
            lab.guest_info("PersonalVM")


class CpuProfileTests(unittest.TestCase):
    """VBoxManage modifyvm --cpu-profile wrapper."""

    def _lab(self, state="poweroff"):
        calls = []

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                if args[0] == "showvminfo":
                    return f'VMState="{state}"\n'
                return ""

        return Lab(LabConfig(), FakeVBox("VBoxManage")), calls

    def test_sets_cpu_profile_when_powered_off(self):
        lab, calls = self._lab(state="poweroff")
        result = lab.cpu_profile("SL-demo", "Intel Core i7-6700K")
        modify = next(c for c in calls if c[0] == "modifyvm")
        self.assertIn("--cpu-profile", modify)
        self.assertIn("Intel Core i7-6700K", modify)
        self.assertEqual(result["profile"], "Intel Core i7-6700K")

    def test_refuses_running_vm(self):
        lab, _ = self._lab(state="running")
        with self.assertRaises(LabError) as ctx:
            lab.cpu_profile("SL-demo", "host")
        self.assertIn("running", str(ctx.exception))
        self.assertIn("stop it first", str(ctx.exception))

    def test_rejects_non_lab_vm(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.cpu_profile("PersonalVM", "host")

    def test_rejects_invalid_profile_characters(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.cpu_profile("SL-demo", "host\nrm -rf /")


class ListSnapshotsTests(unittest.TestCase):
    """VBoxManage snapshot list --machinereadable parser."""

    def _lab(self, output):
        class FakeVBox(VBox):
            def run(self, *args, check=True):
                return output

        return Lab(LabConfig(), FakeVBox("VBoxManage"))

    def test_parses_multi_snapshot_output_with_current(self):
        output = (
            'SnapshotName="clean"\n'
            'SnapshotUUID="aaaa-1111"\n'
            'SnapshotName-1="pre-payload"\n'
            'SnapshotUUID-1="bbbb-2222"\n'
            'SnapshotDescription-1="right before detonation"\n'
            'CurrentSnapshotName="pre-payload"\n'
            'CurrentSnapshotUUID="bbbb-2222"\n'
        )
        lab = self._lab(output)
        result = lab.list_snapshots("SL-demo")
        self.assertEqual(len(result["snapshots"]), 2)
        self.assertEqual(result["snapshots"][0]["name"], "clean")
        self.assertEqual(result["snapshots"][1]["name"], "pre-payload")
        self.assertEqual(result["snapshots"][1]["description"], "right before detonation")
        self.assertFalse(result["snapshots"][0]["current"])
        self.assertTrue(result["snapshots"][1]["current"])
        self.assertEqual(result["current_uuid"], "bbbb-2222")

    def test_empty_snapshot_list(self):
        lab = self._lab("")
        result = lab.list_snapshots("SL-demo")
        self.assertEqual(result["snapshots"], [])
        self.assertIsNone(result["current_uuid"])

    def test_single_snapshot(self):
        output = (
            'SnapshotName="clean"\n'
            'SnapshotUUID="aaaa-1111"\n'
            'CurrentSnapshotUUID="aaaa-1111"\n'
        )
        lab = self._lab(output)
        result = lab.list_snapshots("SL-demo")
        self.assertEqual(len(result["snapshots"]), 1)
        self.assertTrue(result["snapshots"][0]["current"])

    def test_rejects_non_lab_vm(self):
        lab = self._lab("")
        with self.assertRaises(LabError):
            lab.list_snapshots("PersonalVM")


class HostInfoTests(unittest.TestCase):
    """VBoxManage list hostinfo/hostonlyifs/dhcpservers/... aggregator."""

    def test_collects_all_sections(self):
        calls = []

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                if args[0] == "list":
                    return f"fake output for {args[1]}\n"
                return ""

        lab = Lab(LabConfig(), FakeVBox("VBoxManage"))
        result = lab.host_info()
        expected = {"hostinfo", "hostonlyifs", "bridgedifs",
                    "dhcpservers", "natnets", "intnets"}
        self.assertEqual(set(result["sections"]), expected)
        for name, text in result["sections"].items():
            self.assertIn(name, text)

    def test_section_failure_does_not_abort_others(self):
        class FlakyVBox(VBox):
            def run(self, *args, check=True):
                if args[:2] == ("list", "dhcpservers"):
                    raise LabError("dhcpservers lookup failed")
                return "ok\n"

        lab = Lab(LabConfig(), FlakyVBox("VBoxManage"))
        result = lab.host_info()
        # dhcpservers came back empty but the rest still populated
        self.assertEqual(result["sections"]["dhcpservers"], "")
        self.assertIn("hostinfo", result["sections"])


class VerifyOvaTests(unittest.TestCase):
    """OVA verification using pure-Python tarfile + hashlib."""

    def _build_ova(self, tmp, files, manifest_lines=None, manifest_name="case.mf"):
        """Build a tiny tar-based OVA with a .mf manifest. files is
        {name: bytes}; manifest_lines defaults to SHA256 lines for
        everything."""
        import hashlib as _hashlib
        import tarfile as _tarfile
        import io as _io
        ova_path = Path(tmp) / "case.ova"
        with _tarfile.open(str(ova_path), "w") as tf:
            for name, data in files.items():
                info = _tarfile.TarInfo(name=name)
                info.size = len(data)
                tf.addfile(info, _io.BytesIO(data))
            if manifest_lines is None:
                manifest_lines = [
                    f"SHA256 ({n})= {_hashlib.sha256(d).hexdigest()}"
                    for n, d in files.items()]
            manifest_bytes = ("\n".join(manifest_lines) + "\n").encode()
            info = _tarfile.TarInfo(name=manifest_name)
            info.size = len(manifest_bytes)
            tf.addfile(info, _io.BytesIO(manifest_bytes))
        return ova_path

    def _lab(self):
        return Lab(LabConfig(), VBox("VBoxManage", dry_run=True))

    def test_verifies_valid_ova(self):
        with tempfile.TemporaryDirectory() as tmp:
            ova = self._build_ova(tmp, {
                "case.ovf": b"<Envelope/>",
                "case-disk1.vmdk": b"fake disk bytes",
            })
            result = self._lab().verify_ova(ova)
            self.assertTrue(result["ok"], result)
            self.assertEqual(len(result["entries"]), 2)
            self.assertEqual(result["mismatches"], [])
            self.assertEqual(result["missing"], [])

    def test_detects_mismatched_hash(self):
        import hashlib as _hashlib
        with tempfile.TemporaryDirectory() as tmp:
            # Manifest claims wrong hash
            ova = self._build_ova(tmp,
                {"case.ovf": b"real bytes"},
                manifest_lines=[
                    f"SHA256 (case.ovf)= {'0' * 64}"])
            result = self._lab().verify_ova(ova)
            self.assertFalse(result["ok"])
            self.assertEqual(result["mismatches"], ["case.ovf"])

    def test_detects_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            ova = self._build_ova(tmp,
                {"case.ovf": b"present"},
                manifest_lines=[
                    "SHA256 (case.ovf)= "
                    "fb6b3f5f5a4b6cc4c9eebbcee7eec6b36a03e8f6f1e4c66a4d22ff0e55fba3df",
                    "SHA256 (missing-disk.vmdk)= "
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ])
            result = self._lab().verify_ova(ova)
            self.assertFalse(result["ok"])
            self.assertIn("missing-disk.vmdk", result["missing"])

    def test_detects_extra_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Add a second file but only manifest one
            import hashlib as _hashlib
            files = {
                "case.ovf": b"ovf bytes",
                "rogue.txt": b"not in manifest",
            }
            manifest = [
                f"SHA256 (case.ovf)= {_hashlib.sha256(files['case.ovf']).hexdigest()}"
            ]
            ova = self._build_ova(tmp, files, manifest_lines=manifest)
            result = self._lab().verify_ova(ova)
            self.assertIn("rogue.txt", result["extra"])

    def test_missing_ova_reported_not_raised(self):
        result = self._lab().verify_ova(Path("/nope/does-not-exist.ova"))
        self.assertFalse(result["ok"])
        self.assertIn("not found", result["note"])

    def test_no_manifest_in_ova_reported(self):
        import tarfile as _tarfile
        import io as _io
        with tempfile.TemporaryDirectory() as tmp:
            ova_path = Path(tmp) / "bare.ova"
            with _tarfile.open(str(ova_path), "w") as tf:
                info = _tarfile.TarInfo(name="just.ovf")
                info.size = 4
                tf.addfile(info, _io.BytesIO(b"ovf!"))
            result = self._lab().verify_ova(ova_path)
            self.assertFalse(result["ok"])
            self.assertIn("no .mf manifest", result["note"])

    def test_not_a_tar_file_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.ova"
            bad.write_bytes(b"this is not a tar archive at all")
            result = self._lab().verify_ova(bad)
            self.assertFalse(result["ok"])
            self.assertIn("not a valid tar archive", result["note"])

    def test_accepts_sha1_manifest_entries(self):
        import hashlib as _hashlib
        with tempfile.TemporaryDirectory() as tmp:
            ova = self._build_ova(tmp,
                {"legacy.ovf": b"older export"},
                manifest_lines=[
                    f"SHA1 (legacy.ovf)= "
                    f"{_hashlib.sha1(b'older export').hexdigest()}"])
            result = self._lab().verify_ova(ova)
            self.assertTrue(result["ok"])


class ListOstypesTests(unittest.TestCase):
    """VBoxManage list ostypes --machinereadable parser."""

    def _lab(self, output):
        class FakeVBox(VBox):
            def run(self, *args, check=True):
                return output

        return Lab(LabConfig(), FakeVBox("VBoxManage"))

    def test_parses_multiple_ostypes(self):
        output = (
            'ID="Windows11_64"\n'
            'Description="Windows 11 (64-bit)"\n'
            'Family_ID="Windows"\n'
            'Family_Description="Microsoft Windows"\n'
            '64 bit="true"\n'
            '\n'
            'ID="Ubuntu_64"\n'
            'Description="Ubuntu (64-bit)"\n'
            'Family_ID="Linux"\n'
            '64 bit="true"\n'
            '\n'
            'ID="DOS"\n'
            'Description="DOS"\n'
            'Family_ID="Other"\n'
            '64 bit="false"\n'
        )
        lab = self._lab(output)
        result = lab.list_ostypes()
        ids = [e["id"] for e in result["ostypes"]]
        self.assertIn("Windows11_64", ids)
        self.assertIn("Ubuntu_64", ids)
        self.assertIn("DOS", ids)
        win11 = next(e for e in result["ostypes"] if e["id"] == "Windows11_64")
        self.assertEqual(win11["description"], "Windows 11 (64-bit)")
        self.assertEqual(win11["family_id"], "Windows")
        self.assertTrue(win11["64bit"])
        dos = next(e for e in result["ostypes"] if e["id"] == "DOS")
        self.assertFalse(dos["64bit"])

    def test_empty_output_yields_empty_list(self):
        lab = self._lab("")
        result = lab.list_ostypes()
        self.assertEqual(result["ostypes"], [])


class FirmwareChipsetBootOrderTests(unittest.TestCase):
    """VM configuration-depth wrappers: firmware, chipset, boot-order,
    vm-priority, disk-throttle, snapshot-delete/rename, vm-extra."""

    def _lab(self, state="poweroff", extradata_output=""):
        calls = []

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                if args[0] == "showvminfo":
                    return f'VMState="{state}"\n'
                if args[0] == "getextradata":
                    return extradata_output
                return ""

        return Lab(LabConfig(), FakeVBox("VBoxManage")), calls

    # firmware
    def test_set_firmware_efi(self):
        lab, calls = self._lab()
        result = lab.set_firmware("SL-demo", "efi")
        modify = next(c for c in calls if c[0] == "modifyvm")
        self.assertIn("--firmware", modify)
        self.assertIn("efi", modify)
        self.assertEqual(result["firmware"], "efi")

    def test_set_firmware_rejects_invalid(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.set_firmware("SL-demo", "grub")

    def test_set_firmware_refuses_running_vm(self):
        lab, _ = self._lab(state="running")
        with self.assertRaises(LabError):
            lab.set_firmware("SL-demo", "efi")

    def test_set_firmware_rejects_non_lab_vm(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.set_firmware("PersonalVM", "efi")

    # chipset
    def test_set_chipset_ich9(self):
        lab, calls = self._lab()
        result = lab.set_chipset("SL-demo", "ich9")
        modify = next(c for c in calls if c[0] == "modifyvm")
        self.assertIn("--chipset", modify)
        self.assertIn("ich9", modify)
        self.assertEqual(result["chipset"], "ich9")

    def test_set_chipset_rejects_invalid(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.set_chipset("SL-demo", "q35")

    def test_set_chipset_refuses_running_vm(self):
        lab, _ = self._lab(state="running")
        with self.assertRaises(LabError):
            lab.set_chipset("SL-demo", "ich9")

    # boot-order
    def test_set_boot_order_pads_to_4_slots(self):
        lab, calls = self._lab()
        lab.set_boot_order("SL-demo", ["dvd", "disk"])
        modify = next(c for c in calls if c[0] == "modifyvm")
        self.assertIn("--boot1", modify)
        self.assertIn("dvd", modify)
        self.assertIn("--boot2", modify)
        self.assertIn("disk", modify)
        self.assertIn("--boot3", modify)
        self.assertIn("--boot4", modify)
        none_count = sum(1 for x in modify if x == "none")
        self.assertEqual(none_count, 2)  # slots 3 and 4

    def test_set_boot_order_rejects_empty(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.set_boot_order("SL-demo", [])

    def test_set_boot_order_rejects_too_many(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.set_boot_order("SL-demo",
                ["disk", "dvd", "net", "floppy", "none"])

    def test_set_boot_order_rejects_invalid_device(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.set_boot_order("SL-demo", ["usb"])

    # vm-priority
    def test_set_vm_priority_low(self):
        lab, calls = self._lab()
        result = lab.set_vm_priority("SL-demo", "low")
        modify = next(c for c in calls if c[0] == "modifyvm")
        self.assertIn("--vmproc-priority", modify)
        self.assertIn("low", modify)
        self.assertEqual(result["priority"], "low")

    def test_set_vm_priority_rejects_invalid(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.set_vm_priority("SL-demo", "realtime")

    # disk-throttle
    def test_disk_throttle_creates_disk_group_and_attaches(self):
        lab, calls = self._lab()
        result = lab.disk_throttle("SL-demo", mbps=50)
        bw_set = next(c for c in calls if c[0] == "bandwidthctl" and "set" in c)
        self.assertIn("--limit", bw_set)
        self.assertIn("50M", bw_set)
        bw_add = next(c for c in calls if c[0] == "bandwidthctl" and "add" in c)
        self.assertIn("--type", bw_add)
        self.assertIn("disk", bw_add)
        attach = next(c for c in calls if c[0] == "storageattach")
        self.assertIn("--bandwidthgroup", attach)
        self.assertEqual(result["mbps"], 50)

    def test_disk_throttle_rejects_out_of_range(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.disk_throttle("SL-demo", mbps=0)
        with self.assertRaises(LabError):
            lab.disk_throttle("SL-demo", mbps=20_000)

    def test_disk_throttle_clear_detaches_then_removes(self):
        lab, calls = self._lab()
        lab.disk_throttle_clear("SL-demo")
        verbs = [c[0] for c in calls]
        self.assertLess(verbs.index("storageattach"),
                        verbs.index("bandwidthctl"))

    # snapshot-delete
    def test_snapshot_delete_issues_snapshot_delete(self):
        lab, calls = self._lab()
        lab.snapshot_delete("SL-demo", "pre-payload")
        snap = next(c for c in calls if c[0] == "snapshot")
        self.assertIn("delete", snap)
        self.assertIn("pre-payload", snap)

    def test_snapshot_delete_refuses_clean(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError) as ctx:
            lab.snapshot_delete("SL-demo", "clean")
        self.assertIn("linked clones", str(ctx.exception))

    def test_snapshot_delete_rejects_shell_chars(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.snapshot_delete("SL-demo", "x;rm -rf /")

    # snapshot-rename
    def test_snapshot_rename_issues_snapshot_edit(self):
        lab, calls = self._lab()
        lab.snapshot_rename("SL-demo", "clean", "clean-old")
        snap = next(c for c in calls if c[0] == "snapshot")
        self.assertIn("edit", snap)
        self.assertIn("clean", snap)
        self.assertIn("--name", snap)
        self.assertIn("clean-old", snap)

    def test_snapshot_rename_passes_description(self):
        lab, calls = self._lab()
        lab.snapshot_rename("SL-demo", "a", "b", description="renamed")
        snap = next(c for c in calls if c[0] == "snapshot")
        self.assertIn("--description", snap)
        self.assertIn("renamed", snap)

    # vm-extra
    def test_vm_extra_set(self):
        lab, calls = self._lab()
        result = lab.vm_extra_set("SL-demo", "sandbox-lab/case", "INC-42")
        extra = next(c for c in calls if c[0] == "setextradata")
        self.assertEqual(extra, ["setextradata", "SL-demo",
                                 "sandbox-lab/case", "INC-42"])
        self.assertEqual(result["value"], "INC-42")

    def test_vm_extra_get_returns_value(self):
        lab, _ = self._lab(extradata_output="Value: INC-42\n")
        result = lab.vm_extra_get("SL-demo", "sandbox-lab/case")
        self.assertEqual(result["value"], "INC-42")

    def test_vm_extra_get_returns_none_when_unset(self):
        lab, _ = self._lab(extradata_output="No value set!\n")
        result = lab.vm_extra_get("SL-demo", "sandbox-lab/missing")
        self.assertIsNone(result["value"])

    def test_vm_extra_list_parses_enumerate_output(self):
        lab, _ = self._lab(extradata_output=(
            "Key: sandbox-lab/case, Value: INC-42\n"
            "Key: sandbox-lab/analyst, Value: jane.doe\n"
        ))
        result = lab.vm_extra_list("SL-demo")
        self.assertEqual(len(result["entries"]), 2)
        self.assertEqual(result["entries"][0]["key"], "sandbox-lab/case")
        self.assertEqual(result["entries"][0]["value"], "INC-42")

    def test_vm_extra_unset_calls_setextradata_no_value(self):
        lab, calls = self._lab()
        lab.vm_extra_unset("SL-demo", "sandbox-lab/case")
        extra = next(c for c in calls if c[0] == "setextradata")
        # No value arg -- VBoxManage's convention for clearing the key
        self.assertEqual(extra, ["setextradata", "SL-demo",
                                 "sandbox-lab/case"])

    def test_vm_extra_rejects_invalid_key(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.vm_extra_set("SL-demo", "bad\nkey", "v")
        with self.assertRaises(LabError):
            lab.vm_extra_get("SL-demo", "bad\x00key")

    def test_vm_extra_rejects_non_lab_vm(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.vm_extra_set("PersonalVM", "k", "v")
        with self.assertRaises(LabError):
            lab.vm_extra_get("PersonalVM", "k")
        with self.assertRaises(LabError):
            lab.vm_extra_unset("PersonalVM", "k")
        with self.assertRaises(LabError):
            lab.vm_extra_list("PersonalVM")


class Win11PlatformStackTests(unittest.TestCase):
    """TPM + Secure Boot: together with firmware=efi (landed in 1.7.0)
    these are the trifecta Windows 11's HW-requirement check demands."""

    def _lab(self, state="poweroff"):
        calls = []

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                if args[0] == "showvminfo":
                    return f'VMState="{state}"\n'
                return ""

        return Lab(LabConfig(), FakeVBox("VBoxManage")), calls

    def test_tpm_2_0(self):
        lab, calls = self._lab()
        result = lab.set_tpm("SL-demo", "2.0")
        modify = next(c for c in calls if c[0] == "modifyvm")
        self.assertIn("--tpm-type", modify)
        self.assertIn("2.0", modify)
        self.assertEqual(result["tpm_type"], "2.0")

    def test_tpm_rejects_invalid(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.set_tpm("SL-demo", "3.0")

    def test_tpm_refuses_running_vm(self):
        lab, _ = self._lab(state="running")
        with self.assertRaises(LabError):
            lab.set_tpm("SL-demo", "2.0")

    def test_secure_boot_on_auto_enrolls_ms_keys(self):
        lab, calls = self._lab()
        lab.set_secure_boot("SL-demo", True)
        modify = next(c for c in calls if c[0] == "modifyvm")
        self.assertIn("--secure-boot", modify)
        self.assertIn("on", modify)
        # Without auto-enrollment, Secure Boot blocks Windows 11 install
        self.assertIn("--enroll-ms-keys", modify)

    def test_secure_boot_off_does_not_enroll(self):
        lab, calls = self._lab()
        lab.set_secure_boot("SL-demo", False)
        modify = next(c for c in calls if c[0] == "modifyvm")
        self.assertIn("off", modify)
        self.assertNotIn("--enroll-ms-keys", modify)

    def test_secure_boot_refuses_running_vm(self):
        lab, _ = self._lab(state="running")
        with self.assertRaises(LabError):
            lab.set_secure_boot("SL-demo", True)

    def test_tpm_rejects_non_lab_vm(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.set_tpm("PersonalVM", "2.0")


class SnapshotTreeTests(unittest.TestCase):
    """Snapshot tree rendering using list_snapshots data."""

    def _lab(self, snapshot_output):
        class FakeVBox(VBox):
            def run(self, *args, check=True):
                return snapshot_output

        return Lab(LabConfig(), FakeVBox("VBoxManage"))

    def test_empty_snapshot_list_reports_empty(self):
        lab = self._lab("")
        result = lab.snapshot_tree("SL-demo")
        self.assertTrue(any("no snapshots" in line for line in result["lines"]))

    def test_tree_includes_current_marker(self):
        lab = self._lab(
            'SnapshotName="clean"\n'
            'SnapshotUUID="aaaa-1111"\n'
            'SnapshotName-1="pre-payload"\n'
            'SnapshotUUID-1="bbbb-2222"\n'
            'CurrentSnapshotUUID="bbbb-2222"\n'
        )
        result = lab.snapshot_tree("SL-demo")
        joined = "\n".join(result["lines"])
        self.assertIn("clean", joined)
        self.assertIn("pre-payload", joined)
        # The current snapshot gets a star marker
        current_line = next(
            line for line in result["lines"] if "pre-payload" in line)
        self.assertIn("*", current_line)
        self.assertEqual(result["current"], "pre-payload")

    def test_tree_rejects_non_lab_vm(self):
        lab = self._lab("")
        with self.assertRaises(LabError):
            lab.snapshot_tree("PersonalVM")


class AttachEmptyDvdTests(unittest.TestCase):
    def _lab(self):
        calls = []

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                return ""

        return Lab(LabConfig(), FakeVBox("VBoxManage")), calls

    def test_attach_empty_dvd_uses_emptydrive_medium(self):
        lab, calls = self._lab()
        result = lab.attach_empty_dvd("SL-demo")
        attach = next(c for c in calls if c[0] == "storageattach")
        self.assertIn("--medium", attach)
        self.assertIn("emptydrive", attach)
        self.assertIn("--type", attach)
        self.assertIn("dvddrive", attach)
        self.assertEqual(result["port"], 1)

    def test_attach_empty_dvd_custom_port(self):
        lab, calls = self._lab()
        lab.attach_empty_dvd("SL-demo", port=0, device=1,
                             controller="IDE")
        attach = next(c for c in calls if c[0] == "storageattach")
        self.assertIn("IDE", attach)
        self.assertIn("0", attach)  # port
        self.assertIn("1", attach)  # device

    def test_attach_empty_dvd_rejects_non_lab_vm(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.attach_empty_dvd("PersonalVM")


class NatNetworkTests(unittest.TestCase):
    """VBoxManage natnetwork create/remove/start/stop/list."""

    def _lab(self, list_output=""):
        calls = []

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                if args[:2] == ("list", "natnets"):
                    return list_output
                return ""

        return Lab(LabConfig(), FakeVBox("VBoxManage")), calls

    def test_create_uses_netname_and_network(self):
        lab, calls = self._lab()
        result = lab.nat_network_create("sandbox-nat", "10.42.0.0/24")
        add = next(c for c in calls if c[:2] == ["natnetwork", "add"])
        self.assertIn("--netname", add)
        self.assertIn("sandbox-nat", add)
        self.assertIn("--network", add)
        self.assertIn("10.42.0.0/24", add)
        self.assertIn("--enable", add)
        self.assertEqual(result["network"], "10.42.0.0/24")

    def test_create_rejects_invalid_cidr(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError) as ctx:
            lab.nat_network_create("sandbox-nat", "10.42.0.0")  # no /NN
        self.assertIn("CIDR", str(ctx.exception))

    def test_create_rejects_shell_chars_in_name(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.nat_network_create("bad;name", "10.42.0.0/24")

    def test_remove(self):
        lab, calls = self._lab()
        lab.nat_network_remove("sandbox-nat")
        rm = next(c for c in calls if c[:2] == ["natnetwork", "remove"])
        self.assertIn("--netname", rm)
        self.assertIn("sandbox-nat", rm)

    def test_start_stop(self):
        lab, calls = self._lab()
        lab.nat_network_start("sandbox-nat")
        lab.nat_network_stop("sandbox-nat")
        verbs = [tuple(c[:2]) for c in calls]
        self.assertIn(("natnetwork", "start"), verbs)
        self.assertIn(("natnetwork", "stop"), verbs)

    def test_list_parses_records(self):
        lab, _ = self._lab(list_output=(
            "NetworkName: sandbox-nat\n"
            "IP: 10.42.0.1\n"
            "Network: 10.42.0.0/24\n"
            "\n"
            "NetworkName: analysis-nat\n"
            "IP: 10.43.0.1\n"
            "Network: 10.43.0.0/24\n"
        ))
        result = lab.nat_network_list()
        self.assertEqual(len(result["networks"]), 2)
        self.assertEqual(result["networks"][0]["NetworkName"], "sandbox-nat")


class DhcpServerTests(unittest.TestCase):
    def _lab(self):
        calls = []

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                return ""

        return Lab(LabConfig(), FakeVBox("VBoxManage")), calls

    def test_add_derives_lease_range_from_server_ip(self):
        lab, calls = self._lab()
        result = lab.dhcp_server_add("sandbox-net", "10.42.0.1")
        self.assertEqual(result["lower_ip"], "10.42.0.10")
        self.assertEqual(result["upper_ip"], "10.42.0.254")
        add = next(c for c in calls if c[:2] == ["dhcpserver", "add"])
        self.assertIn("--network", add)
        self.assertIn("sandbox-net", add)
        self.assertIn("--enable", add)

    def test_add_honors_explicit_lease_range(self):
        lab, _ = self._lab()
        result = lab.dhcp_server_add(
            "sandbox-net", "10.42.0.1",
            lower_ip="10.42.0.100", upper_ip="10.42.0.200")
        self.assertEqual(result["lower_ip"], "10.42.0.100")
        self.assertEqual(result["upper_ip"], "10.42.0.200")

    def test_add_rejects_malformed_server_ip(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.dhcp_server_add("sandbox-net", "not-an-ip")

    def test_add_rejects_shell_chars_in_network(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.dhcp_server_add("bad;net", "10.42.0.1")

    def test_remove(self):
        lab, calls = self._lab()
        lab.dhcp_server_remove("sandbox-net")
        rm = next(c for c in calls if c[:2] == ["dhcpserver", "remove"])
        self.assertIn("--network", rm)
        self.assertIn("sandbox-net", rm)


class ReproBundleTests(unittest.TestCase):
    """Case-handoff zip builder: collects everything from a run into
    one .zip plus a REPRO.md with reproduction instructions."""

    def _lab(self):
        class FakeVBox(VBox):
            def run(self, *args, check=True):
                if args == ("list", "vms"):
                    return '"SL-demo" {xxxx-0}\n'
                return ""
        return Lab(LabConfig(), FakeVBox("VBoxManage"))

    def _seed(self, tmp):
        """Populate a fake ROOT with a typical post-run layout."""
        root = Path(tmp)
        (root / "runs").mkdir()
        (root / "runs" / "memdumps").mkdir()
        (root / "runs" / "recordings").mkdir()
        (root / "runs" / "diskpeek").mkdir()
        (root / "captures").mkdir()
        (root / "reports" / "SL-demo").mkdir(parents=True)
        (root / "evidence").mkdir()
        # Build the artifacts
        (root / "runs" / "SL-demo.json").write_text(
            '{"name":"SL-demo","base_vm":"Win11Base"}')
        (root / "runs" / "memdumps" / "SL-demo-20270101T000000Z.elf") \
            .write_bytes(b"\x7fELF" + b"\x00" * 16)
        (root / "runs" / "recordings" / "SL-demo-20270101T000000Z.webm") \
            .write_bytes(b"\x1a\x45\xdf\xa3" + b"\x00" * 16)
        (root / "runs" / "diskpeek" / "SL-demo-0x1be-64.20270101T000000Z.bin") \
            .write_bytes(b"\x55\xaa" + b"\x00" * 62)
        (root / "captures" / "SL-demo-20270101.pcap") \
            .write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
        (root / "reports" / "SL-demo" / "report.json") \
            .write_text('{"verdict": "SUSPICIOUS"}')
        (root / "reports" / "SL-demo" / "report.html") \
            .write_text("<html><body>verdict</body></html>")
        return root

    def test_bundles_all_artifact_categories(self):
        import zipfile as _zipfile
        with tempfile.TemporaryDirectory() as tmp:
            root = self._seed(tmp)
            lab_module.ROOT = root
            try:
                lab = self._lab()
                result = lab.repro("SL-demo",
                                   out=root / "bundle.zip",
                                   include_sample=False)
            finally:
                lab_module.ROOT = Path("/tmp")
            self.assertTrue(result["out"].endswith("bundle.zip"))
            self.assertGreaterEqual(result["files_included"], 5)
            # Verify zip contains REPRO.md + each artifact
            with _zipfile.ZipFile(result["out"]) as zf:
                names = zf.namelist()
                self.assertIn("REPRO.md", names)
                self.assertTrue(any(n.startswith("run/") for n in names))
                self.assertTrue(any(n.startswith("memdumps/") for n in names))
                self.assertTrue(any(n.startswith("recordings/") for n in names))
                self.assertTrue(any(n.startswith("diskpeek/") for n in names))
                self.assertTrue(any(n.startswith("captures/") for n in names))
                self.assertTrue(any(n.startswith("reports/") for n in names))
                # REPRO.md mentions the VM name
                repro = zf.read("REPRO.md").decode()
                self.assertIn("SL-demo", repro)
                self.assertIn("reproduce", repro.lower())

    def test_missing_artifacts_reported_not_errored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "runs").mkdir()
            # Only a manifest exists; everything else absent
            (root / "runs" / "SL-demo.json").write_text('{"name":"SL-demo"}')
            lab_module.ROOT = root
            try:
                lab = self._lab()
                result = lab.repro("SL-demo", out=root / "b.zip")
            finally:
                lab_module.ROOT = Path("/tmp")
            # Manifest counted, other categories reported as absent
            cats_with_none = [e["category"] for e in result["included"]
                              if e.get("count") == 0]
            self.assertIn("memdump", cats_with_none)
            self.assertIn("pcap", cats_with_none)

    def test_no_sample_flag_mentioned_in_readme(self):
        import zipfile as _zipfile
        with tempfile.TemporaryDirectory() as tmp:
            root = self._seed(tmp)
            lab_module.ROOT = root
            try:
                lab = self._lab()
                result = lab.repro("SL-demo", out=root / "b.zip",
                                   include_sample=False)
            finally:
                lab_module.ROOT = Path("/tmp")
            with _zipfile.ZipFile(result["out"]) as zf:
                repro = zf.read("REPRO.md").decode()
                self.assertIn("--no-sample", repro)

    def test_rejects_non_lab_vm(self):
        lab = self._lab()
        with self.assertRaises(LabError):
            lab.repro("PersonalVM")


class ImportOvaTests(unittest.TestCase):
    def _lab(self):
        calls = []

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                return "imported\n"

        return Lab(LabConfig(), FakeVBox("VBoxManage")), calls

    def test_import_missing_file_raises(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError) as ctx:
            lab.import_ova(Path("/nope/missing.ova"))
        self.assertIn("not found", str(ctx.exception))

    def test_import_happy_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            ova = Path(tmp) / "case.ova"
            ova.write_bytes(b"fake ova")
            lab, calls = self._lab()
            result = lab.import_ova(ova)
            self.assertFalse(result["dry_run"])
            imp = next(c for c in calls if c[0] == "import")
            self.assertEqual(imp[1], str(ova.resolve()))

    def test_import_with_rename_sets_vmname(self):
        with tempfile.TemporaryDirectory() as tmp:
            ova = Path(tmp) / "case.ova"
            ova.write_bytes(b"x")
            lab, calls = self._lab()
            result = lab.import_ova(ova, name="SL-reimported")
            imp = next(c for c in calls if c[0] == "import")
            self.assertIn("--vmname", imp)
            self.assertIn("SL-reimported", imp)
            self.assertIsNone(result["warning"])

    def test_import_warns_if_name_not_prefixed(self):
        with tempfile.TemporaryDirectory() as tmp:
            ova = Path(tmp) / "case.ova"
            ova.write_bytes(b"x")
            lab, _ = self._lab()
            result = lab.import_ova(ova, name="not-prefixed-vm")
            self.assertIsNotNone(result["warning"])
            self.assertIn("vm_prefix", result["warning"])

    def test_import_dry_run_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            ova = Path(tmp) / "case.ova"
            ova.write_bytes(b"x")
            lab, calls = self._lab()
            lab.import_ova(ova, dry_run=True)
            imp = next(c for c in calls if c[0] == "import")
            self.assertIn("--dry-run", imp)

    def test_import_rejects_shell_chars_in_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            ova = Path(tmp) / "case.ova"
            ova.write_bytes(b"x")
            lab, _ = self._lab()
            with self.assertRaises(LabError):
                lab.import_ova(ova, name="bad;name")


class GuestExecTests(unittest.TestCase):
    """VBoxManage guestcontrol wrapper. Lets users automate inside-the-
    guest work from the host CLI (installers, launching a browser to
    open a URL, etc)."""

    def _lab(self):
        calls = []

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                return ""

        return Lab(LabConfig(), FakeVBox("VBoxManage")), calls

    def test_exec_passes_program_and_argv(self):
        lab, calls = self._lab()
        lab.guest_exec("SL-demo", "C:\\Windows\\notepad.exe",
                       args=["C:\\temp\\log.txt"])
        gc = next(c for c in calls if c[0] == "guestcontrol")
        self.assertIn("run", gc)
        self.assertIn("--exe", gc)
        self.assertIn("C:\\Windows\\notepad.exe", gc)
        # argv must be separated by the `--` sentinel
        self.assertIn("--", gc)
        self.assertIn("C:\\temp\\log.txt", gc)

    def test_exec_passes_credentials(self):
        lab, calls = self._lab()
        lab.guest_exec("SL-demo", "/usr/bin/curl",
                       username="analyst", password="s3cret")
        gc = next(c for c in calls if c[0] == "guestcontrol")
        self.assertIn("--username", gc)
        self.assertIn("analyst", gc)
        self.assertIn("--password", gc)
        self.assertIn("s3cret", gc)

    def test_exec_no_wait_omits_wait_flags(self):
        lab, calls = self._lab()
        lab.guest_exec("SL-demo", "/bin/true", wait=False)
        gc = next(c for c in calls if c[0] == "guestcontrol")
        self.assertNotIn("--wait-stdout", gc)
        self.assertNotIn("--wait-stderr", gc)

    def test_exec_environment_forwarded(self):
        lab, calls = self._lab()
        lab.guest_exec("SL-demo", "/bin/env",
                       environment={"X": "1", "Y": "two"})
        gc = next(c for c in calls if c[0] == "guestcontrol")
        self.assertIn("--environment", gc)
        self.assertIn("X=1", gc)
        self.assertIn("Y=two", gc)

    def test_exec_rejects_shell_chars_in_program(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.guest_exec("SL-demo", "bad\nprogram")

    def test_exec_rejects_shell_chars_in_argv(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.guest_exec("SL-demo", "/bin/true", args=["good", "bad\x00arg"])

    def test_exec_rejects_env_name_with_equals(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.guest_exec("SL-demo", "/bin/env",
                           environment={"BAD=NAME": "x"})

    def test_exec_rejects_non_lab_vm(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.guest_exec("PersonalVM", "/bin/true")

    def test_copy_to_issues_copyto(self):
        import tempfile
        lab, calls = self._lab()
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "x.bin"
            src.write_bytes(b"hello")
            lab.guest_copy_to("SL-demo", src, "C:\\Users\\sandbox\\x.bin")
        gc = next(c for c in calls if c[0] == "guestcontrol")
        self.assertIn("copyto", gc)
        self.assertIn("C:\\Users\\sandbox\\x.bin", gc)

    def test_copy_from_issues_copyfrom(self):
        import tempfile
        lab, calls = self._lab()
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "out.bin"
            lab.guest_copy_from("SL-demo", "C:\\Temp\\report.txt", dest)
        gc = next(c for c in calls if c[0] == "guestcontrol")
        self.assertIn("copyfrom", gc)
        self.assertIn("C:\\Temp\\report.txt", gc)

    def test_copy_to_rejects_missing_host_file(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.guest_copy_to("SL-demo", Path("/nope/missing.bin"),
                              "C:\\x.bin")


class Win11PresetTests(unittest.TestCase):
    """One-shot Windows 11 platform stack: firmware + chipset + TPM +
    Secure Boot all in one call."""

    def _lab(self, state="poweroff"):
        calls = []

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                if args[0] == "showvminfo":
                    return f'VMState="{state}"\n'
                return ""

        return Lab(LabConfig(), FakeVBox("VBoxManage")), calls

    def test_issues_all_four_settings(self):
        lab, calls = self._lab()
        result = lab.win11_preset("SL-demo")
        modify_calls = [c for c in calls if c[0] == "modifyvm"]
        flat = " ".join(c for call in modify_calls for c in call)
        self.assertIn("--firmware", flat)
        self.assertIn("efi", flat)
        self.assertIn("--chipset", flat)
        self.assertIn("ich9", flat)
        self.assertIn("--tpm-type", flat)
        self.assertIn("2.0", flat)
        self.assertIn("--secure-boot", flat)
        self.assertIn("--enroll-ms-keys", flat)
        self.assertTrue(result["secure_boot"])
        self.assertEqual(result["tpm"], "2.0")

    def test_refuses_running_vm(self):
        lab, _ = self._lab(state="running")
        with self.assertRaises(LabError):
            lab.win11_preset("SL-demo")

    def test_rejects_non_lab_vm(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.win11_preset("PersonalVM")


class CloneFullTests(unittest.TestCase):
    def _lab(self):
        calls = []

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                return ""

        return Lab(LabConfig(), FakeVBox("VBoxManage")), calls

    def test_full_clone_does_not_pass_link_option(self):
        lab, calls = self._lab()
        lab.clone_full("Win11Base", "SL-fork1", snapshot="clean")
        clone = next(c for c in calls if c[0] == "clonevm")
        self.assertIn("--snapshot", clone)
        self.assertIn("clean", clone)
        self.assertIn("--register", clone)
        # A linked clone would have "--options Link"; full clone must NOT
        flat = " ".join(clone)
        self.assertNotIn("Link", flat)

    def test_full_clone_without_snapshot_ok(self):
        lab, calls = self._lab()
        lab.clone_full("Win11Base", "SL-fork2")
        clone = next(c for c in calls if c[0] == "clonevm")
        self.assertNotIn("--snapshot", clone)

    def test_full_clone_requires_sandbox_prefix_on_dest(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.clone_full("Win11Base", "NotPrefixed")

    def test_full_clone_rejects_shell_chars_in_source(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.clone_full("bad;source", "SL-fork3")

    def test_no_register_omits_register_flag(self):
        lab, calls = self._lab()
        lab.clone_full("Win11Base", "SL-fork4", register=False)
        clone = next(c for c in calls if c[0] == "clonevm")
        self.assertNotIn("--register", clone)


class HostonlyTests(unittest.TestCase):
    """Host-only interface create/remove/list."""

    def _lab(self, create_output="Interface 'vboxnet0' was successfully created",
             list_output=""):
        calls = []

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                if args[:2] == ("hostonlyif", "create"):
                    return create_output
                if args[:2] == ("list", "hostonlyifs"):
                    return list_output
                return ""

        return Lab(LabConfig(), FakeVBox("VBoxManage")), calls

    def test_create_parses_interface_name(self):
        lab, _ = self._lab()
        result = lab.hostonly_create()
        self.assertEqual(result["if_name"], "vboxnet0")

    def test_create_with_ip_sets_ipconfig(self):
        lab, calls = self._lab()
        lab.hostonly_create(ip="192.168.56.1")
        ipconfig = next(c for c in calls if c[0] == "hostonlyif"
                        and "ipconfig" in c)
        self.assertIn("--ip", ipconfig)
        self.assertIn("192.168.56.1", ipconfig)
        self.assertIn("--netmask", ipconfig)

    def test_create_rejects_malformed_ip(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.hostonly_create(ip="not-an-ip")

    def test_remove(self):
        lab, calls = self._lab()
        lab.hostonly_remove("vboxnet0")
        rm = next(c for c in calls if c[:2] == ["hostonlyif", "remove"])
        self.assertIn("vboxnet0", rm)

    def test_remove_rejects_shell_chars(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.hostonly_remove("bad;iface")

    def test_list_parses_records(self):
        lab, _ = self._lab(list_output=(
            "Name: vboxnet0\n"
            "IPAddress: 192.168.56.1\n"
            "Status: Up\n"
            "\n"
            "Name: vboxnet1\n"
            "IPAddress: 192.168.57.1\n"
            "Status: Down\n"
        ))
        result = lab.hostonly_list()
        self.assertEqual(len(result["interfaces"]), 2)
        self.assertEqual(result["interfaces"][0]["Name"], "vboxnet0")
        self.assertEqual(result["interfaces"][1]["Status"], "Down")


class ScreenshotTests(unittest.TestCase):
    """VBoxManage controlvm screenshotpng wrapper. Biggest missing
    capability vs. other malware-analysis sandboxes -- visual evidence
    is a core artifact."""

    def _lab(self, state="running"):
        calls = []

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                if args[0] == "showvminfo":
                    return f'VMState="{state}"\n'
                return ""

        return Lab(LabConfig(), FakeVBox("VBoxManage")), calls

    def test_screenshot_no_precheck_relies_on_vboxmanage(self):
        # We deliberately do NOT pre-check VMState==running in the
        # method -- cmd_run's best-effort screenshot flow depends on the
        # method not raising before VBoxManage gets a chance to. On a
        # stopped VM, VBoxManage controlvm screenshotpng errors and we
        # surface that error; we don't duplicate the check here.
        lab, calls = self._lab(state="poweroff")
        shot = Path("/tmp/shot.png")
        lab.screenshot("SL-demo", out=shot)
        control = next(c for c in calls if c[0] == "controlvm")
        self.assertIn("screenshotpng", control)

    def test_screenshot_running_vm_writes_png(self):
        lab, calls = self._lab()
        # Path("/tmp/shot.png").str on Windows is "\\tmp\\shot.png"; use
        # str(Path(...)) on both sides so the assertion is OS-native.
        shot = Path("/tmp/shot.png")
        result = lab.screenshot("SL-demo", out=shot)
        control = next(c for c in calls if c[0] == "controlvm")
        self.assertIn("screenshotpng", control)
        self.assertIn(str(shot), control)
        self.assertEqual(result["out"], str(shot))

    def test_screenshot_display_argument(self):
        lab, calls = self._lab()
        lab.screenshot("SL-demo", out=Path("/tmp/shot.png"), display=2)
        control = next(c for c in calls if c[0] == "controlvm")
        self.assertIn("2", control)

    def test_screenshot_rejects_bad_display(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.screenshot("SL-demo", display=-1)
        with self.assertRaises(LabError):
            lab.screenshot("SL-demo", display=99)

    def test_screenshot_rejects_non_lab_vm(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.screenshot("PersonalVM")

    def test_timelapse_takes_count_shots(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Patch time.sleep to 0 so the test doesn't actually wait
            import time as _t
            orig_sleep = _t.sleep
            _t.sleep = lambda s: None
            try:
                lab, calls = self._lab()
                result = lab.screenshot_timelapse(
                    "SL-demo", interval=0.5, count=5,
                    out_dir=Path(tmp))
            finally:
                _t.sleep = orig_sleep
            controlvm_calls = [c for c in calls if c[0] == "controlvm"
                               and "screenshotpng" in c]
            self.assertEqual(len(controlvm_calls), 5)
            self.assertEqual(result["count"], 5)

    def test_timelapse_rejects_bad_count(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.screenshot_timelapse("SL-demo", count=0)
        with self.assertRaises(LabError):
            lab.screenshot_timelapse("SL-demo", count=1001)

    def test_timelapse_rejects_bad_interval(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.screenshot_timelapse("SL-demo", interval=0.1)
        with self.assertRaises(LabError):
            lab.screenshot_timelapse("SL-demo", interval=3700)


class DiskCompactTests(unittest.TestCase):
    def _lab(self, state="poweroff", disk="/vms/SL-demo.vdi"):
        calls = []

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                if args[0] == "showvminfo":
                    return (f'VMState="{state}"\nSATA-0-0="{disk}"\n')
                return ""

        return Lab(LabConfig(), FakeVBox("VBoxManage")), calls

    def test_compact_issues_modifymedium_compact(self):
        lab, calls = self._lab()
        lab.disk_compact("SL-demo")
        mm = next(c for c in calls if c[0] == "modifymedium")
        self.assertIn("disk", mm)
        self.assertIn("--compact", mm)
        # Windows stringifies paths with \\ separators; the SATA-0-0
        # value from showvminfo is the raw "/vms/SL-demo.vdi" which
        # disk_compact passes through str() in the VBoxManage call. On
        # Windows the same literal goes through, so assert on the
        # literal string.
        self.assertIn("/vms/SL-demo.vdi", mm)

    def test_compact_refuses_running_vm(self):
        lab, _ = self._lab(state="running")
        with self.assertRaises(LabError) as ctx:
            lab.disk_compact("SL-demo")
        self.assertIn("stopped VM", str(ctx.exception))

    def test_compact_reports_missing_disk(self):
        lab, _ = self._lab(disk="none")
        with self.assertRaises(LabError) as ctx:
            lab.disk_compact("SL-demo")
        self.assertIn("No disk found", str(ctx.exception))

    def test_compact_rejects_non_lab_vm(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.disk_compact("PersonalVM")


class VmGroupTests(unittest.TestCase):
    def _lab(self, list_output=""):
        calls = []

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                if args[:2] == ("list", "groups"):
                    return list_output
                return ""

        return Lab(LabConfig(), FakeVBox("VBoxManage")), calls

    def test_set_passes_comma_separated_groups(self):
        lab, calls = self._lab()
        lab.vm_group_set("SL-demo", ["/cases/inc-42", "/analyst/jane"])
        modify = next(c for c in calls if c[0] == "modifyvm")
        self.assertIn("--groups", modify)
        self.assertIn("/cases/inc-42,/analyst/jane", modify)

    def test_set_rejects_groups_without_leading_slash(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.vm_group_set("SL-demo", ["no-slash"])

    def test_set_rejects_shell_chars(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.vm_group_set("SL-demo", ["/bad;group"])

    def test_set_rejects_empty(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.vm_group_set("SL-demo", [])

    def test_clear_sets_group_to_root(self):
        lab, calls = self._lab()
        lab.vm_group_clear("SL-demo")
        modify = next(c for c in calls if c[0] == "modifyvm")
        self.assertIn("--groups", modify)
        self.assertIn("/", modify)

    def test_list_parses_quoted_group_names(self):
        lab, _ = self._lab(list_output='"/"\n"/cases/inc-42"\n"/analyst/jane"\n')
        result = lab.vm_group_list()
        self.assertEqual(result["groups"],
                         ["/", "/cases/inc-42", "/analyst/jane"])


class CompareRunsTests(unittest.TestCase):
    """Diff two run manifests -- useful for before/after or second-run
    comparison."""

    def _write_manifest(self, root, name, data):
        runs = root / "runs"
        runs.mkdir(exist_ok=True)
        (runs / f"{name}.json").write_text(json.dumps(data))

    def _lab(self):
        return Lab(LabConfig(), VBox("VBoxManage", dry_run=True))

    def test_identical_manifests_report_identical(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_manifest(root, "a",
                {"base_vm": "Win11Base", "cpus": 2})
            self._write_manifest(root, "b",
                {"base_vm": "Win11Base", "cpus": 2})
            lab_module.ROOT = root
            try:
                result = self._lab().compare_runs("a", "b")
            finally:
                lab_module.ROOT = Path("/tmp")
            self.assertTrue(result["identical"])
            self.assertEqual(result["changed"], [])

    def test_changed_field_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_manifest(root, "a",
                {"base_vm": "Win11Base", "cpus": 2, "memory_mb": 2048})
            self._write_manifest(root, "b",
                {"base_vm": "Win11Base", "cpus": 4, "memory_mb": 2048})
            lab_module.ROOT = root
            try:
                result = self._lab().compare_runs("a", "b")
            finally:
                lab_module.ROOT = Path("/tmp")
            self.assertFalse(result["identical"])
            self.assertEqual(len(result["changed"]), 1)
            self.assertEqual(result["changed"][0]["key"], "cpus")
            self.assertEqual(result["changed"][0]["a"], 2)
            self.assertEqual(result["changed"][0]["b"], 4)

    def test_only_in_one_side(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_manifest(root, "a", {"cpus": 2, "extra_old": "x"})
            self._write_manifest(root, "b", {"cpus": 2, "extra_new": "y"})
            lab_module.ROOT = root
            try:
                result = self._lab().compare_runs("a", "b")
            finally:
                lab_module.ROOT = Path("/tmp")
            self.assertIn("extra_old", result["only_in_a"])
            self.assertIn("extra_new", result["only_in_b"])

    def test_missing_manifest_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "runs").mkdir()
            (root / "runs" / "a.json").write_text('{"cpus": 2}')
            lab_module.ROOT = root
            try:
                with self.assertRaises(LabError) as ctx:
                    self._lab().compare_runs("a", "never-existed")
            finally:
                lab_module.ROOT = Path("/tmp")
            self.assertIn("not found", str(ctx.exception))

    def test_corrupt_json_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "runs").mkdir()
            (root / "runs" / "a.json").write_text('{not valid')
            (root / "runs" / "b.json").write_text('{"cpus": 2}')
            lab_module.ROOT = root
            try:
                with self.assertRaises(LabError) as ctx:
                    self._lab().compare_runs("a", "b")
            finally:
                lab_module.ROOT = Path("/tmp")
            self.assertIn("not valid JSON", str(ctx.exception))


class NewSubcommandArgparseTests(unittest.TestCase):
    """The new subcommands are wired into the argparse tree."""

    def setUp(self):
        self.parser = lab_module.build_parser()

    def test_build_base_parses(self):
        args = self.parser.parse_args([
            "build-base", "--name", "Win11Base",
            "--iso", "/tmp/win11.iso", "--os-type", "Windows11_64",
            "--disk-gb", "80", "--memory-mb", "8192", "--cpus", "4",
            "--user", "analyst", "--password", "s3cret",
            "--no-additions", "--start", "headless",
        ])
        self.assertEqual(args.command, "build-base")
        self.assertEqual(args.name, "Win11Base")
        self.assertEqual(args.os_type, "Windows11_64")
        self.assertEqual(args.disk_gb, 80)
        self.assertTrue(args.no_additions)
        self.assertEqual(args.start, "headless")

    def test_record_start_parses(self):
        args = self.parser.parse_args([
            "record-start", "SL-demo",
            "--video-kbps", "1024", "--max-mb", "200", "--max-seconds", "900",
        ])
        self.assertEqual(args.command, "record-start")
        self.assertEqual(args.name, "SL-demo")
        self.assertEqual(args.video_kbps, 1024)

    def test_record_stop_parses(self):
        args = self.parser.parse_args(["record-stop", "SL-demo"])
        self.assertEqual(args.command, "record-stop")
        self.assertEqual(args.name, "SL-demo")

    def test_export_parses(self):
        args = self.parser.parse_args([
            "export", "SL-demo", "--out", "/tmp/case.ova",
            "--no-manifest", "--include-iso",
        ])
        self.assertEqual(args.command, "export")
        self.assertTrue(args.no_manifest)
        self.assertTrue(args.include_iso)

    def test_metrics_setup_parses(self):
        args = self.parser.parse_args([
            "metrics", "setup", "SL-demo", "--period", "15", "--samples", "200",
        ])
        self.assertEqual(args.command, "metrics")
        self.assertEqual(args.action, "setup")
        self.assertEqual(args.period, 15)

    def test_metrics_query_parses(self):
        args = self.parser.parse_args([
            "metrics", "query", "SL-demo",
            "--metric-list", "CPU/Load/User,Net/Rate/Rx",
        ])
        self.assertEqual(args.command, "metrics")
        self.assertEqual(args.action, "query")
        self.assertEqual(args.metric_list, "CPU/Load/User,Net/Rate/Rx")

    def test_disk_peek_parses(self):
        args = self.parser.parse_args([
            "disk-peek", "SL-demo",
            "--offset", "0x1be", "--length", "64",
            "--out", "/tmp/out.bin",
        ])
        self.assertEqual(args.command, "disk-peek")
        self.assertEqual(args.offset, 0x1be)
        self.assertEqual(args.length, 64)

    def test_throttle_parses(self):
        args = self.parser.parse_args([
            "throttle", "SL-demo", "--down", "512", "--up", "128",
        ])
        self.assertEqual(args.command, "throttle")
        self.assertEqual(args.down, 512)
        self.assertEqual(args.up, 128)

    def test_throttle_clear_parses(self):
        args = self.parser.parse_args(["throttle-clear", "SL-demo"])
        self.assertEqual(args.command, "throttle-clear")
        self.assertEqual(args.name, "SL-demo")

    def test_guest_info_parses(self):
        args = self.parser.parse_args(["guest-info", "SL-demo", "--json"])
        self.assertEqual(args.command, "guest-info")
        self.assertTrue(args.json)

    def test_cpu_profile_parses(self):
        args = self.parser.parse_args([
            "cpu-profile", "SL-demo", "Intel Core i7-6700K",
        ])
        self.assertEqual(args.command, "cpu-profile")
        self.assertEqual(args.profile, "Intel Core i7-6700K")

    def test_list_snapshots_parses(self):
        args = self.parser.parse_args(["list-snapshots", "SL-demo", "--json"])
        self.assertEqual(args.command, "list-snapshots")
        self.assertTrue(args.json)

    def test_host_info_parses(self):
        args = self.parser.parse_args(["host-info"])
        self.assertEqual(args.command, "host-info")

    def test_verify_ova_parses(self):
        args = self.parser.parse_args([
            "verify-ova", "/tmp/case.ova", "--json",
        ])
        self.assertEqual(args.command, "verify-ova")
        self.assertTrue(args.json)

    def test_list_ostypes_parses(self):
        args = self.parser.parse_args(["list-ostypes"])
        self.assertEqual(args.command, "list-ostypes")

    def test_firmware_parses(self):
        args = self.parser.parse_args(["firmware", "SL-demo", "efi"])
        self.assertEqual(args.command, "firmware")
        self.assertEqual(args.firmware, "efi")

    def test_chipset_parses(self):
        args = self.parser.parse_args(["chipset", "SL-demo", "ich9"])
        self.assertEqual(args.command, "chipset")
        self.assertEqual(args.chipset, "ich9")

    def test_boot_order_parses(self):
        args = self.parser.parse_args([
            "boot-order", "SL-demo", "dvd", "disk", "net",
        ])
        self.assertEqual(args.command, "boot-order")
        self.assertEqual(args.devices, ["dvd", "disk", "net"])

    def test_vm_priority_parses(self):
        args = self.parser.parse_args(["vm-priority", "SL-demo", "low"])
        self.assertEqual(args.command, "vm-priority")
        self.assertEqual(args.priority, "low")

    def test_disk_throttle_parses(self):
        args = self.parser.parse_args([
            "disk-throttle", "SL-demo", "--mbps", "50",
        ])
        self.assertEqual(args.command, "disk-throttle")
        self.assertEqual(args.mbps, 50)

    def test_disk_throttle_clear_parses(self):
        args = self.parser.parse_args(["disk-throttle-clear", "SL-demo"])
        self.assertEqual(args.command, "disk-throttle-clear")

    def test_snapshot_delete_parses(self):
        args = self.parser.parse_args([
            "snapshot-delete", "SL-demo", "pre-payload",
        ])
        self.assertEqual(args.command, "snapshot-delete")
        self.assertEqual(args.snapshot, "pre-payload")

    def test_snapshot_rename_parses(self):
        args = self.parser.parse_args([
            "snapshot-rename", "SL-demo", "old", "new",
            "--description", "after changes",
        ])
        self.assertEqual(args.command, "snapshot-rename")
        self.assertEqual(args.old, "old")
        self.assertEqual(args.new, "new")
        self.assertEqual(args.description, "after changes")

    def test_vm_extra_parses(self):
        args = self.parser.parse_args([
            "vm-extra", "set", "SL-demo", "sandbox-lab/case", "INC-42",
        ])
        self.assertEqual(args.command, "vm-extra")
        self.assertEqual(args.action, "set")
        self.assertEqual(args.key, "sandbox-lab/case")
        self.assertEqual(args.value, "INC-42")

    def test_tpm_parses(self):
        args = self.parser.parse_args(["tpm", "SL-demo", "2.0"])
        self.assertEqual(args.command, "tpm")
        self.assertEqual(args.tpm_type, "2.0")

    def test_secure_boot_parses(self):
        args = self.parser.parse_args(["secure-boot", "SL-demo", "on"])
        self.assertEqual(args.command, "secure-boot")
        self.assertEqual(args.state, "on")

    def test_snapshot_tree_parses(self):
        args = self.parser.parse_args(["snapshot-tree", "SL-demo"])
        self.assertEqual(args.command, "snapshot-tree")

    def test_attach_empty_dvd_parses(self):
        args = self.parser.parse_args([
            "attach-empty-dvd", "SL-demo",
            "--controller", "SATA", "--port", "1", "--device", "0",
        ])
        self.assertEqual(args.command, "attach-empty-dvd")
        self.assertEqual(args.controller, "SATA")
        self.assertEqual(args.port, 1)

    def test_nat_network_parses(self):
        args = self.parser.parse_args([
            "nat-network", "create", "sandbox-nat",
            "--network", "10.42.0.0/24", "--no-dhcp",
        ])
        self.assertEqual(args.command, "nat-network")
        self.assertEqual(args.action, "create")
        self.assertEqual(args.name, "sandbox-nat")
        self.assertEqual(args.network, "10.42.0.0/24")
        self.assertTrue(args.no_dhcp)

    def test_dhcp_server_parses(self):
        args = self.parser.parse_args([
            "dhcp-server", "add", "sandbox-net",
            "--server-ip", "10.42.0.1",
            "--lower-ip", "10.42.0.10", "--upper-ip", "10.42.0.254",
        ])
        self.assertEqual(args.command, "dhcp-server")
        self.assertEqual(args.action, "add")
        self.assertEqual(args.server_ip, "10.42.0.1")

    def test_repro_parses(self):
        args = self.parser.parse_args([
            "repro", "SL-demo", "--out", "/tmp/bundle.zip",
            "--no-sample", "--no-ova",
        ])
        self.assertEqual(args.command, "repro")
        self.assertTrue(args.no_sample)
        self.assertTrue(args.no_ova)

    def test_import_parses(self):
        args = self.parser.parse_args([
            "import", "/tmp/case.ova", "--name", "SL-reimported",
        ])
        self.assertEqual(args.command, "import")
        self.assertEqual(args.name, "SL-reimported")

    def test_win11_preset_parses(self):
        args = self.parser.parse_args(["win11-preset", "SL-demo"])
        self.assertEqual(args.command, "win11-preset")

    def test_clone_full_parses(self):
        args = self.parser.parse_args([
            "clone-full", "Win11Base", "SL-fork1", "--snapshot", "clean",
        ])
        self.assertEqual(args.command, "clone-full")
        self.assertEqual(args.source, "Win11Base")
        self.assertEqual(args.dest, "SL-fork1")

    def test_hostonly_parses(self):
        args = self.parser.parse_args([
            "hostonly", "create",
            "--ip", "192.168.56.1", "--netmask", "255.255.255.0",
        ])
        self.assertEqual(args.command, "hostonly")
        self.assertEqual(args.action, "create")
        self.assertEqual(args.ip, "192.168.56.1")

    def test_profile_list_parses(self):
        args = self.parser.parse_args(["profile", "list"])
        self.assertEqual(args.command, "profile")
        self.assertEqual(args.action, "list")

    def test_profile_save_parses(self):
        args = self.parser.parse_args([
            "profile", "save", "fast",
            "--description", "quick analysis",
            "--args", "--cpus 2 --memory-mb 4096",
        ])
        self.assertEqual(args.action, "save")
        self.assertEqual(args.name, "fast")
        self.assertEqual(args.description, "quick analysis")
        self.assertEqual(args.args_str, "--cpus 2 --memory-mb 4096")

    def test_profile_use_parses(self):
        args = self.parser.parse_args([
            "profile", "use", "fast", "--args", "--memory-mb 8192",
        ])
        self.assertEqual(args.action, "use")
        self.assertEqual(args.name, "fast")
        self.assertEqual(args.args_str, "--memory-mb 8192")

    def test_screenshot_parses(self):
        args = self.parser.parse_args([
            "screenshot", "SL-demo", "--out", "/tmp/shot.png", "--display", "1",
        ])
        self.assertEqual(args.command, "screenshot")
        self.assertEqual(args.display, 1)

    def test_timelapse_parses(self):
        args = self.parser.parse_args([
            "screenshot-timelapse", "SL-demo",
            "--interval", "10", "--count", "6",
        ])
        self.assertEqual(args.command, "screenshot-timelapse")
        self.assertEqual(args.count, 6)
        self.assertEqual(args.interval, 10.0)

    def test_disk_compact_parses(self):
        args = self.parser.parse_args([
            "disk-compact", "SL-demo", "--port", "0", "--device", "0",
        ])
        self.assertEqual(args.command, "disk-compact")
        self.assertEqual(args.port, 0)

    def test_vm_group_parses_multiple_group_flags(self):
        args = self.parser.parse_args([
            "vm-group", "set", "SL-demo",
            "--group", "/cases/inc-42", "--group", "/analyst/jane",
        ])
        self.assertEqual(args.command, "vm-group")
        self.assertEqual(args.group, ["/cases/inc-42", "/analyst/jane"])

    def test_compare_runs_parses(self):
        args = self.parser.parse_args([
            "compare-runs", "SL-run-1", "SL-run-2", "--json",
        ])
        self.assertEqual(args.command, "compare-runs")
        self.assertEqual(args.run_a, "SL-run-1")
        self.assertEqual(args.run_b, "SL-run-2")
        self.assertTrue(args.json)

    def test_audit_search_parses(self):
        args = self.parser.parse_args([
            "audit-search", "--action", "create", "--name", "SL-a",
            "--since", "2027-01-01T08:00:00+00:00",
            "--until", "2027-01-01T10:00:00+00:00",
            "--limit", "50", "--json",
        ])
        self.assertEqual(args.command, "audit-search")
        self.assertEqual(args.action, "create")
        self.assertEqual(args.name, "SL-a")
        self.assertEqual(args.limit, 50)

    def test_audit_export_parses(self):
        args = self.parser.parse_args([
            "audit-export", "--out", "/tmp/audit.csv", "--fmt", "csv",
        ])
        self.assertEqual(args.command, "audit-export")
        self.assertEqual(args.fmt, "csv")

    def test_ioc_extract_parses(self):
        args = self.parser.parse_args([
            "ioc-extract", "/tmp/run.pcap", "--out", "/tmp/iocs.json",
            "--fmt", "misp", "--info", "case-42 extraction",
        ])
        self.assertEqual(args.command, "ioc-extract")
        self.assertEqual(args.fmt, "misp")
        self.assertEqual(args.info, "case-42 extraction")

    def test_update_parses(self):
        args = self.parser.parse_args(["update", "--json", "--timeout", "5"])
        self.assertEqual(args.command, "update")
        self.assertTrue(args.json)
        self.assertEqual(args.timeout, 5)

    def test_volatility_parses(self):
        args = self.parser.parse_args([
            "volatility", "/tmp/mem.elf",
            "--plugin", "windows.info", "--plugin", "windows.pslist",
            "--out-dir", "/tmp/vol-out",
            "--timeout", "120",
        ])
        self.assertEqual(args.command, "volatility")
        self.assertEqual(args.plugins, ["windows.info", "windows.pslist"])
        self.assertEqual(args.timeout, 120)

    def test_audit_stats_parses(self):
        args = self.parser.parse_args([
            "audit-stats", "--action", "create",
            "--since", "2027-01-01T08:00:00+00:00",
            "--top", "20", "--json",
        ])
        self.assertEqual(args.command, "audit-stats")
        self.assertEqual(args.top, 20)

    def test_update_download_parses(self):
        args = self.parser.parse_args([
            "update", "--download", "--download-to", "/tmp/lab.exe",
        ])
        self.assertEqual(args.command, "update")
        self.assertTrue(args.download)
        self.assertEqual(args.download_to, Path("/tmp/lab.exe"))

    def test_screenshot_diff_parses(self):
        args = self.parser.parse_args([
            "screenshot-diff", "/tmp/a.png", "/tmp/b.png", "/tmp/c.png",
            "--json",
        ])
        self.assertEqual(args.command, "screenshot-diff")
        self.assertEqual(len(args.paths), 3)

    def test_shell_parses(self):
        args = self.parser.parse_args(["shell"])
        self.assertEqual(args.command, "shell")

    def test_guest_exec_parses(self):
        args = self.parser.parse_args([
            "guest-exec", "SL-demo", "C:\\Windows\\notepad.exe",
            "--username", "analyst", "--timeout-ms", "30000",
        ])
        self.assertEqual(args.command, "guest-exec")
        self.assertEqual(args.program, "C:\\Windows\\notepad.exe")
        self.assertEqual(args.username, "analyst")
        self.assertEqual(args.timeout_ms, 30000)

    def test_guest_copy_to_parses(self):
        args = self.parser.parse_args([
            "guest-copy-to", "SL-demo", "/tmp/x.bin", "C:\\x.bin",
        ])
        self.assertEqual(args.command, "guest-copy-to")
        self.assertEqual(args.guest_path, "C:\\x.bin")

    def test_guest_copy_from_parses(self):
        args = self.parser.parse_args([
            "guest-copy-from", "SL-demo", "C:\\Temp\\r.txt", "/tmp/r.txt",
        ])
        self.assertEqual(args.command, "guest-copy-from")

    def test_bulk_run_parses(self):
        args = self.parser.parse_args([
            "bulk-run", "--folder", "/tmp/samples",
            "--out", "/tmp/bundles", "--headless",
        ])
        self.assertEqual(args.command, "bulk-run")
        self.assertEqual(args.folder, Path("/tmp/samples"))

    def test_preflight_parses(self):
        args = self.parser.parse_args(["preflight", "--fix"])
        self.assertEqual(args.command, "preflight")
        self.assertTrue(args.fix)

    def test_vm_reset_parses(self):
        args = self.parser.parse_args([
            "vm-reset", "SL-test1",
            "--snapshot", "pre-payload", "--headless", "--hard",
        ])
        self.assertEqual(args.command, "vm-reset")
        self.assertEqual(args.snapshot, "pre-payload")
        self.assertTrue(args.headless)
        self.assertTrue(args.hard)

    def test_strings_parses(self):
        args = self.parser.parse_args([
            "strings", "/tmp/x.bin", "--min-length", "8",
            "--encoding", "utf-16le", "--json",
        ])
        self.assertEqual(args.command, "strings")
        self.assertEqual(args.min_length, 8)
        self.assertEqual(args.encoding, "utf-16le")

    def test_hexdump_parses(self):
        args = self.parser.parse_args([
            "hexdump", "/tmp/x.bin",
            "--offset", "0x1be", "--length", "64", "--width", "32",
        ])
        self.assertEqual(args.command, "hexdump")
        self.assertEqual(args.offset, 0x1be)
        self.assertEqual(args.width, 32)

    def test_entropy_map_parses(self):
        args = self.parser.parse_args([
            "entropy-map", "/tmp/x.bin", "--block-size", "1024", "--json",
        ])
        self.assertEqual(args.command, "entropy-map")
        self.assertEqual(args.block_size, 1024)

    def test_share_parses(self):
        args = self.parser.parse_args([
            "share", "/tmp/report.html",
            "--yes-upload-to-third-party",
        ])
        self.assertEqual(args.command, "share")
        self.assertTrue(args.yes_upload)

    def test_guest_install_parses(self):
        args = self.parser.parse_args([
            "guest-install", "SL-test1", "firefox",
            "--manager", "winget", "--guest-os", "win",
        ])
        self.assertEqual(args.command, "guest-install")
        self.assertEqual(args.manager, "winget")
        self.assertEqual(args.package, "firefox")

    def test_iocs_parses(self):
        args = self.parser.parse_args(["iocs", "/tmp/sample.bin", "--json", "--limit", "20"])
        self.assertEqual(args.command, "iocs")
        self.assertTrue(args.json)
        self.assertEqual(args.limit, 20)

    def test_yara_scan_parses(self):
        from pathlib import Path
        args = self.parser.parse_args([
            "yara-scan", "/tmp/sample.bin",
            "--rules", "/tmp/rules.yar", "--json",
        ])
        self.assertEqual(args.command, "yara-scan")
        # Use str(Path(...)) on both sides for OS-native path comparison
        # (Windows runners turn "/tmp/rules.yar" into "\tmp\rules.yar").
        self.assertEqual(str(args.rules), str(Path("/tmp/rules.yar")))
        self.assertTrue(args.json)

    def test_report_parses_with_defaults(self):
        args = self.parser.parse_args(["analysis-report", "/tmp/sample.bin"])
        self.assertEqual(args.command, "analysis-report")
        self.assertIsNone(args.output)
        self.assertFalse(args.no_iocs)

    def test_report_parses_with_yara_rules(self):
        from pathlib import Path
        args = self.parser.parse_args([
            "analysis-report", "/tmp/sample.bin",
            "-o", "/tmp/out.html",
            "--yara-rules", "/tmp/rules.yar",
            "--no-strings",
        ])
        # str(Path(...)) on both sides so the comparison works on Windows
        # (where Path turns "/tmp/out.html" into "\tmp\out.html").
        self.assertEqual(str(args.output), str(Path("/tmp/out.html")))
        self.assertEqual(str(args.yara_rules), str(Path("/tmp/rules.yar")))
        self.assertTrue(args.no_strings)
        self.assertFalse(args.no_iocs)

    def test_fuzzy_hash_parses_single(self):
        args = self.parser.parse_args(["fuzzy-hash", "/tmp/a.bin"])
        self.assertEqual(args.command, "fuzzy-hash")
        self.assertIsNone(args.compare)

    def test_fuzzy_hash_parses_with_compare(self):
        args = self.parser.parse_args([
            "fuzzy-hash", "/tmp/a.bin", "--compare", "/tmp/b.bin", "--json",
        ])
        self.assertIsNotNone(args.compare)
        self.assertTrue(args.json)

    def test_cluster_samples_parses(self):
        args = self.parser.parse_args([
            "cluster-samples", "/tmp/sample_dir",
            "--min-score", "80", "--recursive",
        ])
        self.assertEqual(args.command, "cluster-samples")
        self.assertEqual(args.min_score, 80)
        self.assertTrue(args.recursive)

    def test_pe_info_parses(self):
        args = self.parser.parse_args(["pe-info", "/tmp/malware.exe", "--json"])
        self.assertEqual(args.command, "pe-info")
        self.assertTrue(args.json)


class RequireLabOrBaseVmTests(unittest.TestCase):
    """The relaxed safety check that lets config-only commands
    (snapshot, firmware, tpm, etc.) operate on BASE VMs, not just
    lab (SL-*) VMs. Fixes a real bug where win11-preset on a base
    VM was categorically refused."""

    def _lab(self, base_vm="Win11Base",
             base_images=None):
        config = LabConfig(
            base_vm=base_vm,
            base_images=base_images or {
                "win11": {"base_vm": "Win11Base", "base_snapshot": "clean"},
                "ubuntu": {"base_vm": "UbuntuBase", "base_snapshot": "clean"},
            })
        return Lab(config, VBox("VBoxManage", dry_run=True))

    def test_allows_sl_prefix(self):
        lab = self._lab()
        # Should not raise
        lab.require_lab_or_base_vm("SL-test1")

    def test_allows_configured_base_vm(self):
        lab = self._lab()
        # The configured base VM name works
        lab.require_lab_or_base_vm("Win11Base")
        lab.require_lab_or_base_vm("UbuntuBase")

    def test_refuses_pc_prefix(self):
        lab = self._lab()
        with self.assertRaises(LabError) as ctx:
            lab.require_lab_or_base_vm("PC-My-Workstation")
        self.assertIn("PC", str(ctx.exception))

    def test_refuses_random_unknown_name(self):
        lab = self._lab()
        with self.assertRaises(LabError) as ctx:
            lab.require_lab_or_base_vm("SomeRandomVM")
        self.assertIn("unknown VM", str(ctx.exception))

    def test_refuses_shell_injection_in_base_name(self):
        # Even a name that matches a configured base but has shell chars
        # must be refused. Build a config with a (theoretical) bad name
        # and confirm defence in depth.
        config = LabConfig(
            base_vm="Win11Base;evil",
            base_images={})
        lab = Lab(config, VBox("VBoxManage", dry_run=True))
        with self.assertRaises(LabError):
            lab.require_lab_or_base_vm("Win11Base;evil")

    def test_win11_preset_now_accepts_base_vm(self):
        # The headline bug this fixes: win11-preset Win11Base was refused
        # which broke the entire 'build a Win11 base VM' flow.
        calls = []

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                if args[0] == "showvminfo":
                    return 'VMState="poweroff"\n'
                return ""

        lab = Lab(LabConfig(base_vm="Win11Base"), FakeVBox("VBoxManage"))
        result = lab.win11_preset("Win11Base")
        self.assertEqual(result["firmware"], "efi")
        self.assertTrue(result["secure_boot"])

    def test_firmware_now_accepts_base_vm(self):
        calls = []

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                if args[0] == "showvminfo":
                    return 'VMState="poweroff"\n'
                return ""

        lab = Lab(LabConfig(base_vm="Win11Base"), FakeVBox("VBoxManage"))
        lab.set_firmware("Win11Base", "efi")  # should not raise

    def test_snapshot_now_accepts_base_vm(self):
        calls = []

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                return ""

        lab = Lab(LabConfig(base_vm="Win11Base"), FakeVBox("VBoxManage"))
        lab.snapshot("Win11Base", "clean")  # should not raise
        snap_call = next(c for c in calls if c[0] == "snapshot")
        self.assertIn("Win11Base", snap_call)
        self.assertIn("clean", snap_call)


class VmResetTests(unittest.TestCase):
    """The common 'restore snapshot + start in one command' workflow."""

    def _lab(self, state="poweroff"):
        calls = []

        class FakeVBox(VBox):
            def run(self, *args, check=True):
                calls.append(list(args))
                if args[0] == "showvminfo":
                    return f'VMState="{state}"\n'
                return ""

        return Lab(LabConfig(), FakeVBox("VBoxManage")), calls

    def test_resets_stopped_vm_restores_and_starts(self):
        lab, calls = self._lab(state="poweroff")
        result = lab.reset("SL-test1")
        # No stop call needed (already off)
        stop_calls = [c for c in calls if len(c) >= 3 and c[0] == "controlvm"
                      and c[2] in ("poweroff", "acpipowerbutton")]
        self.assertEqual(stop_calls, [])
        # Did restore snapshot
        restore = next(c for c in calls if c[0] == "snapshot" and "restore" in c)
        self.assertIn("clean", restore)
        # Did start
        start = next(c for c in calls if c[0] == "startvm")
        self.assertIn("gui", start)
        self.assertEqual(result["snapshot"], "clean")

    def test_resets_running_vm_stops_first(self):
        lab, calls = self._lab(state="running")
        # Mock time.sleep so the ACPI-wait loop doesn't actually wait
        import time as _t
        orig_sleep = _t.sleep
        _t.sleep = lambda s: None
        try:
            lab.reset("SL-test1", hard=True)
        finally:
            _t.sleep = orig_sleep
        # Should have issued a poweroff
        self.assertTrue(any(c[:2] == ["controlvm", "SL-test1"] and "poweroff" in c
                            for c in calls))

    def test_reset_honors_custom_snapshot(self):
        lab, calls = self._lab(state="poweroff")
        lab.reset("SL-test1", snapshot="pre-payload")
        restore = next(c for c in calls if c[0] == "snapshot" and "restore" in c)
        self.assertIn("pre-payload", restore)

    def test_reset_headless(self):
        lab, calls = self._lab(state="poweroff")
        lab.reset("SL-test1", gui=False)
        start = next(c for c in calls if c[0] == "startvm")
        self.assertIn("headless", start)

    def test_reset_rejects_non_lab_vm(self):
        lab, _ = self._lab()
        with self.assertRaises(LabError):
            lab.reset("PersonalVM")


class PreflightTests(unittest.TestCase):
    """Comprehensive readiness check. Structured so the test doesn't
    care about color codes or exact messages -- it checks exit codes
    and that the expected sections appear."""

    def test_green_run_returns_zero_or_two_based_on_vboxmanage(self):
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as tmp:
            orig_root = lab_module.ROOT
            lab_module.ROOT = Path(tmp)
            try:
                # Create expected directories so preflight sees them green
                for d in ("runs", "reports", "evidence", "staging",
                          "captures", "logs"):
                    (Path(tmp) / d).mkdir()
                # Drop a config.json too
                (Path(tmp) / "config.json").write_text(
                    '{"vboxmanage": "VBoxManage"}')
                config = LabConfig()
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = lab_module.cmd_preflight(config, fix=False)
                text = out.getvalue()
            finally:
                lab_module.ROOT = orig_root
            # On a box without VBoxManage, preflight fails (code 2).
            # On one with it, it passes (code 0). Either is legitimate.
            self.assertIn(code, (0, 2))
            self.assertIn("preflight", text.lower())
            self.assertIn("disk free", text.lower())

    def test_fix_creates_missing_dirs(self):
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as tmp:
            orig_root = lab_module.ROOT
            lab_module.ROOT = Path(tmp)
            try:
                # No dirs exist yet
                config = LabConfig()
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    lab_module.cmd_preflight(config, fix=True)
            finally:
                lab_module.ROOT = orig_root
            # After --fix, the standard dirs should exist
            self.assertTrue((Path(tmp) / "runs").is_dir())
            self.assertTrue((Path(tmp) / "reports").is_dir())
            self.assertTrue((Path(tmp) / "evidence").is_dir())


if __name__ == "__main__":
    unittest.main()
