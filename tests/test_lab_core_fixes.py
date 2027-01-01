"""Regression tests for the lab.py core audit fixes.

Each test class maps to a numbered audit item:
 1. --dry-run mutates nothing, for every command
 2. config schema validation / explicit --config / setup --config
 3. benchmark powered-off-or---yes, unique temp snapshot, finally-delete
 4. create rollback after clone; explicit 0/negative resources rejected
 5. malformed manifest/audit resilience
 6. watch validation + transient-error polling
 7. panic/gc exit codes, gc orphan manifests, gc --days validation
 8. menu choice range + destroy confirmation
 9. audit --limit validation; status VM count excludes benchmark files
10. version bump
"""
import argparse
import io
import json
import sys
import tempfile
import unittest
import unittest.mock
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lab as lab_module
from lab import Lab, LabConfig, LabError, VBox


def _snapshot_tree(root: Path) -> dict:
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in sorted(root.rglob("*")) if path.is_file()
    }


class RootPatchTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self._orig_root = lab_module.ROOT
        lab_module.ROOT = self.root
        self.addCleanup(self._restore_root)

    def _restore_root(self):
        lab_module.ROOT = self._orig_root

    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = lab_module.main(argv)
        return code, out.getvalue(), err.getvalue()

    def write_manifest(self, name, data):
        runs = self.root / "runs"
        runs.mkdir(exist_ok=True)
        path = runs / f"{name}.json"
        if isinstance(data, str):
            path.write_text(data, encoding="utf-8")
        else:
            path.write_text(json.dumps(data), encoding="utf-8")
        return path


class FakeVBox(VBox):
    """VBox stand-in driven by a handler: handler(args tuple) -> str,
    raising LabError to simulate a VBoxManage failure."""

    def __init__(self, handler, dry_run=False):
        super().__init__("VBoxManage", dry_run=dry_run)
        self.handler = handler
        self.calls = []

    def run(self, *args, check=True):
        self.calls.append(args)
        return self.handler(args)


def _create_args(**overrides):
    defaults = dict(name="test", name_pos=None, os=None, base_vm=None,
                    snapshot=None, cpus=None, memory_mb=None, network=None,
                    purpose="analysis", i_understand_the_risk=False)
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


class DryRunMutatesNothingTests(RootPatchTestCase):
    def test_every_mutating_command_is_a_no_op_plan(self):
        source = self.root / "sample.bin"
        source.write_bytes(b"payload")
        (self.root / "config.json").write_text(
            json.dumps({"inetsim_host": "10.60.0.2"}), encoding="utf-8")
        commands = [
            ["quarantine", str(source)],
            ["cape-submit", str(source)],
            ["cape-submit-url", "https://example.invalid/x"],
            ["cape-status", "7"],
            ["cape-report", "7"],
            ["cape-summary", "7", "--html", "--export-iocs", "--notify"],
            ["stage-iso", str(source)],
            ["setup", "--yes"],
            ["dashboard"],
            ["canary"],
            ["hash", str(source)],
            ["triage", str(source), "--vt-lookup", "--mb-lookup", "--clamav"],
            ["transfer-in", str(source), "SL-demo", "--notify"],
            ["report", "SL-demo"],
            ["memdump", "SL-demo"],
            ["benchmark", "SL-demo"],
            ["destroy", "SL-demo", "--yes"],
            ["gc", "--yes"],
            ["create", "demo"],
            ["start", "SL-demo"],
            ["stop", "SL-demo"],
            ["snapshot", "SL-demo", "before"],
            ["restore", "SL-demo", "before"],
            ["attach-iso", "SL-demo", str(source)],
            ["capture-start", "SL-demo"],
            ["capture-stop", "SL-demo"],
            ["harden", "SL-demo"],
            ["vrde", "SL-demo", "on"],
            ["inetsim", "start"],
            ["watch", "SL-demo", "--max-checks", "1", "--auto-panic"],
            ["mcp-server", "--allow-actions"],
        ]
        for argv in commands:
            with self.subTest(command=argv[0]):
                before = _snapshot_tree(self.root)
                code, out, err = self.run_main(["--dry-run", *argv])
                self.assertEqual(code, 0, f"{argv}: {err}")
                self.assertIn("DRY RUN", out, argv)
                self.assertEqual(before, _snapshot_tree(self.root),
                                 f"{argv} mutated the tree in dry-run")

    def test_read_only_commands_do_not_create_directories(self):
        for argv in (["status"], ["evidence-status"], ["cape-list"],
                     ["verify-isolation"], ["audit"], ["list"], ["doctor"],
                     ["base-images"], ["network-profiles"]):
            with self.subTest(command=argv[0]):
                before = _snapshot_tree(self.root)
                code, _out, err = self.run_main(["--dry-run", *argv])
                self.assertEqual(code, 0, f"{argv}: {err}")
                self.assertEqual(before, _snapshot_tree(self.root))
                # No runtime directories conjured up by looking.
                self.assertEqual(list(self.root.iterdir()), [])

    def test_dry_run_panic_says_it_cannot_enumerate(self):
        code, out, _err = self.run_main(["--dry-run", "panic"])
        self.assertEqual(code, 0)
        self.assertIn("cannot enumerate", out)
        self.assertNotIn("Nothing to stop", out)

    def test_dry_run_setup_with_explicit_config_creates_nothing(self):
        target = self.root / "elsewhere" / "custom.json"
        code, out, _err = self.run_main(
            ["--dry-run", "setup", "--yes", "--config", str(target)])
        self.assertEqual(code, 0)
        self.assertIn("DRY RUN", out)
        self.assertFalse(target.exists())

    def test_menu_dry_run_label_is_truthful(self):
        out = io.StringIO()
        with unittest.mock.patch("builtins.input", return_value="0"), \
                redirect_stdout(out):
            self.assertEqual(lab_module.cmd_menu(dry_run=True), 0)
        self.assertIn("dry-run:", out.getvalue())
        self.assertIn("ON (nothing will actually run)", out.getvalue())


class ConfigValidationTests(RootPatchTestCase):
    def load(self, data, name="custom.json"):
        path = self.root / name
        path.write_text(data if isinstance(data, str) else json.dumps(data),
                        encoding="utf-8")
        return LabConfig.load(path)

    def test_empty_and_invalid_vm_prefix_rejected(self):
        for prefix in ("", "SL x", "-SL", ".SL", "SL/x", 123, None):
            with self.subTest(prefix=prefix):
                with self.assertRaises(LabError) as ctx:
                    self.load({"vm_prefix": prefix})
                self.assertIn("vm_prefix", str(ctx.exception))

    def test_valid_vm_prefix_accepted(self):
        self.assertEqual(self.load({"vm_prefix": "SL-"}).vm_prefix, "SL-")
        self.assertEqual(self.load({"vm_prefix": "lab_1."}).vm_prefix, "lab_1.")

    def test_top_level_must_be_object(self):
        for data in ("[]", '"text"', "42", "null"):
            with self.subTest(data=data):
                with self.assertRaises(LabError) as ctx:
                    self.load(data)
                self.assertIn("JSON object", str(ctx.exception))

    def test_malformed_json_names_the_file(self):
        path = self.root / "broken.json"
        path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(LabError) as ctx:
            LabConfig.load(path)
        self.assertIn(str(path), str(ctx.exception))

    def test_explicit_missing_config_is_an_error(self):
        with self.assertRaises(LabError):
            LabConfig.load(self.root / "missing.json")
        code, _out, err = self.run_main(
            ["status", "--config", str(self.root / "missing.json")])
        self.assertEqual(code, 1)
        self.assertIn("does not exist", err)

    def test_missing_default_config_uses_defaults(self):
        config = LabConfig.load(self.root / "config.json")
        self.assertEqual(config.vm_prefix, "SL-")

    def test_unknown_keys_still_rejected(self):
        with self.assertRaises(LabError) as ctx:
            self.load({"no_such_key": 1})
        self.assertIn("no_such_key", str(ctx.exception))

    def test_field_types_and_ranges(self):
        bad = [
            ({"default_cpus": "2"}, "default_cpus"),
            ({"default_cpus": True}, "default_cpus"),
            ({"default_cpus": 0}, "default_cpus"),
            ({"default_cpus": -1}, "default_cpus"),
            ({"default_memory_mb": 256}, "default_memory_mb"),
            ({"max_cpus": 0}, "max_cpus"),
            ({"max_memory_mb": "8192"}, "max_memory_mb"),
            ({"evidence_max_runs": 0}, "evidence_max_runs"),
            ({"evidence_max_total_mb": -5}, "evidence_max_total_mb"),
            ({"cape_timeout_s": 0}, "cape_timeout_s"),
            ({"stale_vm_days": -1}, "stale_vm_days"),
            ({"stale_vm_days": "14"}, "stale_vm_days"),
            ({"base_vm": ""}, "base_vm"),
            ({"base_vm": 42}, "base_vm"),
            ({"cape_verify_tls": "yes"}, "cape_verify_tls"),
            ({"cape_verify_tls": 1}, "cape_verify_tls"),
            ({"vt_api_key": 123}, "vt_api_key"),
            ({"perf_budgets": []}, "perf_budgets"),
            ({"perf_budgets": {"snapshot_take": "fast"}}, "perf_budgets"),
            ({"perf_budgets": {"snapshot_take": -1}}, "perf_budgets"),
            ({"base_images": []}, "base_images"),
            ({"base_images": {"win11": "Win11Base"}}, "base_images"),
            ({"base_images": {"win11": {"base_vm": 7}}}, "base_images"),
            ({"base_images": {"win11": {"bogus": "x"}}}, "base_images"),
            ({"default_cpus": 99, "max_cpus": 8}, "default_cpus"),
            ({"default_memory_mb": 99999, "max_memory_mb": 8192},
             "default_memory_mb"),
        ]
        for data, key in bad:
            with self.subTest(data=data):
                with self.assertRaises(LabError) as ctx:
                    self.load(data)
                self.assertIn(key, str(ctx.exception))

    def test_setup_honors_config_flag(self):
        (self.root / "config.example.json").write_text("{}", encoding="utf-8")
        target = self.root / "sub" / "custom.json"
        code, _out, err = self.run_main(
            ["setup", "--yes", "--config", str(target)])
        self.assertEqual(code, 0, err)
        self.assertTrue(target.exists())
        self.assertFalse((self.root / "config.json").exists())


class BenchmarkTests(RootPatchTestCase):
    def make_lab(self, state="poweroff", fail_on=None):
        def handler(args):
            if fail_on and args[0] == fail_on:
                raise LabError(f"simulated {fail_on} failure")
            if args[0] == "showvminfo":
                return f'VMState="{state}"\n'
            return ""
        vbox = FakeVBox(handler)
        return Lab(LabConfig(), vbox), vbox

    def test_running_vm_without_yes_is_refused_before_any_snapshot(self):
        lab, vbox = self.make_lab(state="running")
        with self.assertRaises(LabError) as ctx:
            lab.benchmark("SL-demo")
        self.assertIn("--yes", str(ctx.exception))
        self.assertFalse(any(c[0] == "snapshot" for c in vbox.calls))

    def test_powered_off_vm_benchmarks_with_unique_temp_snapshot(self):
        lab, vbox = self.make_lab(state="poweroff")
        first = lab.benchmark("SL-demo")
        second = lab.benchmark("SL-demo")
        self.assertNotEqual(first["temp_snapshot"], "bench-tmp")
        self.assertNotEqual(first["temp_snapshot"], second["temp_snapshot"])
        deletes = [c for c in vbox.calls if c[:2] == ("snapshot", "SL-demo")
                   and c[2] == "delete"]
        self.assertEqual([d[3] for d in deletes],
                         [first["temp_snapshot"], second["temp_snapshot"]])

    def test_yes_allows_running_vm(self):
        lab, _vbox = self.make_lab(state="running")
        result = lab.benchmark("SL-demo", yes=True)
        self.assertIn("snapshot_take", result["timings_seconds"])

    def test_temp_snapshot_deleted_even_on_failure(self):
        lab, vbox = self.make_lab(state="poweroff", fail_on="startvm")
        with self.assertRaises(LabError) as ctx:
            lab.benchmark("SL-demo")
        self.assertIn("startvm", str(ctx.exception))
        takes = [c for c in vbox.calls if c[:3] == ("snapshot", "SL-demo", "take")]
        deletes = [c for c in vbox.calls if c[:3] == ("snapshot", "SL-demo", "delete")]
        self.assertEqual(len(takes), 1)
        self.assertEqual([d[3] for d in deletes], [takes[0][3]])

    def test_benchmark_yes_flag_parses(self):
        args = lab_module.build_parser().parse_args(
            ["benchmark", "SL-demo", "--yes"])
        self.assertTrue(args.yes)


class CreateTests(RootPatchTestCase):
    def test_explicit_zero_or_negative_resources_rejected(self):
        lab = Lab(LabConfig(), VBox("VBoxManage", dry_run=True))
        for overrides in ({"cpus": 0}, {"cpus": -2},
                          {"memory_mb": 0}, {"memory_mb": -512}):
            with self.subTest(overrides=overrides):
                with self.assertRaises(LabError):
                    lab.create(_create_args(**overrides))

    def test_rollback_after_partial_failure(self):
        def handler(args):
            if args[:2] == ("list", "vms"):
                return '"UbuntuBase" {uuid-1}\n'
            if args[0] == "modifyvm":
                raise LabError("simulated modifyvm failure")
            return ""
        vbox = FakeVBox(handler)
        lab = Lab(LabConfig(), vbox)
        with self.assertRaises(LabError) as ctx:
            lab.create(_create_args())
        self.assertIn("modifyvm", str(ctx.exception))
        self.assertIn(("unregistervm", "SL-test", "--delete"), vbox.calls)
        self.assertFalse((self.root / "runs" / "SL-test.json").exists())

    def test_no_rollback_when_clone_itself_fails(self):
        def handler(args):
            if args[:2] == ("list", "vms"):
                return '"UbuntuBase" {uuid-1}\n'
            if args[0] == "clonevm":
                raise LabError("simulated clone failure")
            return ""
        vbox = FakeVBox(handler)
        lab = Lab(LabConfig(), vbox)
        with self.assertRaises(LabError):
            lab.create(_create_args())
        self.assertFalse(any(c[0] == "unregistervm" for c in vbox.calls))


class MalformedManifestTests(RootPatchTestCase):
    def setUp(self):
        super().setUp()
        old = datetime.now(timezone.utc) - timedelta(days=30)
        self.write_manifest("SL-good", {
            "name": "SL-good", "created_utc": old.isoformat(),
            "purpose": "analysis", "network_profile": "isolated-intnet",
            "data_channels": {"clipboard": False}})
        # Naive created_utc: treated as UTC, still stale, no crash.
        self.write_manifest("SL-naive", {
            "name": "SL-naive",
            "created_utc": old.replace(tzinfo=None).isoformat()})
        self.write_manifest("SL-list", "[]")
        self.write_manifest("SL-broken", "{not json")
        self.write_manifest("SL-types", {
            "name": 123, "created_utc": 12345, "purpose": ["x"],
            "network_profile": 999, "data_channels": "everything"})
        self.lab = Lab(LabConfig(), VBox("VBoxManage", dry_run=True))

    def test_stale_vms_skips_and_reports_bad_entries(self):
        err = io.StringIO()
        with redirect_stderr(err):
            stale = self.lab.stale_vms(days=14)
        self.assertEqual({e["name"] for e in stale}, {"SL-good", "SL-naive"})
        self.assertIn("malformed manifest", err.getvalue())

    def test_isolation_report_flags_malformed_instead_of_crashing(self):
        report = {e["name"]: e for e in self.lab.isolation_report()}
        self.assertTrue(report["SL-good"]["clean"])
        self.assertFalse(report["SL-list"]["clean"])
        self.assertFalse(report["SL-broken"]["clean"])
        type_concerns = " ".join(report["SL-types"]["concerns"])
        self.assertIn("data_channels", type_concerns)
        self.assertIn("network_profile", type_concerns)

    def test_dashboard_data_sanitizes_and_reports(self):
        logs = self.root / "logs"
        logs.mkdir()
        (logs / "audit.jsonl").write_text(
            '{"utc": "t1", "action": "create"}\n'
            '"a bare string line"\n'
            "12345\n"
            '{"utc": 42, "action": "start"}\n',
            encoding="utf-8")
        data = lab_module.gather_dashboard_data(
            LabConfig(), probe_live_state=False)
        names = {vm["name"] for vm in data["vms"]}
        self.assertIn("SL-good", names)
        self.assertNotIn("SL-list", names)
        types_vm = next(vm for vm in data["vms"] if vm["name"] == "SL-types")
        self.assertEqual(types_vm["data_channels"], {})
        self.assertIsNone(types_vm["network_profile"])
        self.assertTrue(data["manifest_warnings"])
        # Non-object audit lines filtered; wrong-typed fields normalized.
        self.assertEqual([e["action"] for e in data["recent_activity"]],
                         ["create", "start"])
        self.assertEqual(data["recent_activity"][1]["utc"], "42")

    def test_status_and_gc_listing_survive_malformed_manifests(self):
        code, out, _err = self.run_main(["status"])
        self.assertEqual(code, 0)
        self.assertIn("Malformed manifests", out)
        code, _out, _err = self.run_main(["gc", "--days", "14"])
        self.assertEqual(code, 0)


class WatchTests(unittest.TestCase):
    def make_lab(self, handler=None):
        vbox = FakeVBox(handler or (lambda args: 'VMState="running"\n'))
        return Lab(LabConfig(), vbox), vbox

    def test_interval_and_max_checks_validated(self):
        lab, _vbox = self.make_lab()
        for kwargs in ({"interval": 0}, {"interval": -1},
                       {"interval": 1, "max_checks": 0},
                       {"interval": 1, "max_checks": -3}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(LabError):
                    lab_module.cmd_watch(
                        lab, "SL-demo", auto_panic=False,
                        **{"max_checks": 1, **kwargs})

    def test_non_lab_name_required_up_front_even_without_auto_panic(self):
        lab, vbox = self.make_lab()
        with self.assertRaises(LabError):
            lab_module.cmd_watch(lab, "PersonalVM", interval=1,
                                auto_panic=False, max_checks=1)
        self.assertEqual(vbox.calls, [])

    def test_transient_vbox_error_reports_and_keeps_polling(self):
        attempts = {"n": 0}

        def handler(args):
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise LabError("transient VBoxManage hiccup")
            return 'VMState="running"\n'

        lab, _vbox = self.make_lab(handler)
        out = io.StringIO()
        with redirect_stdout(out):
            code = lab_module.cmd_watch(lab, "SL-demo", interval=0.01,
                                        auto_panic=False, max_checks=2)
        self.assertEqual(code, 0)
        self.assertIn("could not read state", out.getvalue())
        self.assertIn("state=running", out.getvalue())


class PanicAndGcExitCodeTests(RootPatchTestCase):
    def test_panic_skipped_vm_means_nonzero_exit(self):
        def handler(args):
            if args[:2] == ("list", "vms"):
                return '"SL-a" {u1}\n"SL-b" {u2}\n'
            if args[:2] == ("showvminfo", "SL-a"):
                raise LabError("cannot read state")
            return 'VMState="poweroff"\n'

        fake = FakeVBox(handler)
        with unittest.mock.patch.object(
                lab_module, "resolve_vbox", return_value="VBoxManage"), \
                unittest.mock.patch.object(
                    lab_module, "VBox", lambda *a, **k: fake):
            code, out, _err = self.run_main(["panic"])
        self.assertEqual(code, 2)
        self.assertIn("skipped", out)

    def _old_manifest(self, name):
        old = datetime.now(timezone.utc) - timedelta(days=30)
        return self.write_manifest(name, {
            "name": name, "created_utc": old.isoformat()})

    def test_gc_yes_removes_orphan_manifests_and_destroys_stale(self):
        orphan = self._old_manifest("SL-orphan")
        stale = self._old_manifest("SL-stale")

        def handler(args):
            if args[:2] == ("list", "vms"):
                return '"SL-stale" {u1}\n'
            if args[0] == "showvminfo":
                return 'VMState="poweroff"\n'
            return ""

        lab = Lab(LabConfig(), FakeVBox(handler))
        out = io.StringIO()
        with redirect_stdout(out):
            code = lab_module.cmd_gc(lab, LabConfig(), days=14, yes=True)
        self.assertEqual(code, 0)
        self.assertFalse(orphan.exists())
        self.assertFalse(stale.exists())
        self.assertIn("orphan", out.getvalue())

    def test_gc_partial_failure_is_nonzero(self):
        self._old_manifest("SL-stale")

        def handler(args):
            if args[:2] == ("list", "vms"):
                return '"SL-stale" {u1}\n'
            if args[0] == "showvminfo":
                return 'VMState="poweroff"\n'
            if args[0] == "unregistervm":
                raise LabError("simulated destroy failure")
            return ""

        lab = Lab(LabConfig(), FakeVBox(handler))
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            code = lab_module.cmd_gc(lab, LabConfig(), days=14, yes=True)
        self.assertEqual(code, 2)

    def test_gc_negative_days_rejected(self):
        lab = Lab(LabConfig(), VBox("VBoxManage", dry_run=True))
        with self.assertRaises(LabError):
            lab_module.cmd_gc(lab, LabConfig(), days=-1, yes=False)
        code, _out, err = self.run_main(["gc", "--days", "-1"])
        self.assertEqual(code, 1)
        self.assertIn("--days", err)


class MenuTests(unittest.TestCase):
    def run_menu(self, inputs):
        out = io.StringIO()
        dispatched = []
        with unittest.mock.patch("builtins.input", side_effect=inputs), \
                unittest.mock.patch.object(
                    lab_module, "main",
                    side_effect=lambda argv: dispatched.append(argv) or 0), \
                redirect_stdout(out):
            code = lab_module.cmd_menu()
        return code, out.getvalue(), dispatched

    def test_negative_and_out_of_range_choices_rejected(self):
        for choice in ("-1", "-14", "999", "abc"):
            with self.subTest(choice=choice):
                _code, out, dispatched = self.run_menu([choice, "0"])
                self.assertIn("Not a valid choice.", out)
                self.assertEqual(dispatched, [])

    def test_destroy_prompts_and_dispatches_with_yes(self):
        # Menu order: 11 test-a-file/protection + 1 PC + 6 review, then
        # create/base-images/start/stop/snapshot/restore/report/destroy
        # -> destroy is #26.
        _code, _out, dispatched = self.run_menu(
            ["26", "SL-demo", "yes", "", "0"])
        self.assertEqual(dispatched, [["destroy", "SL-demo", "--yes"]])

    def test_destroy_declined_dispatches_nothing(self):
        _code, out, dispatched = self.run_menu(["26", "SL-demo", "no", "0"])
        self.assertIn("cancelled", out)
        self.assertEqual(dispatched, [])


class AuditLimitAndStatusCountTests(RootPatchTestCase):
    def test_audit_limit_zero_and_negative_are_errors(self):
        for limit in ("0", "-3"):
            with self.subTest(limit=limit):
                code, _out, err = self.run_main(["audit", "--limit", limit])
                self.assertEqual(code, 1)
                self.assertIn("--limit", err)

    def test_status_vm_count_excludes_benchmark_results(self):
        self.write_manifest("SL-demo", {"name": "SL-demo"})
        runs = self.root / "runs"
        (runs / "benchmark-SL-demo-20260101-000000.json").write_text(
            "{}", encoding="utf-8")
        code, out, _err = self.run_main(["status"])
        self.assertEqual(code, 0)
        vm_line = next(line for line in out.splitlines()
                       if "Lab VMs created" in line)
        self.assertTrue(vm_line.rstrip().endswith("1"), vm_line)


class VersionTests(unittest.TestCase):
    def test_version_bumped(self):
        self.assertEqual(lab_module.__version__, "1.18.0")


if __name__ == "__main__":
    unittest.main()
