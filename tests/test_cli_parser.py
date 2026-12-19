"""CLI surface tests: the exact argv shapes the docs and the interactive
menu produce must parse. (Regression cover: `create <name>`, menu-driven
`snapshot <vm> <snap>`, and global flags after the subcommand all used to
die in argparse even though README/QUICKSTART/menu advertised them.)
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lab as lab_module
from lab import build_parser


class CreateNameTests(unittest.TestCase):
    def test_positional_name(self):
        args = build_parser().parse_args(["create", "demo"])
        self.assertEqual(args.name_pos, "demo")

    def test_flag_name_still_works(self):
        args = build_parser().parse_args(["create", "--name", "demo"])
        self.assertEqual(args.name, "demo")

    def test_positional_name_with_os(self):
        # README: `lab.py create NAME --os win11`
        args = build_parser().parse_args(["create", "demo", "--os", "win11"])
        self.assertEqual((args.name_pos, args.os), ("demo", "win11"))

    def test_conflicting_names_rejected(self):
        with self.assertRaises(SystemExit):
            lab_module.main(["create", "a", "--name", "b"])


class SnapshotNameTests(unittest.TestCase):
    def test_menu_shape_snapshot(self):
        # The interactive menu appends [name, snapshot] positionally.
        args = build_parser().parse_args(["snapshot", "SL-demo", "before-test"])
        self.assertEqual((args.name, args.snapshot_pos), ("SL-demo", "before-test"))

    def test_menu_shape_restore(self):
        args = build_parser().parse_args(["restore", "SL-demo", "before-test"])
        self.assertEqual((args.name, args.snapshot_pos), ("SL-demo", "before-test"))

    def test_flag_shape_still_works(self):
        args = build_parser().parse_args(
            ["snapshot", "SL-demo", "--snapshot", "before-test"])
        self.assertEqual(args.snapshot, "before-test")

    def test_conflicting_snapshots_rejected(self):
        with self.assertRaises(SystemExit):
            lab_module.main(["snapshot", "SL-demo", "a", "--snapshot", "b"])


class GlobalFlagPlacementTests(unittest.TestCase):
    def test_no_color_after_subcommand(self):
        args = build_parser().parse_args(["status", "--no-color"])
        self.assertTrue(args.no_color)

    def test_dry_run_after_subcommand(self):
        args = build_parser().parse_args(["create", "demo", "--dry-run"])
        self.assertTrue(args.dry_run)

    def test_flags_before_subcommand_still_work(self):
        args = build_parser().parse_args(["--dry-run", "--no-color", "status"])
        self.assertTrue(args.dry_run)
        self.assertTrue(args.no_color)

    def test_absent_flag_after_subcommand_keeps_earlier_value(self):
        args = build_parser().parse_args(["--dry-run", "create", "demo"])
        self.assertTrue(args.dry_run)

    def test_config_after_subcommand(self):
        args = build_parser().parse_args(["status", "--config", "elsewhere.json"])
        self.assertEqual(str(args.config), "elsewhere.json")

    def test_defaults(self):
        args = build_parser().parse_args(["status"])
        self.assertFalse(args.dry_run)
        self.assertFalse(args.no_color)


class VersionTests(unittest.TestCase):
    def test_version_flag_exits_zero(self):
        with self.assertRaises(SystemExit) as ctx:
            build_parser().parse_args(["--version"])
        self.assertEqual(ctx.exception.code, 0)

    def test_version_is_set(self):
        self.assertRegex(lab_module.__version__, r"^\d+\.\d+\.\d+$")


if __name__ == "__main__":
    unittest.main()
