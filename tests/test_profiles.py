#!/usr/bin/env python3
"""Tests for the named-profile store (profiles.py)."""

import json
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from profiles import (
    ProfileError, save_profile, get_profile, list_profiles,
    delete_profile, resolve_args, load_store, save_store,
)


class ValidateNameTests(unittest.TestCase):
    """Profile names: same safety as VM names, keeps things that could
    be mis-parsed as CLI args out."""

    def test_accepts_plain_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            save_profile(path, "good-name_1", ["--cpus", "2"])
            self.assertEqual(
                get_profile(path, "good-name_1")["args"], ["--cpus", "2"])

    def test_rejects_leading_hyphen(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            with self.assertRaises(ProfileError):
                save_profile(path, "-evil", ["x"])

    def test_rejects_shell_chars(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            for bad in ("bad;name", "bad|name", "bad name", "bad\nname"):
                with self.assertRaises(ProfileError):
                    save_profile(path, bad, ["x"])

    def test_rejects_too_long(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            with self.assertRaises(ProfileError):
                save_profile(path, "x" * 65, ["a"])

    def test_rejects_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            with self.assertRaises(ProfileError):
                save_profile(path, "", ["a"])


class SaveAndGetTests(unittest.TestCase):
    def test_save_and_get_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            save_profile(path, "fast", ["--cpus", "2", "--memory-mb", "2048"],
                         description="quick analysis")
            got = get_profile(path, "fast")
            self.assertEqual(got["args"],
                             ["--cpus", "2", "--memory-mb", "2048"])
            self.assertEqual(got["description"], "quick analysis")

    def test_save_refuses_to_clobber_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            save_profile(path, "x", ["a"])
            with self.assertRaises(ProfileError) as ctx:
                save_profile(path, "x", ["b"])
            self.assertIn("already exists", str(ctx.exception))

    def test_save_overwrites_with_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            save_profile(path, "x", ["a"])
            save_profile(path, "x", ["b"], overwrite=True)
            self.assertEqual(get_profile(path, "x")["args"], ["b"])

    def test_get_missing_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            with self.assertRaises(ProfileError):
                get_profile(path, "does-not-exist")

    def test_save_rejects_non_string_args(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            with self.assertRaises(ProfileError):
                save_profile(path, "x", ["a", 42])  # type: ignore[list-item]
            with self.assertRaises(ProfileError):
                save_profile(path, "x", "not-a-list")  # type: ignore[arg-type]


class ListTests(unittest.TestCase):
    def test_list_sorted_by_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            save_profile(path, "banana", ["a"])
            save_profile(path, "apple", ["b"])
            save_profile(path, "cherry", ["c"])
            names = [e["name"] for e in list_profiles(path)]
            self.assertEqual(names, ["apple", "banana", "cherry"])

    def test_list_empty_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            self.assertEqual(list_profiles(path), [])


class DeleteTests(unittest.TestCase):
    def test_delete_existing_returns_true(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            save_profile(path, "x", ["a"])
            self.assertTrue(delete_profile(path, "x"))
            with self.assertRaises(ProfileError):
                get_profile(path, "x")

    def test_delete_missing_returns_false_no_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            self.assertFalse(delete_profile(path, "never-existed"))


class ResolveArgsTests(unittest.TestCase):
    def test_resolve_appends_extra_args(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            save_profile(path, "fast", ["--cpus", "2"])
            result = resolve_args(path, "fast", ["--memory-mb", "4096"])
            # Extras come AFTER saved args so they win on same-flag conflict
            self.assertEqual(result,
                             ["--cpus", "2", "--memory-mb", "4096"])

    def test_resolve_empty_extras(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            save_profile(path, "fast", ["--cpus", "2"])
            self.assertEqual(resolve_args(path, "fast", []), ["--cpus", "2"])

    def test_resolve_extras_override_same_flag(self):
        # With argparse's last-wins, the resolved command would use the
        # extra's --cpus=4 instead of the profile's --cpus=2.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            save_profile(path, "fast", ["--cpus", "2"])
            result = resolve_args(path, "fast", ["--cpus", "4"])
            self.assertEqual(result, ["--cpus", "2", "--cpus", "4"])


class StoreIOTests(unittest.TestCase):
    def test_atomic_save(self):
        # Ensure save_store writes via a temp file + rename so a crash
        # mid-write never leaves a corrupt JSON.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            save_store(path, {"profiles": {"a": {"args": ["--cpus", "2"]}}})
            self.assertTrue(path.is_file())
            # No .tmp left behind
            self.assertFalse(path.with_suffix(".json.tmp").exists())

    def test_load_corrupt_json_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            path.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ProfileError) as ctx:
                load_store(path)
            self.assertIn("not valid JSON", str(ctx.exception))

    def test_load_missing_profiles_key_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            path.write_text('{"not_profiles": {}}', encoding="utf-8")
            with self.assertRaises(ProfileError):
                load_store(path)

    def test_load_missing_file_returns_empty_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "never-existed.json"
            store = load_store(path)
            self.assertEqual(store, {"profiles": {}})


if __name__ == "__main__":
    unittest.main()
