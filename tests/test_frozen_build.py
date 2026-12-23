"""Tests for the PyInstaller-frozen-build path handling in lab.py.

In a normal source checkout, `ROOT` is lab.py's directory and
`BUNDLE_ROOT` is the same -- the existing code paths work unchanged.

In a PyInstaller single-file build, `__file__` points into a read-only
temp directory (`sys._MEIPASS`), so lab.py splits:
  - `ROOT` = writable runtime-state location (WICKEDVMSANDBOX_WORKDIR,
    else the directory next to the exe)
  - `BUNDLE_ROOT` = the read-only extraction dir (`sys._MEIPASS`)

These tests simulate both of those by monkey-patching `sys.frozen` /
`sys.executable` / `sys._MEIPASS` / the env var and calling the
resolver functions directly. They don't actually invoke PyInstaller.
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lab as lab_module


class ResolveRootTests(unittest.TestCase):
    def test_not_frozen_returns_lab_py_directory(self):
        # In a normal source checkout, sys.frozen is False.
        with patch.object(sys, "frozen", False, create=True):
            result = lab_module._resolve_root()
        self.assertEqual(result, Path(lab_module.__file__).resolve().parent)

    def test_frozen_honors_workdir_env_var(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(sys, "frozen", True, create=True), \
                 patch.dict(os.environ, {"WICKEDVMSANDBOX_WORKDIR": tmp}):
                result = lab_module._resolve_root()
            self.assertEqual(result, Path(tmp).resolve())

    def test_frozen_env_var_expands_tilde(self):
        # Give ~/sandbox-lab as a value; the resolver should expanduser().
        with patch.object(sys, "frozen", True, create=True), \
             patch.dict(os.environ, {"WICKEDVMSANDBOX_WORKDIR": "~/sandbox-lab-test"}):
            result = lab_module._resolve_root()
        self.assertEqual(result, (Path.home() / "sandbox-lab-test").resolve())

    def test_frozen_empty_env_var_falls_through_to_executable_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_exe = Path(tmp) / "lab"
            fake_exe.write_text("")
            with patch.object(sys, "frozen", True, create=True), \
                 patch.object(sys, "executable", str(fake_exe)), \
                 patch.dict(os.environ, {"WICKEDVMSANDBOX_WORKDIR": ""}):
                result = lab_module._resolve_root()
            # The dir containing the "exe" is what runtime state lives next to.
            self.assertEqual(result, fake_exe.resolve().parent)

    def test_frozen_no_env_var_uses_executable_parent(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_exe = Path(tmp) / "lab.exe"
            fake_exe.write_text("")
            env_no_workdir = {k: v for k, v in os.environ.items()
                               if k != "WICKEDVMSANDBOX_WORKDIR"}
            with patch.object(sys, "frozen", True, create=True), \
                 patch.object(sys, "executable", str(fake_exe)), \
                 patch.dict(os.environ, env_no_workdir, clear=True):
                result = lab_module._resolve_root()
            self.assertEqual(result, fake_exe.resolve().parent)


class ResolveBundleRootTests(unittest.TestCase):
    def test_not_frozen_returns_lab_py_directory(self):
        with patch.object(sys, "frozen", False, create=True):
            result = lab_module._resolve_bundle_root()
        self.assertEqual(result, Path(lab_module.__file__).resolve().parent)

    def test_frozen_returns_meipass(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(sys, "frozen", True, create=True), \
                 patch.object(sys, "_MEIPASS", tmp, create=True):
                result = lab_module._resolve_bundle_root()
            self.assertEqual(result, Path(tmp))

    def test_frozen_without_meipass_falls_back_to_lab_py_dir(self):
        # Defensive: if something is weird and sys._MEIPASS is missing,
        # don't crash -- fall back to lab.py's own directory.
        with patch.object(sys, "frozen", True, create=True):
            if hasattr(sys, "_MEIPASS"):
                delattr(sys, "_MEIPASS")
            try:
                result = lab_module._resolve_bundle_root()
            finally:
                pass
        self.assertEqual(result, Path(lab_module.__file__).resolve().parent)


class SpecFileTests(unittest.TestCase):
    """A thin sanity check on lab.spec -- the PyInstaller spec is
    plain Python but easy to accidentally break. Make sure it still
    exists and declares the key things we need."""

    def setUp(self):
        self.spec = (Path(__file__).resolve().parents[1] / "lab.spec").read_text(encoding="utf-8")

    def test_spec_declares_console_and_names_lab(self):
        self.assertIn("console=True", self.spec)
        self.assertIn('name="lab"', self.spec)

    def test_spec_bundles_read_only_assets(self):
        # The exe needs these shipped so they're available at BUNDLE_ROOT
        # when PyInstaller extracts into _MEIPASS on first run.
        for asset in ("docs", "yara_rules", "config.example.json",
                       "README.md", "SECURITY.md"):
            self.assertIn(asset, self.spec,
                           f"lab.spec should reference {asset} in datas")

    def test_spec_excludes_heavy_unused_packages(self):
        # Keeps the exe size reasonable.
        for pkg in ("tkinter", "IPython"):
            self.assertIn(pkg, self.spec)


if __name__ == "__main__":
    unittest.main()
