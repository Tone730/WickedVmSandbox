"""Sanity checks for the shell-completion scripts in scripts/.

These scripts hard-code the subcommand list for tab-completion (dynamic
completion would be slow and would fail when the user's config is broken,
so a static list is on purpose). The cost of that choice is that the list
can drift when a release adds/removes a subcommand. These tests catch
that drift: every command the argparse parser exposes must appear in each
completion script, and every command listed in a completion script must
still exist in the parser.

Pure text checks -- no shell execution, portable to every CI runner.
"""
from __future__ import annotations

import re
import subprocess
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = PROJECT_ROOT / "scripts"


def _lab_subcommands() -> set[str]:
    """Get the current subcommand list straight from `lab.py --help`.
    Using --help rather than importing lab.build_parser() keeps this test
    honest to what a real shell actually sees."""
    result = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "lab.py"), "--help"],
        capture_output=True, text=True, timeout=30, check=False,
    )
    # The subcommand list in argparse's usage line is `{a,b,c,...}`.
    match = re.search(r"\{([^}]{50,})\}", result.stdout)
    if not match:
        raise AssertionError("couldn't find subcommand list in lab.py --help output")
    return {w.strip() for w in match.group(1).split(",") if w.strip()}


# Commands deliberately excluded from completions, if any. Right now, none.
_COMPLETION_EXCLUSIONS: set[str] = set()


class CompletionCoverageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.commands = _lab_subcommands()
        cls.bash = (SCRIPTS / "sandbox-lab.bash-completion").read_text(encoding="utf-8")
        cls.zsh = (SCRIPTS / "sandbox-lab.zsh-completion").read_text(encoding="utf-8")
        cls.ps = (SCRIPTS / "sandbox-lab.ps1-completion").read_text(encoding="utf-8")

    def _assert_every_command_in(self, script_text: str, script_name: str) -> None:
        missing = sorted(
            cmd for cmd in self.commands - _COMPLETION_EXCLUSIONS
            if cmd not in script_text
        )
        self.assertEqual(missing, [],
                          f"{script_name} is missing these subcommands: {missing}")

    def test_bash_completion_lists_every_subcommand(self):
        self._assert_every_command_in(self.bash, "bash completion")

    def test_zsh_completion_lists_every_subcommand(self):
        self._assert_every_command_in(self.zsh, "zsh completion")

    def test_powershell_completion_lists_every_subcommand(self):
        self._assert_every_command_in(self.ps, "PowerShell completion")

    def test_completion_scripts_only_list_real_subcommands(self):
        # The bash file has the easiest-to-parse single `commands="..."`
        # block; use it as the canonical reference for drift in reverse.
        match = re.search(r'local commands="([^"]+)"', self.bash)
        self.assertIsNotNone(match, "bash completion's `commands=` block moved")
        listed = {w.strip() for w in re.split(r'\s+', match.group(1)) if w.strip() and w != '\\'}
        extra = sorted(listed - self.commands)
        self.assertEqual(extra, [],
                          f"bash completion lists commands lab.py doesn't have: {extra}")


class CompletionScriptSyntaxTests(unittest.TestCase):
    def test_bash_completion_parses(self):
        # On Windows CI the `bash` on PATH is unpredictable (Git Bash, the
        # WSL stub at C:\Windows\System32\bash.exe, or missing entirely).
        # The point of this test is "the bash completion script has valid
        # bash syntax," which any one Linux runner confirming is enough --
        # skip when we can't trust the local bash to even parse a trivial
        # script.
        import shutil
        if shutil.which("bash") is None:
            self.skipTest("bash not installed on this runner")
        probe = subprocess.run(["bash", "-c", "true"], capture_output=True,
                                text=True, timeout=10, check=False)
        if probe.returncode != 0:
            self.skipTest(f"bash on this runner can't run `true` (rc={probe.returncode}); "
                           "likely the WSL stub on a Windows runner without WSL enabled")
        result = subprocess.run(
            ["bash", "-n", str(SCRIPTS / "sandbox-lab.bash-completion")],
            capture_output=True, text=True, timeout=10, check=False,
        )
        self.assertEqual(result.returncode, 0,
                          f"bash -n failed (rc={result.returncode}): "
                          f"stderr={result.stderr!r} stdout={result.stdout!r}")

    def test_zsh_completion_parses_if_zsh_installed(self):
        import shutil
        if not shutil.which("zsh"):
            self.skipTest("zsh not installed on this runner")
        result = subprocess.run(
            ["zsh", "-n", str(SCRIPTS / "sandbox-lab.zsh-completion")],
            capture_output=True, text=True, timeout=10, check=False,
        )
        self.assertEqual(result.returncode, 0,
                          f"zsh -n failed: {result.stderr}")


if __name__ == "__main__":
    unittest.main()
