#!/usr/bin/env python3
"""Small, dependency-free controller for disposable VirtualBox lab VMs.

This is intended for ordinary application testing. For known/high-risk malware,
use a separate physical Linux analysis host running CAPEv2 + KVM (see SECURITY.md).
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import ipaddress
import json
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

import audit
import cape_client
import clamav_scan
import carve
import dashboard_html
import detection_gen
import guest_monitor
import detection
import evidence
import hardening
import iso9660_writer
import ioc_export
import malware_bazaar
import network_profiles
import notify
import profiles as _profiles
import re_tools as _re_tools
import share_upload as _share
import iocs as _iocs
import yara_lite as _yara
import html_report as _html_report
import fuzzy_hash as _fuzzy
import pe_parser as _pe_parser
import updater as _updater
import pcap_summary
import protection
import report_html
import report_summary
import sinkhole as sinkhole_module
import triage
import triage_html
import verdict
import vt_lookup
import web_panel

def _resolve_root() -> Path:
    """Where this lab keeps its runtime state (runs/, logs/, reports/,
    config.json, etc).

    In a normal source checkout, that's the directory lab.py lives in.
    In a PyInstaller single-file build, __file__ points into a read-only
    temp directory (sys._MEIPASS), so we can't write runtime state there;
    a build that tried would silently lose everything when the temp dir
    is cleaned up on exit. Pick a writable location instead:

      1. `WICKEDVMSANDBOX_WORKDIR` env var (explicit override)
      2. the directory next to the exe itself (so a standalone
         `lab.exe` on the Desktop creates its runs/ / logs/ right there)
      3. the cwd as a last resort

    The build-time and runtime constants read from source files (bundled
    docs, bundled YARA rules) are resolved separately via BUNDLE_ROOT.
    """
    if getattr(sys, "frozen", False):
        env = os.environ.get("WICKEDVMSANDBOX_WORKDIR", "").strip()
        if env:
            return Path(env).expanduser().resolve()
        # sys.executable is the path to lab.exe; its parent is writable.
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def _resolve_bundle_root() -> Path:
    """Where read-only bundled assets live.

    In a source checkout, that's the same directory as ROOT. In a frozen
    PyInstaller build, it's `sys._MEIPASS` -- the temp directory
    PyInstaller extracts data files into at startup. Use this (not ROOT)
    for anything that ships with the project and never changes: bundled
    YARA rules, bundled docs, the config example.
    """
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", str(Path(__file__).resolve().parent)))
    return Path(__file__).resolve().parent


ROOT = _resolve_root()
BUNDLE_ROOT = _resolve_bundle_root()
__version__ = "1.20.0"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
VM_PREFIX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class _Ansi:
    """Minimal ANSI color helper for the terminal `status`/`menu` screens --
    no dependency, no third-party colorama. Off by default unless stdout
    looks like a real terminal; always off if NO_COLOR is set (the
    https://no-color.org convention) or --no-color was passed; always on
    if FORCE_COLOR is set. Windows 10+ terminals (and modern PowerShell)
    render ANSI natively, but legacy conhost sometimes needs virtual
    terminal processing explicitly enabled -- attempted once, best-effort,
    never fatal if it fails."""

    enabled = False

    _CODES = {
        "bold": "1", "dim": "2",
        "red": "31", "green": "32", "yellow": "33",
        "blue": "34", "magenta": "35", "cyan": "36", "gray": "90",
    }

    @classmethod
    def configure(cls, no_color_flag: bool) -> None:
        if no_color_flag or os.environ.get("NO_COLOR"):
            cls.enabled = False
            return
        if os.environ.get("FORCE_COLOR"):
            cls.enabled = True
        else:
            cls.enabled = sys.stdout.isatty()
        if cls.enabled and os.name == "nt":
            cls._enable_windows_vt()

    @staticmethod
    def _enable_windows_vt() -> None:
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        except Exception:
            pass  # best-effort only -- never block on a terminal that can't be coaxed into color

    @classmethod
    def wrap(cls, text: str, *styles: str) -> str:
        if not cls.enabled or not styles:
            return text
        codes = ";".join(cls._CODES[s] for s in styles if s in cls._CODES)
        return f"\x1b[{codes}m{text}\x1b[0m" if codes else text


def c_bold(text: str) -> str:
    return _Ansi.wrap(text, "bold")


def c_dim(text: str) -> str:
    return _Ansi.wrap(text, "dim")


def c_ok(text: str) -> str:
    return _Ansi.wrap(text, "green")


def c_warn(text: str) -> str:
    return _Ansi.wrap(text, "yellow")


def c_bad(text: str) -> str:
    return _Ansi.wrap(text, "red")


def c_label(text: str) -> str:
    return _Ansi.wrap(text, "cyan", "bold")


def c_risk(risk: str) -> str:
    return {"none": c_dim(risk), "low": c_ok(risk), "high": c_bad(risk)}.get(risk, risk)


# A tight ASCII banner shown atop `status` and `menu`. Deliberately small
# -- a few lines, the project name, and a one-line tagline -- so it signals
# "this is a real tool, not a shell prompt" without stealing a full screen
# of terminal real estate. The "box-drawing" chars are Unicode BOX
# DRAWINGS LIGHT series (U+2500..U+2510); every modern Windows Terminal,
# Windows 10/11 conhost with UTF-8 locale, macOS Terminal, and every Linux
# terminal emulator renders them. Falls back to ASCII `-/|` on systems
# where stdout can't encode them (very old Windows cp437 consoles, say),
# so the banner never corrupts the terminal.
_BANNER_UNICODE = """\
╭──────────────────────────────────────────────────────────────╮
│   S A N D B O X - L A B                                      │
│   dependency-free VirtualBox controller + malware triage     │
╰──────────────────────────────────────────────────────────────╯"""
_BANNER_ASCII = """\
+--------------------------------------------------------------+
|   S A N D B O X - L A B                                      |
|   dependency-free VirtualBox controller + malware triage     |
+--------------------------------------------------------------+"""


def print_banner() -> None:
    """Print the sandbox-lab ASCII banner, color-tinted if colors are on
    and the terminal can render Unicode box-drawing. Never fails: encoding
    error -> ASCII fallback; anything else -> silent skip, since a banner
    is decoration and a tool run shouldn't die trying to print one."""
    try:
        banner = _BANNER_UNICODE
        banner.encode(sys.stdout.encoding or "utf-8")
    except (UnicodeEncodeError, LookupError):
        banner = _BANNER_ASCII
    try:
        print(c_label(banner))
    except (OSError, UnicodeEncodeError):
        pass


class LabError(RuntimeError):
    pass


@dataclass(frozen=True)
class LabConfig:
    vboxmanage: str | None = None
    vm_prefix: str = "SL-"
    base_vm: str = "UbuntuBase"
    base_snapshot: str = "clean"
    default_network: str = "isolated"
    internal_network: str = "sandbox-net"
    default_cpus: int = 2
    default_memory_mb: int = 2048
    max_cpus: int = 8
    max_memory_mb: int = 8192
    evidence_max_total_mb: int = 2048
    evidence_max_runs: int = 200
    cape_base_url: str | None = None
    cape_api_key_env: str = cape_client.DEFAULT_API_KEY_ENV
    cape_timeout_s: int = cape_client.DEFAULT_TIMEOUT_S
    cape_verify_tls: bool = True
    notify_webhook_url: str | None = None
    # Optional VirusTotal API key (free tier works) for `triage --vt-lookup`.
    # Only ever used to send a file's SHA-256 to VT's public API -- never the
    # file itself. Entirely optional; everything else works with this unset.
    vt_api_key: str | None = None
    # Optional abuse.ch MalwareBazaar Auth-Key for `triage --mb-lookup`.
    # The MB API works WITHOUT a key at a lower shared rate limit, so this
    # is for raising that limit only; same as above, the lookup sends only
    # the file's SHA-256, never bytes.
    mb_auth_key: str | None = None
    # P6 performance gates: seconds allowed per benchmarked operation before
    # `lab.py benchmark` flags a regression. None/absent keys are not checked.
    perf_budgets: dict = None  # type: ignore[assignment]
    # Linked clones are cheap to forget about and not-so-cheap to leave lying
    # around on disk forever. `lab.py gc` flags (never auto-destroys) any
    # lab VM whose manifest is older than this.
    stale_vm_days: int = 14
    # Named base images, e.g. {"win11": {"base_vm": "Win11Base", "base_snapshot": "clean"},
    # "win10": {...}, "ubuntu": {...}} -- lets `create --os win11` stand in for
    # remembering each OS's exact VBoxManage VM name. Falls back to base_vm/
    # base_snapshot above when --os is omitted or the name isn't in this map.
    base_images: dict = None  # type: ignore[assignment]
    # Remote control of the INetSim "fake internet" VM over SSH (see
    # docs/SIMULATED_INTERNET.md) -- set once you've run
    # scripts/setup-inetsim.sh and have SSH access to that VM. None means
    # `lab.py inetsim` has nothing to connect to and will say so.
    inetsim_host: str | None = None
    inetsim_ssh_user: str = "root"
    inetsim_ssh_key: str | None = None
    # Tripwire containment thresholds (protection.DEFAULT_TRIPWIRE).
    # Partial overrides merge over the defaults; validated on load.
    tripwire: dict = None  # type: ignore[assignment]
    # Extra built-in-detection string rules:
    # [{"id": "...", "pattern": "substring", "severity": "high",
    #   "score": 30, "title": "..."}] -- see docs/PROTECTION_LAYERS.md.
    detection_rules: list = None  # type: ignore[assignment]
    # Normal-PC mode VMs live under a DIFFERENT prefix than lab VMs so
    # panic/gc/tripwire/run (which only ever match vm_prefix) can never
    # touch your everyday computer VM. Validated to not overlap.
    pc_vm_prefix: str = "PC-"

    @classmethod
    def load(cls, path: Path, *, explicit: bool | None = None) -> "LabConfig":
        """Load and schema-validate a config file.

        Silent defaults are only for the built-in default path
        (``ROOT/config.json``) when it does not exist yet. An explicitly
        named config that is missing is an error -- silently falling back
        to defaults would run against the wrong lab. ``explicit=None``
        infers explicitness from whether ``path`` is the default path.
        Unknown keys keep the historical behavior: they are an error.
        """
        path = Path(path)
        if explicit is None:
            explicit = path.absolute() != (ROOT / "config.json").absolute()
        values = asdict(cls())
        if path.exists():
            try:
                with path.open("r", encoding="utf-8") as handle:
                    supplied = json.load(handle)
            except json.JSONDecodeError as exc:
                raise LabError(f"Invalid JSON in config file {path}: {exc}") from exc
            except OSError as exc:
                raise LabError(f"Cannot read config file {path}: {exc}") from exc
            if not isinstance(supplied, dict):
                raise LabError(
                    f"Invalid config file {path}: top level must be a JSON object, "
                    f"got {type(supplied).__name__}")
            unknown = set(supplied) - set(values)
            if unknown:
                raise LabError(f"Unknown config keys: {', '.join(sorted(unknown))}")
            values.update(supplied)
        elif explicit:
            raise LabError(f"Config file does not exist: {path}")
        cls._validate_values(values, path)
        config = cls(**values)
        try:
            network_profiles.resolve_profile(config.default_network)
        except network_profiles.UnknownProfileError as exc:
            raise LabError(f"Invalid config file {path}: default_network: {exc}") from exc
        if not NAME_RE.fullmatch(config.internal_network):
            raise LabError(
                f"Invalid config file {path}: internal_network contains unsupported characters")
        return config

    @staticmethod
    def _validate_values(values: dict, path: Path) -> None:
        def fail(key: str, requirement: str) -> None:
            raise LabError(f"Invalid config file {path}: {key} {requirement}")

        # vm_prefix is the safety boundary for every destructive command:
        # an empty prefix would match every VM on the host.
        prefix = values.get("vm_prefix")
        if not isinstance(prefix, str) or not VM_PREFIX_RE.fullmatch(prefix):
            fail("vm_prefix",
                 "must be a non-empty string matching ^[A-Za-z0-9][A-Za-z0-9._-]*$ "
                 f"(got {prefix!r})")

        for key in ("base_vm", "base_snapshot", "default_network",
                    "internal_network", "cape_api_key_env", "inetsim_ssh_user"):
            value = values.get(key)
            if not isinstance(value, str) or not value.strip():
                fail(key, f"must be a non-empty string (got {value!r})")

        for key in ("vboxmanage", "cape_base_url", "notify_webhook_url",
                    "vt_api_key", "mb_auth_key", "inetsim_host", "inetsim_ssh_key"):
            value = values.get(key)
            if value is not None and not isinstance(value, str):
                fail(key, f"must be a string or null (got {value!r})")

        # Ints must be real ints -- bool is an int subclass and a JSON
        # string like "2" must not slip through to arithmetic later.
        positive_ints = ("default_cpus", "default_memory_mb", "max_cpus",
                         "max_memory_mb", "evidence_max_total_mb",
                         "evidence_max_runs", "cape_timeout_s")
        for key in positive_ints:
            value = values.get(key)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                fail(key, f"must be a positive integer (got {value!r})")
        stale_days = values.get("stale_vm_days")
        if isinstance(stale_days, bool) or not isinstance(stale_days, int) or stale_days < 0:
            fail("stale_vm_days", f"must be a non-negative integer (got {stale_days!r})")
        if values["default_memory_mb"] < 512:
            fail("default_memory_mb", "must be at least 512")
        if values["max_memory_mb"] < 512:
            fail("max_memory_mb", "must be at least 512")
        if values["default_cpus"] > values["max_cpus"]:
            fail("default_cpus", "must not exceed max_cpus")
        if values["default_memory_mb"] > values["max_memory_mb"]:
            fail("default_memory_mb", "must not exceed max_memory_mb")

        if not isinstance(values.get("cape_verify_tls"), bool):
            fail("cape_verify_tls",
                 f"must be true or false (got {values.get('cape_verify_tls')!r})")

        budgets = values.get("perf_budgets")
        if budgets is not None:
            if not isinstance(budgets, dict):
                fail("perf_budgets", f"must be an object or null (got {budgets!r})")
            for label, budget in budgets.items():
                if (isinstance(budget, bool)
                        or not isinstance(budget, (int, float))
                        or not math.isfinite(budget) or budget < 0):
                    fail(f"perf_budgets.{label}",
                         f"must be a non-negative number (got {budget!r})")

        pc_prefix = values.get("pc_vm_prefix")
        if not isinstance(pc_prefix, str) or not VM_PREFIX_RE.fullmatch(pc_prefix):
            fail("pc_vm_prefix",
                 "must be a non-empty string matching ^[A-Za-z0-9][A-Za-z0-9._-]*$ "
                 f"(got {pc_prefix!r})")
        if pc_prefix.startswith(prefix) or prefix.startswith(pc_prefix):
            fail("pc_vm_prefix",
                 "must not overlap vm_prefix (PC-mode and lab VMs must be "
                 "impossible to confuse)")

        tripwire_cfg = values.get("tripwire")
        if tripwire_cfg is not None:
            if not isinstance(tripwire_cfg, dict):
                fail("tripwire", f"must be an object or null (got {tripwire_cfg!r})")
            try:
                protection.merge_tripwire_config(tripwire_cfg)
            except ValueError as exc:
                fail("tripwire", str(exc))

        rules = values.get("detection_rules")
        if rules is not None:
            if not isinstance(rules, list):
                fail("detection_rules", f"must be a list or null (got {rules!r})")
            for index, rule in enumerate(rules):
                if not isinstance(rule, dict):
                    fail(f"detection_rules[{index}]", "must be an object")
                for sub in rule:
                    if sub not in {"id", "pattern", "severity", "score", "title"}:
                        fail(f"detection_rules[{index}].{sub}", "is not a known key")
                if not isinstance(rule.get("pattern"), str) or not rule["pattern"]:
                    fail(f"detection_rules[{index}].pattern",
                         "must be a non-empty string")
                if rule.get("severity", "medium") not in {
                        "info", "low", "medium", "high", "critical"}:
                    fail(f"detection_rules[{index}].severity",
                         "must be info|low|medium|high|critical")
                score = rule.get("score", 20)
                if isinstance(score, bool) or not isinstance(score, int) \
                        or not 0 <= score <= 100:
                    fail(f"detection_rules[{index}].score",
                         "must be an integer 0..100")

        images = values.get("base_images")
        if images is not None:
            if not isinstance(images, dict):
                fail("base_images", f"must be an object or null (got {images!r})")
            for os_name, image in images.items():
                if not isinstance(image, dict):
                    fail(f"base_images.{os_name}",
                         f"must be an object (got {image!r})")
                for sub_key, sub_value in image.items():
                    if sub_key not in {"base_vm", "base_snapshot"}:
                        fail(f"base_images.{os_name}.{sub_key}", "is not a known key")
                    if not isinstance(sub_value, str) or not sub_value.strip():
                        fail(f"base_images.{os_name}.{sub_key}",
                             f"must be a non-empty string (got {sub_value!r})")


def require_safe_name(name: str, prefix: str | None = None) -> None:
    if prefix is not None and (not isinstance(prefix, str)
                                or not VM_PREFIX_RE.fullmatch(prefix)):
        # An empty/invalid prefix would silently match every VM on the
        # host; never let it act as "no restriction".
        raise LabError(
            f"Invalid vm_prefix {prefix!r}: must be non-empty and match "
            "^[A-Za-z0-9][A-Za-z0-9._-]*$")
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise LabError("VM names may contain only letters, digits, '.', '_' and '-' (max 64)")
    if prefix and not name.startswith(prefix):
        raise LabError(f"Refusing to operate on non-lab VM; expected prefix {prefix!r}")


def validate_resources(cpus: int, memory_mb: int, config: LabConfig) -> None:
    if isinstance(cpus, bool) or not isinstance(cpus, int) or not 1 <= cpus <= config.max_cpus:
        raise LabError(f"--cpus must be between 1 and {config.max_cpus} (got {cpus!r})")
    if (isinstance(memory_mb, bool) or not isinstance(memory_mb, int)
            or not 512 <= memory_mb <= config.max_memory_mb):
        raise LabError(
            f"--memory-mb must be between 512 and {config.max_memory_mb} MB (got {memory_mb!r})")


PURPOSES = {
    # analysis (default): lock everything down -- the safe posture for
    # anything you don't already trust.
    "analysis": {"clipboard": "disabled", "clipboard_transfers": "disabled", "dnd": "disabled"},
    # testing: you're using this VM to run and click around in an ordinary
    # app, not detonate something sketchy -- bidirectional clipboard and
    # drag-and-drop make that usable. Opt-in only (`create --purpose
    # testing`); network and USB/audio policy are unaffected -- this only
    # touches clipboard/drag-and-drop, the two channels that make a VM
    # pleasant to actually sit at and use.
    "testing": {"clipboard": "bidirectional", "clipboard_transfers": "bidirectional", "dnd": "bidirectional"},
}


def create_plan(
    config: LabConfig,
    name: str,
    base_vm: str,
    snapshot: str,
    cpus: int,
    memory_mb: int,
    network: str,
    purpose: str = "analysis",
) -> list[list[str]]:
    """Return an auditable command plan; no subprocess or shell is involved."""
    require_safe_name(name, config.vm_prefix)
    validate_resources(cpus, memory_mb, config)
    if network not in {"isolated", "nat", "none"}:
        raise LabError("network must be isolated, nat, or none")
    if purpose not in PURPOSES:
        raise LabError(f"purpose must be one of: {', '.join(sorted(PURPOSES))}")
    channels = PURPOSES[purpose]

    plan = [
        ["clonevm", base_vm, "--name", name, "--register", "--snapshot", snapshot,
         "--options", "Link"],
        ["modifyvm", name,
         "--cpus", str(cpus), "--memory", str(memory_mb),
         "--clipboard-mode", channels["clipboard"],
         "--clipboard-file-transfers", channels["clipboard_transfers"],
         "--drag-and-drop", channels["dnd"],
         "--audio-enabled", "off",
         "--usb-ohci", "off", "--usb-ehci", "off", "--usb-xhci", "off"],
        ["modifyvm", name, "--macaddress1", "auto"],
    ]
    if network == "isolated":
        plan.append(["modifyvm", name, "--nic1", "intnet", "--intnet1", config.internal_network])
    elif network == "nat":
        plan.append(["modifyvm", name, "--nic1", "nat"])
    else:
        plan.append(["modifyvm", name, "--nic1", "none"])
    return plan


class VBox:
    def __init__(self, executable: str, dry_run: bool = False):
        self.executable = executable
        self.dry_run = dry_run

    def run(self, *args: str, check: bool = True) -> str:
        command = [self.executable, *args]
        if self.dry_run:
            print("DRY RUN: would run: + " + (subprocess.list2cmdline(command) if os.name == "nt" else shlex.join(command)))
            return ""
        try:
            result = subprocess.run(
                command,
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
            )
        except FileNotFoundError as exc:
            raise LabError(f"Cannot find VBoxManage at {self.executable!r}") from exc
        if check and result.returncode:
            detail = result.stderr.strip() or result.stdout.strip()
            raise LabError(f"VBoxManage failed ({result.returncode}): {detail}")
        return result.stdout


class SSHRunner:
    """Thin wrapper around the system `ssh` client -- same shell-out
    pattern as VBox, so remote control of an auxiliary VM (the INetSim
    "fake internet" VM; see docs/SIMULATED_INTERNET.md) follows the same
    dry-run/no-shell/argument-array rules as every VBoxManage call here.
    Not a generic SSH client: this project doesn't manage keys, known-hosts,
    or auth for you -- it shells out to whatever `ssh` is already set up to
    do non-interactively (key-based auth, BatchMode)."""

    def __init__(self, host: str, user: str, key: str | None = None, dry_run: bool = False):
        self.host = host
        self.user = user
        self.key = key
        self.dry_run = dry_run

    def run(self, remote_command: str) -> str:
        command = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5"]
        if self.key:
            command += ["-i", self.key]
        command += [f"{self.user}@{self.host}", remote_command]
        if self.dry_run:
            print("DRY RUN: would run: + " + (subprocess.list2cmdline(command) if os.name == "nt" else shlex.join(command)))
            return ""
        try:
            result = subprocess.run(
                command, check=False, capture_output=True, text=True,
                encoding="utf-8", errors="replace", shell=False,
            )
        except FileNotFoundError as exc:
            raise LabError("Cannot find an `ssh` client on PATH") from exc
        if result.returncode:
            detail = result.stderr.strip() or result.stdout.strip()
            raise LabError(
                f"ssh to {self.user}@{self.host} failed ({result.returncode}): {detail or '(no output)'} "
                f"-- BatchMode is on, so this needs key-based auth already set up, not a password prompt"
            )
        return result.stdout


def resolve_yara_rules(explicit: Path | None) -> Path | None:
    """Pick the YARA rules directory to use. If the caller passed one with
    --yara-rules, honor it exactly as given; otherwise fall back to the
    bundled `yara_rules/` folder beside lab.py if it exists (so a fresh
    clone already scans with the starter ruleset without extra setup).
    Returns None if neither is available -- triage then skips YARA
    cleanly. Non-existent explicit paths are passed through unchanged so
    the YARA runner surfaces the usual "No such rules directory" error
    rather than silently falling back to the bundle."""
    if explicit is not None:
        return explicit
    bundled = ROOT / "yara_rules"
    if bundled.is_dir() and any(bundled.glob("*.yar")):
        return bundled
    return None


def resolve_vbox(config: LabConfig, dry_run: bool) -> str:
    candidates = [config.vboxmanage, shutil.which("VBoxManage")]
    if os.name == "nt":
        candidates.append(r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe")
    for candidate in candidates:
        if candidate and (Path(candidate).is_file() or shutil.which(candidate)):
            return candidate
    if dry_run:
        return config.vboxmanage or "VBoxManage"
    raise LabError("VirtualBox is not installed or VBoxManage is not on PATH; set vboxmanage in config.json")


def parse_machine_info(output: str) -> dict[str, str]:
    info: dict[str, str] = {}
    for line in output.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        info[key.strip()] = value.strip().strip('"')
    return info


class Lab:
    def __init__(self, config: LabConfig, vbox: VBox):
        self.config = config
        self.vbox = vbox
        self.audit = audit.AuditLog(ROOT / "logs")

    def _log(self, action: str, **fields) -> None:
        if not self.vbox.dry_run:
            self.audit.log(action, **fields)

    def vm_names(self) -> list[str]:
        if self.vbox.dry_run:
            return []
        output = self.vbox.run("list", "vms")
        return re.findall(r'^"([^"]+)"\s+\{[^}]+\}', output, re.MULTILINE)

    def require_lab_vm(self, name: str) -> None:
        if isinstance(name, str) and name.startswith(self.config.pc_vm_prefix):
            raise LabError(
                f"{name!r} is a normal-PC-mode VM (prefix "
                f"{self.config.pc_vm_prefix!r}). Lab commands -- run, "
                "tripwire, panic, destroy, gc -- never touch PC VMs. "
                "Use `lab.py pc ...` for it, and never test samples in it.")
        require_safe_name(name, self.config.vm_prefix)

    def _configured_base_names(self) -> set[str]:
        """The VM names the config file names as base VMs. Used by
        ``require_lab_or_base_vm`` to let config-only commands (snapshot,
        firmware, tpm, secure-boot, win11-preset, etc) operate on those
        base VMs without the SL- prefix requirement."""
        names: set[str] = set()
        if self.config.base_vm:
            names.add(self.config.base_vm)
        for entry in (self.config.base_images or {}).values():
            if isinstance(entry, dict):
                base = entry.get("base_vm")
                if isinstance(base, str) and base:
                    names.add(base)
        return names

    def require_lab_or_base_vm(self, name: str) -> None:
        """Relaxed version of ``require_lab_vm`` for config-only commands
        that the user deliberately names (snapshot, firmware, tpm, etc).
        Allows:
          - any SL-* lab VM (same as require_lab_vm)
          - any VM name listed in config.json as a base_vm (Win11Base,
            UbuntuBase, etc) -- these need config for building/
            maintaining the base image

        Still refuses:
          - PC-mode VMs (PC-* prefix) -- never touch user's personal PC VMs
          - shell-injection attempts (via require_safe_name)
          - any other name (so a typo doesn't silently hit someone's
            personal VM)

        This fixes a real bug: commands like `win11-preset Win11Base`
        or `snapshot Win11Base clean` were refused by require_lab_vm,
        which blocked finishing a base-VM build via lab.py.
        """
        if isinstance(name, str) and name.startswith(self.config.pc_vm_prefix):
            raise LabError(
                f"{name!r} is a normal-PC-mode VM (prefix "
                f"{self.config.pc_vm_prefix!r}). Config commands still "
                "refuse PC VMs; touch those directly with VirtualBox.")
        if isinstance(name, str) and name.startswith(self.config.vm_prefix):
            # A regular lab VM -- run the standard safety check
            require_safe_name(name, self.config.vm_prefix)
            return
        if isinstance(name, str) and name in self._configured_base_names():
            # A base VM named in config.json. Still sanity-check the name
            # has no shell chars (base VMs are controlled by config, but
            # we still want defence in depth).
            for ch in (";", "|", "\n", "\x00", "`", "$"):
                if ch in name:
                    raise LabError(
                        f"refusing base VM name with shell char {ch!r}: {name!r}")
            return
        # Anything else: refuse, same error as require_lab_vm so tests
        # and callers see the same behavior for unknown names.
        raise LabError(
            f"Refusing to operate on unknown VM {name!r}: neither a lab VM "
            f"(prefix {self.config.vm_prefix!r}) nor a configured base VM "
            f"(names: {sorted(self._configured_base_names()) or ['(none)']}). "
            "If this is a base VM you just built, add it to config.json's "
            "`base_vm` or `base_images`; if it's meant to be a lab VM, "
            f"prefix its name with {self.config.vm_prefix!r}.")

    def require_pc_vm(self, name: str) -> None:
        if isinstance(name, str) and name.startswith(self.config.vm_prefix):
            raise LabError(
                f"{name!r} is a disposable lab VM (prefix "
                f"{self.config.vm_prefix!r}), not a normal-PC VM. "
                "PC commands refuse lab VMs so the two modes can never "
                "be confused.")
        require_safe_name(name, self.config.pc_vm_prefix)

    def resolve_base_image(self, os_name: str | None) -> tuple[str | None, str | None]:
        """Look up a named base image from config.base_images. Returns
        (base_vm, base_snapshot) -- either may be None if the name isn't
        configured, letting the caller fall back to config.base_vm/
        base_snapshot the same way it always has."""
        if not os_name:
            return None, None
        images = self.config.base_images or {}
        if not isinstance(images, dict):
            raise LabError("base_images in config must be an object")
        image = images.get(os_name)
        if image is None:
            known = ", ".join(sorted(str(k) for k in images)) or "(none configured)"
            raise LabError(f"Unknown --os {os_name!r}; configured base_images: {known}")
        if not isinstance(image, dict):
            raise LabError(f"base_images.{os_name} in config must be an object")
        return image.get("base_vm"), image.get("base_snapshot")

    def create(self, args: argparse.Namespace) -> None:
        name = (getattr(args, "name", None) or getattr(args, "name_pos", None)
                or f"{self.config.vm_prefix}{datetime.now().strftime('%Y%m%d-%H%M%S')}")
        if not name.startswith(self.config.vm_prefix):
            name = self.config.vm_prefix + name
        os_base_vm, os_snapshot = self.resolve_base_image(getattr(args, "os", None))
        base_vm = args.base_vm or os_base_vm or self.config.base_vm
        snapshot = args.snapshot or os_snapshot or self.config.base_snapshot
        # is-not-None, not truthiness: an explicit --cpus 0 / --memory-mb 0
        # (or a negative) is a user error to report, not a silent default.
        cpus = args.cpus if getattr(args, "cpus", None) is not None else self.config.default_cpus
        memory = (args.memory_mb if getattr(args, "memory_mb", None) is not None
                  else self.config.default_memory_mb)
        network_name = args.network or self.config.default_network
        purpose = getattr(args, "purpose", None) or "analysis"
        try:
            profile = network_profiles.resolve_profile(network_name)
        except network_profiles.UnknownProfileError as exc:
            raise LabError(str(exc)) from exc
        if profile.requires_capture and not getattr(args, "i_understand_the_risk", False):
            raise LabError(
                f"Network profile {profile.name!r} is high risk: {profile.description} "
                f"Re-run with --i-understand-the-risk once packet capture is running "
                f"(see `lab.py capture-start`), or use --network isolated-intnet instead."
            )
        network = network_profiles.legacy_nic_string(profile)
        existing = self.vm_names()
        if existing and base_vm not in existing:
            raise LabError(f"Base VM {base_vm!r} does not exist")
        if name in existing:
            raise LabError(f"VM {name!r} already exists")

        if not self.vbox.dry_run:
            self._check_template(base_vm, snapshot)
        plan = create_plan(self.config, name, base_vm, snapshot, cpus, memory,
                           network, purpose=purpose)
        cloned = False
        try:
            for command in plan:
                self.vbox.run(*command)
                if command and command[0] == "clonevm":
                    cloned = True

            # A base image must not silently give a clone access to host folders.
            if not self.vbox.dry_run:
                info = parse_machine_info(self.vbox.run("showvminfo", name, "--machinereadable"))
                for key, folder in info.items():
                    if re.fullmatch(r"SharedFolderNameMachineMapping\d+", key):
                        self.vbox.run("sharedfolder", "remove", name, "--name", folder)
                self.write_manifest(name, base_vm, snapshot, cpus, memory, network,
                                    profile.name, purpose)
        except Exception:
            if cloned and not self.vbox.dry_run:
                # Partial create: don't leave a half-configured clone
                # registered. Rollback failure must not mask the
                # original error, so report it and re-raise the original.
                try:
                    self.vbox.run("unregistervm", name, "--delete")
                    print(f"Rolled back partially-created VM {name} after a create failure.",
                          file=sys.stderr)
                except Exception as rollback_exc:  # noqa: BLE001 - report, don't mask
                    print(f"WARNING: rollback of partially-created VM {name} failed: "
                          f"{rollback_exc}; remove it manually with "
                          f"`VBoxManage unregistervm {name} --delete`", file=sys.stderr)
            raise
        self._log("create", name=name, base_vm=base_vm, snapshot=snapshot,
                   cpus=cpus, memory_mb=memory, network=network, network_profile=profile.name,
                   risk=profile.risk, purpose=purpose)
        if self.vbox.dry_run:
            print(f"DRY RUN: would create {name} ({profile.name}, {cpus} CPU, "
                  f"{memory} MB, purpose={purpose}); nothing was created.")
        else:
            print(f"Created {name} ({profile.name}, {cpus} CPU, {memory} MB, purpose={purpose})")

    def _check_template(self, base_vm: str, snapshot: str) -> None:
        """Template immutability: warn if the base is running with a
        network, and verify/record a hash of its configuration +
        snapshot list so silent template changes are visible.
        Best-effort: never blocks a clone on its own."""
        try:
            info = parse_machine_info(
                self.vbox.run("showvminfo", base_vm, "--machinereadable"))
        except LabError:
            return
        state = info.get("VMState", "")
        nic = info.get("nic1", "none")
        if state == "running" and nic not in ("none", ""):
            print(f"WARNING: template {base_vm} [YELLOW] is RUNNING with "
                  f"network ({nic}). Templates stay clean: never browse "
                  "or test samples in the base -- clone first.",
                  file=sys.stderr)
        stable = {k: v for k, v in sorted(info.items())
                  if k not in ("VMState", "VMStateChangeTime",
                               "GuestAdditionsRunLevel")}
        digest = hashlib.sha256(
            json.dumps([base_vm, snapshot, stable],
                       sort_keys=True).encode()).hexdigest()
        record = ROOT / "runs" / f".template-{base_vm}.json"
        try:
            if record.is_file():
                old = json.loads(record.read_text(encoding="utf-8"))
                if old.get("sha256") != digest:
                    print(f"WARNING: template {base_vm} changed since "
                          f"{old.get('recorded_utc', '?')} (config/snapshot "
                          "hash mismatch). If you updated it on purpose, "
                          f"delete {record} to re-record; if not, "
                          "investigate before trusting clones.",
                          file=sys.stderr)
                    self._log("template_changed", base_vm=base_vm)
                    return
            else:
                record.parent.mkdir(exist_ok=True)
                record.write_text(json.dumps(
                    {"base_vm": base_vm, "snapshot": snapshot,
                     "sha256": digest,
                     "recorded_utc": datetime.now(
                         timezone.utc).isoformat()}, indent=2),
                    encoding="utf-8")
        except (OSError, json.JSONDecodeError):
            pass

    def write_manifest(self, name: str, base_vm: str, snapshot: str,
                       cpus: int, memory: int, network: str, network_profile: str | None = None,
                       purpose: str = "analysis") -> None:
        target = ROOT / "runs" / f"{name}.json"
        target.parent.mkdir(exist_ok=True)
        channels = PURPOSES.get(purpose, PURPOSES["analysis"])
        data = {
            "name": name,
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "base_vm": base_vm,
            "base_snapshot": snapshot,
            "network": network,
            "network_profile": network_profile,
            "cpus": cpus,
            "memory_mb": memory,
            "purpose": purpose,
            "data_channels": {
                "clipboard": channels["clipboard"] != "disabled",
                "drag_and_drop": channels["dnd"] != "disabled",
                "shared_folders": False,
                "usb": False,
            },
        }
        target.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    def start(self, name: str, gui: bool) -> None:
        self.require_lab_vm(name)
        self.vbox.run("startvm", name, "--type", "gui" if gui else "headless")
        self._log("start", name=name, gui=gui)

    def stop(self, name: str, hard: bool) -> None:
        self.require_lab_vm(name)
        self.vbox.run("controlvm", name, "poweroff" if hard else "acpipowerbutton")
        self._log("stop", name=name, hard=hard)

    def restore(self, name: str, snapshot: str) -> None:
        self.require_lab_vm(name)
        self.vbox.run("snapshot", name, "restore", snapshot)
        self._log("restore", name=name, snapshot=snapshot)

    def reset(self, name: str, snapshot: str | None = None,
              gui: bool = True, hard: bool = False) -> dict:
        """Restore a VM to a snapshot and start it in one command --
        the most common sandbox-lab workflow ("give me a fresh VM to
        test in" after each detonation). Equivalent to:
            lab.py stop NAME  (if running)
            lab.py restore NAME clean
            lab.py start NAME --gui
        but one call instead of three.

        ``snapshot`` defaults to the configured base snapshot
        (``clean``), which is what the linked-clone tree points at.
        ``hard=True`` force-poweroffs instead of ACPI if the VM is
        running (useful when the guest is stuck or malicious).
        """
        self.require_lab_vm(name)
        snap = snapshot or self.config.base_snapshot
        # Step 1: stop if running (silent no-op if already off)
        try:
            info = parse_machine_info(
                self.vbox.run("showvminfo", name, "--machinereadable",
                              check=False))
            state = info.get("VMState", "unknown")
            if state in {"running", "paused", "stuck"}:
                self.vbox.run(
                    "controlvm", name,
                    "poweroff" if hard else "acpipowerbutton",
                    check=False)
                # Give ACPI a moment; poweroff is instant.
                if not hard and not self.vbox.dry_run:
                    import time as _t
                    for _ in range(20):
                        _t.sleep(0.5)
                        info = parse_machine_info(self.vbox.run(
                            "showvminfo", name, "--machinereadable",
                            check=False))
                        if info.get("VMState") == "poweroff":
                            break
                    else:
                        # ACPI didn't take; force it.
                        self.vbox.run("controlvm", name, "poweroff",
                                      check=False)
        except LabError:
            # showvminfo failed — keep trying the rest (restore will
            # raise with a clearer error if the VM is in a bad state).
            pass
        # Step 2: restore snapshot
        self.vbox.run("snapshot", name, "restore", snap)
        # Step 3: start
        self.vbox.run("startvm", name, "--type", "gui" if gui else "headless")
        self._log("reset", name=name, snapshot=snap, gui=gui, hard=hard)
        return {"name": name, "snapshot": snap, "gui": gui}

    def snapshot(self, name: str, snapshot: str) -> None:
        self.require_lab_or_base_vm(name)
        self.vbox.run("snapshot", name, "take", snapshot, "--description", "sandbox-lab checkpoint")
        self._log("snapshot", name=name, snapshot=snapshot)

    def manifest_scan(self) -> tuple[list[dict], list[dict]]:
        """Scan ``runs/<prefix>*.json`` manifests.

        Returns ``(entries, problems)``: entries are
        ``{"path": Path, "name": str, "data": dict}`` for manifests that
        are readable JSON objects; problems are
        ``{"path": Path, "name": str, "error": str}`` for files that are
        unreadable, invalid JSON, or not a JSON object. A malformed
        manifest must never crash gc/status/dashboard/isolation -- it is
        skipped and reported instead. Field-level type problems inside an
        otherwise-object manifest are handled by each consumer, which can
        report them in context.
        """
        runs_dir = ROOT / "runs"
        entries: list[dict] = []
        problems: list[dict] = []
        if not runs_dir.exists():
            return entries, problems
        # vm_prefix is validated on config load, but a directly-constructed
        # config could still carry glob metacharacters; escape them so the
        # pattern can only ever match this lab's own manifests.
        pattern = glob.escape(self.config.vm_prefix) + "*.json"
        for path in sorted(runs_dir.glob(pattern)):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError, UnicodeDecodeError) as exc:
                problems.append({"path": path, "name": path.stem,
                                 "error": f"unreadable/invalid JSON manifest: {exc}"})
                continue
            if not isinstance(data, dict):
                problems.append({"path": path, "name": path.stem,
                                 "error": f"manifest is not a JSON object "
                                          f"(got {type(data).__name__})"})
                continue
            name = data.get("name")
            entries.append({"path": path,
                            "name": name if isinstance(name, str) and name else path.stem,
                            "data": data})
        return entries, problems

    @staticmethod
    def _report_manifest_problems(problems: list[dict]) -> None:
        for problem in problems:
            print(f"WARNING: skipping malformed manifest {problem['path']}: "
                  f"{problem['error']}", file=sys.stderr)

    def stale_vms(self, days: int | None = None) -> list[dict]:
        """Lab VMs whose manifest (`runs/<name>.json`, written at `create`
        time) is older than the retention window -- flagged for `gc`, never
        destroyed automatically. Linked clones are easy to forget and not
        free to leave on disk indefinitely. Malformed manifests are
        skipped and reported on stderr, never fatal."""
        stale, _problems = self.stale_vms_with_problems(days)
        return stale

    def stale_vms_with_problems(
            self, days: int | None = None) -> tuple[list[dict], list[dict]]:
        threshold_days = self.config.stale_vm_days if days is None else days
        if (isinstance(threshold_days, bool)
                or not isinstance(threshold_days, (int, float))
                or not math.isfinite(threshold_days) or threshold_days < 0):
            raise LabError(f"--days must be a non-negative number (got {threshold_days!r})")
        entries, problems = self.manifest_scan()
        self._report_manifest_problems(problems)
        now = datetime.now(timezone.utc)
        stale = []
        for entry in entries:
            data, path = entry["data"], entry["path"]
            if "name" in data and not isinstance(data["name"], str):
                problem = {"path": path, "name": path.stem,
                           "error": f"manifest 'name' is not a string "
                                    f"(got {type(data['name']).__name__})"}
                problems.append(problem)
                self._report_manifest_problems([problem])
                continue
            created = data.get("created_utc")
            if not isinstance(created, str) or not created:
                problem = {"path": path, "name": path.stem,
                           "error": "manifest 'created_utc' is missing or not a string "
                                    f"(got {created!r})"}
                problems.append(problem)
                self._report_manifest_problems([problem])
                continue
            try:
                created_dt = datetime.fromisoformat(created.replace("Z", "+00:00")
                                                    if created.endswith("Z") else created)
            except ValueError:
                problem = {"path": path, "name": path.stem,
                           "error": f"manifest 'created_utc' is not a valid timestamp: {created!r}"}
                problems.append(problem)
                self._report_manifest_problems([problem])
                continue
            if created_dt.tzinfo is None:
                # A naive timestamp in a field named *_utc is UTC by
                # definition; comparing it to an aware "now" would crash.
                created_dt = created_dt.replace(tzinfo=timezone.utc)
            age_days = (now - created_dt).total_seconds() / 86400
            if age_days >= threshold_days:
                stale.append({
                    "name": entry["name"],
                    "created_utc": created,
                    "age_days": round(age_days, 1),
                    "path": path,
                })
        return stale, problems

    def isolation_report(self) -> list[dict]:
        """Read-only check of what each lab VM's manifest actually recorded
        at `create` time -- data_channels and network_profile risk. This is
        the real anti-leak control (create() disables clipboard/DnD/USB/
        shared-folders by default, per purpose), so this reports what was
        recorded rather than re-querying VBoxManage with an unverified
        machine-readable field name. A VM flagged here isn't necessarily
        wrong -- purpose=testing VMs legitimately loosen some of this for
        usability -- but it should be a choice you made on purpose, not a
        surprise. Malformed manifests/fields are reported as concerns,
        never a crash."""
        entries, problems = self.manifest_scan()
        results = []
        for problem in problems:
            results.append({
                "name": problem["name"],
                "purpose": "unknown",
                "network_profile": None,
                "network_risk": "unknown",
                "data_channels": {},
                "concerns": [f"malformed manifest skipped: {problem['error']}"],
                "clean": False,
                "malformed": True,
            })
        for entry in entries:
            data = entry["data"]
            concerns = []
            if "name" in data and not isinstance(data["name"], str):
                concerns.append("manifest 'name' is not a string")
            channels = data.get("data_channels", {})
            if not isinstance(channels, dict):
                concerns.append(
                    f"manifest 'data_channels' is malformed (got "
                    f"{type(channels).__name__}, expected an object)")
                channels = {}
            profile_name = data.get("network_profile")
            if profile_name is not None and not isinstance(profile_name, str):
                concerns.append(
                    f"manifest 'network_profile' is malformed (got "
                    f"{type(profile_name).__name__}, expected a string)")
                profile_name = None
            purpose = data.get("purpose", "unknown")
            if not isinstance(purpose, str):
                concerns.append("manifest 'purpose' is not a string")
                purpose = "unknown"
            risk = (network_profiles.PROFILES[profile_name].risk
                    if profile_name in network_profiles.PROFILES else "unknown")
            if channels.get("clipboard"):
                concerns.append("clipboard enabled (host<->guest data channel)")
            if channels.get("drag_and_drop"):
                concerns.append("drag-and-drop enabled (host<->guest data channel)")
            if channels.get("shared_folders"):
                concerns.append("shared folders present")
            if channels.get("usb"):
                concerns.append("USB passthrough enabled")
            if risk == "high":
                concerns.append(f"network profile {profile_name!r} is high-risk (real egress)")
            results.append({
                "name": entry["name"],
                "purpose": purpose,
                "network_profile": profile_name,
                "network_risk": risk,
                "data_channels": channels,
                "concerns": concerns,
                "clean": not concerns,
            })
        results.sort(key=lambda r: r["name"])
        return results

    def destroy(self, name: str, confirmed: bool) -> None:
        self.require_lab_vm(name)
        if not confirmed and not self.vbox.dry_run:
            raise LabError("destroy is destructive; repeat with --yes")
        if not self.vbox.dry_run:
            info = parse_machine_info(self.vbox.run("showvminfo", name, "--machinereadable"))
            if info.get("VMState") in {"running", "paused", "stuck"}:
                self.vbox.run("controlvm", name, "poweroff")
        self.vbox.run("unregistervm", name, "--delete")
        manifest = ROOT / "runs" / f"{name}.json"
        if manifest.exists() and not self.vbox.dry_run:
            manifest.unlink()
        self._log("destroy", name=name)
        if self.vbox.dry_run:
            print(f"DRY RUN: would destroy {name} (unregistervm --delete and remove "
                  "its manifest); nothing was destroyed.")
        else:
            print(f"Destroyed {name}")

    def panic(self) -> list[dict]:
        """Break-glass kill switch: force-poweroff every lab VM (this
        prefix) that's currently running, paused, or stuck -- right now,
        no confirmation prompt, no snapshot, no cleanup. For the moment
        something looks like it's doing more than expected (unexpected
        outbound traffic on a profile that shouldn't have any, a VM that
        won't respond, anything that makes you want everything stopped
        *now* rather than diagnosed first).

        Deliberately not `destroy`: VMs are left registered with their
        disks intact (poweroff, not unregistervm --delete) so you can
        still snapshot/inspect/report on them afterward -- panic stops
        things, it doesn't erase evidence. Never requires --yes: a power
        state change on an already-isolated VM isn't the kind of
        destructive you need to be talked out of, and the whole point is
        not making someone think twice while something might be
        happening."""
        results: list[dict] = []
        # In dry-run vm_names() returns [] because enumerating would mean
        # really calling VBoxManage. Callers must not read that empty list
        # as "nothing is running" -- the CLI's --dry-run panic path says
        # explicitly that it cannot enumerate VMs in dry-run.
        names = [n for n in self.vm_names() if n.startswith(self.config.vm_prefix)]
        for name in names:
            try:
                info = parse_machine_info(self.vbox.run("showvminfo", name, "--machinereadable"))
                state = info.get("VMState", "unknown")
            except LabError as exc:
                results.append({"name": name, "action": "skipped", "detail": str(exc)})
                continue
            if state not in {"running", "paused", "stuck"}:
                results.append({"name": name, "action": "already-stopped", "state": state})
                continue
            try:
                self.vbox.run("controlvm", name, "poweroff")
                results.append({"name": name, "action": "powered-off", "was": state})
            except LabError as exc:
                results.append({"name": name, "action": "FAILED", "was": state, "detail": str(exc)})
        self._log("panic", stopped=[r["name"] for r in results if r["action"] == "powered-off"],
                  failed=[r["name"] for r in results if r["action"] == "FAILED"])
        return results

    def auto_panic_check(self, name: str) -> dict:
        """One poll of a single VM's state for `watch --auto-panic`.

        Deliberately narrow and honestly scoped: the only thing this can
        reliably observe from the host side, without guessing at
        unverified VBoxManage fields, is VirtualBox's own VMState. "stuck"
        is a real, documented state VirtualBox reports for a guest that has
        hit an unrecoverable VM-level error (a crash, an unhandled trap) --
        it does NOT mean "detected malware" or "detected exfiltration".
        This tripwire catches a hung/crashed VM and powers it off before
        you'd otherwise notice; it is not a ransomware or exfiltration
        detector, and docs/ROADMAP.md says so.
        """
        self.require_lab_vm(name)
        try:
            info = parse_machine_info(self.vbox.run("showvminfo", name, "--machinereadable"))
        except LabError as exc:
            return {"name": name, "action": "error", "detail": str(exc)}
        state = info.get("VMState", "unknown")
        if state != "stuck":
            return {"name": name, "action": "ok", "state": state}
        try:
            self.vbox.run("controlvm", name, "poweroff")
            self._log("auto_panic", name=name, trigger="state=stuck")
            return {"name": name, "action": "powered-off", "trigger": "state=stuck"}
        except LabError as exc:
            return {"name": name, "action": "FAILED", "trigger": "state=stuck", "detail": str(exc)}

    # ------------------------------------------------------------------
    # Protection layers + tripwire containment
    # ------------------------------------------------------------------

    def manifest_for(self, name: str) -> dict | None:
        entries, _problems = self.manifest_scan()
        for entry in entries:
            if entry["name"] == name:
                return entry["data"]
        return None

    def _secrets_in_audit(self) -> bool | None:
        """True if any configured secret value appears verbatim in the
        audit log (it never should -- audit.py scrubs, this verifies)."""
        secrets = [v for v in (self.config.vt_api_key, self.config.mb_auth_key)
                   if v]
        cape_key = os.environ.get(self.config.cape_api_key_env or "")
        if cape_key:
            secrets.append(cape_key)
        if not secrets:
            return None
        log_dir = ROOT / "logs"
        if not log_dir.is_dir():
            return False
        for path in sorted(log_dir.glob("*.log*"))[-5:]:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if any(secret in text for secret in secrets):
                return True
        return False

    def layers_report(self, name: str | None = None,
                      expected_profile: str | None = None,
                      iso_path: Path | None = None,
                      capture_armed: bool | None = None,
                      evidence_writable: bool | None = None) -> dict:
        """Grade every protection layer for a lab VM (or host/config
        layers only when name is None). Live showvminfo when possible;
        in dry-run the VM layers are honestly 'unknown'."""
        info: dict | None = None
        snapshot_exists: bool | None = None
        manifest = None
        if name is not None:
            self.require_lab_vm(name)
            manifest = self.manifest_for(name)
            if not self.vbox.dry_run:
                info = parse_machine_info(
                    self.vbox.run("showvminfo", name, "--machinereadable"))
                try:
                    listing = self.vbox.run("snapshot", name, "list",
                                            "--machinereadable", check=False)
                    snapshot_exists = "SnapshotName" in listing
                except LabError:
                    snapshot_exists = None
        try:
            free_disk_mb = shutil.disk_usage(ROOT).free / (1024 * 1024)
        except OSError:
            free_disk_mb = None
        free_ram_mb = None
        try:
            if hasattr(os, "sysconf") and "SC_AVPHYS_PAGES" in os.sysconf_names:
                free_ram_mb = (os.sysconf("SC_AVPHYS_PAGES")
                               * os.sysconf("SC_PAGE_SIZE") / (1024 * 1024))
        except (OSError, ValueError):
            free_ram_mb = None
        if evidence_writable is None:
            evidence_writable = os.access(ROOT, os.W_OK)
        return protection.evaluate_layers(
            info, vm_name=name, vm_prefix=self.config.vm_prefix,
            expected_profile=expected_profile, manifest=manifest,
            snapshot_exists=snapshot_exists, iso_path=iso_path,
            capture_armed=capture_armed,
            evidence_writable=evidence_writable,
            host_free_disk_mb=free_disk_mb, host_free_ram_mb=free_ram_mb,
            secrets_in_audit=self._secrets_in_audit())

    def tripwire(self, name: str, level: int, reason: str,
                 iso_path: Path | None = None,
                 evidence_dir: Path | None = None) -> dict:
        """Tripwire containment for a disposable LAB VM. Never a PC VM.

        L1 warn: audit-log + report only.
        L2 contain: disconnect every NIC (live link-state off), then
            pause the VM. Nothing is destroyed; you can inspect it.
        L3 self-destruct: screenshot attempt, immediate poweroff,
            destroy the VM, delete the staged ISO. Evidence bundle and
            capture are preserved; the original sample is never touched.
            Requires lab prefix AND a manifest whose name matches --
            double-check so a typo can never destroy the wrong VM.
        """
        self.require_lab_vm(name)  # refuses PC VMs outright
        if level not in (1, 2, 3):
            raise LabError(f"tripwire level must be 1, 2, or 3 (got {level!r})")
        actions: list[str] = []
        if self.vbox.dry_run:
            plan = {
                1: "log a warning (no VM change)",
                2: "disconnect all NICs (link-state off) and pause the VM",
                3: "screenshot attempt, power off, destroy the VM, "
                   "delete the staged ISO (evidence preserved)",
            }[level]
            print(f"DRY RUN: tripwire L{level} ({protection.level_name(level)}) "
                  f"on {name}: would {plan}. Reason: {reason}. "
                  "Nothing was changed.")
            return {"vm": name, "level": level, "reason": reason,
                    "actions": ["dry-run"], "dry_run": True}
        if level == 3:
            manifest = self.manifest_for(name)
            if not manifest or manifest.get("name") != name:
                raise LabError(
                    f"Tripwire L3 refused: no manifest in runs/ matches "
                    f"{name!r} exactly, so this VM cannot be proven to be "
                    "a disposable lab VM. Nothing was destroyed. Next: "
                    "check the VM name, or use `lab.py panic` to power "
                    "everything off without destroying anything.")
        info: dict = {}
        try:
            info = parse_machine_info(
                self.vbox.run("showvminfo", name, "--machinereadable"))
        except LabError:
            info = {}
        state = info.get("VMState", "unknown")
        if level == 1:
            actions.append("warned (logged only)")
        elif level == 2:
            for index in range(1, 9):
                mode = str(info.get(f"nic{index}", "none")).lower()
                if mode and mode != "none":
                    try:
                        self.vbox.run("controlvm", name,
                                      f"setlinkstate{index}", "off")
                        actions.append(f"NIC{index} disconnected")
                    except LabError as exc:
                        actions.append(f"NIC{index} disconnect FAILED: {exc}")
            if state == "running":
                try:
                    self.vbox.run("controlvm", name, "pause")
                    actions.append("VM paused")
                except LabError as exc:
                    actions.append(f"pause FAILED: {exc}")
            else:
                actions.append(f"VM not paused (state={state})")
        else:  # level 3, self-destruct
            if evidence_dir is not None and state in {"running", "paused"}:
                try:
                    self.screenshot(name, Path(evidence_dir) / "tripwire.png")
                    actions.append("screenshot saved")
                except LabError as exc:
                    actions.append(f"screenshot failed: {exc}")
            if state in {"running", "paused", "stuck"}:
                self.vbox.run("controlvm", name, "poweroff")
                actions.append("powered off")
            self.vbox.run("unregistervm", name, "--delete")
            actions.append("VM destroyed (unregistervm --delete)")
            manifest_path = ROOT / "runs" / f"{name}.json"
            if manifest_path.exists():
                manifest_path.unlink()
                actions.append("manifest removed")
            if iso_path is not None:
                iso = Path(iso_path)
                staging = (ROOT / "staging").resolve()
                try:
                    inside = iso.resolve().is_relative_to(staging)
                except (OSError, RuntimeError):
                    inside = False
                if inside and iso.suffix.lower() == ".iso" \
                        and iso.exists() and not iso.is_symlink():
                    iso.chmod(0o644)
                    iso.unlink()
                    actions.append(f"staged ISO deleted ({iso.name})")
                elif iso.exists():
                    actions.append("staged ISO NOT deleted (outside staging/ "
                                   "or not an .iso; left for you to check)")
        self._log("tripwire", name=name, level=level,
                  level_name=protection.level_name(level), reason=reason,
                  actions=actions)
        print(c_bad(f"TRIPWIRE L{level} ({protection.level_name(level)}) "
                    f"on {name}: {reason}"))
        for action in actions:
            print(f"  - {action}")
        return {"vm": name, "level": level, "reason": reason,
                "actions": actions, "dry_run": False}

    # ------------------------------------------------------------------
    # Normal-PC mode: a persistent everyday computer VM. Separated by
    # prefix so lab panic/gc/tripwire/run can never touch it.
    # ------------------------------------------------------------------

    def pc_create(self, args: argparse.Namespace) -> str:
        name = args.name or "daily"
        if not name.startswith(self.config.pc_vm_prefix):
            name = self.config.pc_vm_prefix + name
        self.require_pc_vm(name)
        os_base_vm, os_snapshot = self.resolve_base_image(
            getattr(args, "os", None))
        base_vm = args.base_vm or os_base_vm or self.config.base_vm
        snapshot = args.snapshot or os_snapshot or self.config.base_snapshot
        cpus = args.cpus if getattr(args, "cpus", None) is not None else 4
        memory = (args.memory_mb if getattr(args, "memory_mb", None)
                  is not None else 8192)
        validate_resources(cpus, memory, self.config)
        network = getattr(args, "network", None) or "nat"
        if network not in {"nat", "bridged", "none"}:
            raise LabError("PC network must be nat (default), bridged, or none. "
                           "Next: use nat unless you deliberately need LAN access.")
        existing = self.vm_names()
        if existing and base_vm not in existing:
            raise LabError(f"Base VM {base_vm!r} does not exist. Next: create "
                           "or import a base VM first (docs/USER_GUIDE.md).")
        if name in existing:
            raise LabError(f"VM {name!r} already exists. Next: start it with "
                           f"`lab.py pc start {name}` or pick another --name.")
        clipboard = "bidirectional" if args.clipboard else "disabled"
        dnd = "bidirectional" if args.drag_drop else "disabled"
        plan = [
            # Full clone (no --options Link): a daily-driver must not
            # depend on the base snapshot staying untouched.
            ["clonevm", base_vm, "--name", name, "--register",
             "--snapshot", snapshot],
            ["modifyvm", name, "--cpus", str(cpus), "--memory", str(memory),
             "--clipboard-mode", clipboard,
             "--clipboard-file-transfers", clipboard,
             "--drag-and-drop", dnd,
             "--audio-enabled", "off" if args.no_audio else "on",
             "--usb-ohci", "on" if args.usb else "off",
             "--usb-ehci", "on" if args.usb else "off",
             "--usb-xhci", "on" if args.usb else "off",
             "--graphicscontroller", "vmsvga",
             "--vram", "128",
             "--accelerate-3d", "on" if args.accel_3d else "off"],
        ]
        if network == "nat":
            plan.append(["modifyvm", name, "--nic1", "nat"])
        elif network == "bridged":
            plan.append(["modifyvm", name, "--nic1", "bridged",
                         "--bridgeadapter1", args.bridge_adapter or ""])
        else:
            plan.append(["modifyvm", name, "--nic1", "none"])
        cloned = False
        try:
            for command in plan:
                self.vbox.run(*command)
                if command and command[0] == "clonevm":
                    cloned = True
            if args.shared_folder:
                folder = Path(args.shared_folder).expanduser()
                if not self.vbox.dry_run:
                    folder.mkdir(parents=True, exist_ok=True)
                command = ["sharedfolder", "add", name,
                           "--name", "exchange",
                           "--hostpath", str(folder)]
                if args.shared_readonly:
                    command.append("--readonly")
                self.vbox.run(*command)
            if not args.no_auto_snapshot:
                # Rollback point before first boot, always.
                self.vbox.run("snapshot", name, "take", "pc-clean-start",
                              "--description",
                              "auto-snapshot before first boot (PC mode)")
        except Exception:
            if cloned and not self.vbox.dry_run:
                try:
                    self.vbox.run("unregistervm", name, "--delete")
                except Exception:
                    pass
            raise
        self._log("pc_create", name=name, base_vm=base_vm, cpus=cpus,
                  memory_mb=memory, network=network,
                  clipboard=bool(args.clipboard),
                  drag_drop=bool(args.drag_drop),
                  shared_folder=bool(args.shared_folder), usb=bool(args.usb))
        if self.vbox.dry_run:
            print(f"DRY RUN: would create PC VM {name} ({cpus} CPU, "
                  f"{memory} MB, network={network}); nothing was created.")
        else:
            print(c_ok(f"Created PC VM {name} ({cpus} CPU, {memory} MB, "
                       f"network={network})."))
            print("This is your everyday computer VM. It is NOT for "
                  "testing suspicious files -- use `lab.py run` for those.")
            if network == "bridged":
                print(c_warn("WARNING: bridged networking puts this VM on "
                             "your real LAN like a physical PC. Other "
                             "devices can reach it. NAT is safer."))
            if args.clipboard or args.drag_drop or args.shared_folder:
                print(c_warn("WARNING: you enabled a host<->guest channel "
                             "(clipboard/drag-drop/shared folder). Anything "
                             "running in the guest can use it to reach "
                             "those host files/text."))
            print(f"Next: `lab.py pc start {name}`, then install Guest "
                  "Additions inside the guest for full resolution "
                  "(Devices menu > Insert Guest Additions CD image).")
        return name

    def pc_start(self, name: str, gui: bool = True) -> None:
        self.require_pc_vm(name)
        self.vbox.run("startvm", name, "--type", "gui" if gui else "headless")
        self._log("pc_start", name=name, gui=gui)
        print(f"Started {name} ({'GUI' if gui else 'headless'}).")

    def pc_stop(self, name: str, hard: bool = False) -> None:
        self.require_pc_vm(name)
        # ACPI shutdown by default: a daily driver gets to close its
        # apps properly. --hard is poweroff, still never destroy.
        self.vbox.run("controlvm", name,
                      "poweroff" if hard else "acpipowerbutton")
        self._log("pc_stop", name=name, hard=hard)
        print(f"{'Powered off' if hard else 'Sent shutdown signal to'} {name}.")

    def pc_panic_stop(self, name: str) -> None:
        """PC-mode emergency stop: power off ONLY. Never destroys,
        never deletes snapshots or disks."""
        self.require_pc_vm(name)
        self.vbox.run("controlvm", name, "poweroff")
        self._log("pc_panic_stop", name=name)
        print(c_warn(f"Emergency-stopped {name} (powered off; VM, disk, "
                     "and snapshots untouched)."))

    def pc_snapshot(self, name: str, label: str | None = None) -> str:
        self.require_pc_vm(name)
        label = label or f"pre-install-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        self.vbox.run("snapshot", name, "take", label,
                      "--description", "PC-mode rollback point")
        self._log("pc_snapshot", name=name, label=label)
        print(f"Snapshot {label!r} taken on {name}. Roll back any time "
              f"with: lab.py pc restore {name} {label}")
        return label

    def pc_restore(self, name: str, label: str) -> None:
        self.require_pc_vm(name)
        if not self.vbox.dry_run:
            info = parse_machine_info(
                self.vbox.run("showvminfo", name, "--machinereadable"))
            if info.get("VMState") in {"running", "paused"}:
                raise LabError(
                    f"Stop {name} first (`lab.py pc stop {name}`), then "
                    "restore. Restoring a running PC would lose its "
                    "current session without warning.")
        self.vbox.run("snapshot", name, "restore", label)
        self._log("pc_restore", name=name, label=label)
        print(f"Restored {name} to snapshot {label!r}.")

    def pc_status(self, name: str) -> dict:
        self.require_pc_vm(name)
        if self.vbox.dry_run:
            print(f"DRY RUN: would show status for PC VM {name}; "
                  "cannot query VirtualBox in dry-run.")
            return {"name": name, "dry_run": True}
        info = parse_machine_info(
            self.vbox.run("showvminfo", name, "--machinereadable"))
        snapshots = [v for k, v in info.items()
                     if re.fullmatch(r"SnapshotName(-\d+)?", k)]
        shared = [v for k, v in info.items()
                  if re.fullmatch(r"SharedFolderNameMachineMapping\d+", k)]
        status = {
            "name": name,
            "state": info.get("VMState", "unknown"),
            "cpus": info.get("cpus"), "memory_mb": info.get("memory"),
            "nic1": info.get("nic1"),
            "clipboard": info.get("clipboard-mode") or info.get("clipboard"),
            "drag_and_drop": info.get("drag-and-drop") or info.get("dragAndDrop"),
            "shared_folders": shared,
            "snapshots": snapshots,
        }
        print(f"{name}: state={status['state']} cpus={status['cpus']} "
              f"memory={status['memory_mb']}MB nic={status['nic1']}")
        print(f"  clipboard={status['clipboard']} "
              f"drag-and-drop={status['drag_and_drop']} "
              f"shared folders={shared or 'none'}")
        print(f"  snapshots: {', '.join(snapshots) or 'none'}")
        exposed = []
        if status["nic1"] == "bridged":
            exposed.append("bridged network (VM is on your real LAN)")
        if str(status["clipboard"]).lower() not in {"disabled", "none", ""}:
            exposed.append("clipboard shared with host")
        if str(status["drag_and_drop"]).lower() not in {"disabled", "none", ""}:
            exposed.append("drag-and-drop shared with host")
        if shared:
            exposed.append(f"shared folder(s): {', '.join(shared)}")
        if exposed:
            print(c_warn("  Exposed to host/LAN: " + "; ".join(exposed)))
        else:
            print(c_ok("  No host channels exposed (NAT/none network, "
                       "clipboard/drag-drop off, no shared folders)."))
        return status


    def report(self, name: str) -> Path:
        self.require_lab_vm(name)
        target = (ROOT / "reports"
                  / f"{name}-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json")
        if self.vbox.dry_run:
            print(f"DRY RUN: would run showvminfo for {name} and write {target}; "
                  "nothing was written.")
            return target
        info = parse_machine_info(self.vbox.run("showvminfo", name, "--machinereadable"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps({"name": name, "machine_info": info}, indent=2), encoding="utf-8")
        print(target)
        return target

    def attach_iso(self, name: str, iso_path: Path) -> None:
        """Attach a staged, read-only ISO to a VM's optical drive.

        One-way by construction: this only ever attaches a file that
        stage_iso_readonly already made read-only on the host. It never
        copies anything out of the guest.
        """
        self.require_lab_vm(name)
        if not iso_path.is_file() and not self.vbox.dry_run:
            raise LabError(f"No such ISO: {iso_path}")
        self.vbox.run(
            "storageattach", name,
            "--storagectl", "IDE", "--port", "1", "--device", "0",
            "--type", "dvddrive", "--medium", str(iso_path),
        )
        self._log("attach_iso", name=name, iso_path=str(iso_path))
        if self.vbox.dry_run:
            print(f"DRY RUN: would attach {iso_path} to {name} (read-only optical "
                  "drive); nothing was attached.")
        else:
            print(f"Attached {iso_path} to {name} (read-only optical drive)")

    def capture_start(self, name: str, iface: int, dest: Path) -> None:
        """Start a VBoxManage NIC trace (pcap) on a running VM.

        This is built into VirtualBox itself, so it needs no FakeNet-NG or
        Suricata install to get bounded, after-the-fact visibility into what
        a guest sent on the wire. It is not live inspection -- open the
        resulting file with Wireshark/tshark once capture-stop has run.
        Command syntax varies a little across VirtualBox versions; if this
        errors, check `VBoxManage controlvm --help` on the installed version.
        """
        self.require_lab_vm(name)
        if not 1 <= iface <= 8:
            raise LabError("iface must be between 1 and 8")
        if not self.vbox.dry_run:
            dest.parent.mkdir(parents=True, exist_ok=True)
        self.vbox.run("controlvm", name, f"nictracefile{iface}", str(dest))
        self.vbox.run("controlvm", name, f"nictrace{iface}", "on")
        self._log("capture_start", name=name, iface=iface, dest=str(dest))
        if self.vbox.dry_run:
            print(f"DRY RUN: would capture NIC {iface} traffic for {name} to {dest}; "
                  "no capture was started.")
        else:
            print(f"Capturing NIC {iface} traffic for {name} to {dest}")

    def capture_stop(self, name: str, iface: int) -> None:
        self.require_lab_vm(name)
        if not 1 <= iface <= 8:
            raise LabError("iface must be between 1 and 8")
        self.vbox.run("controlvm", name, f"nictrace{iface}", "off")
        self._log("capture_stop", name=name, iface=iface)
        if self.vbox.dry_run:
            print(f"DRY RUN: would stop capture on NIC {iface} for {name}; "
                  "nothing was changed.")
        else:
            print(f"Stopped capture on NIC {iface} for {name}")

    def screenshot(self, name: str, dest: Path) -> Path:
        """Save a PNG of the guest display (VBoxManage controlvm
        screenshotpng). Best-effort evidence for `run`; callers treat
        failure as non-fatal."""
        self.require_lab_vm(name)
        if not self.vbox.dry_run:
            dest.parent.mkdir(parents=True, exist_ok=True)
        self.vbox.run("controlvm", name, "screenshotpng", str(dest))
        self._log("screenshot", name=name, dest=str(dest))
        return dest

    def harden(self, name: str, mac: str | None, paravirt: str = "none",
               show_gaps: bool = True) -> dict:
        """Spoof common VirtualBox fingerprints (BIOS/DMI strings, disk model,
        MAC OUI, optionally the CPUID hypervisor-present bit) that malware
        checks for -- see hardening.py's module docstring for what this does
        and does not protect against.

        paravirt="none" additionally removes the CPUID hypervisor-present bit
        (EAX=1 ECX bit 31) and the hypervisor vendor leaf (EAX=0x40000000) --
        confirmed by a VirtualBox developer as the supported fix, at the cost
        of paravirt-aware timesync optimizations. Guest Additions still work;
        only skip installing them if the goal is anti-detection (see the
        gaps list this prints)."""
        self.require_lab_vm(name)
        if not self.vbox.dry_run:
            info = parse_machine_info(self.vbox.run("showvminfo", name, "--machinereadable"))
            if info.get("VMState") not in {"poweroff", "saved", "aborted"}:
                raise LabError("Power off the VM first -- setextradata/modifyvm require it stopped")
        plan, chosen_mac = hardening.build_hardening_plan(name, mac=mac, paravirtprovider=paravirt)
        for command in plan:
            self.vbox.run(*command)
        self._log("harden", name=name, mac=chosen_mac, paravirt=paravirt)
        if self.vbox.dry_run:
            print(f"DRY RUN: would harden {name} (spoofed MAC {chosen_mac}, DMI "
                  f"strings, disk model, paravirt provider={paravirt}); "
                  "nothing was changed.")
        else:
            print(f"Hardened {name} (spoofed MAC {chosen_mac}, DMI strings, disk model, "
                  f"paravirt provider={paravirt}).")
        if paravirt == "none":
            print("paravirtprovider=none also hides the CPUID hypervisor-present bit "
                  "and hypervisor vendor leaf (the single most-checked VM detection).")
        print("This reduces but does not eliminate detectability -- self-test with "
              "Pafish or al-khaser inside the guest before trusting it.")
        if show_gaps:
            print("\nKnown gaps this does NOT close (see docs/ROADMAP.md):")
            for gap in hardening.describe_hardening_gaps():
                print(f"  - {gap}")
        return {"name": name, "mac": chosen_mac, "paravirt": paravirt}

    def vrde(self, name: str, enable: bool, port: int = 3389, address: str = "127.0.0.1") -> dict:
        """Toggle VirtualBox's built-in remote desktop extension (VRDE) --
        standard RDP, so any RDP client can connect and you get the real,
        full desktop of a Windows OR Linux guest, headless host included.
        This is how you'd actually "fully use" a guest's desktop when
        running the controller headless or from another machine, rather
        than needing the local VirtualBox GUI window.

        Defaults to binding 127.0.0.1 only -- VirtualBox's own default binds
        every interface with no authentication, which is a fine default for
        a one-off local lab but not something this tool should hand you
        silently. Pass --address 0.0.0.0 (or a specific host IP) deliberately
        if you actually want to reach it from another machine."""
        self.require_lab_vm(name)
        if not self.vbox.dry_run:
            info = parse_machine_info(self.vbox.run("showvminfo", name, "--machinereadable"))
            if info.get("VMState") not in {"poweroff", "saved", "aborted"}:
                raise LabError("Power off the VM first -- VRDE settings require it stopped")
        if not 1 <= port <= 65535:
            raise LabError("port must be between 1 and 65535")
        self.vbox.run("modifyvm", name, "--vrde", "on" if enable else "off")
        if enable:
            self.vbox.run("modifyvm", name, "--vrdeport", str(port))
            self.vbox.run("modifyvm", name, "--vrdeaddress", address)
        self._log("vrde", name=name, enabled=enable, port=port if enable else None,
                   address=address if enable else None)
        if enable:
            verb = "DRY RUN: would enable VRDE on" if self.vbox.dry_run else "VRDE enabled on"
            print(f"{verb} {name}: RDP to {address}:{port} once it's running "
                  f"(any RDP client -- mstsc.exe, Remmina, xfreerdp, Microsoft Remote Desktop).")
            if address not in {"127.0.0.1", "::1", "localhost"}:
                print(f"NOTE: bound to {address}, not just this machine -- anyone who can reach "
                      f"that address and port can connect. VirtualBox's default VRDE auth is "
                      f"'null' (no password); set one with "
                      f"`VBoxManage modifyvm {name} --vrdeauthtype external` and a RADIUS/external "
                      f"auth library, or keep this on 127.0.0.1 and tunnel in over SSH instead.")
        else:
            print(f"DRY RUN: would disable VRDE on {name}; nothing was changed."
                  if self.vbox.dry_run else f"VRDE disabled on {name}.")
        return {"name": name, "enabled": enable, "port": port if enable else None,
                "address": address if enable else None}

    def memdump(self, name: str, out: Path | None = None) -> dict:
        """Dump a running VM's physical memory with VirtualBox's built-in
        debugger (`VBoxManage debugvm ... dumpvmcore`) for offline forensics.

        Every mainstream malware sandbox treats a memory snapshot as a core
        artifact -- it catches injected/unpacked code, decrypted strings and
        in-memory C2 config that never touch disk -- and VirtualBox has
        supported this natively since Volatility added VirtualBox ELF64
        core-dump support years ago; this tool just hadn't wired it up.

        The VM must be running (dumpvmcore reads live guest RAM; a powered
        off or saved VM has nothing to dump here -- use a `snapshot` for
        disk-state instead). Writes a standard ELF64 core file with VirtualBox's
        own CPU/memory notes; feed it to Volatility 3 directly, or Volatility 2
        via its own imagecopy. This tool does not run Volatility itself -- that
        analysis step needs the right OS profile/symbols and belongs in your
        own forensics workflow, not hardcoded here.
        """
        self.require_lab_vm(name)
        if not self.vbox.dry_run:
            info = parse_machine_info(self.vbox.run("showvminfo", name, "--machinereadable"))
            if info.get("VMState") != "running":
                raise LabError(
                    f"{name} is not running (state: {info.get('VMState', 'unknown')}) -- "
                    "memdump needs a live VM to read RAM from. Start it first."
                )
        if out is None:
            timestamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            out = ROOT / "runs" / "memdumps" / f"{name}-{timestamp}.elf"
        if not self.vbox.dry_run:
            out.parent.mkdir(parents=True, exist_ok=True)
        self.vbox.run("debugvm", name, "dumpvmcore", f"--filename={out}")
        self._log("memdump", name=name, out=str(out))
        if self.vbox.dry_run:
            print(f"DRY RUN: would write a memory dump of {name} to {out}; "
                  "nothing was written.")
            return {"name": name, "out": str(out)}
        print(f"Memory dump of {name} written to {out}")
        print("Analyze with Volatility 3 directly, or Volatility 2's `imagecopy` "
              "to convert to a raw image first.")
        return {"name": name, "out": str(out)}

    def build_base(self, name: str, iso: Path, os_type: str,
                   disk_gb: int = 60, memory_mb: int = 4096, cpus: int = 2,
                   user: str = "sandbox", password: str = "sandbox",
                   install_additions: bool = True,
                   start_ui: str = "headless") -> dict:
        """Build a reusable base VM unattended from an install ISO using
        VBoxManage's own ``unattended install`` flow -- turning a ~45-minute
        interactive Windows/Linux install into one command.

        This REPLACES the manual GUI walkthrough documented in
        ``docs/HOW_IT_RUNS_VMS.md`` step 1: normally a user opens VirtualBox,
        clicks through the New VM wizard, boots the installer ISO, sits
        through the OS install, then takes a ``clean`` snapshot by hand.
        Here we drive all of that via VBoxManage CLI and end with the same
        clean snapshot, ready for ``lab.py create`` to linked-clone against.

        Why this is safe: the VM we build is NOT sandbox-lab-prefixed and
        ``build-base`` refuses if a VM with the target name already exists,
        so it cannot clobber an existing base or an existing lab VM. The
        install itself happens inside VirtualBox -- same kernel-level
        isolation as any other guest install you'd do by hand.

        Notes on VBoxManage unattended behaviour (from the VirtualBox user
        manual, Chapter 1.14):
        - For Windows the supported ISOs are retail / MSDN / evaluation
          ISOs with an ``install.wim`` (most mainstream Win10/11 ISOs).
        - For Linux it covers Debian/Ubuntu/RHEL family preseed/kickstart.
        - ``--install-additions`` builds Guest Additions into the install
          if the ISO type is recognized.
        - The guest boots, installs, reboots and shuts itself down; we do
          NOT wait for that here -- callers poll ``vm_state`` themselves or
          watch the VirtualBox window. Making this synchronous would tie up
          a shell for 20-60 minutes for no benefit.
        """
        iso_path = Path(iso).expanduser().resolve()
        if not self.vbox.dry_run and not iso_path.is_file():
            raise LabError(f"ISO not found: {iso_path}")
        if start_ui not in {"gui", "headless", "separate", "none"}:
            raise LabError(
                f"start_ui must be gui/headless/separate/none, got {start_ui!r}")
        # Refuse to clobber an existing VM -- you can accidentally lose a
        # fully-built base otherwise. VBoxManage createvm would refuse too,
        # but our error is clearer.
        if not self.vbox.dry_run and name in self.vm_names():
            raise LabError(
                f"A VM named {name!r} already exists; refusing to overwrite. "
                f"Delete it first with VirtualBox Manager or use a different name.")
        # Step 1: create the shell VM.
        self.vbox.run("createvm", "--name", name, "--ostype", os_type, "--register")
        # Step 2: configure CPU/RAM + a NAT NIC so the installer can fetch
        # updates if it wants to. The base VM is NOT on the sandbox-net
        # intnet -- it's a normal VM we'll clone off of. Sandbox isolation
        # is applied per-clone in `create()`.
        self.vbox.run("modifyvm", name,
                      "--memory", str(memory_mb),
                      "--cpus", str(cpus),
                      "--nic1", "nat",
                      "--graphicscontroller", "vmsvga",
                      "--vram", "128")
        # Step 3: find where the VM's folder lives so we can put a disk in it.
        if self.vbox.dry_run:
            vm_folder = Path(f"/VirtualBox VMs/{name}")  # for DRY-RUN display only
        else:
            info = parse_machine_info(
                self.vbox.run("showvminfo", name, "--machinereadable"))
            cfg_file = info.get("CfgFile") or info.get("cfgfile")
            if not cfg_file:
                raise LabError(
                    f"Could not determine VM folder for {name!r} after createvm; "
                    "showvminfo did not return CfgFile.")
            vm_folder = Path(cfg_file).parent
        disk_path = vm_folder / f"{name}.vdi"
        # Step 4: create a disk and attach it on a SATA controller. SATA is the
        # VirtualBox default for modern OSes and gives better guest perf than IDE.
        self.vbox.run("createmedium", "disk",
                      "--filename", str(disk_path),
                      "--size", str(disk_gb * 1000),
                      "--format", "VDI")
        self.vbox.run("storagectl", name,
                      "--name", "SATA",
                      "--add", "sata",
                      "--controller", "IntelAHCI",
                      "--portcount", "2")
        self.vbox.run("storageattach", name,
                      "--storagectl", "SATA",
                      "--port", "0", "--device", "0",
                      "--type", "hdd",
                      "--medium", str(disk_path))
        # Step 5: kick off the unattended install. VirtualBox writes an
        # autounattend.xml (Windows) / preseed.cfg (Debian/Ubuntu) / kickstart
        # (RHEL) to an auxiliary ISO, attaches both ISOs and (optionally)
        # starts the VM. The guest installs itself and shuts down when done.
        install_args = [
            "unattended", "install", name,
            "--iso", str(iso_path),
            "--user", user,
            "--password", password,
            "--full-user-name", user,
            "--hostname", f"{name.lower()}.sandbox.local",
        ]
        if install_additions:
            install_args.append("--install-additions")
        if start_ui != "none":
            install_args.extend(["--start-vm", start_ui])
        self.vbox.run(*install_args)
        self._log("build_base", name=name, iso=str(iso_path),
                  os_type=os_type, disk_gb=disk_gb, memory_mb=memory_mb, cpus=cpus)
        return {
            "name": name,
            "os_type": os_type,
            "iso": str(iso_path),
            "disk_gb": disk_gb,
            "memory_mb": memory_mb,
            "cpus": cpus,
            "started": start_ui != "none",
            "note": (
                "Install will take 20-60 minutes depending on the ISO. When "
                "the VM shuts down by itself the install is done. Then run "
                f"`lab.py snapshot {name} clean` to make it the clean base "
                f"(or `VBoxManage snapshot {name} take clean --description ...`). "
                f"After that `lab.py create <your-vm> --base-vm {name} --snapshot clean` "
                "clones off of it."),
        }

    def record_start(self, name: str, out: Path | None = None,
                     video_kbps: int = 512, max_mb: int | None = None,
                     max_seconds: int | None = None) -> dict:
        """Turn on VirtualBox's built-in session recording for a running VM.

        Captures the VM's framebuffer to a ``.webm`` file (VP8/VP9 + Opus)
        so you have a replayable video of the analysis session -- what
        dialogs popped up, what the malware did visually, what any fake
        Windows Update or ransom note looked like. Useful as evidence
        attachable to an incident report, or just to document a repro.

        This is VirtualBox's ``--recording`` feature (modifyvm + controlvm),
        in the main product since 6.0. No extension pack, no extra service.
        """
        self.require_lab_vm(name)
        if out is None:
            ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            out = ROOT / "runs" / "recordings" / f"{name}-{ts}.webm"
        out = Path(out)
        if not self.vbox.dry_run:
            out.parent.mkdir(parents=True, exist_ok=True)
        # Configure recording target + codec + rate. --recording-max-size is MB,
        # --recording-max-time is seconds (0 = unbounded). Done via modifyvm so
        # it persists across start/stop; clear with record_stop.
        args = ["modifyvm", name,
                "--recording", "on",
                "--recording-file", str(out),
                "--recording-video-rate", str(video_kbps)]
        if max_mb:
            args.extend(["--recording-max-size", str(max_mb)])
        if max_seconds:
            args.extend(["--recording-max-time", str(max_seconds)])
        self.vbox.run(*args)
        # If the VM is already running, --recording on takes effect on next
        # start; controlvm flips it live too.
        if not self.vbox.dry_run:
            info = parse_machine_info(
                self.vbox.run("showvminfo", name, "--machinereadable"))
            if info.get("VMState") == "running":
                self.vbox.run("controlvm", name, "recording", "on")
        self._log("record_start", name=name, out=str(out),
                  video_kbps=video_kbps, max_mb=max_mb, max_seconds=max_seconds)
        return {"name": name, "out": str(out), "video_kbps": video_kbps}

    def record_stop(self, name: str) -> dict:
        """Stop session recording and disable it for the next boot. Safe to
        call whether the VM is running or not -- controlvm fails silently
        on a stopped VM, and modifyvm ``--recording off`` clears the flag."""
        self.require_lab_vm(name)
        if not self.vbox.dry_run:
            info = parse_machine_info(
                self.vbox.run("showvminfo", name, "--machinereadable"))
            if info.get("VMState") == "running":
                self.vbox.run("controlvm", name, "recording", "off", check=False)
        self.vbox.run("modifyvm", name, "--recording", "off")
        self._log("record_stop", name=name)
        return {"name": name, "stopped": True}

    def export_ova(self, name: str, out: Path,
                   manifest: bool = True, include_iso: bool = False) -> dict:
        """Export a VM to an Open Virtualization Format (OVA) archive --
        one file you can hand to a remote analyst, archive for a case file,
        or stand up on a different VirtualBox host. Wraps ``VBoxManage export``.

        OVA/OVF is the DMTF standard VirtualBox, VMware, QEMU/libvirt and
        most other hypervisors all understand. For the usual case of
        "capture this analysed VM so someone else can rerun it" an OVA
        beats a raw VDI: it carries the machine config (NIC, CPU, RAM)
        alongside the disk, so no re-setup is needed on the far side.

        The VM should be stopped before export (VirtualBox refuses to
        export a running VM's current state cleanly). We check and raise
        rather than forcing the export through and silently producing a
        crash-consistent image.
        """
        self.require_lab_vm(name)
        out = Path(out).expanduser()
        if not self.vbox.dry_run:
            info = parse_machine_info(
                self.vbox.run("showvminfo", name, "--machinereadable"))
            state = info.get("VMState", "unknown")
            if state not in {"poweroff", "aborted", "saved"}:
                raise LabError(
                    f"{name} is {state!r}; stop it first (poweroff/saved) so the "
                    "OVA export is consistent. Running exports capture mid-flight "
                    "disk state and usually boot corrupted on the far side.")
            out.parent.mkdir(parents=True, exist_ok=True)
        args = ["export", name, "--output", str(out), "--ovf20"]
        if manifest:
            args.append("--manifest")
        if not include_iso:
            # DVD drives are included by default; for malware analysis the
            # attached-sample ISO is usually not something you want baked
            # into a shareable OVA (it contains the sample itself).
            args.append("--options=nomacs")
        self.vbox.run(*args)
        self._log("export_ova", name=name, out=str(out),
                  manifest=manifest, include_iso=include_iso)
        return {
            "name": name,
            "out": str(out),
            "manifest": manifest,
            "note": "Verify the .mf manifest with `sha256sum -c` before shipping."
            if manifest else "No manifest written; OVA has no integrity check.",
        }

    def repro(self, name: str, out: Path | None = None,
              include_sample: bool = True, include_ova: bool = True) -> dict:
        """Build a case-handoff zip containing every artifact this lab
        produced for one VM run: manifest, triage reports, pcap captures,
        memory dumps, session recordings, disk-peek output, optionally
        the OVA export and the original sample. Plus a REPRO.md that
        tells an analyst on the receiving end how to replay the case.

        This is the piece that was missing for end-to-end case handoff:
        previously you had to manually collect files from runs/,
        reports/, captures/ etc. to ship a case file to a remote analyst,
        and anything you forgot to include was invisible to them. Now
        there's one command.

        Never raises on a missing optional file -- they're simply
        reported as absent in the manifest of what went into the zip.
        """
        import zipfile as _zipfile
        self.require_lab_vm(name)
        if out is None:
            ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            out = ROOT / "runs" / "repros" / f"{name}.{ts}.repro.zip"
        out = Path(out)
        out.parent.mkdir(parents=True, exist_ok=True)
        included: list[dict] = []

        def _collect(src_glob: str, in_zip_prefix: str,
                     label: str) -> None:
            root = ROOT
            matches = list(root.glob(src_glob))
            if not matches:
                included.append({"category": label, "count": 0,
                                 "note": "none found"})
                return
            for match in matches:
                if match.is_file():
                    included.append({
                        "category": label, "path": str(match),
                        "size_bytes": match.stat().st_size,
                        "in_zip": f"{in_zip_prefix}{match.name}",
                    })

        # Discover artifacts for this VM across every known store location.
        _collect(f"runs/{name}.json", "run/", "manifest")
        _collect(f"runs/memdumps/{name}-*.elf", "memdumps/", "memdump")
        _collect(f"runs/memdumps/{name}-*.elf.gz", "memdumps/", "memdump-gz")
        _collect(f"runs/recordings/{name}-*.webm", "recordings/", "recording")
        _collect(f"runs/diskpeek/{name}-*.bin", "diskpeek/", "disk-peek")
        _collect(f"captures/{name}-*.pcap", "captures/", "pcap")
        _collect(f"captures/{name}-*.pcapng", "captures/", "pcap")
        # reports/ may live under reports/<vm>/ or be flat; try both.
        _collect(f"reports/{name}/**/report.*", "reports/", "report")
        _collect(f"reports/{name}-*.json", "reports/", "report-json")
        _collect(f"reports/{name}-*.html", "reports/", "report-html")
        if include_ova:
            _collect(f"runs/exports/{name}-*.ova", "exports/", "ova")
        if include_sample:
            # evidence/ stores sample hashes; include them when present
            _collect(f"evidence/{name}-*", "evidence/", "sample")

        # Build a REPRO.md telling the receiver how to replay.
        manifest = next((e for e in included if e.get("category") == "manifest"
                        and e.get("path")), None)
        repro_md = self._build_repro_readme(name, included, manifest,
                                            include_sample, include_ova)

        written = 0
        with _zipfile.ZipFile(out, "w", compression=_zipfile.ZIP_DEFLATED,
                              compresslevel=6) as zf:
            zf.writestr("REPRO.md", repro_md)
            for entry in included:
                if "path" not in entry:
                    continue
                try:
                    zf.write(entry["path"], entry["in_zip"])
                    written += 1
                except OSError as exc:
                    entry["error"] = str(exc)

        self._log("repro", name=name, out=str(out), files=written)
        return {
            "name": name,
            "out": str(out),
            "files_included": written,
            "size_bytes": out.stat().st_size if out.exists() else 0,
            "included": included,
        }

    def _build_repro_readme(self, name: str, included: list[dict],
                            manifest: dict | None, include_sample: bool,
                            include_ova: bool) -> str:
        """Human-readable reproduction instructions for the receiving
        analyst. Intentionally detailed -- this is the single artifact
        they read before any other file in the zip."""
        lines: list[str] = []
        lines.append(f"# sandbox-lab repro bundle: {name}")
        lines.append("")
        lines.append(f"Generated {time.strftime('%Y-%m-%d %H:%M:%SZ', time.gmtime())}"
                     f" by sandbox-lab {__version__}")
        lines.append("")
        lines.append("## What's here")
        lines.append("")
        by_category: dict[str, list[dict]] = {}
        for entry in included:
            by_category.setdefault(entry["category"], []).append(entry)
        for cat in sorted(by_category):
            entries = by_category[cat]
            count = sum(1 for e in entries if "path" in e)
            if count == 0:
                lines.append(f"- **{cat}**: (none)")
            else:
                total = sum(e.get("size_bytes", 0) for e in entries
                            if "path" in e)
                lines.append(f"- **{cat}**: {count} file(s), "
                             f"{total} bytes total")
                for e in entries:
                    if "in_zip" in e:
                        lines.append(f"  - `{e['in_zip']}` "
                                     f"({e.get('size_bytes', 0)} bytes)")
        lines.append("")
        lines.append("## To reproduce this case")
        lines.append("")
        lines.append("1. Install VirtualBox on a clean analysis host "
                     "(see docs/HOW_IT_RUNS_VMS.md in the main repo).")
        lines.append("2. If an OVA is included, import it:")
        lines.append("   ```")
        ova = next((e for e in included if e.get("category") == "ova"
                    and e.get("in_zip")), None)
        if ova:
            lines.append(f"   VBoxManage import exports/{Path(ova['in_zip']).name}")
            lines.append(f"   lab.py verify-ova exports/{Path(ova['in_zip']).name}")
        else:
            lines.append("   # (no OVA in this bundle -- you'll need to "
                         "build a matching base VM from the manifest)")
        lines.append("   ```")
        if manifest:
            lines.append("3. The original VM configuration is in "
                         "`run/<manifest>.json`. Recreate the VM with "
                         "matching CPU/RAM/network profile, then restore "
                         "the snapshot named in the manifest.")
        lines.append("4. Re-run the sample inside a fresh clone of the "
                     "base VM. The `captures/*.pcap` and `memdumps/*.elf` "
                     "files are the ground truth from the original run "
                     "for comparison.")
        if not include_sample:
            lines.append("")
            lines.append("**NOTE:** This bundle was built with "
                         "`--no-sample` -- the sample itself is NOT "
                         "included and must be obtained separately "
                         "(e.g. from the hash in the manifest).")
        lines.append("")
        lines.append("## Chain of custody")
        lines.append("")
        lines.append(f"Produced by sandbox-lab version {__version__}. "
                     "This bundle captures the state of the run at the "
                     "time it was generated -- it does not include later "
                     "edits to any file in the lab.")
        return "\n".join(lines) + "\n"

    def import_ova(self, path: Path, name: str | None = None,
                   dry_run: bool = False) -> dict:
        """Import an OVA/OVF archive via ``VBoxManage import``. Complements
        ``export_ova`` for case-file round-trips: a .ova produced by
        ``export`` on one machine can be re-imported on another analyst's
        machine with this.

        ``name`` optionally renames the imported VM (VBoxManage
        ``--vsys 0 --vmname``). If the imported name doesn't match our
        sandbox prefix (``vm_prefix``), we warn about it but still import
        -- the user probably knows what they're doing. ``dry_run=True``
        passes ``--dry-run`` to VBoxManage which prints what would be
        imported without actually importing."""
        path = Path(path).expanduser().resolve()
        if not self.vbox.dry_run and not path.is_file():
            raise LabError(f"OVA not found: {path}")
        args = ["import", str(path)]
        if name:
            if any(c in name for c in (";", "|", "\n", "\x00")):
                raise LabError(f"invalid VM name: {name!r}")
            args.extend(["--vsys", "0", "--vmname", name])
        if dry_run:
            args.append("--dry-run")
        output = self.vbox.run(*args)
        warning = None
        if name and not name.startswith(self.config.vm_prefix):
            warning = (f"imported name {name!r} does not start with "
                       f"vm_prefix {self.config.vm_prefix!r}; "
                       "sandbox-lab safety checks will refuse to act on "
                       "this VM.")
        self._log("import_ova", path=str(path), name=name, dry_run=dry_run)
        return {
            "path": str(path),
            "name": name,
            "dry_run": dry_run,
            "output": output,
            "warning": warning,
        }

    def win11_preset(self, name: str) -> dict:
        """One-shot setup of the full Windows 11 platform stack: EFI
        firmware + ICH9 chipset + TPM 2.0 + Secure Boot (with MS key
        enrollment). Equivalent to running the four individual commands
        in sequence, but convenient and harder to get partially right.

        The four together are what Windows 11's hardware-compatibility
        check demands; miss any one of them and the installer refuses
        at the "This PC can't run Windows 11" screen. VM must be
        stopped (all four are boot-time settings).
        """
        self.require_lab_or_base_vm(name)
        if not self.vbox.dry_run:
            info = parse_machine_info(
                self.vbox.run("showvminfo", name, "--machinereadable"))
            if info.get("VMState") != "poweroff":
                raise LabError(
                    f"{name} is not powered off; win11-preset requires a "
                    "stopped VM (all four settings are boot-time).")
        # Run each as a separate modifyvm call so a partial failure is
        # visible in audit log; they're all cheap operations.
        self.vbox.run("modifyvm", name, "--firmware", "efi")
        self.vbox.run("modifyvm", name, "--chipset", "ich9")
        self.vbox.run("modifyvm", name, "--tpm-type", "2.0")
        self.vbox.run("modifyvm", name, "--secure-boot", "on",
                      "--enroll-ms-keys")
        self._log("win11_preset", name=name)
        return {
            "name": name,
            "firmware": "efi",
            "chipset": "ich9",
            "tpm": "2.0",
            "secure_boot": True,
            "note": ("Windows 11 installer should now accept this VM. "
                     "Attach the Win11 ISO and boot it, or use "
                     "`build-base --iso Win11.iso --os-type Windows11_64` "
                     "to automate the install."),
        }

    def clone_full(self, source: str, dest: str,
                   snapshot: str | None = None,
                   register: bool = True) -> dict:
        """Full-clone a VM via ``VBoxManage clonevm`` WITHOUT
        ``--options Link``. Full clones have their own complete disk
        copies rather than sharing the parent's base image -- takes much
        longer and uses much more disk space, but the clone is fully
        independent of the source (the source can be deleted without
        affecting the clone).

        Useful when you want to preserve a specific VM state forever
        (evidence retention), or when you need to move the VM to
        another host without dragging the parent chain along. The
        default sandbox-lab workflow uses linked clones via ``create``;
        this is for the "fork this and keep it forever" case.
        """
        # Source is typically a BASE VM so we don't apply sandbox
        # prefix-check to it; dest must be sandbox-prefixed.
        require_safe_name(dest, self.config.vm_prefix)
        if not source or any(c in source for c in (";", "|", "\n", "\x00")):
            raise LabError(f"invalid source VM: {source!r}")
        args = ["clonevm", source, "--name", dest]
        if snapshot:
            if any(c in snapshot for c in (";", "|", "\n", "\x00")):
                raise LabError(f"invalid snapshot name: {snapshot!r}")
            args.extend(["--snapshot", snapshot])
        if register:
            args.append("--register")
        # No --options Link -- that would make it a linked clone
        self.vbox.run(*args)
        self._log("clone_full", source=source, dest=dest, snapshot=snapshot)
        return {
            "source": source,
            "dest": dest,
            "snapshot": snapshot,
            "note": ("Full clone is independent of the source; the "
                     "source VM/snapshot can be deleted without affecting "
                     "this clone."),
        }

    def hostonly_create(self, ip: str | None = None,
                        netmask: str = "255.255.255.0") -> dict:
        """Create a host-only network interface via ``VBoxManage
        hostonlyif create`` and optionally assign an IP. Host-only
        networks sit between intnet (guest-to-guest only) and NAT
        (guest-to-internet): guests can talk to each other AND to the
        host, but NOT to the internet. Useful for when you want to
        instrument a sample's network traffic from a host-resident
        analysis tool (Wireshark, Burp) without risking egress.

        VBoxManage assigns a platform-dependent name to the new
        interface (``vboxnet0``, ``vboxnet1``, ... on Linux/macOS; a
        random-looking ``VirtualBox Host-Only Ethernet Adapter #N`` on
        Windows). We parse the name out of the create output so callers
        can refer to it later.
        """
        import re as _re
        output = self.vbox.run("hostonlyif", "create")
        # VBoxManage prints: "Interface 'vboxnet3' was successfully created"
        m = _re.search(r"'([^']+)'", output)
        if_name = m.group(1) if m else None
        if if_name and ip:
            if ip.count(".") != 3:
                raise LabError(f"invalid IP: {ip!r}")
            self.vbox.run("hostonlyif", "ipconfig", if_name,
                          "--ip", ip, "--netmask", netmask)
        self._log("hostonly_create", if_name=if_name, ip=ip)
        return {"if_name": if_name, "ip": ip, "netmask": netmask,
                "output": output}

    def hostonly_remove(self, if_name: str) -> dict:
        """Remove a host-only interface via ``VBoxManage hostonlyif
        remove``. Refuses if the name doesn't match the VirtualBox
        naming conventions (``vboxnet*`` or ``VirtualBox Host-Only
        Ethernet Adapter *``) as a sanity guard against shell chars."""
        if not if_name or any(c in if_name for c in (";", "|", "\n", "\x00")):
            raise LabError(f"invalid interface name: {if_name!r}")
        self.vbox.run("hostonlyif", "remove", if_name)
        self._log("hostonly_remove", if_name=if_name)
        return {"if_name": if_name, "removed": True}

    def hostonly_list(self) -> dict:
        """List host-only interfaces via ``VBoxManage list hostonlyifs``.
        The output is a multi-record key:value blob we parse into a
        list of dicts (same approach as ``nat_network_list``)."""
        output = self.vbox.run("list", "hostonlyifs", check=False)
        records: list[dict] = []
        current: dict = {}
        for line in output.splitlines():
            line = line.strip()
            if not line:
                if current:
                    records.append(current)
                    current = {}
                continue
            if ":" in line:
                key, _, value = line.partition(":")
                current[key.strip()] = value.strip()
        if current:
            records.append(current)
        self._log("hostonly_list", count=len(records))
        return {"interfaces": records}

    def screenshot(self, name: str, out: Path | None = None,
                   display: int = 0) -> dict:
        """Take a PNG screenshot of a running VM's framebuffer via
        ``VBoxManage controlvm <vm> screenshotpng``. Major-missing
        capability vs. any real malware-analysis sandbox -- visual
        evidence (what the ransom note looked like, what fake dialog
        popped up, what the installer did) is a core artifact for
        incident reports and for confirming a run did what it was
        supposed to.

        VBoxManage's own error is clear enough when the VM isn't
        running, so we don't pre-check state here: a callable path that
        failure-fast on a stopped VM breaks `cmd_run`'s flow of taking
        a best-effort screenshot during the detonation. ``display``
        selects the screen for multi-monitor guests (0 = primary).
        """
        self.require_lab_vm(name)
        if display < 0 or display > 63:
            raise LabError(f"display must be 0-63, got {display}")
        if out is None:
            ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            out = ROOT / "runs" / "screenshots" / f"{name}-{ts}.png"
        out = Path(out)
        if not self.vbox.dry_run:
            out.parent.mkdir(parents=True, exist_ok=True)
        args = ["controlvm", name, "screenshotpng", str(out)]
        if display != 0:
            args.append(str(display))
        self.vbox.run(*args)
        self._log("screenshot", name=name, out=str(out), display=display)
        return {"name": name, "out": str(out), "display": display}

    def screenshot_timelapse(self, name: str, interval: float = 5.0,
                             count: int = 12, out_dir: Path | None = None,
                             display: int = 0) -> dict:
        """Take a series of screenshots at a fixed interval -- for
        example 12 shots at 5s apart = a 60s visual record of a
        detonation. Each shot is named ``<vm>-NNNN.png`` so the
        ordering is stable.

        We don't pre-check VMState (see ``screenshot``); VBoxManage's
        own error on a stopped VM is clear. The first failed shot will
        still abort the rest because the underlying vbox.run raises on
        non-zero exit.
        """
        self.require_lab_vm(name)
        if not isinstance(interval, (int, float)) or interval < 0.5 \
                or interval > 3600:
            raise LabError(
                f"interval must be 0.5-3600 seconds, got {interval}")
        if count < 1 or count > 1000:
            raise LabError(f"count must be 1-1000, got {count}")
        if out_dir is None:
            ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            out_dir = ROOT / "runs" / "screenshots" / f"{name}-{ts}-timelapse"
        out_dir = Path(out_dir)
        if not self.vbox.dry_run:
            out_dir.mkdir(parents=True, exist_ok=True)
        shots: list[str] = []
        for i in range(count):
            shot_path = out_dir / f"{name}-{i:04d}.png"
            args = ["controlvm", name, "screenshotpng", str(shot_path)]
            if display != 0:
                args.append(str(display))
            self.vbox.run(*args)
            shots.append(str(shot_path))
            if i < count - 1 and not self.vbox.dry_run:
                time.sleep(interval)
        self._log("screenshot_timelapse", name=name, count=count,
                  interval=interval, out_dir=str(out_dir))
        return {
            "name": name,
            "out_dir": str(out_dir),
            "count": len(shots),
            "interval": interval,
            "shots": shots,
        }

    def disk_compact(self, name: str, port: int = 0, device: int = 0,
                     controller: str = "SATA") -> dict:
        """Reclaim unused space from a VM's sparse VDI via ``VBoxManage
        modifymedium --compact``. A linked clone's disk grows as the
        guest writes, but never shrinks on its own -- delete a big file
        inside the guest and the VDI file on the host stays just as
        big. For long-running base VMs or linked clones that have seen
        multiple runs, compacting reclaims that space.

        The VM must be stopped, and the guest's filesystem inside should
        have been zero-filled of its free space beforehand for maximum
        reclaim (``sdelete -z`` on Windows, ``zerofree`` on ext4) --
        VirtualBox can only compact sparse-zero regions.

        We look up the VM's disk path via ``showvminfo`` rather than
        requiring the user to name it.
        """
        self.require_lab_or_base_vm(name)
        if not self.vbox.dry_run:
            info = parse_machine_info(
                self.vbox.run("showvminfo", name, "--machinereadable"))
            if info.get("VMState") != "poweroff":
                raise LabError(
                    f"{name} is {info.get('VMState', 'unknown')}; compact "
                    "needs a stopped VM (the disk is locked while running).")
            slot = f"{controller}-{port}-{device}"
            disk_path = info.get(slot) or info.get(f"{slot}-ImageUUID")
            if not disk_path or disk_path == "none":
                raise LabError(
                    f"No disk found at {slot} for {name!r}. "
                    "Use --controller/--port/--device to target a different slot.")
        else:
            disk_path = f"/VMs/{name}/{name}.vdi"
        self.vbox.run("modifymedium", "disk", str(disk_path), "--compact")
        self._log("disk_compact", name=name, disk=str(disk_path))
        return {
            "name": name,
            "disk": str(disk_path),
            "note": ("For best results, zero-fill the guest's free space "
                     "before compacting (sdelete -z on Windows, zerofree "
                     "on ext4). VirtualBox only reclaims sparse-zero regions."),
        }

    def guest_exec(self, name: str, program: str, args: list[str] | None = None,
                   username: str = "sandbox", password: str | None = None,
                   wait: bool = True, timeout_ms: int = 60000,
                   environment: dict[str, str] | None = None,
                   working_directory: str | None = None) -> dict:
        """Run a program INSIDE a running VM via ``VBoxManage
        guestcontrol run``. Requires Guest Additions installed and
        running in the guest, and valid guest credentials.

        This is a genuine VirtualBox capability we hadn't exposed. It
        lets you automate inside-the-guest work from the host CLI:
        kick off an installer, launch a browser so a URL opens,
        trigger a detonation without touching the guest UI. Useful
        for building base VMs (install Chrome via command line) and
        for `testing`-purpose VMs where the guest isn't a hostile
        subject.

        **Isolation warning:** this IS a host-to-guest channel. Guest
        Additions is what carries it, and a compromised guest with
        Additions can try to push data out through the same channel.
        For an ``analysis``-purpose VM holding a suspicious sample,
        prefer NOT to use guest-exec; use ``attach-iso`` +
        ``transfer-in`` (file-only, no exec) instead. For
        ``testing``-purpose or base-VM building this is fine.

        Shell-safe argv is passed through as a list -- no shell
        interpolation, no shell injection path from user input.
        """
        self.require_lab_vm(name)
        if not program or any(c in program for c in ("\n", "\x00")):
            raise LabError(f"invalid program: {program!r}")
        args = list(args) if args else []
        for a in args:
            if not isinstance(a, str) or any(c in a for c in ("\n", "\x00")):
                raise LabError(f"invalid argv entry: {a!r}")
        # VBoxManage guestcontrol <vm> run --exe <prog> [--username U --password P]
        # [--wait-stdout --wait-stderr] [--timeout N] [--environment K=V] [-- args...]
        cmd = ["guestcontrol", name, "run", "--exe", program,
               "--username", username]
        if password is not None:
            if "\n" in password or "\x00" in password:
                raise LabError("password contains invalid characters")
            cmd.extend(["--password", password])
        if wait:
            cmd.extend(["--wait-stdout", "--wait-stderr"])
        if timeout_ms > 0:
            cmd.extend(["--timeout", str(timeout_ms)])
        if environment:
            for k, v in environment.items():
                if any(c in k for c in ("\n", "\x00", "=")):
                    raise LabError(f"invalid env var name: {k!r}")
                if any(c in v for c in ("\n", "\x00")):
                    raise LabError(f"invalid env var value for {k!r}")
                cmd.extend(["--environment", f"{k}={v}"])
        if working_directory:
            if any(c in working_directory for c in ("\n", "\x00")):
                raise LabError("invalid working directory")
            cmd.extend(["--putenv", f"PWD={working_directory}"])
        cmd.append("--")
        cmd.extend(args)
        self.vbox.run(*cmd)
        self._log("guest_exec", name=name, program=program,
                  arg_count=len(args), wait=wait)
        return {
            "name": name, "program": program,
            "args": args, "wait": wait,
            "note": ("Success = VBoxManage launched the guest process; "
                     "the guest's own exit code is surfaced only with "
                     "--wait-stdout/--wait-stderr (default). For an "
                     "analysis-purpose VM, prefer attach-iso + "
                     "transfer-in instead -- no guest exec = stricter "
                     "isolation."),
        }

    def guest_copy_to(self, name: str, host_path: Path, guest_path: str,
                      username: str = "sandbox",
                      password: str | None = None) -> dict:
        """Copy a file from the host INTO a running VM via ``VBoxManage
        guestcontrol copyto``. Requires Guest Additions. Same isolation
        caveats as ``guest_exec``.

        For a ``testing``-purpose VM this is a convenience. For an
        ``analysis``-purpose VM holding a sample, the isolation-
        preserving path is ``attach-iso`` + ``transfer-in`` (ISO9660
        read-only, no host-side guest-exec channel required).
        """
        self.require_lab_vm(name)
        host_path = Path(host_path).expanduser().resolve()
        if not self.vbox.dry_run and not host_path.is_file():
            raise LabError(f"host file not found: {host_path}")
        if not guest_path or any(c in guest_path for c in ("\n", "\x00")):
            raise LabError(f"invalid guest path: {guest_path!r}")
        cmd = ["guestcontrol", name, "copyto", str(host_path), guest_path,
               "--username", username]
        if password is not None:
            cmd.extend(["--password", password])
        self.vbox.run(*cmd)
        self._log("guest_copy_to", name=name,
                  host=str(host_path), guest=guest_path)
        return {"name": name, "host": str(host_path),
                "guest": guest_path, "direction": "to"}

    def guest_copy_from(self, name: str, guest_path: str, host_path: Path,
                        username: str = "sandbox",
                        password: str | None = None) -> dict:
        """Copy a file FROM the guest to the host via ``VBoxManage
        guestcontrol copyfrom``. Useful for pulling an analysis
        artifact (dropped file, log, screenshot produced by a tool
        inside the guest) without having to attach/detach media.

        Same isolation caveats as ``guest_exec``; for
        ``analysis``-purpose VMs, snapshot + offline `disk-peek` is
        stricter.
        """
        self.require_lab_vm(name)
        host_path = Path(host_path).expanduser()
        if not guest_path or any(c in guest_path for c in ("\n", "\x00")):
            raise LabError(f"invalid guest path: {guest_path!r}")
        if not self.vbox.dry_run:
            host_path.parent.mkdir(parents=True, exist_ok=True)
        cmd = ["guestcontrol", name, "copyfrom", guest_path, str(host_path),
               "--username", username]
        if password is not None:
            cmd.extend(["--password", password])
        self.vbox.run(*cmd)
        self._log("guest_copy_from", name=name,
                  guest=guest_path, host=str(host_path))
        return {"name": name, "host": str(host_path),
                "guest": guest_path, "direction": "from"}

    def vm_group_set(self, name: str, groups: list[str]) -> dict:
        """Assign a VM to one or more groups via ``VBoxManage modifyvm
        --groups``. Groups are VirtualBox's lightweight tagging
        mechanism; they show in the VirtualBox Manager tree view and
        in ``list groups``. Format: each group starts with ``/`` and
        uses ``/`` as separator (``/cases/incident-42``).

        Useful for organizing a lot of analysis VMs by case, by
        analyst, by campaign, by time period -- anything a flat VM
        list gets painful for past a couple of dozen.
        """
        self.require_lab_or_base_vm(name)
        if not groups:
            raise LabError("at least one group required (use vm_group_clear to unset)")
        for g in groups:
            if not g.startswith("/"):
                raise LabError(
                    f"group {g!r} must start with '/' (VirtualBox requirement)")
            if any(c in g for c in (";", "|", "\n", "\x00")):
                raise LabError(f"invalid group name: {g!r}")
        # modifyvm --groups is comma-separated
        self.vbox.run("modifyvm", name, "--groups", ",".join(groups))
        self._log("vm_group_set", name=name, groups=groups)
        return {"name": name, "groups": list(groups)}

    def vm_group_clear(self, name: str) -> dict:
        """Remove a VM from all groups -- sets --groups to the root
        group ``/``."""
        self.require_lab_or_base_vm(name)
        self.vbox.run("modifyvm", name, "--groups", "/")
        self._log("vm_group_clear", name=name)
        return {"name": name, "cleared": True}

    def vm_group_list(self) -> dict:
        """Enumerate every group VirtualBox knows about via
        ``VBoxManage list groups``. The output is one group per line,
        double-quoted."""
        output = self.vbox.run("list", "groups", check=False)
        groups: list[str] = []
        for line in output.splitlines():
            line = line.strip()
            if line.startswith('"') and line.endswith('"'):
                groups.append(line[1:-1])
            elif line:
                groups.append(line)
        self._log("vm_group_list", count=len(groups))
        return {"groups": groups}

    def compare_runs(self, run_a: str, run_b: str) -> dict:
        """Diff two run manifests (``runs/<name>.json``) and report
        what changed between them. Useful when the same sample was
        detonated twice to compare before/after of a config change,
        or to compare a baseline run against a suspected re-detonation.

        Compares the same keys each manifest carries: base_vm,
        base_snapshot, network, network_profile, cpus, memory_mb,
        purpose, data_channels. Reports shared-equal fields, changed
        fields (with old/new values), and fields only in one side.

        Pure Python (json + file read); no VBoxManage involved.
        """
        path_a = ROOT / "runs" / f"{run_a}.json"
        path_b = ROOT / "runs" / f"{run_b}.json"
        if not path_a.is_file():
            raise LabError(f"manifest not found: {path_a}")
        if not path_b.is_file():
            raise LabError(f"manifest not found: {path_b}")
        try:
            data_a = json.loads(path_a.read_text(encoding="utf-8"))
            data_b = json.loads(path_b.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise LabError(
                f"one of the manifests is not valid JSON: {exc}") from None
        if not isinstance(data_a, dict) or not isinstance(data_b, dict):
            raise LabError("manifests are not JSON objects")
        all_keys = set(data_a) | set(data_b)
        equal: list[str] = []
        changed: list[dict] = []
        only_a: list[str] = []
        only_b: list[str] = []
        for key in sorted(all_keys):
            in_a = key in data_a
            in_b = key in data_b
            if in_a and not in_b:
                only_a.append(key)
            elif in_b and not in_a:
                only_b.append(key)
            elif data_a[key] == data_b[key]:
                equal.append(key)
            else:
                changed.append({
                    "key": key,
                    "a": data_a[key],
                    "b": data_b[key],
                })
        self._log("compare_runs", run_a=run_a, run_b=run_b,
                  changed=len(changed))
        return {
            "run_a": run_a,
            "run_b": run_b,
            "equal": equal,
            "changed": changed,
            "only_in_a": only_a,
            "only_in_b": only_b,
            "identical": not changed and not only_a and not only_b,
        }

    def verify_ova(self, path: Path) -> dict:
        """Verify an OVA produced by ``export_ova`` against its SHA-256
        manifest. Pure-Python; does not call VBoxManage, does not
        validate the OVF XML itself. Checks:

        - The OVA is a valid tar archive
        - A ``*.mf`` manifest entry exists inside
        - Every file the manifest lists is present in the archive and
          hashes to the manifest value

        Returns ``{"ok": bool, "path": str, "entries": [{...}],
        "mismatches": [...], "missing": [...], "extra": [...], "note": ...}``.
        Never raises on a bad archive -- reports the problem in the
        dict so callers can surface it cleanly.

        The VirtualBox-generated manifest format is one line per file:
        ``SHA256 (filename)= <hex>``. Older exports may use the legacy
        ``SHA1 (filename)= <hex>`` format; we accept either.
        """
        import hashlib as _hashlib
        import re as _re
        import tarfile as _tarfile
        path = Path(path).expanduser()
        result = {
            "ok": False, "path": str(path), "entries": [],
            "mismatches": [], "missing": [], "extra": [], "note": None,
        }
        if not path.is_file():
            result["note"] = f"OVA not found: {path}"
            return result
        try:
            tf = _tarfile.open(str(path), "r")
        except (_tarfile.TarError, OSError) as exc:
            result["note"] = f"OVA is not a valid tar archive: {exc}"
            return result
        try:
            members = {m.name: m for m in tf.getmembers() if m.isfile()}
            manifest_names = [n for n in members if n.endswith(".mf")]
            if not manifest_names:
                result["note"] = ("no .mf manifest inside the OVA "
                                  "(was it exported with --no-manifest?)")
                return result
            manifest_name = manifest_names[0]
            raw = tf.extractfile(manifest_name)
            manifest_text = raw.read().decode("utf-8", errors="replace") \
                if raw else ""
            # Parse: "SHA256 (filename)= hex" or "SHA1 (filename)= hex"
            entry_re = _re.compile(
                r"^(SHA(?:1|256))\s*\(([^)]+)\)\s*=\s*([0-9a-fA-F]+)\s*$")
            manifest_entries: list[tuple[str, str, str]] = []
            for line in manifest_text.splitlines():
                m = entry_re.match(line.strip())
                if m:
                    manifest_entries.append(
                        (m.group(1).upper(), m.group(2), m.group(3).lower()))
            if not manifest_entries:
                result["note"] = ("manifest found but no SHA1/SHA256 entries "
                                  "could be parsed")
                return result
            # Compute and compare
            manifest_files = set()
            for algo, fname, expected in manifest_entries:
                manifest_files.add(fname)
                if fname not in members:
                    result["missing"].append(fname)
                    result["entries"].append({
                        "file": fname, "algo": algo,
                        "expected": expected, "actual": None, "ok": False})
                    continue
                hasher = (_hashlib.sha256() if algo == "SHA256"
                          else _hashlib.sha1())
                data_stream = tf.extractfile(fname)
                if data_stream is None:
                    result["missing"].append(fname)
                    result["entries"].append({
                        "file": fname, "algo": algo,
                        "expected": expected, "actual": None, "ok": False})
                    continue
                while True:
                    chunk = data_stream.read(1024 * 1024)
                    if not chunk:
                        break
                    hasher.update(chunk)
                actual = hasher.hexdigest()
                ok = actual == expected
                if not ok:
                    result["mismatches"].append(fname)
                result["entries"].append({
                    "file": fname, "algo": algo,
                    "expected": expected, "actual": actual, "ok": ok})
            # Files in the archive not listed in the manifest are worth
            # reporting -- they'd be missed by a manifest-only check and
            # could be unexpected additions.
            for name in members:
                if name == manifest_name:
                    continue
                if name not in manifest_files:
                    result["extra"].append(name)
            result["ok"] = (
                not result["mismatches"]
                and not result["missing"]
                and bool(result["entries"]))
            if result["ok"]:
                result["note"] = (
                    f"OK: {len(result['entries'])} file(s) verified")
            else:
                result["note"] = (
                    f"{len(result['mismatches'])} mismatch(es), "
                    f"{len(result['missing'])} missing, "
                    f"{len(result['extra'])} extra file(s)")
            return result
        finally:
            tf.close()

    def list_ostypes(self) -> dict:
        """Enumerate every OS type VirtualBox knows via
        ``VBoxManage list ostypes --machinereadable``. The output is
        what ``build-base --os-type ...`` wants; surfacing it here means
        a user does not have to memorize or grep for the right string.

        Returns ``{"ostypes": [{"id": str, "description": str,
        "family_id": str, "64bit": bool}]}`` parsed from the key-value
        stream VBoxManage emits with --machinereadable.
        """
        output = self.vbox.run("list", "ostypes", "--machinereadable",
                               check=False)
        import re as _re
        entries: list[dict] = []
        current: dict = {}
        for line in output.splitlines():
            # Key can contain spaces ("64 bit"), so match greedily up to =
            m = _re.match(r'^([^=]+?)="(.*)"$', line)
            if not m:
                continue
            key, value = m.group(1).strip(), m.group(2)
            if key == "ID":
                if current:
                    entries.append(current)
                current = {"id": value, "description": "",
                           "family_id": "", "64bit": False}
            elif key == "Description" and current:
                current["description"] = value
            elif key == "Family_ID" and current:
                current["family_id"] = value
            elif key == "64 bit" and current:
                current["64bit"] = value == "true"
        if current:
            entries.append(current)
        self._log("list_ostypes", count=len(entries))
        return {"ostypes": entries}

    def set_firmware(self, name: str, firmware: str) -> dict:
        """Set the firmware a VM boots with via ``VBoxManage modifyvm
        --firmware``. Valid values (VirtualBox's own):
        ``bios`` (default), ``efi``, ``efi32``, ``efi64``.

        Critical for Windows 11 guests: Windows 11's hardware-requirement
        check refuses to install without UEFI (plus Secure Boot + TPM 2.0,
        which VirtualBox supports separately). The default ``bios`` also
        breaks some modern Linux distros that expect EFI.

        The VM must be stopped (modifyvm refuses on a running VM).
        """
        self.require_lab_or_base_vm(name)
        if firmware not in {"bios", "efi", "efi32", "efi64"}:
            raise LabError(
                f"firmware must be bios/efi/efi32/efi64, got {firmware!r}")
        if not self.vbox.dry_run:
            info = parse_machine_info(
                self.vbox.run("showvminfo", name, "--machinereadable"))
            if info.get("VMState") != "poweroff":
                raise LabError(
                    f"{name} is not powered off; modifyvm --firmware is a "
                    "boot-time setting and cannot change on a running VM.")
        self.vbox.run("modifyvm", name, "--firmware", firmware)
        self._log("set_firmware", name=name, firmware=firmware)
        return {"name": name, "firmware": firmware}

    def set_chipset(self, name: str, chipset: str) -> dict:
        """Set the virtual motherboard chipset via ``VBoxManage modifyvm
        --chipset``. Valid values: ``piix3`` (older, default) or ``ich9``
        (newer Intel; needed for modern Windows/Linux guests that want
        MSI interrupts, PCIe, and for Windows 11's hardware-compatibility
        expectations).

        The VM must be stopped (modifyvm refuses on a running VM).
        """
        self.require_lab_or_base_vm(name)
        if chipset not in {"piix3", "ich9"}:
            raise LabError(f"chipset must be piix3/ich9, got {chipset!r}")
        if not self.vbox.dry_run:
            info = parse_machine_info(
                self.vbox.run("showvminfo", name, "--machinereadable"))
            if info.get("VMState") != "poweroff":
                raise LabError(
                    f"{name} is not powered off; modifyvm --chipset is a "
                    "boot-time setting and cannot change on a running VM.")
        self.vbox.run("modifyvm", name, "--chipset", chipset)
        self._log("set_chipset", name=name, chipset=chipset)
        return {"name": name, "chipset": chipset}

    def set_boot_order(self, name: str, devices: list[str]) -> dict:
        """Set boot device order via ``VBoxManage modifyvm --boot1..4``.
        Each device is one of: ``none``, ``floppy``, ``dvd``, ``disk``,
        ``net``. The order of the list is the boot order.

        Useful for PXE-boot analysis (``net`` first), for forcing DVD boot
        on a base VM that has an OS installed (``dvd`` first to reinstall),
        or for testing UEFI network-boot recovery scenarios.

        Up to 4 devices; any unused slot becomes ``none``. VM must be
        stopped.
        """
        self.require_lab_or_base_vm(name)
        if not devices or len(devices) > 4:
            raise LabError(
                f"1-4 boot devices required, got {len(devices)}")
        valid = {"none", "floppy", "dvd", "disk", "net"}
        for d in devices:
            if d not in valid:
                raise LabError(
                    f"boot device {d!r} not one of {sorted(valid)}")
        if not self.vbox.dry_run:
            info = parse_machine_info(
                self.vbox.run("showvminfo", name, "--machinereadable"))
            if info.get("VMState") != "poweroff":
                raise LabError(
                    f"{name} is not powered off; boot order cannot change "
                    "on a running VM.")
        args = ["modifyvm", name]
        # Pad to 4 slots so slots 3 and 4 get cleared if devices is shorter
        padded = list(devices) + ["none"] * (4 - len(devices))
        for i, dev in enumerate(padded, 1):
            args.extend([f"--boot{i}", dev])
        self.vbox.run(*args)
        self._log("set_boot_order", name=name, devices=devices)
        return {"name": name, "devices": list(devices)}

    def set_vm_priority(self, name: str, priority: str) -> dict:
        """Set the host-side scheduling priority of the VM process via
        ``VBoxManage modifyvm --vmproc-priority``. Valid values:
        ``default``, ``flat``, ``low``, ``normal``, ``high``.

        Useful when you want an analysis VM to run at low priority so it
        doesn't steal CPU from the host (or conversely, to run a
        benchmark VM at high priority for a consistent result). This is
        a persistent setting; takes effect at next VM start.
        """
        self.require_lab_or_base_vm(name)
        valid = {"default", "flat", "low", "normal", "high"}
        if priority not in valid:
            raise LabError(
                f"priority must be one of {sorted(valid)}, got {priority!r}")
        self.vbox.run("modifyvm", name, "--vmproc-priority", priority)
        self._log("set_vm_priority", name=name, priority=priority)
        return {"name": name, "priority": priority}

    def disk_throttle(self, name: str, mbps: int,
                      group_name: str = "sandbox-disk-throttle") -> dict:
        """Cap disk IO for a VM via ``VBoxManage bandwidthctl`` with
        ``--type disk``. Useful for repro of timing-dependent malware
        behaviour, or for testing how a sample behaves when disk writes
        slow down (which some ransomware families detect to suspect
        a sandbox or recovery-tool environment).

        Cap is in MB/s (the VirtualBox disk-throttling unit). Attaches
        the VM's primary disk (SATA-0-0) to the bandwidth group.
        """
        self.require_lab_vm(name)
        if mbps < 1 or mbps > 10_000:
            raise LabError(
                f"mbps must be 1-10000, got {mbps}")
        self.vbox.run("bandwidthctl", name, "add", group_name,
                      "--type", "disk", "--limit", f"{mbps}M", check=False)
        self.vbox.run("bandwidthctl", name, "set", group_name,
                      "--limit", f"{mbps}M")
        # Attach primary disk to the group via storageattach --bandwidthgroup
        self.vbox.run("storageattach", name,
                      "--storagectl", "SATA",
                      "--port", "0", "--device", "0",
                      "--bandwidthgroup", group_name)
        self._log("disk_throttle", name=name, mbps=mbps, group=group_name)
        return {
            "name": name, "mbps": mbps, "group": group_name,
            "note": "Cap applies to SATA-0-0 (the primary disk)."}

    def disk_throttle_clear(self, name: str,
                            group_name: str = "sandbox-disk-throttle") -> dict:
        """Remove a disk-throttle bandwidth group from a VM. Detach the
        disk from the group first (bandwidthctl refuses to remove a
        group that's still referenced)."""
        self.require_lab_vm(name)
        self.vbox.run("storageattach", name,
                      "--storagectl", "SATA",
                      "--port", "0", "--device", "0",
                      "--bandwidthgroup", "none", check=False)
        self.vbox.run("bandwidthctl", name, "remove", group_name, check=False)
        self._log("disk_throttle_clear", name=name, group=group_name)
        return {"name": name, "group": group_name, "cleared": True}

    def snapshot_delete(self, name: str, snapshot: str) -> dict:
        """Delete a snapshot via ``VBoxManage snapshot delete``. Fills a
        gap in the snapshot command family -- we had take/restore but
        not delete. Irreversible; deleting a non-current snapshot merges
        its delta into the parent, deleting the current snapshot
        discards its delta.

        Refuses the exact name ``clean`` (configurable via ``vm_prefix``
        base snapshot) as a guard against accidentally nuking the base
        snapshot a linked-clone tree depends on -- destroying that would
        invalidate every linked clone.
        """
        self.require_lab_vm(name)
        if not snapshot or any(c in snapshot for c in (";", "|", "\n", "\x00")):
            raise LabError(f"invalid snapshot name: {snapshot!r}")
        if snapshot == "clean":
            raise LabError(
                "Refusing to delete the 'clean' snapshot: linked clones "
                "depend on it and deleting it invalidates the whole tree. "
                "If you really mean to destroy it, use VBoxManage directly.")
        self.vbox.run("snapshot", name, "delete", snapshot)
        self._log("snapshot_delete", name=name, snapshot=snapshot)
        return {"name": name, "snapshot": snapshot, "deleted": True}

    def snapshot_rename(self, name: str, old: str, new: str,
                        description: str | None = None) -> dict:
        """Rename a snapshot (and optionally update its description) via
        ``VBoxManage snapshot edit``. Fills another snapshot-family gap.
        """
        self.require_lab_or_base_vm(name)
        for label, val in (("old", old), ("new", new)):
            if not val or any(c in val for c in (";", "|", "\n", "\x00")):
                raise LabError(f"invalid {label} snapshot name: {val!r}")
        args = ["snapshot", name, "edit", old, "--name", new]
        if description is not None:
            args.extend(["--description", description])
        self.vbox.run(*args)
        self._log("snapshot_rename", name=name, old=old, new=new)
        return {"name": name, "old": old, "new": new}

    def vm_extra_set(self, name: str, key: str, value: str) -> dict:
        """Set a custom key/value pair on a VM via ``VBoxManage
        setextradata``. Useful for attaching analysis metadata to a VM
        that survives snapshots (unlike guestproperty, which only lives
        for the running session). Common keys use ``sandbox-lab/...``
        namespace to avoid clashing with VirtualBox's own extradata.

        Pass value="" to unset the key (the same as vm_extra_unset)."""
        self.require_lab_or_base_vm(name)
        if not key or any(c in key for c in ("\n", "\x00")):
            raise LabError(f"invalid extradata key: {key!r}")
        self.vbox.run("setextradata", name, key, value)
        self._log("vm_extra_set", name=name, key=key)
        return {"name": name, "key": key, "value": value}

    def vm_extra_get(self, name: str, key: str) -> dict:
        """Read a custom extradata key via ``VBoxManage getextradata``.
        Returns ``{"key": ..., "value": str | None}`` -- value is None
        for a key that's not set (VBoxManage says 'No value set!' which
        we normalize here).
        """
        self.require_lab_or_base_vm(name)
        if not key or any(c in key for c in ("\n", "\x00")):
            raise LabError(f"invalid extradata key: {key!r}")
        output = self.vbox.run("getextradata", name, key, check=False).strip()
        # VBoxManage prints "Value: <val>" or "No value set!" or "Key '<k>' does not exist"
        value: str | None = None
        if output.startswith("Value: "):
            value = output[len("Value: "):].rstrip()
        self._log("vm_extra_get", name=name, key=key, found=value is not None)
        return {"name": name, "key": key, "value": value}

    def vm_extra_list(self, name: str) -> dict:
        """Enumerate every extradata key/value on a VM via ``getextradata
        <name> enumerate``. Returns ``{"entries": [{"key": ..., "value":
        ...}]}``."""
        self.require_lab_or_base_vm(name)
        output = self.vbox.run("getextradata", name, "enumerate", check=False)
        entries: list[dict] = []
        for line in output.splitlines():
            # Format: "Key: <k>, Value: <v>"
            if line.startswith("Key: "):
                try:
                    _, rest = line.split("Key: ", 1)
                    key, rest = rest.split(", Value: ", 1)
                    entries.append({"key": key, "value": rest})
                except ValueError:
                    continue
        self._log("vm_extra_list", name=name, count=len(entries))
        return {"name": name, "entries": entries}

    def vm_extra_unset(self, name: str, key: str) -> dict:
        """Delete an extradata key via ``VBoxManage setextradata <name>
        <key>`` (with no value -- VBoxManage's convention for unset)."""
        self.require_lab_or_base_vm(name)
        if not key or any(c in key for c in ("\n", "\x00")):
            raise LabError(f"invalid extradata key: {key!r}")
        # Convention: setextradata with no value clears the key
        self.vbox.run("setextradata", name, key)
        self._log("vm_extra_unset", name=name, key=key)
        return {"name": name, "key": key, "unset": True}

    def set_tpm(self, name: str, tpm_type: str) -> dict:
        """Configure the virtual TPM (Trusted Platform Module) on a VM
        via ``VBoxManage modifyvm --tpm-type``. Valid values:
        ``none``, ``1.2``, ``2.0``, ``host``, ``swtpm``.

        **Required for Windows 11** alongside UEFI + Secure Boot: Windows
        11's hardware-requirement check needs TPM 2.0 present. Without
        it, the installer refuses at the very first screen with a
        "This PC can't run Windows 11" error.

        VM must be stopped (boot-time device).
        """
        self.require_lab_or_base_vm(name)
        valid = {"none", "1.2", "2.0", "host", "swtpm"}
        if tpm_type not in valid:
            raise LabError(
                f"tpm_type must be one of {sorted(valid)}, got {tpm_type!r}")
        if not self.vbox.dry_run:
            info = parse_machine_info(
                self.vbox.run("showvminfo", name, "--machinereadable"))
            if info.get("VMState") != "poweroff":
                raise LabError(
                    f"{name} is not powered off; TPM is a boot-time device "
                    "and cannot be added/removed on a running VM.")
        self.vbox.run("modifyvm", name, "--tpm-type", tpm_type)
        self._log("set_tpm", name=name, tpm_type=tpm_type)
        return {"name": name, "tpm_type": tpm_type}

    def set_secure_boot(self, name: str, enable: bool) -> dict:
        """Toggle UEFI Secure Boot on a VM via ``VBoxManage modifyvm
        --secure-boot``. **Required for Windows 11** installer to
        proceed past the "This PC can't run Windows 11" screen,
        alongside firmware=efi and tpm=2.0.

        When enabling Secure Boot on a VM that doesn't already have the
        Microsoft UEFI certificates provisioned, VirtualBox auto-enrolls
        them (``--secure-boot on`` implies ``--enroll-ms-keys`` for the
        first enable). VM must be stopped.
        """
        self.require_lab_or_base_vm(name)
        if not self.vbox.dry_run:
            info = parse_machine_info(
                self.vbox.run("showvminfo", name, "--machinereadable"))
            if info.get("VMState") != "poweroff":
                raise LabError(
                    f"{name} is not powered off; Secure Boot is a boot-time "
                    "setting and cannot change on a running VM.")
        args = ["modifyvm", name, "--secure-boot", "on" if enable else "off"]
        if enable:
            # Auto-enroll the Microsoft UEFI CA so Windows 11 installer
            # accepts its own signed boot loader. Without this, enabling
            # Secure Boot on a fresh VM breaks every boot path.
            args.append("--enroll-ms-keys")
        self.vbox.run(*args)
        self._log("set_secure_boot", name=name, enable=enable)
        return {"name": name, "secure_boot": enable}

    def snapshot_tree(self, name: str) -> dict:
        """Render a VM's snapshot graph as an ASCII tree. Reuses
        ``list_snapshots`` for the structured data and adds the tree
        layout. VirtualBox only stores a flat ordered list with a
        ``CurrentSnapshotUUID`` pointer -- it does NOT store parent
        pointers in a way that's easy to read back without replaying
        the snapshot log -- so this lays out the snapshots in the
        order VBoxManage emitted them (which is a valid pre-order
        traversal) with a current-snapshot marker.

        Returns ``{"name": name, "lines": [str], "current": str | None}``;
        a caller can print ``lines`` verbatim.
        """
        self.require_lab_or_base_vm(name)
        snap_data = self.list_snapshots(name)
        lines: list[str] = []
        snaps = snap_data["snapshots"]
        current_uuid = snap_data.get("current_uuid")
        current_name = None
        if not snaps:
            lines.append(f"(no snapshots on {name})")
        else:
            lines.append(f"{name}")
            for i, snap in enumerate(snaps):
                is_last = (i == len(snaps) - 1)
                branch = "└── " if is_last else "├── "
                marker = " *" if snap.get("current") else ""
                desc = snap.get("description") or ""
                if desc:
                    desc = f"  [{desc}]"
                lines.append(f"{branch}{snap.get('name', '?')}{marker}{desc}")
                if snap.get("current"):
                    current_name = snap.get("name")
            lines.append("")
            lines.append("* = current snapshot" if current_name else
                         "(no current snapshot marker)")
        self._log("snapshot_tree", name=name, count=len(snaps))
        return {
            "name": name, "lines": lines,
            "current": current_name, "current_uuid": current_uuid,
        }

    def attach_empty_dvd(self, name: str, port: int = 1, device: int = 0,
                        controller: str = "SATA") -> dict:
        """Attach an empty virtual DVD drive to a VM via ``VBoxManage
        storageattach --medium emptydrive``. Useful for clearing a
        previously-attached sample ISO without removing the drive
        entirely (``--medium none`` detaches the whole drive, which
        Windows guests sometimes notice as missing hardware on next
        boot).

        Default port/device is SATA 1-0, which is where our standard
        base VMs have their DVD drive (SATA 0-0 is the system disk).
        """
        self.require_lab_vm(name)
        self.vbox.run("storageattach", name,
                      "--storagectl", controller,
                      "--port", str(port), "--device", str(device),
                      "--type", "dvddrive",
                      "--medium", "emptydrive")
        self._log("attach_empty_dvd", name=name, controller=controller,
                  port=port, device=device)
        return {
            "name": name, "controller": controller,
            "port": port, "device": device,
        }

    def nat_network_create(self, name: str, network: str,
                           enable: bool = True, dhcp: bool = True,
                           ipv6: bool = False) -> dict:
        """Create a NAT Network via ``VBoxManage natnetwork add``. NAT
        Networks differ from VirtualBox's per-VM NAT in that multiple
        VMs share one virtual router -- they can talk to each other
        (unlike per-VM NAT which isolates) AND reach the internet
        through a single NAT egress point (unlike intnet which is
        fully isolated). Useful for multi-VM analysis scenarios where
        samples need to talk to each other (a C2 + implant pair) but
        you still want a controllable egress edge.

        ``network`` is the CIDR for the network's virtual subnet
        (e.g. ``10.42.0.0/24``). Validated as a plausible CIDR; we do
        not do full IPaddress validation because VBoxManage will
        reject malformed ones with its own error.
        """
        if not name or not isinstance(name, str) \
                or any(c in name for c in (";", "|", "\n", "\x00")):
            raise LabError(f"invalid nat network name: {name!r}")
        if "/" not in network:
            raise LabError(
                f"network must be CIDR (e.g. 10.42.0.0/24), got {network!r}")
        args = ["natnetwork", "add", "--netname", name,
                "--network", network,
                "--enable" if enable else "--disable",
                "--dhcp", "on" if dhcp else "off"]
        if ipv6:
            args.append("--ipv6")
            args.append("on")
        self.vbox.run(*args)
        self._log("nat_network_create", name=name, network=network,
                  enable=enable, dhcp=dhcp, ipv6=ipv6)
        return {"name": name, "network": network, "enable": enable,
                "dhcp": dhcp, "ipv6": ipv6}

    def nat_network_remove(self, name: str) -> dict:
        """Remove a NAT Network via ``VBoxManage natnetwork remove``."""
        if not name or any(c in name for c in (";", "|", "\n", "\x00")):
            raise LabError(f"invalid nat network name: {name!r}")
        self.vbox.run("natnetwork", "remove", "--netname", name)
        self._log("nat_network_remove", name=name)
        return {"name": name, "removed": True}

    def nat_network_start(self, name: str) -> dict:
        """Start a NAT Network (spawn its router) via ``VBoxManage
        natnetwork start``. Usually autostarted on VM boot; this is for
        the rare case you want the network up before any VM attached."""
        if not name or any(c in name for c in (";", "|", "\n", "\x00")):
            raise LabError(f"invalid nat network name: {name!r}")
        self.vbox.run("natnetwork", "start", "--netname", name)
        self._log("nat_network_start", name=name)
        return {"name": name, "started": True}

    def nat_network_stop(self, name: str) -> dict:
        """Stop a NAT Network via ``VBoxManage natnetwork stop``."""
        if not name or any(c in name for c in (";", "|", "\n", "\x00")):
            raise LabError(f"invalid nat network name: {name!r}")
        self.vbox.run("natnetwork", "stop", "--netname", name)
        self._log("nat_network_stop", name=name)
        return {"name": name, "stopped": True}

    def nat_network_list(self) -> dict:
        """Enumerate NAT Networks via ``VBoxManage list natnets``.
        Parses the multi-record "NetworkName: ... IP: ... Network: ..."
        output VBoxManage produces into structured dicts."""
        output = self.vbox.run("list", "natnets", check=False)
        records: list[dict] = []
        current: dict = {}
        for line in output.splitlines():
            line = line.strip()
            if not line:
                if current:
                    records.append(current)
                    current = {}
                continue
            if ":" in line:
                key, _, value = line.partition(":")
                current[key.strip()] = value.strip()
        if current:
            records.append(current)
        self._log("nat_network_list", count=len(records))
        return {"networks": records}

    def dhcp_server_add(self, network_name: str, server_ip: str,
                        netmask: str = "255.255.255.0",
                        lower_ip: str | None = None,
                        upper_ip: str | None = None,
                        enabled: bool = True) -> dict:
        """Attach a DHCP server to an internal network via ``VBoxManage
        dhcpserver add``. Without this, guests on an isolated intnet
        never get a DHCP lease and either pick a link-local address
        or nothing -- fine for "no network" analysis but painful when
        you want a realistic-looking network where guests have stable
        IPs (which many malware families expect before they'll even
        start their payload).

        ``network_name`` is the intnet name (e.g. ``sandbox-net``,
        which is what the default isolated profile uses). IP validation
        is basic structural; VBoxManage rejects anything else with
        its own error.
        """
        if not network_name or any(c in network_name for c in (";", "|", "\n")):
            raise LabError(f"invalid network name: {network_name!r}")
        for label, v in (("server_ip", server_ip), ("netmask", netmask)):
            if not v or v.count(".") != 3:
                raise LabError(f"invalid {label}: {v!r}")
        if lower_ip is None or upper_ip is None:
            # Derive a sensible default range from the server IP:
            # if server is X.Y.Z.1, lease X.Y.Z.10 - X.Y.Z.254
            try:
                parts = server_ip.split(".")
                base = ".".join(parts[:3])
                lower_ip = lower_ip or f"{base}.10"
                upper_ip = upper_ip or f"{base}.254"
            except Exception:
                raise LabError(
                    f"cannot derive lease range from server_ip {server_ip!r}; "
                    "pass --lower-ip and --upper-ip explicitly")
        self.vbox.run("dhcpserver", "add",
                      "--network", network_name,
                      "--server-ip", server_ip,
                      "--netmask", netmask,
                      "--lower-ip", lower_ip,
                      "--upper-ip", upper_ip,
                      "--enable" if enabled else "--disable")
        self._log("dhcp_server_add", network=network_name,
                  server_ip=server_ip, lower=lower_ip, upper=upper_ip)
        return {
            "network": network_name, "server_ip": server_ip,
            "netmask": netmask, "lower_ip": lower_ip, "upper_ip": upper_ip,
            "enabled": enabled,
        }

    def dhcp_server_remove(self, network_name: str) -> dict:
        """Remove a DHCP server from an internal network via
        ``VBoxManage dhcpserver remove``."""
        if not network_name or any(c in network_name for c in (";", "|", "\n")):
            raise LabError(f"invalid network name: {network_name!r}")
        self.vbox.run("dhcpserver", "remove", "--network", network_name)
        self._log("dhcp_server_remove", network=network_name)
        return {"network": network_name, "removed": True}

    def metrics_setup(self, name: str, period_seconds: int = 5,
                      samples_to_keep: int = 1200) -> dict:
        """Enable VirtualBox's host-side performance metrics for a VM
        (``VBoxManage metrics setup`` + ``--list``). The hypervisor then
        samples CPU load, guest RAM use, disk IO rate and net IO rate at
        the requested cadence. Readings come OUT of the guest -- we never
        have to instrument or enter the VM for them.

        Default 5s period, keep the last 1200 samples = a 100-minute
        rolling window. Cheap: the hypervisor is already doing this
        internally for the dashboard and for its own scheduling; this
        just surfaces it.
        """
        self.require_lab_vm(name)
        if period_seconds < 1 or period_seconds > 3600:
            raise LabError(
                f"period_seconds must be 1-3600, got {period_seconds}")
        if samples_to_keep < 1 or samples_to_keep > 100000:
            raise LabError(
                f"samples_to_keep must be 1-100000, got {samples_to_keep}")
        self.vbox.run("metrics", "setup",
                      "--period", str(period_seconds),
                      "--samples", str(samples_to_keep),
                      name)
        self._log("metrics_setup", name=name,
                  period_seconds=period_seconds, samples=samples_to_keep)
        return {"name": name, "period_seconds": period_seconds,
                "samples_to_keep": samples_to_keep}

    def metrics_query(self, name: str,
                      metrics: str = "CPU/Load/User,CPU/Load/Kernel,Guest/RAM/Usage/Used,Disk/Usage/Used,Net/Rate/Rx,Net/Rate/Tx") -> dict:
        """Query current host-side metrics for a VM. Returns the raw
        VBoxManage output plus the request parameters; higher-level callers
        (run manifests, dashboards) can ingest this verbatim.

        Default metric set covers the four things a forensic timeline
        usually needs: CPU burn, RAM pressure, disk footprint growth,
        and network I/O rate.
        """
        self.require_lab_vm(name)
        if self.vbox.dry_run:
            output = ""
        else:
            output = self.vbox.run("metrics", "query", name, metrics)
        self._log("metrics_query", name=name, metrics=metrics)
        return {"name": name, "metrics": metrics, "output": output}

    def disk_peek(self, name: str, offset: int, length: int,
                  out: Path | None = None,
                  disk_path: Path | None = None) -> dict:
        """Dead-disk forensics: read bytes straight out of a VM's virtual
        disk WITHOUT booting or touching the guest OS, via VBoxManage's
        ``mediumio --read-bytes``. The hypervisor walks the VDI format
        itself, which means no guest filesystem driver, no live
        filesystem locking, and no chance of the malware noticing.

        The classic use case: a VM ran, you panic()'d it, now you want
        to pull the MBR, NTFS $MFT, registry hives, dropped payloads,
        etc. from its disk as-of the moment power was cut. Normally
        that would need an offline forensics tool (sleuthkit, autopsy,
        Volatility's imagecopy); this is the VirtualBox-native path.

        Safety: bounded to 16 MiB max per call (forensics reads are
        usually a sector, a page, or a header -- larger ranges are a
        red flag for a bug or a typo), and offset/length are validated
        as non-negative. If ``disk_path`` is not given we locate the VM's
        primary disk via ``showvminfo --machinereadable``.
        """
        self.require_lab_vm(name)
        if offset < 0:
            raise LabError(f"offset must be >= 0, got {offset}")
        if length < 1:
            raise LabError(f"length must be >= 1, got {length}")
        MAX_READ = 16 * 1024 * 1024  # 16 MiB
        if length > MAX_READ:
            raise LabError(
                f"length {length} exceeds the {MAX_READ}-byte safety cap. "
                "Forensics reads are usually small; if you really need a "
                "bulk image, use `VBoxManage clonemedium` instead.")
        if disk_path is None and not self.vbox.dry_run:
            info = parse_machine_info(
                self.vbox.run("showvminfo", name, "--machinereadable"))
            # SATA-0-0 is our standard attach point; check both the SATA
            # naming VirtualBox uses and the older IDE one, in that order.
            candidates = [
                info.get("SATA-0-0"),
                info.get("SATA-ImageUUID-0-0"),
                info.get("IDE-0-0"),
            ]
            disk_path = next((Path(c) for c in candidates if c and c != "none"), None)
            if disk_path is None:
                raise LabError(
                    f"Could not locate a primary disk for {name!r}. Pass "
                    "--disk explicitly.")
        if out is None:
            ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            out = ROOT / "runs" / "diskpeek" / f"{name}-{offset:#x}-{length}.{ts}.bin"
        out = Path(out)
        if not self.vbox.dry_run:
            out.parent.mkdir(parents=True, exist_ok=True)
        # mediumio opens the disk read-only by default; --read-bytes is hex,
        # the output is hex on stdout which we decode into the file.
        hex_output = self.vbox.run(
            "mediumio", "--disk", str(disk_path),
            "read", str(offset), str(length), "--hex", check=True)
        if not self.vbox.dry_run:
            # Strip whitespace/address prefixes from the xxd-style output
            # and turn it back into bytes on disk.
            raw_hex = "".join(
                part for line in hex_output.splitlines()
                for part in line.split() if all(c in "0123456789abcdefABCDEF" for c in part)
            )
            try:
                data = bytes.fromhex(raw_hex)
            except ValueError as exc:
                raise LabError(f"Could not decode hex output from mediumio: {exc}") from None
            out.write_bytes(data)
        self._log("disk_peek", name=name, offset=offset, length=length,
                  out=str(out), disk=str(disk_path))
        return {
            "name": name,
            "disk": str(disk_path),
            "offset": offset,
            "length": length,
            "out": str(out),
        }

    def throttle(self, name: str, down_kbps: int | None, up_kbps: int | None,
                 group_name: str = "sandbox-throttle") -> dict:
        """Cap a VM's network bandwidth via ``VBoxManage bandwidthctl``.
        Useful for testing how malware behaves on a slow connection
        (retry logic, timeouts, partial downloads) or for reproducing
        issues that only show up on dial-up-speed links.

        Creates a bandwidth group if one does not exist, sets its limit,
        and attaches NIC 1 to that group. Separate down/up caps are not
        supported by VirtualBox's bandwidth groups -- bandwidthctl caps
        total throughput through the group -- so we take the smaller of
        the two values and note it.

        Values are in kilobits per second (kbps). Pass 0 or None to either
        to skip; at least one must be set.
        """
        self.require_lab_vm(name)
        if not down_kbps and not up_kbps:
            raise LabError("Provide --down or --up (kbps); both cannot be zero.")
        cap_kbps = min(v for v in (down_kbps, up_kbps) if v)
        if cap_kbps < 1:
            raise LabError(f"cap must be >= 1 kbps, got {cap_kbps}")
        if cap_kbps > 10_000_000:  # 10 Gbps ceiling, sanity bound
            raise LabError(f"cap {cap_kbps} kbps exceeds the 10 Gbps sanity cap")
        # Try to add the group; if it exists VBoxManage will complain, then
        # we fall back to set. We could list groups first, but two calls is
        # cleaner than parsing the list output.
        self.vbox.run("bandwidthctl", name, "add", group_name,
                      "--type", "network", "--limit", f"{cap_kbps}k", check=False)
        self.vbox.run("bandwidthctl", name, "set", group_name,
                      "--limit", f"{cap_kbps}k")
        # Attach NIC 1 to the group; bandwidthgroup1 is how modifyvm refers
        # to the NIC-1 bandwidth binding.
        self.vbox.run("modifyvm", name, "--nicbandwidthgroup1", group_name)
        self._log("throttle", name=name, down_kbps=down_kbps,
                  up_kbps=up_kbps, cap_kbps=cap_kbps, group=group_name)
        return {
            "name": name,
            "group": group_name,
            "cap_kbps": cap_kbps,
            "note": ("VirtualBox bandwidth groups cap total bandwidth through "
                     "the group, not per-direction -- applied the smaller of "
                     "down/up."),
        }

    def throttle_clear(self, name: str,
                       group_name: str = "sandbox-throttle") -> dict:
        """Detach NIC 1 from its bandwidth group and remove the group,
        restoring the VM's NIC to unthrottled."""
        self.require_lab_vm(name)
        # Order matters: detach the NIC from the group first, THEN remove
        # the group (VBoxManage refuses to remove an in-use group).
        self.vbox.run("modifyvm", name, "--nicbandwidthgroup1", "none", check=False)
        self.vbox.run("bandwidthctl", name, "remove", group_name, check=False)
        self._log("throttle_clear", name=name, group=group_name)
        return {"name": name, "group": group_name, "cleared": True}

    def guest_info(self, name: str) -> dict:
        """Read everything VirtualBox Guest Additions has exposed about a
        running VM's OS via ``VBoxManage guestproperty enumerate``. Gets
        you the guest's IP address, OS/kernel version, Guest Additions
        version and status, screen resolution, login session state and
        more -- WITHOUT entering the guest or running anything in it.

        This respects the isolation model: we do not exec inside the
        guest, we just read properties the guest has published to the
        host's shared property store. The guest can publish anything it
        likes (malware could lie), so treat the values as guest-reported
        claims rather than ground truth.

        Returns ``{"name": name, "properties": {key: value}}`` with every
        property the guest has published, parsed out of the
        newline-separated ``Name: key, value: val, timestamp: t, flags: f``
        format VBoxManage emits.
        """
        self.require_lab_vm(name)
        output = self.vbox.run("guestproperty", "enumerate", name, check=False)
        properties: dict[str, str] = {}
        for line in output.splitlines():
            if not line.startswith("Name: "):
                continue
            try:
                # Format: "Name: <key>, value: <val>, timestamp: <ts>, flags: <f>"
                _, rest = line.split("Name: ", 1)
                key, rest = rest.split(", value: ", 1)
                value, _ = rest.split(", timestamp: ", 1)
                properties[key] = value
            except ValueError:
                # Malformed line (different VBox version formatting) -- skip
                # it rather than crashing; we have what we have.
                continue
        self._log("guest_info", name=name, count=len(properties))
        return {"name": name, "properties": properties}

    def cpu_profile(self, name: str, profile: str) -> dict:
        """Set the CPU model VirtualBox reports to the guest via
        ``VBoxManage modifyvm --cpu-profile``. Useful for testing how
        malware responds to different CPUID signatures -- some families
        refuse to run (or change behavior) when they see a hypervisor-
        flavored CPU name rather than a real retail SKU.

        Common profiles: "host" (pass through the real host CPU),
        "Intel Core i7-6700K", "Intel Xeon X5482 3.20GHz", "AMD FX-8150
        Eight-Core", "AMD Ryzen 7 1800X Eight-Core". The VM must be
        stopped (modifyvm refuses on a running VM).
        """
        self.require_lab_vm(name)
        if not profile or any(c in profile for c in ("\n", "\r", "\x00")):
            raise LabError(f"cpu profile name contains invalid characters: {profile!r}")
        if not self.vbox.dry_run:
            info = parse_machine_info(
                self.vbox.run("showvminfo", name, "--machinereadable"))
            state = info.get("VMState", "unknown")
            if state != "poweroff":
                raise LabError(
                    f"{name} is {state!r}; stop it first. modifyvm --cpu-profile "
                    "is a boot-time setting and cannot be changed on a running VM.")
        self.vbox.run("modifyvm", name, "--cpu-profile", profile)
        self._log("cpu_profile", name=name, profile=profile)
        return {"name": name, "profile": profile}

    def list_snapshots(self, name: str) -> dict:
        """Structured snapshot enumeration via ``VBoxManage snapshot list
        --machinereadable``. VBoxManage prints human-formatted snapshot
        trees by default which are miserable to parse -- the
        --machinereadable form gives us SnapshotName/UUID/Description/
        CurrentSnapshotName lines we can pull apart cleanly.

        Returns a list of ``{"name": ..., "uuid": ..., "description": ...,
        "current": bool}`` dicts plus the raw output for callers that want
        it.
        """
        self.require_lab_or_base_vm(name)
        output = self.vbox.run("snapshot", name, "list", "--machinereadable", check=False)
        if not output.strip():
            return {"name": name, "snapshots": [], "current_uuid": None, "output": output}
        snapshots: dict[int, dict] = {}
        current_uuid: str | None = None
        import re as _re
        for line in output.splitlines():
            # Lines: SnapshotName="x"  SnapshotUUID="..."
            #        SnapshotName-1="y" SnapshotUUID-1="..."
            #        CurrentSnapshotName="..." CurrentSnapshotUUID="..."
            m = _re.match(r'^(SnapshotName|SnapshotUUID|SnapshotDescription)(?:-(\d+))?="(.*)"$', line)
            if m:
                key, idx_s, value = m.group(1), m.group(2), m.group(3)
                idx = int(idx_s) if idx_s else 0
                snap = snapshots.setdefault(idx, {"name": None, "uuid": None, "description": None})
                if key == "SnapshotName":
                    snap["name"] = value
                elif key == "SnapshotUUID":
                    snap["uuid"] = value
                elif key == "SnapshotDescription":
                    snap["description"] = value
                continue
            m = _re.match(r'^CurrentSnapshotUUID="(.*)"$', line)
            if m:
                current_uuid = m.group(1)
        ordered = [snapshots[i] for i in sorted(snapshots)]
        for snap in ordered:
            snap["current"] = (snap.get("uuid") == current_uuid)
        self._log("list_snapshots", name=name, count=len(ordered))
        return {
            "name": name,
            "snapshots": ordered,
            "current_uuid": current_uuid,
            "output": output,
        }

    def host_info(self) -> dict:
        """Collect host-side diagnostic information in one pass:
        ``VBoxManage list hostinfo, hostonlyifs, bridgedifs, dhcpservers,
        natnets, intnets``. Useful for the doctor output and for
        troubleshooting "why can my VM see the internet when it should be
        on an isolated intnet" style problems (answer: usually a stale
        DHCP server bound to the intnet name).
        """
        sections: dict[str, str] = {}
        for item in ("hostinfo", "hostonlyifs", "bridgedifs",
                     "dhcpservers", "natnets", "intnets"):
            try:
                sections[item] = self.vbox.run("list", item, check=False)
            except LabError:
                sections[item] = ""
        self._log("host_info", sections=list(sections))
        return {"sections": sections}

    def inetsim_control(self, action: str, host: str | None, user: str | None,
                         key: str | None, dry_run: bool) -> dict:
        """Remote-control the INetSim "fake internet" VM over SSH (see
        docs/SIMULATED_INTERNET.md) -- start/stop/status against the
        systemd unit scripts/setup-inetsim.sh tells you how to enable.

        This is deliberately thin: it shells out to `ssh ... systemctl
        <action> inetsim` and nothing more. It doesn't manage SSH keys,
        doesn't install anything on the INetSim VM, and doesn't retry --
        if SSH isn't already set up for non-interactive key-based auth to
        that VM, this will fail with a clear error rather than hang on a
        password prompt (BatchMode=yes).
        """
        if action not in {"start", "stop", "status"}:
            raise LabError(f"Unknown inetsim action: {action!r}")
        resolved_host = host or self.config.inetsim_host
        if not resolved_host:
            raise LabError(
                "No INetSim host configured -- pass --host, or set inetsim_host "
                "in config.json once you've followed docs/SIMULATED_INTERNET.md"
            )
        resolved_user = user or self.config.inetsim_ssh_user
        resolved_key = key or self.config.inetsim_ssh_key
        ssh = SSHRunner(resolved_host, resolved_user, resolved_key, dry_run=dry_run)
        if action == "status":
            # is-active's own exit code is non-zero for "inactive", which
            # would otherwise look like an SSH failure -- run it through a
            # shell on the remote end so the exit code never propagates
            # back as this command's own failure.
            output = ssh.run("systemctl is-active inetsim 2>&1; true")
            state = output.strip() or "unknown"
        else:
            ssh.run(f"sudo systemctl {action} inetsim")
            state = action + "ed" if action == "start" else "stopped"
        if not dry_run:
            self._log("inetsim_control", inetsim_action=action, host=resolved_host, state=state)
        if dry_run:
            print(f"DRY RUN: would run inetsim {action} on {resolved_host} over SSH; "
                  "nothing was changed.")
        else:
            print(f"INetSim on {resolved_host}: {state}")
        return {"action": action, "host": resolved_host, "state": state}

    def benchmark(self, name: str, yes: bool = False) -> dict:
        """P6 performance gate: time the VBoxManage round trip for the
        operations on the roadmap's list that this tool can honestly measure
        on its own (snapshot, restore, start/stop, report, disk growth).

        This is deliberately narrower than the roadmap's full wishlist
        (boot time, sensor CPU usage, events dropped need a guest-side
        agent this project doesn't ship): what's timed here is command
        *dispatch* latency -- how long VBoxManage itself takes to hand
        back control -- not "the guest finished booting Windows", which
        this tool has no way to detect without a guest agent. Labelled
        as such in the result so it's never mistaken for more than it is.

        Benchmarking restores a snapshot and power-cycles the VM, which
        destroys any live guest session -- so it requires a powered-off
        VM, or an explicit ``yes=True`` (``--yes``) acknowledging that.
        The temporary snapshot has a unique name and is deleted in a
        finally block, even when a benchmark step fails.
        """
        self.require_lab_vm(name)
        if not self.vbox.dry_run and not yes:
            info = parse_machine_info(
                self.vbox.run("showvminfo", name, "--machinereadable"))
            state = info.get("VMState", "unknown")
            if state not in {"poweroff", "aborted"}:
                raise LabError(
                    f"benchmark restores a snapshot and power-cycles {name}, "
                    f"destroying its live session, but it is not powered off "
                    f"(state: {state}). Power it off first, or re-run with "
                    "--yes to benchmark it anyway.")
        timings: dict[str, float] = {}

        def timed(label: str, *command: str) -> None:
            start = time.perf_counter()
            self.vbox.run(*command)
            timings[label] = round(time.perf_counter() - start, 3)

        # Unique per run: a fixed "bench-tmp" would collide with (or, on
        # restore/delete, destroy) a snapshot a previous crashed run -- or
        # the user -- left under that name.
        temp_snapshot = (f"bench-tmp-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
                         f"-{uuid.uuid4().hex[:8]}")
        snapshot_taken = False
        steps_completed = False
        try:
            timed("snapshot_take", "snapshot", name, "take", temp_snapshot,
                  "--description", "sandbox-lab benchmark (deleted automatically)")
            snapshot_taken = True
            timed("snapshot_restore", "snapshot", name, "restore", temp_snapshot)
            timed("start_dispatch", "startvm", name, "--type", "headless")
            timed("stop_dispatch", "controlvm", name, "poweroff")
            timed("report_dispatch", "showvminfo", name, "--machinereadable")
            steps_completed = True
        finally:
            if snapshot_taken:
                # Delete even on failure. A delete failure while another
                # exception is in flight must not mask the original error.
                try:
                    timed("snapshot_delete", "snapshot", name, "delete", temp_snapshot)
                except Exception as delete_exc:  # noqa: BLE001
                    if steps_completed:
                        raise
                    print(f"WARNING: could not delete benchmark temp snapshot "
                          f"{temp_snapshot} on {name}: {delete_exc}",
                          file=sys.stderr)

        disk_bytes = None
        if not self.vbox.dry_run:
            vm_dir_guess = Path.home() / "VirtualBox VMs" / name
            if vm_dir_guess.exists():
                disk_bytes = sum(f.stat().st_size for f in vm_dir_guess.rglob("*") if f.is_file())

        result = {
            "name": name,
            "utc": datetime.now(timezone.utc).isoformat(),
            "note": "timings are VBoxManage command-dispatch latency, not guest-OS boot-complete time",
            "timings_seconds": timings,
            "disk_bytes": disk_bytes,
            "temp_snapshot": temp_snapshot,
        }
        budgets = self.config.perf_budgets or {}
        if not isinstance(budgets, dict):
            budgets = {}
        failures = []
        for label, seconds in timings.items():
            budget = budgets.get(label)
            if (isinstance(budget, (int, float)) and not isinstance(budget, bool)
                    and seconds > budget):
                failures.append(f"{label}: {seconds}s > budget {budget}s")
        result["budget_failures"] = failures
        self._log("benchmark", name=name, timings=timings, budget_failures=failures)
        return result


def audit_log() -> audit.AuditLog:
    return audit.AuditLog(ROOT / "logs")


def _audit_tail(limit: int) -> list[dict]:
    """Last ``limit`` audit entries, defensively filtered.

    ``--limit`` must be >= 1: 0/negative used to slice the log in
    surprising ways (0 meant "everything"). Non-object JSON lines in the
    log (hand-edited, truncated, another tool's output) are filtered out
    instead of crashing status/dashboard/audit on ``entry.get``.
    """
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise LabError(f"--limit must be a positive integer (got {limit!r})")
    entries = []
    for entry in audit_log().tail(limit):
        if not isinstance(entry, dict):
            continue
        entry = dict(entry)
        for key in ("utc", "action"):
            if key in entry and not isinstance(entry[key], str):
                entry[key] = str(entry[key])
        entries.append(entry)
    return entries


def _evidence_usage(config: LabConfig) -> tuple[int, float]:
    """(run count, total MB) without creating the evidence directory --
    read-only commands (status/dashboard/evidence-status, and every
    --dry-run) must not mutate the filesystem just by looking."""
    if not (ROOT / "evidence").exists():
        return 0, 0.0
    store = evidence_store(config)
    return len(store.run_ids()), store.total_bytes() / (1024 * 1024)


def evidence_store(config: LabConfig) -> evidence.EvidenceStore:
    return evidence.EvidenceStore(
        evidence.EvidenceConfig(
            root=ROOT / "evidence",
            max_total_bytes=config.evidence_max_total_mb * 1024 * 1024,
            max_runs=config.evidence_max_runs,
        )
    )


def cmd_hash(config: LabConfig, file_path: Path, note: str, dry_run: bool = False) -> int:
    if dry_run:
        print(f"DRY RUN: would hash {file_path} and record it in the evidence "
              "store; nothing was recorded.")
        return 0
    store = evidence_store(config)
    try:
        record = store.record_submission(file_path, note=note)
    except evidence.EvidenceError as exc:
        raise LabError(str(exc)) from exc
    audit_log().log("hash", run_id=record["run_id"], sha256=record["sha256"], note=note)
    print(json.dumps(record, indent=2))
    return 0


def cmd_quarantine(file_path: Path, keep: bool, note: str, dry_run: bool = False) -> int:
    if dry_run:
        action = "copy" if keep else "move"
        print(f"DRY RUN: would {action} {file_path} into {ROOT / 'quarantine'} "
              "(.vir rename, read-only, optional password-protected zip); "
              "nothing was quarantined and the original is untouched.")
        return 0
    try:
        record = evidence.quarantine_file(file_path, ROOT / "quarantine", keep_original=keep)
    except evidence.EvidenceError as exc:
        raise LabError(str(exc)) from exc
    audit_log().log("quarantine", original_name=record["original_name"], sha256=record["sha256"],
                     zipped=record["zip_path"] is not None, note=note)
    print(c_ok(f"Quarantined: {record['quarantined_path']}"))
    if record["zip_path"]:
        print(c_dim(f"  Also zipped (password '{record['zip_password']}'): {record['zip_path']}"))
    else:
        print(c_warn("  No zip/7z CLI found on PATH -- skipped the password-protected zip copy."))
    if not keep:
        print(c_dim(f"  Original removed from {record['original_name']!r}'s source location."))
    print(json.dumps(record, indent=2))
    return 0


def _stage_sample_iso(source: Path, staging_root: Path,
                      name: str | None,
                      extra_files: list | None = None) -> tuple[Path, str]:
    """Build a genuine read-only ISO9660/Joliet image containing the
    sample (under its original name, or `name` if given) plus a README
    manifest with hashes, and place it in staging_root.

    This replaces the old copy-the-raw-file staging: VirtualBox optical
    drives require an ISO image medium and reject a raw .exe attached
    as a DVD. Returns (iso_path, sample_name_inside_iso)."""
    if not source.is_file():
        raise LabError(f"No such file: {source}")
    sample_name = Path(name).name if name else source.name
    if not sample_name:
        raise LabError("Staged sample name must not be empty")
    staging_root = Path(staging_root)
    if staging_root.is_symlink():
        raise LabError(f"Refusing to stage into a symlinked directory: {staging_root}")
    staging_root.mkdir(parents=True, exist_ok=True)
    stem = Path(sample_name).stem or "sample"
    iso_path = staging_root / f"{stem}.iso"
    if iso_path.exists() or iso_path.is_symlink():
        digest = evidence.sha256_file(source)[:8]
        iso_path = staging_root / f"{stem}-{digest}.iso"
        counter = 2
        while iso_path.exists() or iso_path.is_symlink():
            iso_path = staging_root / f"{stem}-{digest}-{counter}.iso"
            counter += 1
    try:
        if sample_name == source.name and not extra_files:
            iso9660_writer.build_sample_iso(source, iso_path)
        else:
            readme = (
                "WickedVmSandbox sample disc\r\n"
                f"Sample file: {sample_name}\r\n"
                f"Original name: {source.name}\r\n"
                f"Size: {source.stat().st_size} bytes\r\n"
                f"SHA-256: {evidence.sha256_file(source)}\r\n"
                "This disc is read-only. Copy the sample to the guest "
                "desktop before running it.\r\n"
                + ("Also on this disc: wicked-monitor.ps1 / "
                   "wicked-monitor.sh -- optional guest monitor "
                   "(process/file/registry/network log). Run it in the "
                   "guest BEFORE the sample if you want that log; "
                   "nothing auto-runs.\r\n" if extra_files else ""))
            entries = [(sample_name, source),
                       ("README.TXT", readme.encode())]
            entries.extend(extra_files or [])
            iso9660_writer.build_iso(entries, iso_path)
    except (iso9660_writer.IsoWriteError, OSError) as exc:
        raise LabError(f"Could not build sample ISO: {exc}") from exc
    try:
        os.chmod(iso_path, 0o444)
    except OSError:
        pass  # read-only bit is defense-in-depth; ISO medium is read-only anyway
    return iso_path, sample_name


def cmd_stage_iso(staging_root: Path, source: Path, name: str | None,
                  dry_run: bool = False) -> int:
    if dry_run:
        print(f"DRY RUN: would build a read-only ISO9660/Joliet image of "
              f"{source} into {staging_root}"
              + (f" with the sample named {name!r} inside" if name else "")
              + "; nothing was staged.")
        return 0
    dest, sample_name = _stage_sample_iso(source, staging_root, name)
    audit_log().log("stage_iso", dest=str(dest), sample_name=sample_name)
    print(f"Staged ISO (read-only): {dest}")
    print(f"  Sample inside the ISO: {sample_name} (+ README.TXT manifest)")
    return 0


def cmd_watch(lab: "Lab", name: str, interval: float, auto_panic: bool,
              max_checks: int | None, tripwire_on: str | None = None,
              tripwire_level: int = 2, capture_file: Path | None = None,
              network_profile: str | None = None) -> int:
    """Poll loop around Lab.auto_panic_check -- see that method's docstring
    for exactly what 'stuck' does and does not mean. Ctrl+C exits cleanly
    without changing anything; this never raises on a transient VBoxManage
    error, it just reports and keeps polling."""
    # Validate up front, before any polling: a non-lab name, a
    # zero/negative interval (busy loop), or max_checks < 1 are usage
    # errors with a clear message, not tracebacks or silent no-ops.
    lab.require_lab_vm(name)
    if (isinstance(interval, bool) or not isinstance(interval, (int, float))
            or not math.isfinite(interval) or interval <= 0):
        raise LabError(f"--interval must be a positive number of seconds (got {interval!r})")
    if max_checks is not None and (isinstance(max_checks, bool)
                                   or not isinstance(max_checks, int)
                                   or max_checks < 1):
        raise LabError(f"--max-checks must be a positive integer (got {max_checks!r})")
    if tripwire_level not in (2, 3):
        raise LabError("--tripwire-level must be 2 (contain) or 3 (self-destruct)")
    if lab.vbox.dry_run:
        print(f"DRY RUN: would watch {name} every {interval}s"
              + (" with auto-panic ON (power off if it becomes 'stuck')"
                 if auto_panic else " (reporting only)")
              + (f" and tripwire armed on {tripwire_on!r} at level "
                 f"{tripwire_level}" if tripwire_on else "")
              + "; nothing was polled or changed.")
        return 0
    checks = 0
    print(f"Watching {name} every {interval}s" +
          (" (auto-panic ON: will power off if it becomes 'stuck')" if auto_panic else " (auto-panic off: reporting only)") +
          " -- Ctrl+C to stop.")
    try:
        while max_checks is None or checks < max_checks:
            if auto_panic:
                info = lab.auto_panic_check(name)
            else:
                try:
                    info = {
                        "name": name, "action": "ok",
                        "state": parse_machine_info(
                            lab.vbox.run("showvminfo", name, "--machinereadable")
                        ).get("VMState", "unknown"),
                    }
                except LabError as exc:
                    # Transient VBoxManage error: report and keep polling,
                    # exactly as the docstring promises.
                    info = {"name": name, "action": "error", "detail": str(exc)}
            checks += 1
            if tripwire_on:
                signals: dict = {"network_profile": network_profile}
                state = info.get("state")
                if state:
                    signals["vm_state"] = state
                if capture_file is not None and capture_file.is_file() \
                        and capture_file.stat().st_size:
                    try:
                        summary = pcap_summary.summarize_pcap(capture_file)
                        signals["domains"] = summary.get("domains") or []
                        signals["dns_names"] = [
                            q.get("name") for q in
                            summary.get("dns_queries") or []
                            if isinstance(q, dict)]
                        signals["external_ips"] = [
                            ip for ip in summary.get("ips") or []
                            if _is_external_ip(ip)]
                        signals["packet_count"] = summary.get("packet_count")
                    except (ValueError, OSError):
                        pass
                cfg = protection.merge_tripwire_config(lab.config.tripwire)
                events = protection.evaluate_signals(signals, cfg)
                wanted = {
                    "stuck": {"state_change"},
                    "state-change": {"state_change"},
                    "egress": {"isolated_egress"},
                    "dga": {"dga"},
                    "network-threshold": {"network_threshold"},
                    "any": None,
                }.get(tripwire_on)
                hits = [e for e in events
                        if wanted is None or e["trigger"] in wanted]
                hits = [e for e in hits if e["level"] >= 2]
                if hits:
                    hit = hits[0]
                    level = max(tripwire_level, hit["level"])
                    print(c_bad(f"Tripwire trigger {hit['trigger']}: "
                                f"{hit['reason']}"))
                    lab.tripwire(name, level,
                                 f"watch tripwire ({hit['trigger']}): "
                                 f"{hit['reason']}")
                    return 2
            timestamp = datetime.now().strftime("%H:%M:%S")
            if info["action"] == "powered-off":
                print(c_bad(f"[{timestamp}] {name}: state=stuck -- auto-panic powered it off."))
            elif info["action"] == "FAILED":
                print(c_warn(f"[{timestamp}] {name}: tried to auto-panic but failed: {info.get('detail')}"))
            elif info["action"] == "error":
                print(c_warn(f"[{timestamp}] {name}: could not read state: {info.get('detail')}"))
            else:
                print(f"[{timestamp}] {name}: state={info.get('state')}")
            if max_checks is None or checks < max_checks:
                time.sleep(interval)
    except KeyboardInterrupt:
        print("\nStopped watching.")
    return 0


def cmd_transfer_in(lab: "Lab", config: LabConfig, source: Path, vm_name: str,
                     staging_root: Path, name: str | None, yes: bool, send_notify: bool,
                     dry_run: bool = False) -> int:
    """The one and only host-to-VM path in this project -- and it stays
    one-way by construction (stage_iso_readonly/attach_iso never read
    anything back out of a guest; there is no VM-to-host channel at all,
    which is the actual anti-leak property, not something this command
    adds). What this command adds on top is a mandatory confirmation step
    and a notification, so a transfer never happens silently."""
    lab.require_lab_vm(vm_name)
    if dry_run and not source.is_file():
        print(f"DRY RUN: would transfer {source} into {vm_name} (stage "
              "read-only, attach as a read-only optical drive"
              + (", send a notification" if send_notify else "")
              + "); nothing was staged, attached, or sent. "
              "(Source file does not exist yet, so no hash/size to show.)")
        return 0
    if not source.is_file():
        raise LabError(f"No such file: {source}")
    sha256 = evidence.sha256_file(source)
    size_bytes = source.stat().st_size
    dest_name = name or source.name

    print(c_bold("About to transfer a file INTO the VM (one-way, read-only -- nothing comes back out):"))
    print(f"  File:        {source}")
    print(f"  Size:        {size_bytes:,} bytes")
    print(f"  SHA-256:     {sha256}")
    print(f"  Destination: {vm_name} (attached as a read-only optical drive, named {dest_name!r})")

    if dry_run:
        print("DRY RUN: would stage the file read-only and attach it to the VM"
              + (" and send a notification" if send_notify else "")
              + "; nothing was staged, attached, or sent.")
        return 0

    if not yes:
        try:
            answer = input("Proceed? [y/N] ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in {"y", "yes"}:
            print(c_warn("Transfer cancelled -- nothing was staged or attached."))
            return 1

    dest, sample_name = _stage_sample_iso(source, staging_root, name)
    lab.attach_iso(vm_name, dest)
    audit_log().log("transfer_in", vm_name=vm_name, source=str(source), dest=str(dest),
                     sha256=sha256, size_bytes=size_bytes)
    print(c_ok(f"Transferred {sample_name!r} into {vm_name} ({sha256[:12]}...) "
               f"on read-only ISO {dest.name}. In the guest, open the DVD "
               f"drive and copy {sample_name} to the desktop to test it."))

    if send_notify:
        if not config.notify_webhook_url:
            print("WARNING: --notify given but notify_webhook_url is not set in config.json; skipping",
                  file=sys.stderr)
        else:
            try:
                result = notify.send(
                    config.notify_webhook_url,
                    title=f"File transferred into {vm_name}",
                    message=f"{dest_name} ({size_bytes:,} bytes, sha256={sha256}) attached to {vm_name}.",
                )
            except notify.NotifyError as exc:
                raise LabError(str(exc)) from exc
            if not result["ok"]:
                print(f"WARNING: notification failed: {result['error']}", file=sys.stderr)
    return 0


def _collect_scanners(config: LabConfig, file_path: Path, digest: str, *,
                      use_clamav: bool, use_vt: bool, use_mb: bool) -> dict:
    """Run the configured/selected scanners. Every scanner slot is
    always present in the result with an explicit status so the verdict
    can distinguish 'examined and clean' from 'never looked'. Only the
    SHA-256 ever leaves this machine (VT/MalwareBazaar), never bytes."""
    scanners: dict = {}
    if use_clamav:
        try:
            scanners["clamav"] = clamav_scan.scan_file(file_path)
        except Exception as exc:  # scanner must never kill the report
            scanners["clamav"] = {"available": False, "error": str(exc)}
    else:
        scanners["clamav"] = {"status": "skipped", "detail": "--no-clamav given"}
    if use_vt:
        if config.vt_api_key:
            try:
                scanners["virustotal"] = vt_lookup.lookup_hash(digest, config.vt_api_key)
            except Exception as exc:
                scanners["virustotal"] = {"configured": True, "error": str(exc)}
        else:
            scanners["virustotal"] = {"configured": False,
                                      "detail": "vt_api_key not set in config.json"}
    else:
        scanners["virustotal"] = {"status": "skipped", "detail": "--no-vt-lookup given"}
    if use_mb:
        try:
            scanners["malwarebazaar"] = malware_bazaar.lookup_hash(
                digest, config.mb_auth_key)
        except Exception as exc:
            scanners["malwarebazaar"] = {"error": str(exc)}
    else:
        scanners["malwarebazaar"] = {"status": "skipped",
                                     "detail": "pass --mb-lookup to check the hash against MalwareBazaar"}
    return scanners


def _hash_cache() -> detection.HashCache:
    return detection.HashCache(ROOT / "reports" / ".hash-cache.json")


def _analyze_file(config: LabConfig, file_path: Path, *, use_clamav: bool,
                  use_vt: bool, use_mb: bool,
                  yara_rules: Path | None = None,
                  use_cache: bool = True) -> tuple[dict, dict, str]:
    """Static triage + scanners for one file. Returns
    (triage_result, scanners, sha256). Scanner results are cached by
    SHA-256 (reports/.hash-cache.json, 30-day TTL) so re-checking the
    same file doesn't burn VirusTotal quota; --no-cache bypasses."""
    try:
        result = triage.triage_file(file_path, yara_rules,
                                    custom_rules=config.detection_rules)
        digest = evidence.sha256_file(file_path)
    except (triage.TriageError, FileNotFoundError, OSError) as exc:
        raise LabError(str(exc)) from exc
    result["sha256"] = digest
    cache = _hash_cache() if use_cache else None
    if cache is not None:
        cached = cache.get(digest)
        if cached and isinstance(cached.get("scanners"), dict):
            scanners = dict(cached["scanners"])
            scanners["_cache"] = {"status": "skipped",
                                  "detail": "scanner results from hash cache"}
            return result, scanners, digest
    scanners = _collect_scanners(config, file_path, digest,
                                 use_clamav=use_clamav, use_vt=use_vt,
                                 use_mb=use_mb)
    if cache is not None:
        try:
            cache.put(digest, {"scanners": scanners,
                               "file_name": file_path.name})
        except OSError:
            pass  # cache is an optimization, never a failure mode
    return result, scanners, digest


def _print_verdict(report: dict, bundle_dir: Path) -> None:
    label = {"malicious": c_bad, "suspicious": c_warn,
             "no_findings": c_ok, "unknown": c_warn}.get(
                 report["verdict"], c_bold)
    print(f"\nVerdict: {label(report['verdict'].upper())} "
          f"(score {report['score']})")
    for reason in report["reasons"]:
        print(f"  - {reason}")
    print(f"Report:  {bundle_dir / 'report.html'}")
    print(f"         {bundle_dir / 'report.md'}")
    print(f"         {bundle_dir / 'report.json'}")


def _write_ioc_exports(report: dict, bundle: Path) -> list[str]:
    """Blocklist + Suricata + STIX + Sigma + YARA artifacts in bundle.
    Best-effort: export failure never kills the report."""
    written: list[str] = []
    network = report.get("network") or {}
    detection_result = (report.get("triage") or {}).get("detection") or {}
    indicators = detection_result.get("indicators") or {}
    domains = sorted(set(network.get("domains") or [])
                     | set(indicators.get("domains") or []))
    hosts = sorted({ip for ip in (network.get("ips") or [])
                    if _is_external_ip(ip)}
                   | {ip for ip in (indicators.get("ips") or [])
                      if _is_external_ip(ip)})
    summary = {"network_domains": domains, "network_hosts": hosts}
    hashes = {k: report["file"].get(k) for k in ("md5", "sha1", "sha256")
              if report.get("file", {}).get(k)}
    try:
        ioc_export.export(summary, bundle / "blocklist.txt", fmt="blocklist")
        written.append("blocklist.txt")
        ioc_export.export(summary, bundle / "suricata.rules", fmt="suricata")
        written.append("suricata.rules")
        stix = ioc_export.to_stix_bundle(summary, hashes=hashes)
        (bundle / "stix.json").write_text(
            json.dumps(stix, indent=2) + "\n", encoding="utf-8")
        written.append("stix.json")
    except (ioc_export.IocExportError, OSError):
        pass
    try:
        paths = detection_gen.write_detection_bundle(report, bundle)
        written.extend(Path(v).name for v in paths.values())
    except (OSError, ValueError):
        pass
    return written


def _timeline_event(events: list, label: str) -> None:
    events.append({"t": datetime.now(timezone.utc).isoformat(),
                   "event": label})


def cmd_check(config: LabConfig, file_path: Path, out_dir: Path | None,
              use_clamav: bool, use_vt: bool, use_mb: bool,
              yara_rules: Path | None = None, dry_run: bool = False,
              use_cache: bool = True, carve_payloads: bool = False) -> int:
    """Malicious-findings verdict report for a file, no VM involved:
    static triage + ClamAV (local) + VirusTotal/MalwareBazaar hash
    lookups when configured/selected. Never executes the file."""
    if dry_run:
        print(f"DRY RUN: would statically triage {file_path}, run selected "
              "scanners (hash-only lookups), and write a verdict report "
              f"under {out_dir or ROOT / 'reports'}; nothing was scanned, "
              "looked up, or written.")
        return 0
    if not file_path.is_file():
        raise LabError(f"No such file: {file_path}")
    triage_result, scanners, digest = _analyze_file(
        config, file_path, use_clamav=use_clamav, use_vt=use_vt,
        use_mb=use_mb, yara_rules=resolve_yara_rules(yara_rules), use_cache=use_cache)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    bundle = out_dir or (ROOT / "reports" / f"check-{digest[:12]}-{stamp}")
    bundle.mkdir(parents=True, exist_ok=True)
    carved: list[dict] = []
    if carve_payloads:
        try:
            data = file_path.read_bytes()[:64 * 1024 * 1024]
            carved = carve.carve_payloads(
                data, ROOT / "quarantine" / f"carved-{digest[:12]}")
            carved = carve.analyze_carved(carved)
        except (OSError, ValueError) as exc:
            print(c_warn(f"  carving failed: {exc}"))
    timeline: list[dict] = []
    _timeline_event(timeline, "static check started (file not executed)")
    _timeline_event(timeline, "triage + scanners finished")
    report = verdict.build_verdict(
        file_identity={"name": file_path.name,
                       "size": file_path.stat().st_size, "sha256": digest},
        triage=triage_result, scanners=scanners,
        run_metadata={"mode": "check (no VM, file not executed)",
                      "timeline": timeline,
                      "carved_payloads": carved})
    verdict.write_report_bundle(report, bundle)
    exports = _write_ioc_exports(report, bundle)
    if exports:
        print(f"  IOC/detection exports: {', '.join(exports)}")
    if carved:
        print(f"  Carved {len(carved)} payload(s) to quarantine staging "
              "(never executed; see report).")
    audit_log().log("check", sha256=digest, verdict=report["verdict"],
                    score=report["score"], bundle=str(bundle))
    _print_verdict(report, bundle)
    return 2 if report["verdict"] == "malicious" else 0


def cmd_pcap_summary(pcap_path: Path, as_json: bool,
                     dry_run: bool = False) -> int:
    if dry_run:
        print(f"DRY RUN: would summarize packet capture {pcap_path}; "
              "nothing was read or written.")
        return 0
    if not pcap_path.is_file():
        raise LabError(f"No such file: {pcap_path}")
    try:
        summary = pcap_summary.summarize_pcap(pcap_path)
    except (ValueError, OSError) as exc:
        raise LabError(str(exc)) from exc
    if as_json:
        print(json.dumps(summary, indent=2, default=str))
    else:
        print(pcap_summary.format_summary_text(summary))
    return 0


def _is_external_ip(value) -> bool:
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        return False
    return not (address.is_private or address.is_loopback
                or address.is_link_local or address.is_multicast
                or address.is_reserved or address.is_unspecified)


def _wait_with_tripwire(lab: "Lab", config: LabConfig, vm_name: str,
                        timeout: int, pcap_path: Path | None,
                        profile_name: str | None, bundle: Path,
                        iso_path: Path | None,
                        screenshot_interval: int = 30,
                        timeline: list | None = None) -> dict:
    """Wait while the user tests in the guest, polling tripwire
    signals. Capture is summarized from a snapshot COPY of the growing
    pcap (VirtualBox keeps writing the original; the summarizer
    tolerates a truncated final record). Honest limit: polling is
    interval-based, not live inspection -- a burst between polls is
    seen at the next poll, and L2/L3 act then, not instantly."""
    cfg = protection.merge_tripwire_config(config.tripwire)
    result: dict = {"events": [], "executed_level": 0}
    if not cfg["enabled"]:
        tripwire_result = _wait_with_tripwire(
            lab, config, vm_name, timeout,
            pcap_path if capture_on else None, profile_name,
            bundle, iso_path,
            screenshot_interval=getattr(args, "screenshot_interval", 30),
            timeline=timeline)
        return result
    import threading
    done = threading.Event()

    def _reader() -> None:
        try:
            input()
        except (EOFError, KeyboardInterrupt):
            pass
        done.set()

    if sys.stdin.isatty():
        threading.Thread(target=_reader, daemon=True).start()
    started = time.monotonic()
    deadline = started + timeout if timeout else None
    warned: set[str] = set()
    last_shot = 0.0
    shot_count = 0
    while not done.is_set():
        remaining = None if deadline is None else deadline - time.monotonic()
        if remaining is not None and remaining <= 0:
            events = protection.evaluate_signals(
                {"timeout_exceeded": True}, cfg)
            result["events"].extend(events)
            break
        wait_s = cfg["poll_interval_s"]
        if remaining is not None:
            wait_s = min(wait_s, max(0.05, remaining))
        if done.wait(wait_s):
            break
        # Screenshot timeline: periodic guest screenshots into the
        # bundle so the report shows what happened over time.
        elapsed = time.monotonic() - started
        if screenshot_interval and elapsed - last_shot >= screenshot_interval:
            last_shot = elapsed
            shot_count += 1
            try:
                dest = bundle / "screenshots" / f"shot-{int(elapsed):04d}s.png"
                lab.screenshot(vm_name, dest)
                if timeline is not None:
                    _timeline_event(timeline, f"screenshot {dest.name}")
            except LabError:
                pass
        signals: dict = {"network_profile": profile_name}
        try:
            info = parse_machine_info(
                lab.vbox.run("showvminfo", vm_name, "--machinereadable"))
            signals["vm_state"] = info.get("VMState")
        except LabError:
            pass
        if pcap_path is not None and pcap_path.is_file():
            size = pcap_path.stat().st_size
            signals["capture_bytes"] = size
            signals["capture_elapsed_s"] = max(
                1.0, time.monotonic() - started)
            if 0 < size <= 256 * 1024 * 1024:
                poll_copy = bundle / ".capture-poll.pcap"
                try:
                    shutil.copyfile(pcap_path, poll_copy)
                    summary = pcap_summary.summarize_pcap(poll_copy)
                    signals["domains"] = summary.get("domains") or []
                    signals["dns_names"] = [
                        q.get("name") for q in
                        summary.get("dns_queries") or []
                        if isinstance(q, dict)]
                    signals["external_ips"] = [
                        ip for ip in summary.get("ips") or []
                        if _is_external_ip(ip)]
                    signals["packet_count"] = summary.get("packet_count")
                except (ValueError, OSError):
                    pass
                finally:
                    poll_copy.unlink(missing_ok=True)
        events = protection.evaluate_signals(signals, cfg)
        for event in events:
            if event["level"] == 1:
                if event["trigger"] not in warned:
                    warned.add(event["trigger"])
                    result["events"].append(event)
                    print(c_warn(f"  Tripwire L1 (warn): {event['reason']}"))
                continue
            result["events"].append(event)
            if timeline is not None:
                _timeline_event(timeline, f"tripwire L{event['level']} "
                                          f"{event['trigger']}")
            print(c_bad(f"  Tripwire trigger {event['trigger']}: "
                        f"{event['reason']}"))
            outcome = lab.tripwire(
                vm_name, event["level"],
                f"run tripwire ({event['trigger']}): {event['reason']}",
                iso_path=iso_path, evidence_dir=bundle)
            result["executed_level"] = event["level"]
            result["outcome"] = outcome
            return result
    return result


def cmd_run(lab: "Lab", config: LabConfig, args: argparse.Namespace) -> int:
    """One-command sandbox test run: triage + scanners, clone a clean
    lab VM, harden it, attach the sample on a read-only ISO, boot it,
    capture traffic while the user tests the file inside the guest,
    then stop, summarize the capture, restore/destroy/keep the VM,
    and write an evidence bundle with the verdict report.

    The sample is never executed on the host and never auto-executed
    in the guest: the user runs it from the guest DVD drive. Any
    failure cleans up (capture/VM stopped) and still writes a partial
    report saying what failed."""
    file_path: Path = args.file_path
    timeout = args.timeout
    if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout < 0:
        raise LabError("--timeout must be a non-negative integer number of "
                       "seconds (0 = wait for Enter)")
    vm_name = args.name or (
        f"{config.vm_prefix}run-{datetime.now().strftime('%Y%m%d-%H%M%S')}")
    if vm_name.startswith(config.pc_vm_prefix):
        raise LabError(
            f"{vm_name!r} is a PC-mode VM name. Samples are only ever "
            "tested in disposable lab VMs. Next: drop --name (a lab VM "
            "is created for you) or use an SL- name.")
    if not vm_name.startswith(config.vm_prefix):
        vm_name = config.vm_prefix + vm_name
    lab.require_lab_vm(vm_name)
    tripwire_cfg = protection.merge_tripwire_config(config.tripwire)
    profile_name = args.network or config.default_network
    if args.dry_run:
        print("DRY RUN: would run this sandbox test plan; nothing was "
              "scanned, created, attached, started, or written:")
        for step in (
                f"1. Statically triage {file_path} + run selected scanners",
                f"2. Clone a clean lab VM named {vm_name}"
                + (f" from base image {args.os!r}" if args.os else ""),
                "3. Harden the VM (spoofed fingerprints)" if not args.no_harden
                else "3. Skip hardening (--no-harden)",
                "4. Build a read-only ISO of the sample and attach it as "
                "the guest DVD drive",
                f"5. Start the VM ({'headless' if args.headless else 'GUI'})"
                + ("" if args.no_capture else " and start packet capture"),
                f"6. Wait while you test the file in the guest "
                f"({'until Enter' if timeout == 0 else f'up to {timeout}s, Enter finishes early'})",
                "7. Screenshot, stop capture, power off the VM",
                "8. " + ("Destroy the VM (--destroy)" if args.destroy else
                         "Keep the VM (--keep-vm)" if args.keep_vm else
                         "Restore the clean snapshot if the clone has one, "
                         "otherwise stop and keep the VM"),
                "9. Summarize the capture and write the evidence bundle "
                "(report.json/html/md) with the verdict",
                "Protection layers are graded before boot (FAIL blocks "
                "the run unless --i-understand-the-risk); tripwire "
                "polls capture/VM state while you test and can contain "
                "(L2 disconnect+pause) or self-destruct (L3 destroy "
                "the lab VM, evidence preserved). A malicious "
                "pre-flight verdict blocks boot unless "
                "--i-understand-the-risk."):
            print(f"  {step}")
        return 0
    if not file_path.is_file():
        raise LabError(f"No such file: {file_path}")

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    triage_result: dict = {}
    scanners: dict = {}
    digest = ""
    bundle: Path | None = args.out
    pcap_path: Path | None = None
    capture_on = False
    vm_created = False
    vm_started = False
    error: str | None = None
    cleanup_notes: list[str] = []
    iso_path: Path | None = None
    tripwire_result: dict = {"events": [], "executed_level": 0}
    layers_grade: str | None = None
    timeline: list[dict] = []
    _timeline_event(timeline, "run started")
    try:
        print(c_bold(f"[1/6] Checking {file_path.name} before it goes near a VM..."))
        all_on = getattr(args, "all_scanners", False)
        triage_result, scanners, digest = _analyze_file(
            config, file_path,
            use_clamav=all_on or not args.no_clamav,
            use_vt=all_on or not args.no_vt_lookup,
            use_mb=all_on or args.mb_lookup,
            yara_rules=resolve_yara_rules(args.yara_rules),
            use_cache=not getattr(args, "no_cache", False))
        pre = verdict.build_verdict(
            file_identity={"name": file_path.name,
                           "size": file_path.stat().st_size, "sha256": digest},
            triage=triage_result, scanners=scanners)
        _timeline_event(timeline, f"pre-flight verdict {pre['verdict']}")
        print(f"  Pre-flight verdict: {pre['verdict']} (score {pre['score']})"
              " -- it still only ever runs inside the VM.")
        if pre["verdict"] == "malicious" and tripwire_cfg["enabled"]:
            action = tripwire_cfg["malicious_verdict_action"]
            if action == "block" and not args.i_understand_the_risk:
                raise LabError(
                    "Pre-flight verdict is MALICIOUS and tripwire policy "
                    "blocks booting it. The report bundle will still be "
                    "written. Next: only re-run with "
                    "--i-understand-the-risk if you deliberately want "
                    "to detonate a known-malicious sample in the "
                    "disposable VM, or use `lab.py check` only.")
            if action == "warn":
                print(c_warn("  WARNING: known-malicious sample; tripwire "
                             "policy is warn-only for this run."))
        if bundle is None:
            bundle = ROOT / "reports" / f"run-{stamp}-{digest[:8]}"
        bundle.mkdir(parents=True, exist_ok=True)

        print(c_bold(f"[2/6] Creating clean lab VM {vm_name}..."))
        create_args = argparse.Namespace(
            name=vm_name, name_pos=None, os=args.os, base_vm=None,
            snapshot=None, cpus=None, memory_mb=None, network=args.network,
            purpose="analysis",
            i_understand_the_risk=bool(args.i_understand_the_risk))
        lab.create(create_args)
        vm_created = True
        if not args.no_harden:
            print(c_bold("[3/6] Hardening VM fingerprints..."))
            lab.harden(vm_name, None, paravirt="none", show_gaps=False)
        print(c_bold("[4/6] Building sample ISO and attaching it as the DVD drive..."))
        extra_files = [
            ("wicked-monitor.ps1",
             guest_monitor.powershell_monitor_script().encode()),
            ("wicked-monitor.sh",
             guest_monitor.bash_monitor_script().encode()),
        ]
        iso_path, sample_name = _stage_sample_iso(
            file_path, ROOT / "staging", None, extra_files=extra_files)
        _timeline_event(timeline, "sample ISO built + attached")
        lab.attach_iso(vm_name, iso_path)

        print(c_bold("Grading protection layers before boot..."))
        layers = lab.layers_report(
            vm_name, expected_profile=profile_name, iso_path=iso_path,
            capture_armed=not args.no_capture,
            evidence_writable=os.access(bundle, os.W_OK)
            if bundle else None)
        layers_grade = layers["grade"]
        for layer in layers["layers"]:
            if layer["status"] in {"warn", "fail"}:
                paint = c_bad if layer["status"] == "fail" else c_warn
                print(paint(f"  {layer['status'].upper()} {layer['name']}: "
                            f"{layer['detail']}"))
                if layer.get("fix"):
                    print(f"        fix: {layer['fix']}")
        print(f"  Layers grade: {layers_grade} "
              f"({layers['fails']} fail, {layers['warns']} warn)")
        # Host-resource pressure warns but does not block: small hosts
        # can still run a short test, and the user sees the warning.
        blocking = [layer for layer in layers["layers"]
                    if layer["status"] == "fail"
                    and layer["name"] != "host_resources"]
        if blocking and not args.i_understand_the_risk:
            raise LabError(
                "Protection layer FAIL(s) above -- refusing to boot. "
                "Next: apply the fix hints, or re-run with "
                "--i-understand-the-risk only if you understand exactly "
                "which layer is open.")

        print(c_bold(f"[5/6] Starting {vm_name} "
                     f"({'headless' if args.headless else 'GUI'})..."))
        lab.start(vm_name, gui=not args.headless)
        vm_started = True
        _timeline_event(timeline, "VM booted")
        if not args.no_capture:
            pcap_path = bundle / "capture.pcap"
            try:
                lab.capture_start(vm_name, 1, pcap_path)
                capture_on = True
            except LabError as exc:
                cleanup_notes.append(f"packet capture could not start: {exc}")
                print(c_warn(f"  WARNING: capture did not start ({exc}); "
                             "continuing without it."))
        guest_os = getattr(args, "guest_os", None) or (
            "linux" if (args.os or "").lower() in
            {"ubuntu", "debian", "linux", "fedora", "arch"} else "windows")
        print(c_bold("\nVM is up. To test the file:"))
        if guest_os == "linux":
            print(f"  In the guest, mount/open the DVD, copy {sample_name!r} "
                  "to ~/Desktop, chmod +x if needed, and run it there.")
            print("  Optional monitor first: bash wicked-monitor.sh "
                  "(writes wicked-monitor-log.json).")
        else:
            print(f"  In the guest, open the DVD drive, copy {sample_name!r} "
                  "to the desktop, and run/test it there.")
            print("  Optional monitor first (PowerShell): "
                  ".\\wicked-monitor.ps1 -DurationSeconds 300")
        print("  " + guest_monitor.monitor_instructions(guest_os))
        print("  It cannot reach your host files; the disc is read-only "
              "and nothing comes back out.")
        if timeout == 0:
            print("  Press Enter here when you are done testing.")
        else:
            print(f"  Press Enter when done, or it auto-stops in {timeout}s.")
        _wait_for_user(timeout)
    except KeyboardInterrupt:
        error = "interrupted by user (Ctrl+C)"
        print(c_warn("\nInterrupted -- cleaning up and writing the report."))
    except (LabError, OSError) as exc:
        error = str(exc)
    finally:
        print(c_bold("[6/6] Stopping VM and building the report..."))
        executed = tripwire_result.get("executed_level", 0)
        if vm_started and executed < 3:
            if bundle is not None:
                try:
                    lab.screenshot(vm_name, bundle / "screenshot.png")
                except LabError as exc:
                    cleanup_notes.append(f"screenshot failed: {exc}")
            if capture_on:
                try:
                    lab.capture_stop(vm_name, 1)
                except LabError as exc:
                    cleanup_notes.append(f"capture-stop failed: {exc}")
                capture_on = False
            if executed == 0:
                try:
                    lab.stop(vm_name, hard=True)
                except LabError as exc:
                    cleanup_notes.append(f"VM power-off failed: {exc}")
        disposition = "not created"
        if executed == 3:
            disposition = ("self-destructed by tripwire L3 (VM destroyed, "
                           "evidence bundle + capture preserved)")
        elif executed == 2:
            disposition = ("contained by tripwire L2 (NICs disconnected, "
                           "VM paused for inspection; resume or destroy "
                           "it manually when done)")
        elif vm_created:
            if args.destroy:
                try:
                    lab.destroy(vm_name, confirmed=True)
                    disposition = "destroyed"
                except LabError as exc:
                    disposition = f"kept (destroy failed: {exc})"
            elif args.keep_vm:
                disposition = "stopped and kept (--keep-vm)"
            else:
                try:
                    lab.restore(vm_name, "clean")
                    disposition = "restored to clean snapshot and kept stopped"
                except LabError:
                    disposition = ("stopped and kept (clone has no 'clean' "
                                   "snapshot to restore; destroy it with "
                                   f"`lab.py destroy {vm_name} --yes` when done)")
        network = None
        if pcap_path is not None and pcap_path.is_file() and pcap_path.stat().st_size:
            try:
                network = pcap_summary.summarize_pcap(pcap_path)
            except (ValueError, OSError) as exc:
                cleanup_notes.append(f"capture summary failed: {exc}")
        if bundle is None:
            bundle = ROOT / "reports" / f"run-{stamp}-failed"
        bundle.mkdir(parents=True, exist_ok=True)
        report = verdict.build_verdict(
            file_identity={"name": file_path.name,
                           "size": file_path.stat().st_size
                           if file_path.is_file() else None,
                           "sha256": digest or None},
            triage=triage_result or None, scanners=scanners or None,
            pcap_summary=network,
            run_metadata={"mode": "run (tested inside VM)", "vm": vm_name,
                          "vm_disposition": disposition,
                          "error": error, "cleanup_notes": cleanup_notes,
                          "capture": str(pcap_path) if pcap_path else None,
                          "network_profile": profile_name,
                          "layers_grade": layers_grade,
                          "tripwire_events": tripwire_result.get("events"),
                          "tripwire_executed_level":
                              tripwire_result.get("executed_level", 0),
                          "timeline": timeline})
        _timeline_event(timeline, f"VM disposition: {disposition}")
        verdict.write_report_bundle(report, bundle)
        _write_ioc_exports(report, bundle)
        audit_log().log("run", vm=vm_name, sha256=digest or None,
                        verdict=report["verdict"], score=report["score"],
                        bundle=str(bundle), error=error,
                        tripwire_level=tripwire_result.get(
                            "executed_level", 0))
        print(f"  VM: {vm_name} -- {disposition}")
        for note in cleanup_notes:
            print(c_warn(f"  NOTE: {note}"))
        _print_verdict(report, bundle)
    if error:
        print(f"ERROR: run did not complete: {error}", file=sys.stderr)
        return 1
    return 0


def _wait_for_user(timeout: int) -> None:
    """Wait for Enter (early finish) or `timeout` seconds. timeout=0
    waits for Enter only. Non-interactive stdin just sleeps."""
    if not sys.stdin.isatty():
        if timeout:
            time.sleep(timeout)
        return
    import threading
    done = threading.Event()

    def _reader() -> None:
        try:
            input()
        except (EOFError, KeyboardInterrupt):
            pass
        done.set()

    threading.Thread(target=_reader, daemon=True).start()
    done.wait(timeout if timeout else None)


def cmd_layers(lab: "Lab", config: LabConfig, name: str | None,
               network: str | None, as_json: bool,
               dry_run: bool = False) -> int:
    """Grade every protection layer. With a VM name: live showvminfo
    checks. Without: host/config layers only. Exit 2 if any layer
    FAILs, so scripts can gate on it."""
    if name and not name.startswith(config.vm_prefix) \
            and not name.startswith(config.pc_vm_prefix):
        name = config.vm_prefix + name
    if name and name.startswith(config.pc_vm_prefix):
        # PC mode: show what's exposed to the host instead of lab layers.
        lab.require_pc_vm(name)
        status = lab.pc_status(name)
        if as_json:
            print(json.dumps(status, indent=2, default=str))
        return 0
    report = lab.layers_report(name, expected_profile=network)
    if as_json:
        print(json.dumps(report, indent=2, default=str))
    else:
        title = f"Protection layers for {name}" if name else \
            "Protection layers (host/config only -- pass a VM name for live checks)"
        print(c_bold(title))
        for layer in report["layers"]:
            status = layer["status"]
            paint = {"pass": c_ok, "warn": c_warn, "fail": c_bad}.get(
                status, c_dim)
            print(f"  {paint(status.upper().ljust(7))} {layer['name']}: "
                  f"{layer['detail']}")
            if status in {"warn", "fail"} and layer.get("fix"):
                print(f"          fix: {layer['fix']}")
        print(f"Grade: {report['grade']} "
              f"({report['fails']} fail, {report['warns']} warn, "
              f"{report.get('unknowns', 0)} unknown)")
    return 2 if report["fails"] else 0


def cmd_tripwire(lab: "Lab", name: str, level: int, yes: bool,
                 reason: str, dry_run: bool = False) -> int:
    if not name.startswith(lab.config.vm_prefix) \
            and not name.startswith(lab.config.pc_vm_prefix):
        name = lab.config.vm_prefix + name
    lab.require_lab_vm(name)  # PC VMs refused here, always
    if level == 3 and not yes and not dry_run:
        raise LabError(
            "Tripwire L3 destroys the VM permanently. Next: re-run with "
            "--yes if that is really what you want, or use --level 2 to "
            "disconnect + pause it for inspection instead.")
    result = lab.tripwire(name, level, reason or "manual tripwire command")
    return 0


def cmd_tools(config: LabConfig) -> int:
    """Which built-in/external scanners are available, configured, or
    missing -- with install hints. Read-only."""
    rows: list[tuple[str, str, str]] = []
    rows.append(("Built-in detection rules", "available",
                 "PE/script/container/evasion-detection layers, always on"))
    rows.append(("PCAP summarizer", "available", "lab.py pcap-summary"))
    rows.append(("ISO builder", "available", "stage-iso / transfer-in / run"))
    clam = shutil.which("clamscan")
    rows.append(("ClamAV (clamscan)",
                 "available" if clam else "missing",
                 clam or "install: Windows: clamav.net installer; "
                         "Linux: apt install clamav; macOS: brew install clamav"))
    yara = shutil.which("yara")
    rows.append(("YARA",
                 "available" if yara else "missing",
                 yara or "optional; install yara, then pass --yara-rules DIR"))
    olevba = shutil.which("olevba")
    rows.append(("oletools (olevba)",
                 "available" if olevba else "missing",
                 olevba or "optional macro analysis; pip install oletools"))
    yr = shutil.which("yr")
    rows.append(("YARA-X (yr)",
                 "available" if yr else "missing",
                 yr or "optional modern YARA; github.com/VirusTotal/yara-x"))
    rows.append(("Community rules",
                 "guidance",
                 "Neo23x0 signature-base (YARA), SigmaHQ (Sigma), ET Open "
                 "(Suricata) -- check each license before redistributing; "
                 "point --yara-rules at a local checkout"))
    rows.append(("VirusTotal hash lookup",
                 "configured" if config.vt_api_key else "not configured",
                 "set vt_api_key in config.json (free tier works); "
                 "only the SHA-256 is sent" if not config.vt_api_key
                 else "only the SHA-256 is sent"))
    rows.append(("MalwareBazaar hash lookup",
                 "configured" if config.mb_auth_key else "available (no key)",
                 "optional mb_auth_key raises the rate limit; --mb-lookup"))
    try:
        vbox = resolve_vbox(config, dry_run=False)
        rows.append(("VirtualBox (VBoxManage)", "available", vbox))
    except LabError:
        rows.append(("VirtualBox (VBoxManage)", "missing",
                     "install VirtualBox 7.x from virtualbox.org, then "
                     "run `lab.py setup`"))
    rows.append(("CAPEv2 host",
                 "configured" if config.cape_base_url else "not configured",
                 "optional dedicated analysis host; set cape_base_url"))
    cache_path = ROOT / "reports" / ".hash-cache.json"
    entries = 0
    if cache_path.is_file():
        try:
            entries = len(json.loads(cache_path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            entries = 0
    vol = shutil.which("vol") or shutil.which("volatility3") \
        or shutil.which("volatility")
    rows.append(("Volatility (memory forensics)",
                 "available" if vol else "missing",
                 vol or "optional: pip install volatility3, then "
                        "vol -f <dump> windows.pslist; built-in "
                        "`lab.py memscan <dump>` works without it"))
    rows.append(("Hash reputation cache", "available",
                 f"{entries} cached hash(es) in reports/.hash-cache.json "
                 "(30-day TTL; --no-cache bypasses)"))
    print(c_bold("Scanners and tools"))
    for name, status, detail in rows:
        paint = c_ok if status in {"available", "configured"} else c_warn
        print(f"  {paint(status.ljust(18))} {name}: {detail}")
    return 0


GUIDE_TEXT = """WickedVmSandbox -- quick start
=============================

Two modes, never mix them:
  SANDBOX mode (lab VMs, prefix SL-) = disposable VMs for testing
    suspicious apps/loaders. Tripwire/panic/gc apply here.
  PC mode (prefix PC-) = your everyday computer VM. Persistent,
    tripwire NEVER applies. Never test samples in PC mode.

First time (once):
  1. Install VirtualBox 7.x and Python 3.10+.
  2. python lab.py setup          (creates config.json)
  3. python lab.py doctor         (checks VirtualBox is found)
  4. Make a base VM, install the OS, snapshot it as "clean".
     Full steps: docs/USER_GUIDE.md

Check a suspicious file (never executed):
  python lab.py check C:\\Downloads\\sketchy.exe
  -> verdict + report bundle under reports\

Test it inside a disposable VM:
  python lab.py run C:\\Downloads\\sketchy.exe --os win11
  -> you run it from the guest DVD drive; Enter ends the session;
     verdict bundle with network findings is written for you.

If something looks wrong mid-run:
  python lab.py tripwire SL-<vm> --level 2   (disconnect + pause)
  python lab.py tripwire SL-<vm> --level 3 --yes  (destroy the lab VM)
  python lab.py panic                        (power off ALL lab VMs)

Your everyday PC VM:
  python lab.py pc create --name daily --os win11
  python lab.py pc start PC-daily
  python lab.py pc snapshot PC-daily         (before risky installs)
  python lab.py pc stop PC-daily

Protection check:
  python lab.py layers SL-<vm>    (grade every isolation layer)
  python lab.py tools             (which scanners are ready)

Full beginner guide with screenshots-in-words, Windows + Linux
commands, and a troubleshooting table: docs/USER_GUIDE.md
Protection layers explained: docs/PROTECTION_LAYERS.md
"""


def cmd_guide() -> int:
    print(GUIDE_TEXT)
    return 0


def cmd_pc(lab: "Lab", config: LabConfig, args: argparse.Namespace) -> int:
    action = args.pc_action
    if action == "create":
        lab.pc_create(args)
        return 0
    name = args.name
    if not name.startswith(config.pc_vm_prefix) \
            and not name.startswith(config.vm_prefix):
        name = config.pc_vm_prefix + name
    if action == "start":
        lab.pc_start(name, gui=not args.headless)
    elif action == "stop":
        lab.pc_stop(name, hard=args.hard)
    elif action == "panic-stop":
        lab.pc_panic_stop(name)
    elif action == "snapshot":
        lab.pc_snapshot(name, args.label)
    elif action == "restore":
        lab.pc_restore(name, args.label)
    elif action == "status":
        lab.pc_status(name)
    elif action == "layers":
        lab.pc_status(name)  # status includes the host-exposure summary
    return 0



def cmd_check_batch(config: LabConfig, files: list[Path],
                    folder: Path | None, args: argparse.Namespace) -> int:
    """Batch check: many files / a folder, summary table at the end.
    Nothing is executed; each file gets its own report bundle."""
    targets = list(files)
    if folder is not None:
        if not folder.is_dir():
            raise LabError(f"No such folder: {folder}. Next: check the path.")
        targets.extend(sorted(p for p in folder.iterdir() if p.is_file()))
    if not targets:
        raise LabError("No files to check. Next: pass files or --folder DIR.")
    if len(targets) > 200:
        raise LabError(f"Batch capped at 200 files (got {len(targets)}). "
                       "Next: split the folder.")
    rows = []
    worst = 0
    all_on = getattr(args, "all_scanners", False)
    for target in targets:
        try:
            code = cmd_check(config, target, None,
                             use_clamav=all_on or not args.no_clamav,
                             use_vt=all_on or not args.no_vt_lookup,
                             use_mb=all_on or args.mb_lookup,
                             yara_rules=args.yara_rules,
                             dry_run=args.dry_run,
                             use_cache=not args.no_cache,
                             carve_payloads=getattr(args, "carve", False))
            rows.append((target.name, "malicious" if code == 2 else "checked"))
            worst = max(worst, code)
        except LabError as exc:
            rows.append((target.name, f"error: {exc}"))
    print(c_bold("\nBatch summary"))
    for name, result in rows:
        print(f"  {name}: {result}")
    print("Full verdicts are in each report bundle under reports/; "
          "`lab.py history` lists them.")
    return worst


def cmd_history(verdict_filter: str | None, limit: int) -> int:
    """Search past report bundles under reports/."""
    if limit < 1:
        raise LabError("--limit must be >= 1")
    reports_dir = ROOT / "reports"
    rows = []
    if reports_dir.is_dir():
        for path in sorted(reports_dir.glob("*/report.json"),
                           key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                report = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            verdict_value = report.get("verdict")
            if verdict_filter and verdict_value != verdict_filter:
                continue
            file_info = report.get("file") or {}
            rows.append((report.get("generated_at_utc"), verdict_value,
                         report.get("score"), file_info.get("name"),
                         str(path.parent)))
            if len(rows) >= limit:
                break
    if not rows:
        print("No past reports found under reports/. Next: run "
              "`lab.py check <file>` to create one.")
        return 0
    for when, verdict_value, score, name, bundle in rows:
        print(f"{when}  {str(verdict_value).upper():<12} score={score}  "
              f"{name}  ({bundle})")
    return 0


def cmd_memscan(file_path: Path, dry_run: bool = False) -> int:
    """String/IOC scan of a memory dump (from `lab.py memdump`).
    Volatility gives far deeper analysis; this is the no-install pass."""
    if dry_run:
        print(f"DRY RUN: would scan strings/IOCs in {file_path}; "
              "nothing was read.")
        return 0
    if not file_path.is_file():
        raise LabError(f"No such file: {file_path}. Next: create one with "
                       "`lab.py memdump <vm>` while the VM runs.")
    data = file_path.read_bytes()[:64 * 1024 * 1024]
    result = detection.analyze_sample(data, file_path.name)
    print(c_bold(f"Memory-dump scan: {file_path.name} "
                 f"({len(data)} bytes scanned)"))
    for finding in result["findings"][:40]:
        print(f"  [{finding['severity']}] {finding['title']}: "
              f"{finding['detail']} [{finding['evidence']}]")
    indicators = result["indicators"]
    for url in indicators["urls"][:20]:
        print(f"  URL: {detection.defang(url)}")
    for ip in indicators["ips"][:20]:
        print(f"  IP: {detection.defang(ip)}")
    vol = shutil.which("vol") or shutil.which("volatility3") \
        or shutil.which("volatility")
    if vol:
        print(f"Volatility found ({vol}). Deeper: "
              f"{vol} -f {file_path} windows.pslist / windows.netscan / "
              "windows.malfind")
    else:
        print("Volatility not installed (optional, deeper analysis): "
              "pip install volatility3, then "
              f"vol -f {file_path} windows.pslist")
    return 0


def cmd_sinkhole(args: argparse.Namespace) -> int:
    """Mini fake-internet sinkhole (DNS + HTTP logging responders).
    Localhost by default; never expose on a public interface."""
    if args.dry_run:
        print(f"DRY RUN: would run sinkhole DNS :{args.dns_port} + HTTP "
              f":{args.http_port} on {args.bind} for {args.duration}s; "
              "nothing was started.")
        return 0
    log_path = args.log or (ROOT / "captures" /
                            f"sinkhole-{datetime.now().strftime('%Y%m%d-%H%M%S')}.jsonl")
    log_path.parent.mkdir(parents=True, exist_ok=True)
    print(c_bold(f"Sinkhole on {args.bind} DNS:{args.dns_port} "
                 f"HTTP:{args.http_port} for {args.duration}s"))
    print("Point the simulated-internet VM's DNS at this host (host-only "
          "adapter). Ctrl+C stops. Log: " + str(log_path))
    try:
        events = sinkhole_module.run_sinkhole(
            bind=args.bind, dns_port=args.dns_port,
            http_port=args.http_port, duration_s=args.duration,
            log_path=log_path, allow_nonlocal=args.allow_nonlocal)
    except ValueError as exc:
        raise LabError(str(exc)) from exc
    print(f"Sinkhole stopped. {len(events)} event(s) logged to {log_path}")
    for event in events[:30]:
        print(f"  {event}")
    audit_log().log("sinkhole", events=len(events), log=str(log_path))
    return 0


def cmd_panel(lab: "Lab", config: LabConfig, args: argparse.Namespace) -> int:
    """Localhost-only web control panel (127.0.0.1, enforced)."""
    if args.dry_run:
        print(f"DRY RUN: would serve the control panel on "
              f"127.0.0.1:{args.port}; nothing was started.")
        return 0

    def _status():
        return {"version": __version__, "vm_prefix": config.vm_prefix,
                "pc_prefix": config.pc_vm_prefix,
                "default_network": config.default_network}

    def _reports():
        rows = []
        reports_dir = ROOT / "reports"
        if reports_dir.is_dir():
            for path in sorted(reports_dir.glob("*/report.json"),
                               key=lambda p: p.stat().st_mtime,
                               reverse=True)[:50]:
                try:
                    report = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                rows.append({"verdict": report.get("verdict"),
                             "score": report.get("score"),
                             "file": (report.get("file") or {}).get("name"),
                             "bundle": str(path.parent),
                             "generated_at_utc":
                                 report.get("generated_at_utc")})
        return rows

    def _check(path):
        target = Path(str(path))
        if not target.is_file():
            raise ValueError(f"No such file: {path}")
        triage_result, scanners, digest = _analyze_file(
            config, target, use_clamav=True, use_vt=True, use_mb=False)
        report = verdict.build_verdict(
            file_identity={"name": target.name,
                           "size": target.stat().st_size, "sha256": digest},
            triage=triage_result, scanners=scanners)
        bundle = ROOT / "reports" / f"panel-{digest[:12]}"
        verdict.write_report_bundle(report, bundle)
        _write_ioc_exports(report, bundle)
        return {"verdict": report["verdict"], "score": report["score"],
                "reasons": report["reasons"], "bundle": str(bundle)}

    callbacks = {
        "status": _status,
        "reports": _reports,
        "layers": lambda vm: lab.layers_report(
            vm if vm.startswith(config.vm_prefix)
            else config.vm_prefix + vm),
        "check": _check,
        "tripwire": lambda vm, level: lab.tripwire(
            vm if vm.startswith(config.vm_prefix)
            else config.vm_prefix + vm, int(level),
            "web panel tripwire"),
        "tools": lambda: {"version": __version__},
    }
    print(c_bold(f"Control panel: http://127.0.0.1:{args.port} "
                 "(localhost only, Ctrl+C stops)"))
    web_panel.serve("127.0.0.1", args.port, callbacks)
    return 0


# ----------------------------------------------------------------------
# Tuning presets + host sizing
# ----------------------------------------------------------------------

TUNE_PROFILES = {
    "performance": {
        "description": "Max guest speed: Hyper-V paravirt (Windows), "
                       "nested paging, large pages, 3D on.",
        "modifyvm": ["--paravirtprovider", "hyperv", "--nestedpaging", "on",
                     "--largepages", "on", "--vtxvpid", "on",
                     "--accelerate-3d", "on", "--vram", "256",
                     "--graphicscontroller", "vboxsvga"],
    },
    "balanced": {
        "description": "Good speed, low risk: default paravirt, nested "
                       "paging, 128MB VRAM, 3D off.",
        "modifyvm": ["--paravirtprovider", "default", "--nestedpaging", "on",
                     "--vram", "128", "--graphicscontroller", "vboxsvga",
                     "--accelerate-3d", "off", "--audio-in", "off",
                     "--vrde", "off"],
    },
    "stealth-lab": {
        "description": "Lab analysis: paravirt none (no hypervisor CPUID "
                       "leaf), modest VRAM, 3D off. Slower, less visible.",
        "modifyvm": ["--paravirtprovider", "none", "--nestedpaging", "on",
                     "--vram", "64", "--graphicscontroller", "vboxsvga",
                     "--accelerate-3d", "off", "--audio-enabled", "off",
                     "--audio-in", "off", "--vrde", "off",
                     "--usb-ohci", "off", "--usb-ehci", "off",
                     "--usb-xhci", "off", "--clipboard-mode", "disabled",
                     "--drag-and-drop", "disabled"],
    },
    "pc": {
        "description": "Daily-driver PC: Hyper-V paravirt for Windows "
                       "performance, 3D on, 256MB VRAM, HD audio, xHCI.",
        "modifyvm": ["--paravirtprovider", "hyperv", "--nestedpaging", "on",
                     "--largepages", "on", "--accelerate-3d", "on",
                     "--vram", "256", "--graphicscontroller", "vboxsvga",
                     "--audio-enabled", "on", "--usb-xhci", "on"],
    },
}


def host_sizing() -> dict:
    """Detect host RAM/CPU/disk with stdlib only and recommend guest
    sizing that leaves the host >=4GB and <=half the CPUs."""
    cpus = os.cpu_count() or 2
    total_ram_mb = None
    try:
        if hasattr(os, "sysconf") and "SC_PHYS_PAGES" in os.sysconf_names:
            total_ram_mb = (os.sysconf("SC_PHYS_PAGES")
                            * os.sysconf("SC_PAGE_SIZE") / (1024 * 1024))
    except (OSError, ValueError):
        pass
    if total_ram_mb is None and os.name == "nt":
        try:
            import ctypes
            class _MemStatus(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong),
                            ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong),
                            ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong),
                            ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong),
                            ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
            status = _MemStatus()
            status.dwLength = ctypes.sizeof(_MemStatus)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status))
            total_ram_mb = status.ullTotalPhys / (1024 * 1024)
        except Exception:
            total_ram_mb = None
    try:
        free_disk_mb = shutil.disk_usage(ROOT).free / (1024 * 1024)
    except OSError:
        free_disk_mb = None
    recommended_cpus = max(1, cpus // 2)
    recommended_ram = None
    if total_ram_mb:
        recommended_ram = int(max(2048, min(16384, total_ram_mb - 4096)))
    return {"host_cpus": cpus, "host_ram_mb": total_ram_mb,
            "free_disk_mb": free_disk_mb,
            "recommended_guest_cpus": recommended_cpus,
            "recommended_guest_ram_mb": recommended_ram}


def cmd_tune(lab: "Lab", name: str, profile: str,
             dry_run: bool = False) -> int:
    """Apply a documented tuning preset. Never touches shared
    folders/clipboard/network on lab VMs."""
    if name.startswith(lab.config.pc_vm_prefix):
        lab.require_pc_vm(name)
        is_pc = True
    else:
        if not name.startswith(lab.config.vm_prefix):
            name = lab.config.vm_prefix + name
        lab.require_lab_vm(name)
        is_pc = False
    preset = TUNE_PROFILES[profile]
    sizing = host_sizing()
    print(c_bold(f"Tuning {name} with profile {profile!r}"))
    print(f"  {preset['description']}")
    print(f"  Host: {sizing['host_cpus']} CPUs, "
          f"{int(sizing['host_ram_mb']) if sizing['host_ram_mb'] else '?'} MB RAM, "
          f"{int(sizing['free_disk_mb']) if sizing['free_disk_mb'] else '?'} MB free disk")
    print(f"  Recommended guest sizing: <= {sizing['recommended_guest_cpus']} CPUs, "
          f"<= {sizing['recommended_guest_ram_mb']} MB RAM "
          "(leaves host >=4GB; overcommitting makes both slow)")
    if profile == "performance" or profile == "pc":
        print(c_warn("  3D acceleration can glitch on some host GPUs; "
                     "if the guest display corrupts, re-tune balanced."))
    if not is_pc and profile in {"performance", "pc"}:
        print(c_warn("  NOTE: Hyper-V paravirt exposes a hypervisor "
                     "interface samples can detect. For malware "
                     "analysis prefer --profile stealth-lab."))
    if not dry_run:
        info = parse_machine_info(
            lab.vbox.run("showvminfo", name, "--machinereadable"))
        if info.get("VMState") not in {"poweroff", "saved", "aborted"}:
            raise LabError(f"Stop {name} first, then tune. Next: "
                           f"`lab.py stop {name}` (lab) or "
                           f"`lab.py pc stop {name}` (PC).")
        snapshots = [k for k in info if k.startswith("SnapshotName")]
        if len(snapshots) > 5:
            print(c_warn(f"  {len(snapshots)} snapshots: long chains slow "
                         "the VM and eat disk. Delete old ones or clone "
                         "fresh to compact."))
    lab.vbox.run("modifyvm", name, *preset["modifyvm"])
    # Windows 11 guest essentials, harmless for other guests.
    lab.vbox.run("modifyvm", name, "--firmware", "efi", "--ioapic", "on",
                 "--pae", "on", "--nested-hw-virt", "off")
    lab._log("tune", name=name, profile=profile)
    if dry_run:
        print("DRY RUN: nothing was changed.")
    else:
        print(c_ok(f"Tuned {name} ({profile}). Shared folders/clipboard/"
                   "network were NOT changed."))
    return 0



def cmd_canary(config: LabConfig, dry_run: bool = False) -> int:
    if dry_run:
        print("DRY RUN: would run the evidence-pipeline canary (writes a "
              "canary run into the evidence store); nothing was written.")
        return 0
    store = evidence_store(config)
    record = evidence.run_canary(store)
    audit_log().log("canary", run_id=record["run_id"], passed=record["canary_passed"])
    print(json.dumps(record, indent=2))
    if not record["canary_passed"]:
        print("ERROR: canary did not pass — evidence pipeline is not trustworthy right now", file=sys.stderr)
        return 1
    print("Canary passed: evidence hashing/recording pipeline works end to end.")
    return 0


def cmd_evidence_status(config: LabConfig) -> int:
    # Read-only: don't create evidence/ just to report that it's empty.
    if (ROOT / "evidence").exists():
        store = evidence_store(config)
        run_ids = store.run_ids()
        total = store.total_bytes()
    else:
        run_ids, total = [], 0
    print(f"Evidence root: {ROOT / 'evidence'}")
    print(f"Runs: {len(run_ids)} / {config.evidence_max_runs}")
    print(f"Total bytes: {total} / {config.evidence_max_total_mb * 1024 * 1024}")
    for run_id in run_ids[-10:]:
        print(f"  {run_id}")
    if len(run_ids) > 10:
        print(f"  ... and {len(run_ids) - 10} more")
    return 0


def cmd_verify_isolation(lab: "Lab") -> int:
    report = lab.isolation_report()
    if not report:
        print("No VM manifests found under runs/ -- nothing to check.")
        return 0
    any_concerns = False
    for entry in report:
        if entry["clean"]:
            print(c_ok(f"{entry['name']}: clean (purpose={entry['purpose']}, "
                        f"network={entry['network_profile']}/{entry['network_risk']})"))
        else:
            any_concerns = True
            print(c_warn(f"{entry['name']}: purpose={entry['purpose']}, "
                          f"network={entry['network_profile']}/{entry['network_risk']}"))
            for concern in entry["concerns"]:
                print(c_warn(f"    - {concern}"))
    print()
    if any_concerns:
        print("Flagged items reflect what create() actually recorded for each VM -- "
              "not necessarily wrong (purpose=testing loosens some of this on purpose), "
              "but worth a second look if it wasn't the intent.")
    else:
        print(c_ok("All VMs match the default locked-down data-channel/network posture."))
    return 0


def cape_config(config: LabConfig) -> cape_client.CapeConfig:
    if not config.cape_base_url:
        raise LabError("Set cape_base_url in config.json first (a separate, dedicated CAPEv2 host)")
    return cape_client.CapeConfig(
        base_url=config.cape_base_url,
        api_key_env=config.cape_api_key_env,
        timeout_s=config.cape_timeout_s,
        verify_tls=config.cape_verify_tls,
    )


def _cape_tasks_dir() -> Path:
    target = ROOT / "cape_tasks"
    target.mkdir(exist_ok=True)
    return target


def _write_cape_task(record: dict) -> None:
    path = _cape_tasks_dir() / f"{record['task_id']}.json"
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")


def _submission_options(args: argparse.Namespace) -> cape_client.SubmissionOptions:
    return cape_client.SubmissionOptions(
        package=getattr(args, "package", None),
        timeout=getattr(args, "timeout", None),
        priority=getattr(args, "priority", None),
        options=getattr(args, "options", None),
        machine=getattr(args, "machine", None),
    )


def cmd_cape_submit(config: LabConfig, file_path: Path, note: str,
                    args: argparse.Namespace, dry_run: bool = False) -> int:
    if dry_run:
        host = config.cape_base_url or "(cape_base_url not configured)"
        print(f"DRY RUN: would submit {file_path} to the CAPEv2 host at {host} "
              "for detonation and record the task locally; nothing was submitted.")
        return 0
    try:
        record = cape_client.submit_sample(
            cape_config(config), file_path, note=note, submission=_submission_options(args)
        )
    except cape_client.CapeError as exc:
        raise LabError(str(exc)) from exc
    _write_cape_task(record)
    audit_log().log("cape_submit", task_id=record["task_id"], sha256=record["sha256"],
                     package=record.get("package"), machine=record.get("machine"))
    print(json.dumps(record, indent=2))
    return 0


def cmd_cape_submit_url(config: LabConfig, url: str, note: str,
                        args: argparse.Namespace, dry_run: bool = False) -> int:
    if dry_run:
        host = config.cape_base_url or "(cape_base_url not configured)"
        print(f"DRY RUN: would submit URL {url} to the CAPEv2 host at {host} "
              "for detonation and record the task locally; nothing was submitted.")
        return 0
    try:
        record = cape_client.submit_url(
            cape_config(config), url, note=note, submission=_submission_options(args)
        )
    except cape_client.CapeError as exc:
        raise LabError(str(exc)) from exc
    _write_cape_task(record)
    audit_log().log("cape_submit_url", task_id=record["task_id"],
                     package=record.get("package"), machine=record.get("machine"))
    print(json.dumps(record, indent=2))
    return 0


def cmd_cape_status(config: LabConfig, task_id: int, dry_run: bool = False) -> int:
    if dry_run:
        print(f"DRY RUN: would poll CAPE task {task_id} status and update its "
              "local record; nothing was polled or written.")
        return 0
    try:
        status = cape_client.get_status(cape_config(config), task_id)
    except cape_client.CapeError as exc:
        raise LabError(str(exc)) from exc
    path = ROOT / "cape_tasks" / f"{task_id}.json"
    if path.exists():
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            print(f"WARNING: local CAPE task record {path} is malformed ({exc}); "
                  "leaving it untouched.", file=sys.stderr)
            record = None
        if isinstance(record, dict):
            record["status"] = status["status"]
            path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        elif record is not None:
            print(f"WARNING: local CAPE task record {path} is not a JSON object; "
                  "leaving it untouched.", file=sys.stderr)
    audit_log().log("cape_status", task_id=task_id, status=status["status"])
    print(json.dumps(status, indent=2))
    return 0


def cmd_cape_report(config: LabConfig, task_id: int, dry_run: bool = False) -> int:
    dest = ROOT / "reports" / f"cape-{task_id}.json"
    if dry_run:
        print(f"DRY RUN: would fetch the CAPE report for task {task_id} into "
              f"{dest}; nothing was fetched or written.")
        return 0
    try:
        cape_client.get_report(cape_config(config), task_id, dest)
    except cape_client.CapeError as exc:
        raise LabError(str(exc)) from exc
    audit_log().log("cape_report", task_id=task_id, dest=str(dest))
    print(dest)
    return 0


def cmd_cape_list() -> int:
    # Read-only: never create cape_tasks/ just to list it, and a malformed
    # local record is skipped-and-reported, not a crash.
    tasks_dir = ROOT / "cape_tasks"
    records = sorted(tasks_dir.glob("*.json")) if tasks_dir.exists() else []
    if not records:
        print("No local CAPE task records yet.")
        return 0
    for path in records:
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            print(f"WARNING: skipping malformed CAPE task record {path}: {exc}",
                  file=sys.stderr)
            continue
        if not isinstance(record, dict):
            print(f"WARNING: skipping malformed CAPE task record {path}: "
                  "not a JSON object", file=sys.stderr)
            continue
        subject = record.get("url") or record.get("original_name", "unknown")
        sha = record.get("sha256")
        fingerprint = sha[:12] if isinstance(sha, str) and sha else "(url)"
        print(f"{record.get('task_id', path.stem)}\t{record.get('status', 'unknown')}"
              f"\t{fingerprint}\t{subject}")
    return 0


def _status_row(label: str, value: str, width: int = 20) -> str:
    # Pad the plain label text first, then color it -- padding a
    # color-wrapped string would count the invisible ANSI escape bytes as
    # width and break alignment whenever color is enabled.
    return f"  {c_dim((label + ':').ljust(width))} {value}"


def trust_label(name: str, config: LabConfig) -> tuple[str, str]:
    """Qubes-style compartment label for a VM name.

    red/untrusted = disposable lab clone (samples live here),
    green/trusted = normal-PC daily driver, yellow/template = base
    image that must stay clean and never browse or run samples.
    """
    if name.startswith(config.pc_vm_prefix):
        return ("green", "trusted PC")
    if name.startswith(config.vm_prefix):
        return ("red", "untrusted lab")
    bases = {config.base_vm}
    for image in (config.base_images or {}).values():
        if isinstance(image, dict) and isinstance(image.get("vm"), str):
            bases.add(image["vm"])
    lowered = name.lower()
    if name in bases or "base" in lowered or "template" in lowered:
        return ("yellow", "template")
    return ("gray", "unknown")


TRUST_LEGEND = ("Trust: RED untrusted lab (samples) | "
                "YELLOW template/base (keep clean, never browse) | "
                "GREEN trusted PC (everyday, never samples) | "
                "host = dom0-like (never run samples here)")


def cmd_status(config: LabConfig) -> int:
    """One-screen dashboard -- what's configured, what's connected, what's
    been happening -- so you don't have to remember which command shows what."""
    vbox_path = None
    for candidate in (config.vboxmanage, "VBoxManage"):
        if not candidate:
            continue
        if shutil.which(candidate):
            vbox_path = shutil.which(candidate)
            break
        if Path(candidate).exists():
            vbox_path = candidate
            break

    print_banner()
    print(c_dim("                                              one-screen status"))
    print()
    print(c_dim("-" * 46))
    print(_status_row("VBoxManage", c_ok("found at " + vbox_path) if vbox_path
                       else c_bad("NOT FOUND") + c_dim(" -- see `lab.py doctor`")))

    try:
        profile = network_profiles.resolve_profile(config.default_network)
        print(_status_row("Default network", f"{profile.name} ({c_risk(profile.risk)} risk)"))
    except network_profiles.UnknownProfileError:
        print(_status_row("Default network",
                           c_bad(f"{config.default_network!r} INVALID") + c_dim(" -- see `lab.py network-profiles`")))

    print(_status_row("CAPE host", c_ok(config.cape_base_url) if config.cape_base_url else c_dim("not configured")))
    print(_status_row("Notifications", c_ok("configured") if config.notify_webhook_url else c_dim("not configured")))
    print(_status_row("INetSim host", c_ok(config.inetsim_host) if config.inetsim_host else c_dim("not configured")))

    yara_path = triage.resolve_yara()
    print(_status_row("YARA CLI", c_ok("found at " + yara_path) if yara_path
                       else c_warn("not found") + c_dim(" -- triage skips YARA scans")))

    try:
        run_count, mb = _evidence_usage(config)
        print(_status_row("Evidence store", f"{run_count}/{config.evidence_max_runs} runs, "
                                             f"{mb:.1f}/{config.evidence_max_total_mb} MB"))
    except evidence.EvidenceError as exc:
        print(_status_row("Evidence store", c_bad(f"error reading it ({exc})")))

    cape_dir = ROOT / "cape_tasks"
    cape_tasks = list(cape_dir.glob("*.json")) if cape_dir.exists() else []
    print(_status_row("Local CAPE tasks", str(len(cape_tasks))))

    # Only this lab's VM manifests count -- runs/ also holds
    # benchmark-*.json results, which are not VMs. Malformed manifests are
    # reported, not counted and not fatal.
    entries, problems = Lab(config, VBox("VBoxManage", dry_run=True)).manifest_scan()
    print(_status_row("Lab VMs created", str(len(entries))))
    print(c_dim(TRUST_LEGEND))
    for entry in entries:
        color, label = trust_label(entry["name"], config)
        print(f"  [{color.upper()}] {entry['name']} -- {label}")
    if problems:
        print(_status_row("Malformed manifests",
                          c_warn(f"{len(problems)} skipped: "
                                 + ", ".join(pr["path"].name for pr in problems))))

    recent = _audit_tail(5)
    print()
    print(c_label(f"Recent activity") + c_dim(f" (last {len(recent)})"))
    print(c_dim("-" * 46))
    if not recent:
        print(c_dim("  (none yet)"))
    for entry in recent:
        print(f"  {c_dim(entry.get('utc', '?'))}  {entry.get('action', '?')}")
    print()
    print(c_dim("Tip: `lab.py dashboard` renders this as a browser page you can share."))
    return 0


def gather_dashboard_data(config: LabConfig, probe_live_state: bool = True) -> dict:
    """Collect the same facts `cmd_status` prints, shaped for
    `dashboard_html.render_dashboard()`. Degrades gracefully with no
    VirtualBox installed: live VM state just comes back "unknown" instead
    of failing the whole command -- the manifest data (what `create` wrote)
    is still useful on its own."""
    vbox_path = None
    for candidate in (config.vboxmanage, "VBoxManage"):
        if not candidate:
            continue
        if shutil.which(candidate):
            vbox_path = shutil.which(candidate)
            break
        if Path(candidate).exists():
            vbox_path = candidate
            break

    try:
        profile = network_profiles.resolve_profile(config.default_network)
        default_network, default_network_risk = profile.name, profile.risk
    except network_profiles.UnknownProfileError:
        default_network, default_network_risk = config.default_network, ""

    yara_path = triage.resolve_yara()
    clamav_path = clamav_scan.resolve_clamscan()

    evidence_runs = evidence_mb = 0.0
    evidence_runs_quota, evidence_mb_quota = config.evidence_max_runs, config.evidence_max_total_mb
    try:
        evidence_runs, evidence_mb = _evidence_usage(config)
    except evidence.EvidenceError:
        pass

    vms: list[dict] = []
    manifest_warnings: list[str] = []
    runs_dir = ROOT / "runs"
    if runs_dir.exists():
        live_states: dict[str, str] = {}
        if probe_live_state and vbox_path:
            try:
                vbox = VBox(vbox_path, dry_run=False)
                output = vbox.run("list", "vms")
                names = re.findall(r'^"([^"]+)"\s+\{[^}]+\}', output, re.MULTILINE)
                for name in names:
                    try:
                        info = parse_machine_info(vbox.run("showvminfo", name, "--machinereadable"))
                        live_states[name] = info.get("VMState", "unknown")
                    except LabError:
                        continue
            except LabError:
                pass
        # The isolation report already knows how to compute concerns from a
        # manifest -- reuse it so the dashboard and `verify-isolation` stay
        # in lockstep rather than reinventing the rules on both sides.
        isolation_lookup: dict[str, list[str]] = {}
        try:
            placeholder_vbox = VBox("VBoxManage", dry_run=True)
            for entry in Lab(config, placeholder_vbox).isolation_report():
                isolation_lookup[entry["name"]] = entry.get("concerns") or []
        except LabError:
            pass
        # Malformed manifests are skipped and reported in
        # manifest_warnings; field-level type problems are sanitized so
        # the HTML renderer only ever sees the shapes it expects.
        lab = Lab(config, VBox("VBoxManage", dry_run=True))
        entries, problems = lab.manifest_scan()
        for problem in problems:
            manifest_warnings.append(
                f"{problem['path'].name}: {problem['error']}")
        for entry in entries:
            data = dict(entry["data"])
            name = entry["name"]
            if "name" in data and not isinstance(data["name"], str):
                manifest_warnings.append(f"{entry['path'].name}: 'name' is not a string")
            channels = data.get("data_channels", {})
            if not isinstance(channels, dict):
                manifest_warnings.append(
                    f"{entry['path'].name}: 'data_channels' is not an object")
                channels = {}
            profile_name = data.get("network_profile")
            if profile_name is not None and not isinstance(profile_name, str):
                manifest_warnings.append(
                    f"{entry['path'].name}: 'network_profile' is not a string")
                profile_name = None
            created = data.get("created_utc")
            if created is not None and not isinstance(created, str):
                manifest_warnings.append(
                    f"{entry['path'].name}: 'created_utc' is not a string")
                created = None
            purpose = data.get("purpose", "analysis")
            if not isinstance(purpose, str):
                manifest_warnings.append(f"{entry['path'].name}: 'purpose' is not a string")
                purpose = "unknown"
            data.update({
                "name": name,
                "data_channels": channels,
                "network_profile": profile_name,
                "created_utc": created,
                "purpose": purpose,
            })
            vms.append({
                **data,
                "name": name,
                "state": live_states.get(name, "unknown"),
                "isolation_concerns": isolation_lookup.get(name, []),
                "trust": trust_label(name, config)[0],
                "trust_label": trust_label(name, config)[1],
            })

    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "vboxmanage_found": vbox_path is not None,
        "vboxmanage_path": vbox_path,
        "default_network": default_network,
        "default_network_risk": default_network_risk,
        "cape_host": config.cape_base_url,
        "notify_configured": bool(config.notify_webhook_url),
        "inetsim_host": config.inetsim_host,
        "yara_found": yara_path is not None,
        "yara_path": yara_path,
        "clamav_found": clamav_path is not None,
        "clamav_path": clamav_path,
        "vt_configured": bool(config.vt_api_key),
        "evidence_runs": evidence_runs,
        "evidence_runs_quota": evidence_runs_quota,
        "evidence_mb": evidence_mb,
        "evidence_mb_quota": evidence_mb_quota,
        "vms": vms,
        "network_profiles": [
            {"name": p.name, "risk": p.risk, "requires_capture": p.requires_capture, "description": p.description}
            for p in network_profiles.PROFILES.values()
        ],
        "recent_activity": _audit_tail(15),
        "manifest_warnings": manifest_warnings,
    }


def cmd_dashboard(config: LabConfig, out_path: Path | None, open_browser: bool,
                  dry_run: bool = False) -> int:
    """Render the status dashboard as a self-contained HTML file. Works
    without VirtualBox installed (live VM state just shows "unknown")
    since it's often useful to check the lab's config/evidence/audit state
    from a machine that doesn't have VBoxManage at all."""
    target = out_path or (ROOT / "dashboard.html")
    if dry_run:
        print(f"DRY RUN: would render the status dashboard to {target}"
              + (" and open it in a browser" if open_browser else "")
              + "; nothing was written or opened.")
        return 0
    data = gather_dashboard_data(config)
    html_text = dashboard_html.render_dashboard(data)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(html_text, encoding="utf-8")
    print(c_ok(f"Wrote {target}"))
    print(c_dim(f"  {len(data['vms'])} VM(s), {len(data['recent_activity'])} recent event(s)"))
    if open_browser:
        import webbrowser
        webbrowser.open(target.resolve().as_uri())
    return 0


def cmd_menu(dry_run: bool = False, config_path: Path | None = None) -> int:
    """Interactive, categorized menu -- browse what's available instead of
    memorizing every subcommand and its flags. Delegates every choice back
    to main() so the menu can never drift out of sync with real behavior."""
    categories: list[tuple[str, list[tuple[str, str, list[str]]]]] = [
        ("Test a file (start here)", [
            ("check", "Malicious-findings verdict report, no VM (never executes it)", ["file_path"]),
            ("run", "Test it in a clean VM + capture + verdict report bundle", ["file_path"]),
            ("pcap-summary", "Summarize a packet capture (DNS/HTTP/TLS/flows)", ["pcap_path"]),
            ("layers", "Grade every protection layer for a lab VM", ["name"]),
            ("tripwire", "Contain a lab VM now (disconnect + pause)", ["name"]),
            ("tools", "Which scanners/tools are ready", []),
            ("guide", "Quick-start guide (full guide: docs/USER_GUIDE.md)", []),
            ("history", "Search past verdict reports", []),
            ("tune", "Apply a VM tuning preset (balanced)", ["name"]),
            ("panel", "Localhost web control panel", []),
            ("sinkhole", "Mini fake-internet sinkhole (5 min)", []),
        ]),
        ("Normal PC mode (everyday computer, NOT for samples)", [
            ("pc", "PC VM commands: pc create/start/stop/snapshot/status "
                   "(type the action at the prompt, e.g. 'status PC-daily')",
             ["pc_action_and_name"]),
        ]),
        ("Review", [
            ("status", "One-screen dashboard of this lab's state", []),
            ("dashboard", "Render a browser-viewable HTML status dashboard", []),
            ("audit", "Show recent audit-log entries", []),
            ("doctor", "Check VBoxManage and basic setup", []),
            ("setup", "Guided first-run setup (config.json, optional VirusTotal key)", []),
            ("list", "List this lab's VMs", []),
        ]),
        ("VM lifecycle", [
            ("create", "Create a new VM from a base image", ["name"]),
            ("base-images", "List named base images (win11/win10/ubuntu/...)", []),
            ("start", "Start a VM", ["name"]),
            ("stop", "Stop a VM", ["name"]),
            ("snapshot", "Take a snapshot", ["name", "snapshot"]),
            ("restore", "Restore a snapshot", ["name", "snapshot"]),
            ("report", "Show a VM's info", ["name"]),
            ("destroy", "Permanently delete a VM", ["name"]),
            ("gc", "List (and optionally destroy) VMs past retention", []),
            ("panic", "Kill switch: force-poweroff every lab VM, no confirmation", []),
            ("watch", "Poll a VM; --auto-panic powers it off if it goes 'stuck'", ["name"]),
        ]),
        ("Network, capture & hardening", [
            ("network-profiles", "List network egress profiles and their risk", []),
            ("capture-start", "Start a packet capture on a VM", ["name"]),
            ("capture-stop", "Stop a packet capture on a VM", ["name"]),
            ("harden", "Spoof common VirtualBox fingerprints on a (stopped) VM", ["name"]),
            ("vrde", "Toggle RDP (remote desktop) on/off for a stopped VM", ["name", "state"]),
            ("memdump", "Dump a running VM's RAM for Volatility analysis", ["name"]),
            ("memscan", "Scan a running VM's RAM for malware strings / rules", ["name"]),
            ("inetsim", "Start/stop/check the INetSim fake-internet VM over SSH", ["action"]),
            ("benchmark", "Time snapshot/restore/start/stop against a VM (perf gate)", ["name"]),
        ]),
        ("Evidence intake (no execution)", [
            ("hash", "Hash a file without executing it", ["file_path"]),
            ("quarantine", "Pull a suspicious file out of circulation (.vir + read-only + zip)", ["file_path"]),
            ("triage", "Static triage: type, entropy, URLs/IPs, PE overview, hashes", ["file_path"]),
            ("stage-iso", "Build a read-only ISO of a file for attaching to a VM", ["source"]),
            ("attach-iso", "Attach a staged ISO to a VM's optical drive", ["name", "iso_path"]),
            ("transfer-in", "Consent-gated host->VM transfer: confirm, stage, attach, notify", ["source", "vm_name"]),
            ("canary", "Run the harmless evidence-pipeline smoke test", []),
            ("evidence-status", "Show evidence store usage", []),
            ("verify-isolation", "Check each VM's recorded data-channel/network posture", []),
        ]),
        ("Dedicated CAPEv2 host", [
            ("cape-submit", "Submit a file for detonation", ["file_path"]),
            ("cape-submit-url", "Submit a URL for detonation", ["url"]),
            ("cape-status", "Check a task's status", ["task_id"]),
            ("cape-report", "Fetch a task's JSON report", ["task_id"]),
            ("cape-summary", "Summarize an already-fetched report", ["task_id"]),
            ("cape-list", "List local CAPE task records", []),
        ]),
    ]

    dry_run_mode = dry_run
    first_time_through = True
    while True:
        flat: list[str] = []
        mode_label = c_warn("ON (nothing will actually run)") if dry_run_mode else c_ok("OFF (commands run for real)")
        if first_time_through:
            print_banner()
            first_time_through = False
        print(f"\n{c_dim('dry-run:')} {mode_label}")
        print(c_dim(TRUST_LEGEND))
        for category, items in categories:
            print(f"\n{c_label(category)}")
            for cmd_name, desc, _ in items:
                flat.append(cmd_name)
                # Pad to 18 *visible* chars, then color -- padding the
                # already-colored string would count invisible ANSI bytes
                # as width and misalign every row once color is enabled.
                colored_name = c_bold(cmd_name.ljust(18))
                print(f"  {c_dim(f'{len(flat):2d}.')} {colored_name} {c_dim(desc)}")
        print(f"\n  {c_dim('98.')} Toggle dry-run mode")
        print(f"   {c_dim('0.')} Quit")
        try:
            choice = input("\nChoose a number: ").strip()
        except EOFError:
            return 0
        if choice in ("", "0", "q", "quit"):
            return 0
        if choice == "98":
            dry_run_mode = not dry_run_mode
            continue
        try:
            number = int(choice)
        except ValueError:
            print("Not a valid choice.")
            continue
        # Explicit range check: a negative number must not wrap around
        # through Python's negative indexing and dispatch a command from
        # the end of the list (e.g. -1 used to select the last entry).
        if not 1 <= number <= len(flat):
            print("Not a valid choice.")
            continue
        selected = flat[number - 1]

        positional: list[str] = []
        for _, items in categories:
            for cmd_name, _, args_needed in items:
                if cmd_name == selected:
                    positional = args_needed
                    break

        argv = (["--dry-run"] if dry_run_mode else []) + [selected]
        menu_pc = selected == "pc"
        try:
            for arg_name in positional:
                value = input(f"  {arg_name}: ").strip()
                if menu_pc:
                    argv.extend(value.split())
                else:
                    argv.append(value)
            if selected == "tripwire":
                argv += ["--level", "2", "--reason", "menu tripwire"]
            if selected == "tune":
                argv += ["--profile", "balanced"]
            if selected == "destroy":
                # Destroy is permanent: the menu must confirm explicitly
                # and only then dispatch with --yes. Anything other than
                # an affirmative answer cancels without dispatching.
                vm_name = argv[-1] if len(argv) > 1 else ""
                answer = input(
                    f"  Permanently destroy {vm_name!r}? This cannot be "
                    "undone. Type 'yes' to confirm: ").strip().lower()
                if answer not in {"y", "yes"}:
                    print("Destroy cancelled -- nothing was changed.")
                    continue
                argv.append("--yes")
        except EOFError:
            continue
        if config_path is not None:
            argv += ["--config", str(config_path)]

        print()
        try:
            main(argv)
        except LabError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
        except SystemExit:
            pass
        try:
            input("\nPress Enter to continue...")
        except EOFError:
            return 0


def cmd_shell(config_path: Path | None = None) -> int:
    """Interactive shell (REPL) for sandbox-lab. Read a line, run it
    through main() as if it were typed at the shell, print the exit
    code, loop. Saves typing ``python3 lab.py`` / ``.\\lab.exe`` every
    time when doing a lot of back-to-back operations on the lab.

    Features:
      - ``help``                    — print a short command list
      - ``help <command>``          — delegate to ``lab.py <command> --help``
      - ``<command> [args...]``     — run any lab.py subcommand
      - ``!<cmd>``                  — run a host shell command (careful)
      - ``exit`` / ``quit`` / Ctrl-D — leave the shell
      - History kept in-memory for the session (no readline dep)

    Deliberately minimal: no completion, no colours, no fancy prompt.
    This is a speed-up for interactive work, not a replacement for the
    shell you already have. All safety/isolation checks still run --
    the shell just dispatches to main() same as any other invocation.
    """
    print(f"sandbox-lab {__version__} interactive shell")
    print("Type `help` for command list, `exit` or Ctrl-D to quit.")
    print("Prefix a line with `!` to run a host shell command.")
    print("")
    history: list[str] = []
    while True:
        try:
            line = input("lab> ")
        except EOFError:
            print()  # newline after ^D
            return 0
        except KeyboardInterrupt:
            print("\n(use `exit` to leave)")
            continue
        line = line.strip()
        if not line:
            continue
        history.append(line)
        lower = line.lower()
        if lower in ("exit", "quit", ":q", ":wq"):
            return 0
        if lower == "help":
            print("Common commands:")
            print("  status             show lab status")
            print("  list               list lab VMs")
            print("  create NAME        linked-clone a new VM from base")
            print("  start NAME --gui   start a VM with a window")
            print("  stop NAME          power off a VM")
            print("  destroy NAME       delete a VM permanently")
            print("  check FILE         triage+scanner verdict on a file")
            print("  run FILE           full sandbox detonation")
            print("  panic              kill every running lab VM now")
            print("  doctor             health check + update hint")
            print("  update             check GitHub for newer release")
            print("")
            print("Run `help <command>` to see a command's full flags.")
            print("There are 100+ commands; `lab.py --help` lists all.")
            continue
        if lower.startswith("help "):
            _, _, what = line.partition(" ")
            return_code = main([what.strip(), "--help"])
            # argparse's --help returns 0 via SystemExit; main traps that
            # to an int. Report it but continue.
            _ = return_code
            continue
        if line.startswith("!"):
            # Host shell escape. Warn if it looks like something an
            # analysis command should do instead, but don't block.
            cmd = line[1:].strip()
            if not cmd:
                continue
            try:
                proc = subprocess.run(cmd, shell=True, check=False,
                                      encoding="utf-8", errors="replace")
                if proc.returncode != 0:
                    print(f"(host shell exit {proc.returncode})")
            except OSError as exc:
                print(f"(host shell error: {exc})")
            continue
        # A lab.py subcommand. Shlex-split so quoting is handled.
        try:
            argv = shlex.split(line)
        except ValueError as exc:
            print(f"(parse error: {exc})")
            continue
        if not argv:
            continue
        # Add --config if the user launched the shell with one
        if config_path is not None:
            argv = ["--config", str(config_path)] + argv
        try:
            code = main(argv)
            if code not in (0, None):
                print(f"(exit {code})")
        except SystemExit as exc:
            # argparse --help / invalid subcommand raises SystemExit
            if exc.code not in (0, None):
                print(f"(exit {exc.code})")
        except Exception as exc:
            print(f"(error: {exc})")


def cmd_bulk_run(lab: "Lab", config: LabConfig,
                 files: list[Path], folder: Path | None,
                 base_args: argparse.Namespace) -> int:
    """Sequential batch detonation: `run` every file in a folder or an
    explicit list, one at a time, each in its own fresh VM. Writes a
    combined summary at the end and returns the worst exit code
    encountered (so CI / scripts can gate on it).

    Deliberately sequential (not parallel): `run` needs a detonation
    VM with exclusive capture + tripwire state, and running two at
    once on the same host is hostile to both. For parallel throughput
    see the separate CAPEv2-host path.

    Each sample gets its own bundle directory under the given --out,
    plus the same evidence layout (manifest + reports + pcap + memdump
    + screenshot + recording).
    """
    targets = list(files)
    if folder is not None:
        if not folder.is_dir():
            raise LabError(f"No such folder: {folder}")
        targets.extend(sorted(p for p in folder.iterdir() if p.is_file()))
    if not targets:
        raise LabError("No files to run. Pass files or --folder DIR.")
    if len(targets) > 50:
        raise LabError(
            f"Batch capped at 50 samples (got {len(targets)}). "
            "A full detonation is expensive; split the list if you "
            "really need more.")
    out_base = base_args.out
    out_base.mkdir(parents=True, exist_ok=True)
    print(f"bulk-run: {len(targets)} sample(s) -> {out_base}")
    rows: list[dict] = []
    worst = 0
    for i, target in enumerate(targets, 1):
        bundle = out_base / f"{i:03d}-{target.stem}"
        print(c_bold(f"\n[{i}/{len(targets)}] {target.name} -> {bundle}"))
        # Build a per-sample args: reuse base_args but override file_path,
        # out, and name (unique per run so they don't clash).
        per_args = argparse.Namespace(**vars(base_args))
        per_args.file_path = target
        per_args.out = bundle
        per_args.name = f"{config.vm_prefix}bulk-{i:03d}"
        try:
            code = cmd_run(lab, config, per_args)
        except LabError as exc:
            print(c_bad(f"  ERROR: {exc}"))
            code = 1
        worst = max(worst, code or 0)
        rows.append({
            "index": i, "file": str(target),
            "bundle": str(bundle), "exit_code": code or 0,
        })
    # Summary
    print(c_bold("\nBatch summary"))
    for row in rows:
        verdict = "MALICIOUS" if row["exit_code"] == 2 else \
                  ("ERROR" if row["exit_code"] == 1 else "OK")
        print(f"  [{row['index']:>3}] {Path(row['file']).name:<40} {verdict}")
    summary_path = out_base / "bulk-summary.json"
    summary_path.write_text(
        json.dumps({
            "total": len(rows),
            "by_exit_code": {
                "0": sum(1 for r in rows if r["exit_code"] == 0),
                "1": sum(1 for r in rows if r["exit_code"] == 1),
                "2": sum(1 for r in rows if r["exit_code"] == 2),
            },
            "runs": rows,
        }, indent=2, default=str),
        encoding="utf-8")
    print(f"Combined summary: {summary_path}")
    return worst


def cmd_network_profiles() -> int:
    for profile in network_profiles.PROFILES.values():
        flag = " [requires active capture]" if profile.requires_capture else ""
        print(f"{profile.name} (risk: {profile.risk}){flag}")
        print(f"  {profile.description}")
    return 0


def cmd_base_images(config: LabConfig) -> int:
    images = config.base_images or {}
    if not isinstance(images, dict):
        raise LabError("base_images in config must be an object")
    if not images:
        print("No named base images configured. Add some to config.json, e.g.:")
        print(json.dumps({
            "base_images": {
                "win11": {"base_vm": "Win11Base", "base_snapshot": "clean"},
                "win10": {"base_vm": "Win10Base", "base_snapshot": "clean"},
                "ubuntu": {"base_vm": "UbuntuBase", "base_snapshot": "clean"},
            }
        }, indent=2))
        print(f"\nWithout one of these, `create` falls back to base_vm={config.base_vm!r} / "
              f"base_snapshot={config.base_snapshot!r}.")
        return 0
    print(f"{len(images)} named base image(s) in config.json:")
    for os_name, image in sorted(images.items(), key=lambda kv: str(kv[0])):
        if not isinstance(image, dict):
            print(f"  --os {os_name:<10} -> (malformed base_images entry: {image!r})")
            continue
        print(f"  --os {os_name:<10} -> {image.get('base_vm')} @ {image.get('base_snapshot')}")
    return 0


def cmd_triage(config: LabConfig, file_path: Path, yara_rules: Path | None,
                check_vt: bool, check_mb: bool, check_clamav: bool,
                dry_run: bool = False, html_out: bool = False,
                quiet: bool = False) -> int:
    if dry_run:
        extras = [name for name, wanted in (("VirusTotal lookup", check_vt),
                                            ("MalwareBazaar lookup", check_mb),
                                            ("ClamAV scan", check_clamav),
                                            ("HTML report", html_out)) if wanted]
        print(f"DRY RUN: would statically triage {file_path}"
              + (f" with {', '.join(extras)}" if extras else "")
              + f" and write a report under {ROOT / 'reports'}; "
              "nothing was scanned, looked up, or written.")
        return 0
    try:
        result = triage.triage_file(file_path, resolve_yara_rules(yara_rules))
        digest = evidence.sha256_file(file_path)
    except (triage.TriageError, FileNotFoundError) as exc:
        raise LabError(str(exc)) from exc
    result["sha256"] = digest
    if check_vt:
        if not config.vt_api_key:
            print("NOTE: --vt-lookup given but vt_api_key is not set in config.json "
                  "(run `lab.py setup` to add one); skipping.", file=sys.stderr)
        result["virustotal"] = vt_lookup.lookup_hash(digest, config.vt_api_key)
    if check_mb:
        # No-key path is normal here; mb_auth_key is only for a higher rate
        # limit, not a requirement. Still worth saying when it's absent so
        # a user stuck at the shared limit knows what they can do.
        if not config.mb_auth_key:
            print("NOTE: --mb-lookup running without mb_auth_key; shared rate limit applies. "
                  "Set mb_auth_key in config.json to raise it.", file=sys.stderr)
        result["malware_bazaar"] = malware_bazaar.lookup_hash(digest, config.mb_auth_key)
    if check_clamav:
        result["clamav"] = clamav_scan.scan_file(file_path)

    # Reuse the existing verdict pipeline so `triage` and `check` agree on
    # severity -- one scoring engine, surfaced consistently. Shape the raw
    # scanner dicts the way verdict._normalize_scanners expects (matches
    # the keys already used by check / verdict.render_html).
    scanners_for_verdict: dict = {}
    if "clamav" in result:
        scanners_for_verdict["clamav"] = result["clamav"]
    if "virustotal" in result:
        scanners_for_verdict["virustotal"] = result["virustotal"]
    if "malware_bazaar" in result:
        scanners_for_verdict["malwarebazaar"] = result["malware_bazaar"]
    try:
        v = verdict.build_verdict(
            file_identity={"name": file_path.name,
                            "size": file_path.stat().st_size,
                            "sha256": digest},
            triage=result,
            scanners=scanners_for_verdict,
        )
    except Exception:  # verdict mustn't crash triage -- degrade gracefully
        v = None

    target = ROOT / "reports" / f"triage-{digest[:12]}.json"
    target.parent.mkdir(exist_ok=True)
    target.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    audit_log().log("triage", sha256=digest, sniffed_type=result["sniffed_type"],
                     high_entropy=result["high_entropy"],
                     vt_malicious=result.get("virustotal", {}).get("malicious"),
                     mb_found=result.get("malware_bazaar", {}).get("found"),
                     clamav_infected=result.get("clamav", {}).get("infected"),
                     verdict=(v or {}).get("verdict"),
                     score=(v or {}).get("score"))

    # Human-readable summary at the top so a glance tells you the story.
    if v and isinstance(v, dict):
        label = str(v.get("verdict", "unknown")).upper()
        score = v.get("score", 0)
        color = {"MALICIOUS": c_bad, "SUSPICIOUS": c_warn,
                 "NO_FINDINGS": c_ok, "UNKNOWN": c_dim}.get(label, c_dim)
        print(c_bold("Triage verdict"))
        print(f"  Verdict: {color(label)}  Score: {c_bold(str(score))}/100 "
              f"(confidence: {v.get('confidence', '?')})")
        for r in (v.get("reasons") or [])[:3]:
            print(f"   - {c_dim(str(r))}")
        print()
    if not quiet:
        print(json.dumps(result, indent=2))
    print(f"Saved: {target}")

    if html_out:
        html_target = target.with_suffix(".html")
        html_target.write_text(triage_html.render_triage(result, v), encoding="utf-8")
        print(f"Saved: {html_target}")

    return 0


def cmd_cape_summary(config: LabConfig, task_id: int, make_html: bool,
                      export_iocs: bool, send_notify: bool,
                      dry_run: bool = False) -> int:
    if dry_run:
        extras = [name for name, wanted in (("HTML summary", make_html),
                                            ("IOC export", export_iocs),
                                            ("notification", send_notify)) if wanted]
        print(f"DRY RUN: would summarize the fetched CAPE report for task "
              f"{task_id} into {ROOT / 'reports' / f'cape-{task_id}-summary.json'}"
              + (f" plus {', '.join(extras)}" if extras else "")
              + "; nothing was written or sent.")
        return 0
    report_path = ROOT / "reports" / f"cape-{task_id}.json"
    if not report_path.exists():
        raise LabError(f"No fetched report for task {task_id}; run `cape-report {task_id}` first")
    try:
        summary = report_summary.summarize(report_path)
    except report_summary.ReportSummaryError as exc:
        raise LabError(str(exc)) from exc
    target = ROOT / "reports" / f"cape-{task_id}-summary.json"
    target.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    audit_log().log("cape_summary", task_id=task_id, score=summary.get("score"),
                     signature_count=summary.get("signature_count"))
    print(json.dumps(summary, indent=2))
    print(f"Saved: {target}")

    if make_html:
        html_path = report_html.write_html(summary, ROOT / "reports" / f"cape-{task_id}-summary.html")
        audit_log().log("cape_html", task_id=task_id)
        print(f"Saved: {html_path}")

    if export_iocs:
        ioc_path = ROOT / "reports" / f"cape-{task_id}-iocs.json"
        try:
            ioc_export.export(summary, ioc_path, fmt="misp")
        except ioc_export.IocExportError as exc:
            raise LabError(str(exc)) from exc
        audit_log().log("cape_ioc_export", task_id=task_id,
                         indicator_count=len(summary.get("network_hosts", [])) + len(summary.get("network_domains", [])))
        print(f"Saved: {ioc_path}")

    if send_notify:
        if not config.notify_webhook_url:
            print("WARNING: --notify given but notify_webhook_url is not set in config.json; skipping", file=sys.stderr)
        else:
            try:
                result = notify.send(
                    config.notify_webhook_url,
                    title=f"CAPE task {task_id} reported",
                    message=f"score={summary.get('score')} signatures={summary.get('signature_count')}",
                )
            except notify.NotifyError as exc:
                raise LabError(str(exc)) from exc
            audit_log().log("notify", task_id=task_id, ok=result["ok"])
            if result["ok"]:
                print("Notification sent.")
            else:
                print(f"WARNING: notification failed: {result['error']}", file=sys.stderr)
    return 0


def cmd_gc(lab: "Lab", config: LabConfig, days: int | None, yes: bool,
           dry_run: bool = False) -> int:
    """Retention GC.

    Listing (no --yes) only reads manifests and never touches VirtualBox.
    With --yes it destroys stale VMs *and* cleans orphan manifests (the
    VM was deleted by hand in VirtualBox, so destroy() would fail on it
    forever and the manifest would never go away). Any skipped/failed
    item -- a destroy that failed, an orphan that could not be removed, a
    malformed manifest that could not be processed -- makes the exit
    code non-zero. --dry-run mutates nothing and says what it would do;
    it cannot enumerate VMs, so orphan cleanup is described, not listed.
    """
    if days is not None and (isinstance(days, bool) or not isinstance(days, int)
                             or days < 0):
        raise LabError(f"--days must be a non-negative integer (got {days!r})")
    threshold = days if days is not None else config.stale_vm_days
    stale, problems = lab.stale_vms_with_problems(days)

    if dry_run:
        if yes:
            print(f"DRY RUN: would destroy {len(stale)} lab VM(s) older than "
                  f"{threshold} days"
                  + (": " + ", ".join(e["name"] for e in stale) if stale else "")
                  + ", and would remove orphan manifests for VMs that no "
                  "longer exist in VirtualBox (cannot enumerate VMs in "
                  "dry-run, so orphans are not listed); nothing was changed.")
        else:
            print(f"DRY RUN: would list lab VMs older than {threshold} days "
                  f"({len(stale)} stale"
                  + (": " + ", ".join(e["name"] for e in stale) if stale else "")
                  + "); nothing was changed.")
        return 0

    if not yes:
        if not stale:
            print(f"No lab VMs older than {threshold} days.")
            return 0
        print(f"{len(stale)} lab VM(s) older than {threshold} days:")
        for entry in stale:
            print(f"  {entry['name']}\t{entry['age_days']}d old\tcreated {entry['created_utc']}")
        print("Re-run with --yes to destroy these. Nothing was changed.")
        return 0

    failures = 0
    if problems:
        # Malformed manifests could not be processed at all: that is a
        # partial failure, reported above by stale_vms_with_problems.
        failures += len(problems)
        print(f"  {len(problems)} malformed manifest(s) skipped (see warnings above).",
              file=sys.stderr)

    existing = set(lab.vm_names())
    entries, _scan_problems = lab.manifest_scan()
    stale_names = {entry["name"] for entry in stale}
    for entry in entries:
        if entry["name"] in existing or entry["path"].stem in existing:
            continue
        # Orphan: manifest with no registered VM behind it.
        try:
            entry["path"].unlink()
            print(f"  removed orphan manifest {entry['path'].name} "
                  f"(VM {entry['name']} no longer exists in VirtualBox)")
            stale_names.discard(entry["name"])
        except OSError as exc:
            failures += 1
            print(f"  failed to remove orphan manifest {entry['path']}: {exc}",
                  file=sys.stderr)

    remaining = [entry for entry in stale if entry["name"] in stale_names]
    if remaining:
        print(f"Destroying {len(remaining)} lab VM(s) older than {threshold} days:")
    elif not stale:
        print(f"No lab VMs older than {threshold} days.")
    for entry in remaining:
        try:
            lab.destroy(entry["name"], confirmed=True)
        except LabError as exc:
            failures += 1
            print(f"  skipped {entry['name']}: {exc}", file=sys.stderr)
    return 2 if failures else 0



def doctor(config: LabConfig, vbox: VBox) -> int:
    print(f"Python: {sys.version.split()[0]}")
    print(f"VBoxManage: {vbox.executable}")
    if vbox.dry_run:
        print("DRY RUN: would check VBoxManage and the base VM; "
              "no hypervisor checks executed and nothing was changed.")
        return 0
    print(vbox.run("--version").strip())
    print("Keep VirtualBox current: hypervisor escapes are patched in "
          "point releases -- check virtualbox.org downloads monthly "
          "(doctor cannot check online for you).")
    print("Side-channel paranoia option: --l1d-flush-on-vm-entry on "
          "(modifyvm) flushes L1D on VM entry; small perf cost. "
          "Host hyperthreading widens side channels; disabling SMT in "
          "BIOS is the strong option, at real perf cost -- your call.")
    lab = Lab(config, vbox)
    names = lab.vm_names()
    print(f"Registered VMs: {len(names)}")
    print(f"Default base VM present: {config.base_vm in names}")
    isolation = lab.isolation_report()
    flagged = [entry for entry in isolation if not entry["clean"]]
    if isolation:
        print(f"Isolation posture: {len(isolation) - len(flagged)}/{len(isolation)} VMs clean "
              f"(run `lab.py verify-isolation` for detail)" if flagged else
              f"Isolation posture: all {len(isolation)} VM(s) clean")
    print(f"VirusTotal lookups: {'configured' if config.vt_api_key else 'not configured (optional -- `lab.py setup` or see docs/QUICKSTART.md)'}")
    print(f"MalwareBazaar lookups: {'auth-key configured' if config.mb_auth_key else 'enabled (no key required; set mb_auth_key for higher rate limits)'}")
    # Host sizing + virtualization coexistence hints.
    sizing = host_sizing()
    print(f"Host: {sizing['host_cpus']} CPUs, "
          f"{int(sizing['host_ram_mb']) if sizing['host_ram_mb'] else '?'} MB RAM; "
          f"recommended guest <= {sizing['recommended_guest_cpus']} CPUs / "
          f"{sizing['recommended_guest_ram_mb']} MB (lab.py tune applies presets)")
    if os.name == "nt":
        print("Windows note: if VMs feel slow or show a green turtle icon, "
              "Hyper-V/WSL2/Memory Integrity (Core Isolation) is likely "
              "sharing VT-x/AMD-V with VirtualBox. It still works, just "
              "slower; disabling Memory Integrity restores full speed "
              "but reduces host security -- your call, documented in "
              "docs/BEST_VM.md.")
        print("Check VT-x/AMD-V is enabled in BIOS/UEFI if VirtualBox "
              "refuses 64-bit guests.")
    else:
        kvm = Path("/dev/kvm").exists()
        print(f"/dev/kvm present: {kvm} "
              "(VT-x/AMD-V hint; VirtualBox needs it too)")
    # Extension Pack: PUEL-licensed, not open source; core works without.
    try:
        extpacks = vbox.run("list", "extpacks", check=False)
        has_ext = "Extension Packs:" in extpacks and "0" not in \
            extpacks.split("Extension Packs:")[-1].strip().splitlines()[0:1]
        print(f"Extension Pack: {'installed' if has_ext else 'not installed'} "
              "(PUEL license, not open source; needed for USB 3.0 xHCI "
              "passthrough + VRDE encryption; core lab works without it)")
    except LabError:
        print("Extension Pack: could not query (core lab works without it)")
    clamav_path = clamav_scan.resolve_clamscan()
    print(f"ClamAV: {'installed at ' + clamav_path if clamav_path else 'not installed (optional -- `apt install clamav` / `brew install clamav`)'}")
    if os.name == "nt":
        print("WARNING: use this Windows controller only for ordinary app testing;")
        print("known/high-risk malware belongs on a separate physical CAPEv2 + KVM host.")
    # Opportunistic update check (best-effort; network failure is fine).
    # Shows "up to date" or "newer available" as a last line. Never blocks.
    try:
        update_result = _updater.check_latest(
            __version__, timeout_s=3)
        if update_result.get("ok"):
            if update_result.get("is_newer"):
                print(c_warn(
                    f"Update available: {update_result['current']} -> "
                    f"{update_result['latest']}  "
                    f"({update_result.get('release_url', '')})"))
                print(c_dim("  Run `lab.py update` for download info."))
            elif update_result.get("latest"):
                print(c_dim(f"sandbox-lab {update_result['current']} is up to date."))
    except Exception:
        pass  # Never let the doctor command fail over an update-check glitch.
    return 0 if config.base_vm in names else 2


def cmd_preflight(config: LabConfig, fix: bool = False) -> int:
    """Comprehensive readiness check answering the question 'is this lab
    ready to detonate a sample?' in one command. Exits 0 if green, 2 if
    there's anything blocking the happy path. Goes beyond `doctor` by
    also checking: base VM snapshot exists, writable directories,
    sample-evidence quota headroom, optional scanner availability,
    network profiles registered, completed updater check.

    With ``--fix``, creates the directories that are safe to create
    (evidence/, reports/, runs/, staging/). Never auto-creates a base
    VM (that's a user decision) or touches config.json (`setup` does).
    """
    ok_count = 0
    warn_count = 0
    bad_count = 0
    lines: list[str] = []

    def _ok(msg: str) -> None:
        nonlocal ok_count
        ok_count += 1
        lines.append(f"  {c_ok('OK')}   {msg}")

    def _warn(msg: str) -> None:
        nonlocal warn_count
        warn_count += 1
        lines.append(f"  {c_warn('WARN')} {msg}")

    def _bad(msg: str) -> None:
        nonlocal bad_count
        bad_count += 1
        lines.append(f"  {c_bad('FAIL')} {msg}")

    print(c_bold(f"sandbox-lab {__version__} preflight"))
    print("")

    # 1. Config file
    cfg_path = ROOT / "config.json"
    if cfg_path.is_file():
        _ok(f"config.json present at {cfg_path}")
    else:
        _warn(f"config.json not found at {cfg_path} (run `lab.py setup`)")

    # 2. VBoxManage resolvable
    try:
        vbox_path = resolve_vbox(config, dry_run=False)
        _ok(f"VBoxManage at {vbox_path}")
    except LabError as exc:
        _bad(f"VBoxManage not found: {exc}")
        vbox_path = None

    # 3. Base VM / snapshot
    if vbox_path:
        try:
            vbox = VBox(vbox_path, dry_run=False)
            lab = Lab(config, vbox)
            names = lab.vm_names()
            if config.base_vm in names:
                _ok(f"Base VM {config.base_vm!r} present")
                # Does it have the configured base snapshot?
                try:
                    snap_info = lab.list_snapshots(config.base_vm)
                    snap_names = [s.get("name") for s in snap_info["snapshots"]]
                    if config.base_snapshot in snap_names:
                        _ok(f"Base snapshot {config.base_snapshot!r} present")
                    else:
                        _bad(f"Base VM has no {config.base_snapshot!r} snapshot "
                             f"(found: {snap_names or ['(none)']}). "
                             f"Run `lab.py snapshot {config.base_vm} {config.base_snapshot}`.")
                except LabError as exc:
                    _warn(f"Could not read snapshots on {config.base_vm}: {exc}")
            else:
                _warn(f"Base VM {config.base_vm!r} not registered with VirtualBox. "
                      f"Build one with `lab.py build-base` or the manual walkthrough "
                      "in docs/HOW_IT_RUNS_VMS.md.")
        except LabError as exc:
            _warn(f"Could not list VMs: {exc}")

    # 4. Writable directories
    for subdir, purpose in (
        ("runs", "manifest store"),
        ("reports", "triage reports"),
        ("evidence", "quarantined samples"),
        ("staging", "attach-iso staging"),
        ("captures", "pcap captures"),
        ("logs", "audit log"),
    ):
        d = ROOT / subdir
        if d.is_dir():
            # Check writability
            test_file = d / ".preflight-write-test"
            try:
                test_file.write_text("ok")
                test_file.unlink()
                _ok(f"{subdir}/ writable ({purpose})")
            except OSError as exc:
                _bad(f"{subdir}/ not writable: {exc}")
        else:
            if fix:
                try:
                    d.mkdir(parents=True, exist_ok=True)
                    _ok(f"{subdir}/ created ({purpose})")
                except OSError as exc:
                    _bad(f"could not create {subdir}/: {exc}")
            else:
                _warn(f"{subdir}/ does not exist; will be created on first use "
                      "(or run `preflight --fix` to create now)")

    # 5. Disk space (evidence/reports could fill up)
    try:
        import shutil as _shutil
        stat = _shutil.disk_usage(str(ROOT))
        free_gb = stat.free / (1024 ** 3)
        if free_gb >= 10:
            _ok(f"disk free: {free_gb:.1f} GB")
        elif free_gb >= 2:
            _warn(f"disk free: {free_gb:.1f} GB (tight; a few runs could fill it)")
        else:
            _bad(f"disk free: {free_gb:.1f} GB (insufficient for VM operations)")
    except OSError as exc:
        _warn(f"could not check disk space: {exc}")

    # 6. Optional scanners
    if clamav_scan.resolve_clamscan():
        _ok(f"clamav: installed at {clamav_scan.resolve_clamscan()}")
    else:
        _warn("clamav not installed (optional; apt install clamav / brew install clamav)")

    yara_path = triage.resolve_yara()
    if yara_path:
        _ok(f"yara: installed at {yara_path}")
    else:
        _warn("yara not installed (optional; apt install yara / brew install yara)")

    # 7. VirusTotal / MalwareBazaar keys
    if config.vt_api_key:
        _ok("VirusTotal API key configured")
    else:
        _warn("VirusTotal API key not set (optional; --vt-lookup would no-op)")

    # 8. Update check (best-effort, 3s)
    try:
        update_result = _updater.check_latest(__version__, timeout_s=3)
        if update_result.get("ok"):
            if update_result.get("is_newer"):
                _warn(f"update available: {__version__} -> "
                      f"{update_result.get('latest')}")
            elif update_result.get("latest"):
                _ok(f"up to date (latest release: {update_result['latest']})")
            else:
                _ok(f"running {__version__} (no releases published yet)")
        else:
            _warn(f"update check failed: {update_result.get('error')}")
    except Exception as exc:
        _warn(f"update check errored: {exc}")

    # 9. Write the lines
    for line in lines:
        print(line)

    print("")
    summary = (f"Summary: {c_ok(str(ok_count))} OK, "
               f"{c_warn(str(warn_count))} warn, "
               f"{c_bad(str(bad_count))} fail")
    print(summary)
    if bad_count:
        print(c_bad("Preflight found blockers. Fix FAIL items above before running a sample."))
        return 2
    if warn_count:
        print(c_warn("Preflight found warnings. Lab is usable but some features are limited."))
        return 0
    print(c_ok("All green. Lab is ready."))
    return 0


def cmd_setup(vt_key: str | None, skip_prompt: bool,
              config_path: Path | None = None, dry_run: bool = False) -> int:
    """Guided, idempotent first-run setup. Safe to re-run any time: it never
    overwrites an existing config, only ever fills in what's missing.
    Honors --config: the named file is the one created/updated."""
    config_path = Path(config_path) if config_path is not None else ROOT / "config.json"
    if dry_run:
        print(f"DRY RUN: would check for VBoxManage, create {config_path} from "
              "config.example.json if missing"
              + (", save the VirusTotal API key into it" if vt_key else "")
              + ", and create the runtime directories (runs/, logs/, "
              "evidence/, cape_tasks/, staging/, reports/, captures/, "
              "quarantine/); nothing was created or changed.")
        return 0
    print(c_bold("sandbox-lab setup"))
    print()

    vbox_path = shutil.which("VBoxManage") or shutil.which("vboxmanage")
    if vbox_path:
        print(c_ok(f"[ok] VBoxManage found: {vbox_path}"))
    else:
        print(c_warn("[!] VBoxManage not found on PATH."))
        print("    Install VirtualBox: https://www.virtualbox.org/wiki/Downloads")
        print('    If it\'s installed somewhere not on PATH, set "vboxmanage": "<full path>" in config.json.')

    # The example config is a read-only bundled asset: look in BUNDLE_ROOT
    # first (where PyInstaller puts it in a frozen build), then in ROOT as
    # a dev-tree fallback.
    example_path = BUNDLE_ROOT / "config.example.json"
    if not example_path.exists():
        example_path = ROOT / "config.example.json"
    if config_path.exists():
        print(c_ok(f"[ok] {config_path} already exists -- leaving it as-is."))
    elif example_path.exists():
        config_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(example_path, config_path)
        print(c_ok(f"[ok] Created config.json at {config_path} from config.example.json."))
    else:
        print(c_warn("[!] config.example.json is missing; nothing to copy. "
                      f"Create {config_path} yourself -- see README.md for the schema."))

    def _save_vt_key(key: str) -> None:
        try:
            current = json.loads(config_path.read_text(encoding="utf-8")) if config_path.exists() else {}
        except json.JSONDecodeError as exc:
            raise LabError(f"{config_path} is not valid JSON, can't add the VT key: {exc}") from exc
        if not isinstance(current, dict):
            raise LabError(f"{config_path} does not contain a JSON object, can't add the VT key")
        current["vt_api_key"] = key
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text(json.dumps(current, indent=2) + "\n", encoding="utf-8")
        print(c_ok(f"[ok] Saved VirusTotal API key to {config_path} (never logged or printed again)."))

    if vt_key:
        _save_vt_key(vt_key)
    elif not skip_prompt:
        try:
            answer = input(
                "\nOptional: paste a VirusTotal API key to enable `triage --vt-lookup`\n"
                "(free tier: https://www.virustotal.com/gui/join-us -> Account -> API Key)\n"
                "Leave blank to skip -- you can add one later. > "
            ).strip()
        except EOFError:
            answer = ""
        if answer:
            _save_vt_key(answer)

    for name in ("runs", "logs", "evidence", "cape_tasks", "staging", "reports", "captures", "quarantine"):
        (ROOT / name).mkdir(exist_ok=True)
    print(c_ok("[ok] Runtime directories present."))

    print()
    print(c_bold("Next steps:"))
    print("  1. In VirtualBox, create a base VM (Windows 10/11 or Ubuntu), install it fully,")
    print("     then take a snapshot named 'clean'.")
    print("  2. Point config.json's base_vm/base_snapshot at it (or add it under base_images --")
    print("     see `lab.py base-images`).")
    print("  3. Run `lab.py doctor` to confirm VirtualBox and your base VM are detected.")
    print("  4. Run `lab.py menu` for a guided, categorized walkthrough of the commands.")
    print()
    print("See docs/QUICKSTART.md for the condensed version of this, and README.md for everything else.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog=(
            "First time here? Run `lab.py setup` once, then `lab.py menu` for an "
            "interactive, categorized walkthrough of the commands (check/run first), or `lab.py status` "
            "for a one-screen view of what's configured right now. Commands group "
            "roughly as: VM lifecycle (create/start/stop/snapshot/restore/destroy/gc/panic), "
            "network & capture (network-profiles/capture-start/capture-stop/harden/vrde/memdump/inetsim/benchmark), "
            "evidence intake (hash/quarantine/triage/stage-iso/attach-iso/canary), "
            "CAPEv2 (cape-submit/cape-submit-url/cape-status/cape-report/cape-summary), "
            "review (status/dashboard/audit/setup), and automation (mcp-server, for driving "
            "this lab from Claude Desktop/Code or another MCP client -- see docs/MCP.md). "
            "Pass --no-color (or set NO_COLOR=1) to disable ANSI colors in status/menu output."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    # default=None (not the default path) so main() can tell an explicitly
    # named --config -- which must exist -- from the built-in default,
    # which may silently fall back to built-in defaults.
    parser.add_argument("--config", type=Path, default=None,
                        help="path to config.json (default: config.json next to lab.py; "
                             "an explicitly named file must exist)")
    parser.add_argument("--dry-run", action="store_true",
                        help="print what would happen without mutating anything: "
                             "no files written, nothing submitted, no VM changed")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colors in status/menu output")
    parser.add_argument("--version", action="version", version=f"WickedVmSandbox {__version__}")
    # The same three global flags are also accepted after the subcommand
    # (`lab.py status --no-color`, `lab.py create demo --dry-run`) -- the
    # order people naturally type, and the order the docs/menu produce.
    # SUPPRESS defaults mean an absent flag here never clobbers a value
    # given before the subcommand.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", type=Path, default=argparse.SUPPRESS,
                        help="path to config.json (default: next to lab.py)")
    common.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS,
                        help="print hypervisor commands without executing")
    common.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS,
                        help="disable ANSI colors in status/menu output")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("doctor", parents=[common])
    sub.add_parser("list", parents=[common])

    create = sub.add_parser("create", parents=[common], help="linked-clone a clean base snapshot")
    create.add_argument("name_pos", nargs="?", metavar="name",
                        help="VM name (the vm_prefix from config.json is added if missing); "
                             "same as --name")
    create.add_argument("--name", help="VM name; alternative to the positional name")
    create.add_argument("--os", default=None,
                         help="named base image from config.json's base_images (e.g. win11, win10, ubuntu); "
                              "--base-vm/--snapshot override it if also given")
    create.add_argument("--base-vm")
    create.add_argument("--snapshot")
    create.add_argument("--cpus", type=int)
    create.add_argument("--memory-mb", type=int)
    create.add_argument(
        "--network",
        # Derived from network_profiles so adding a new named profile there
        # can't silently leave it unselectable here (a gap that already bit
        # lab.ps1 twice this project -- not letting it happen here too).
        choices=sorted(set(network_profiles.PROFILES) | set(network_profiles.LEGACY_ALIASES)),
    )
    create.add_argument("--i-understand-the-risk", action="store_true",
                         help="required to create a VM on a network profile that requires active capture")
    create.add_argument("--purpose", choices=sorted(PURPOSES), default="analysis",
                         help="analysis (default): clipboard/drag-and-drop locked down. "
                              "testing: bidirectional clipboard + drag-and-drop for sitting down and using "
                              "an ordinary app -- opt in deliberately, this is a convenience trade-off")

    sub.add_parser("base-images", parents=[common], help="list named base images configured in config.json's base_images")

    sub.add_parser("network-profiles", parents=[common], help="list available network egress profiles and their risk")

    capture_start = sub.add_parser("capture-start", parents=[common], help="start a VBoxManage NIC trace (pcap) on a VM")
    capture_start.add_argument("name")
    capture_start.add_argument("--iface", type=int, default=1)
    capture_start.add_argument("--dest", type=Path, default=None)

    capture_stop = sub.add_parser("capture-stop", parents=[common], help="stop an active NIC trace on a VM")
    capture_stop.add_argument("name")
    capture_stop.add_argument("--iface", type=int, default=1)

    harden_cmd = sub.add_parser("harden", parents=[common], help="spoof common VirtualBox fingerprints on a stopped VM")
    harden_cmd.add_argument("name")
    harden_cmd.add_argument("--mac", default=None, help="explicit MAC to set; random non-VirtualBox MAC if omitted")
    harden_cmd.add_argument("--paravirt", choices=["minimal", "none"], default="none",
                             help="'none' additionally hides the CPUID hypervisor-present bit "
                                  "(confirmed VirtualBox-developer fix for the most-checked VM "
                                  "detection); costs a paravirt timesync optimization")

    vrde_cmd = sub.add_parser(
        "vrde", parents=[common],
        help="toggle built-in remote desktop (RDP) on a stopped VM, for using its real desktop remotely",
    )
    vrde_cmd.add_argument("name")
    vrde_cmd.add_argument("state", choices=["on", "off"])
    vrde_cmd.add_argument("--port", type=int, default=3389)
    vrde_cmd.add_argument("--address", default="127.0.0.1",
                           help="bind address; 127.0.0.1 (default) keeps it local-only")

    memdump_cmd = sub.add_parser(
        "memdump", parents=[common],
        help="dump a running VM's RAM (VBoxManage debugvm dumpvmcore) for Volatility analysis",
    )
    memdump_cmd.add_argument("name")
    memdump_cmd.add_argument("--out", type=Path, default=None,
                              help="output path; defaults to runs/memdumps/<name>-<timestamp>.elf")

    build_base_cmd = sub.add_parser(
        "build-base", parents=[common],
        help="build a reusable base VM unattended from an install ISO "
             "(VBoxManage unattended install); replaces the ~45min manual OS install",
    )
    build_base_cmd.add_argument("--name", required=True,
                                 help="name for the new base VM (e.g. Win11Base, UbuntuBase). "
                                      "Refuses if a VM with this name already exists.")
    build_base_cmd.add_argument("--iso", required=True, type=Path,
                                 help="install ISO path (Win10/Win11/Ubuntu/Debian/RHEL family)")
    build_base_cmd.add_argument("--os-type", required=True,
                                 help="VirtualBox ostype (e.g. Windows11_64, Windows10_64, "
                                      "Ubuntu_64, Debian_64). `VBoxManage list ostypes` lists them.")
    build_base_cmd.add_argument("--disk-gb", type=int, default=60,
                                 help="virtual disk size in GB (default 60)")
    build_base_cmd.add_argument("--memory-mb", type=int, default=4096,
                                 help="guest RAM in MB (default 4096)")
    build_base_cmd.add_argument("--cpus", type=int, default=2,
                                 help="guest CPU count (default 2)")
    build_base_cmd.add_argument("--user", default="sandbox",
                                 help="guest admin username (default 'sandbox')")
    build_base_cmd.add_argument("--password", default="sandbox",
                                 help="guest admin password (default 'sandbox'; change for "
                                      "anything you plan to put on a shared host)")
    build_base_cmd.add_argument("--no-additions", action="store_true",
                                 help="skip Guest Additions install (they're useful, default installs them)")
    build_base_cmd.add_argument("--start", choices=["headless", "gui", "separate", "none"],
                                 default="headless",
                                 help="how to start the install VM (default headless). "
                                      "'none' prepares everything but does not start.")

    record_start_cmd = sub.add_parser(
        "record-start", parents=[common],
        help="begin VirtualBox session recording on a VM (captures framebuffer to .webm)",
    )
    record_start_cmd.add_argument("name")
    record_start_cmd.add_argument("--out", type=Path, default=None,
                                    help="output .webm path; defaults to runs/recordings/<name>-<ts>.webm")
    record_start_cmd.add_argument("--video-kbps", type=int, default=512,
                                    help="video bitrate in kilobits/s (default 512; higher = sharper, larger file)")
    record_start_cmd.add_argument("--max-mb", type=int, default=None,
                                    help="stop recording once the file reaches this many MB")
    record_start_cmd.add_argument("--max-seconds", type=int, default=None,
                                    help="stop recording after this many seconds")

    record_stop_cmd = sub.add_parser(
        "record-stop", parents=[common],
        help="stop VirtualBox session recording on a VM and disable it for next boot",
    )
    record_stop_cmd.add_argument("name")

    export_cmd = sub.add_parser(
        "export", parents=[common],
        help="export a stopped VM as an OVA archive for sharing with a remote analyst",
    )
    export_cmd.add_argument("name")
    export_cmd.add_argument("--out", type=Path, required=True,
                              help=".ova output path (will be overwritten)")
    export_cmd.add_argument("--no-manifest", action="store_true",
                              help="skip the .mf SHA256 manifest (you usually want it)")
    export_cmd.add_argument("--include-iso", action="store_true",
                              help="include attached DVD images in the OVA "
                                   "(off by default so the sample ISO does not ship with it)")

    verify_ova_cmd = sub.add_parser(
        "verify-ova", parents=[common],
        help="verify an OVA archive against its SHA-256 manifest (complements `export`)",
    )
    verify_ova_cmd.add_argument("path", type=Path,
                                 help="path to the .ova file to verify")
    verify_ova_cmd.add_argument("--json", action="store_true",
                                 help="emit the full verification result as JSON")

    sub.add_parser(
        "list-ostypes", parents=[common],
        help="list VirtualBox OS type strings that `build-base --os-type` accepts",
    )

    screenshot_cmd = sub.add_parser(
        "screenshot", parents=[common],
        help="take a PNG screenshot of a running VM (VBoxManage controlvm screenshotpng)",
    )
    screenshot_cmd.add_argument("name")
    screenshot_cmd.add_argument("--out", type=Path, default=None,
                                  help="output .png path; default: runs/screenshots/<name>-<ts>.png")
    screenshot_cmd.add_argument("--display", type=int, default=0,
                                  help="display index for multi-monitor guests (default 0)")

    timelapse_cmd = sub.add_parser(
        "screenshot-timelapse", parents=[common],
        help="take N screenshots at fixed intervals -- visual record of a detonation",
    )
    timelapse_cmd.add_argument("name")
    timelapse_cmd.add_argument("--interval", type=float, default=5.0,
                                help="seconds between screenshots (default 5, min 0.5, max 3600)")
    timelapse_cmd.add_argument("--count", type=int, default=12,
                                help="number of screenshots (default 12, max 1000)")
    timelapse_cmd.add_argument("--out-dir", type=Path, default=None,
                                help="output directory; default: runs/screenshots/<name>-<ts>-timelapse/")
    timelapse_cmd.add_argument("--display", type=int, default=0)

    disk_compact_cmd = sub.add_parser(
        "disk-compact", parents=[common],
        help="reclaim unused space from a VM's sparse VDI (VBoxManage modifymedium --compact)",
    )
    disk_compact_cmd.add_argument("name")
    disk_compact_cmd.add_argument("--controller", default="SATA",
                                    help="storage controller name (default: SATA)")
    disk_compact_cmd.add_argument("--port", type=int, default=0)
    disk_compact_cmd.add_argument("--device", type=int, default=0)

    vm_group_cmd = sub.add_parser(
        "vm-group", parents=[common],
        help="organize VMs into logical groups (VBoxManage modifyvm --groups)",
    )
    vm_group_cmd.add_argument("action", choices=["set", "clear", "list"])
    vm_group_cmd.add_argument("name", nargs="?", default=None,
                               help="VM name (required for set/clear)")
    vm_group_cmd.add_argument("--group", action="append", default=[],
                               dest="group",
                               help="group path (e.g. /cases/inc-42); "
                                    "repeat for multiple groups")
    vm_group_cmd.add_argument("--json", action="store_true",
                               help="list: emit JSON")

    compare_runs_cmd = sub.add_parser(
        "compare-runs", parents=[common],
        help="diff two run manifests (useful for before/after analysis)",
    )
    compare_runs_cmd.add_argument("run_a", metavar="run-a",
                                    help="first VM/run name (looks up runs/<name>.json)")
    compare_runs_cmd.add_argument("run_b", metavar="run-b",
                                    help="second VM/run name")
    compare_runs_cmd.add_argument("--json", action="store_true",
                                    help="emit the full diff as JSON")

    profile_cmd = sub.add_parser(
        "profile", parents=[common],
        help="named argument presets for repeated `create`/`run`/`check` invocations",
    )
    profile_cmd.add_argument("action",
                              choices=["save", "use", "list", "show", "delete"])
    profile_cmd.add_argument("name", nargs="?", default=None,
                              help="profile name (required for save/use/show/delete)")
    profile_cmd.add_argument("--description", default=None,
                              help="one-line description (save only)")
    profile_cmd.add_argument("--overwrite", action="store_true",
                              help="save: replace an existing profile with this name")
    profile_cmd.add_argument("--json", action="store_true",
                              help="list/show: emit JSON")
    # A single shlex-parsed string. Avoids argparse.REMAINDER's greediness
    # swallowing our own flags (--description etc). Use `profile save fast
    # --description "quick" --args "--cpus 2 --memory-mb 4096"`.
    profile_cmd.add_argument("--args", dest="args_str", default=None,
                              help="save: the args to save, as a single quoted "
                                   "string (shlex-split). use: extra args appended "
                                   "after the saved ones (last-wins semantics)")

    repro_cmd = sub.add_parser(
        "repro", parents=[common],
        help="build a case-handoff zip (manifest + reports + pcap + memdump + recording + OVA)",
    )
    repro_cmd.add_argument("name",
                            help="VM name whose artifacts to bundle")
    repro_cmd.add_argument("--out", type=Path, default=None,
                            help="output .zip path; default: runs/repros/<name>.<ts>.repro.zip")
    repro_cmd.add_argument("--no-sample", action="store_true",
                            help="exclude the original sample (useful when shipping "
                                 "to an analyst who already has it, or when the "
                                 "sample cannot be redistributed)")
    repro_cmd.add_argument("--no-ova", action="store_true",
                            help="exclude any OVA export (saves on bundle size)")

    import_ova_cmd = sub.add_parser(
        "import", parents=[common],
        help="import an OVA/OVF archive (complement to `export` for case round-trips)",
    )
    import_ova_cmd.add_argument("path", type=Path,
                                 help="path to .ova or .ovf")
    import_ova_cmd.add_argument("--name", default=None,
                                 help="rename the imported VM (VBoxManage --vmname)")
    import_ova_cmd.add_argument("--dry-run-import", action="store_true",
                                 dest="dry_run_import",
                                 help="preview the import without actually importing")

    win11_cmd = sub.add_parser(
        "win11-preset", parents=[common],
        help="one-shot Windows 11 platform stack: EFI + ICH9 + TPM 2.0 + Secure Boot",
    )
    win11_cmd.add_argument("name",
                            help="VM to apply the Win11 platform stack to "
                                 "(must be powered off; all four are boot-time)")

    clone_cmd = sub.add_parser(
        "clone-full", parents=[common],
        help="full clone of a VM (independent disks; source can be deleted after)",
    )
    clone_cmd.add_argument("source",
                            help="source VM to clone from (a base VM is typical)")
    clone_cmd.add_argument("dest",
                            help="name for the new clone (must start with vm_prefix)")
    clone_cmd.add_argument("--snapshot", default=None,
                            help="clone from this specific snapshot of source")
    clone_cmd.add_argument("--no-register", action="store_true",
                            help="do not register the clone with VirtualBox")

    hostonly_cmd = sub.add_parser(
        "hostonly", parents=[common],
        help="host-only network interface (create/remove/list) -- "
             "guests reach host and each other, NOT the internet",
    )
    hostonly_cmd.add_argument("action",
                               choices=["create", "remove", "list"])
    hostonly_cmd.add_argument("--if-name", default=None,
                               help="interface name (required for remove)")
    hostonly_cmd.add_argument("--ip", default=None,
                               help="host-side IP to assign on create (e.g. 192.168.56.1)")
    hostonly_cmd.add_argument("--netmask", default="255.255.255.0",
                               help="netmask for --ip (default: 255.255.255.0)")
    hostonly_cmd.add_argument("--json", action="store_true",
                               help="emit JSON (applies to list)")

    firmware_cmd = sub.add_parser(
        "firmware", parents=[common],
        help="set VM firmware (bios/efi/efi32/efi64); required for Windows 11 guests",
    )
    firmware_cmd.add_argument("name")
    firmware_cmd.add_argument("firmware", choices=["bios", "efi", "efi32", "efi64"])

    chipset_cmd = sub.add_parser(
        "chipset", parents=[common],
        help="set VM chipset (piix3 default, ich9 for modern guests / Windows 11)",
    )
    chipset_cmd.add_argument("name")
    chipset_cmd.add_argument("chipset", choices=["piix3", "ich9"])

    boot_order_cmd = sub.add_parser(
        "boot-order", parents=[common],
        help="set VM boot device priority (modifyvm --boot1..4)",
    )
    boot_order_cmd.add_argument("name")
    boot_order_cmd.add_argument("devices", nargs="+",
                                 choices=["none", "floppy", "dvd", "disk", "net"],
                                 help="boot devices in order; 1-4 of: none, floppy, dvd, disk, net")

    vm_prio_cmd = sub.add_parser(
        "vm-priority", parents=[common],
        help="set host-side scheduling priority of the VM process",
    )
    vm_prio_cmd.add_argument("name")
    vm_prio_cmd.add_argument("priority",
                              choices=["default", "flat", "low", "normal", "high"])

    disk_throttle_cmd = sub.add_parser(
        "disk-throttle", parents=[common],
        help="cap a VM's disk I/O rate (VBoxManage bandwidthctl --type disk)",
    )
    disk_throttle_cmd.add_argument("name")
    disk_throttle_cmd.add_argument("--mbps", type=int, required=True,
                                    help="disk I/O cap in MB/s (1-10000)")

    disk_throttle_clear_cmd = sub.add_parser(
        "disk-throttle-clear", parents=[common],
        help="remove a disk-throttle bandwidth group from a VM",
    )
    disk_throttle_clear_cmd.add_argument("name")

    snap_del_cmd = sub.add_parser(
        "snapshot-delete", parents=[common],
        help="delete a snapshot (refuses 'clean' to protect linked-clone trees)",
    )
    snap_del_cmd.add_argument("name")
    snap_del_cmd.add_argument("snapshot")

    snap_rn_cmd = sub.add_parser(
        "snapshot-rename", parents=[common],
        help="rename a snapshot and optionally update its description",
    )
    snap_rn_cmd.add_argument("name")
    snap_rn_cmd.add_argument("old")
    snap_rn_cmd.add_argument("new")
    snap_rn_cmd.add_argument("--description", default=None)

    vm_extra_cmd = sub.add_parser(
        "vm-extra", parents=[common],
        help="custom key/value metadata on a VM (VBoxManage setextradata/getextradata)",
    )
    vm_extra_cmd.add_argument("action", choices=["get", "set", "unset", "list"])
    vm_extra_cmd.add_argument("name")
    vm_extra_cmd.add_argument("key", nargs="?", default=None,
                               help="extradata key (required for get/set/unset)")
    vm_extra_cmd.add_argument("value", nargs="?", default=None,
                               help="value to set (required for set)")
    vm_extra_cmd.add_argument("--json", action="store_true",
                               help="emit JSON (applies to list/get)")

    tpm_cmd = sub.add_parser(
        "tpm", parents=[common],
        help="configure virtual TPM (required for Windows 11 guests)",
    )
    tpm_cmd.add_argument("name")
    tpm_cmd.add_argument("tpm_type", choices=["none", "1.2", "2.0", "host", "swtpm"],
                         help="TPM type; Windows 11 needs 2.0 alongside EFI+SecureBoot")

    sb_cmd = sub.add_parser(
        "secure-boot", parents=[common],
        help="toggle UEFI Secure Boot (required for Windows 11 guests)",
    )
    sb_cmd.add_argument("name")
    sb_cmd.add_argument("state", choices=["on", "off"])

    snap_tree_cmd = sub.add_parser(
        "snapshot-tree", parents=[common],
        help="render a VM's snapshot graph as an ASCII tree with current marker",
    )
    snap_tree_cmd.add_argument("name")

    attach_empty_dvd_cmd = sub.add_parser(
        "attach-empty-dvd", parents=[common],
        help="attach an empty DVD drive (clears sample ISO without removing the drive)",
    )
    attach_empty_dvd_cmd.add_argument("name")
    attach_empty_dvd_cmd.add_argument("--controller", default="SATA",
                                       help="storage controller name (default: SATA)")
    attach_empty_dvd_cmd.add_argument("--port", type=int, default=1,
                                       help="port number (default: 1)")
    attach_empty_dvd_cmd.add_argument("--device", type=int, default=0,
                                       help="device number (default: 0)")

    nat_net_cmd = sub.add_parser(
        "nat-network", parents=[common],
        help="NAT Network for multi-VM scenarios (create/remove/start/stop/list)",
    )
    nat_net_cmd.add_argument("action",
                              choices=["create", "remove", "start", "stop", "list"])
    nat_net_cmd.add_argument("name", nargs="?", default=None,
                              help="NAT network name (not needed for `list`)")
    nat_net_cmd.add_argument("--network", default=None,
                              help="CIDR (e.g. 10.42.0.0/24); required for `create`")
    nat_net_cmd.add_argument("--no-dhcp", action="store_true",
                              help="create without DHCP (default: DHCP enabled)")
    nat_net_cmd.add_argument("--ipv6", action="store_true",
                              help="create with IPv6 enabled")
    nat_net_cmd.add_argument("--json", action="store_true",
                              help="emit JSON (applies to list)")

    dhcp_cmd = sub.add_parser(
        "dhcp-server", parents=[common],
        help="attach/remove a DHCP server to an internal network",
    )
    dhcp_cmd.add_argument("action", choices=["add", "remove"])
    dhcp_cmd.add_argument("network",
                           help="intnet name (e.g. sandbox-net for the default isolated profile)")
    dhcp_cmd.add_argument("--server-ip", default=None,
                           help="DHCP server IP (required for add)")
    dhcp_cmd.add_argument("--netmask", default="255.255.255.0")
    dhcp_cmd.add_argument("--lower-ip", default=None,
                           help="lease range start; default: server IP .10 octet")
    dhcp_cmd.add_argument("--upper-ip", default=None,
                           help="lease range end; default: server IP .254 octet")
    dhcp_cmd.add_argument("--disable", action="store_true",
                           help="add but do not enable (default: enabled)")

    metrics_cmd = sub.add_parser(
        "metrics", parents=[common],
        help="host-side telemetry from the hypervisor (CPU/RAM/disk/net); setup or query",
    )
    metrics_cmd.add_argument("action", choices=["setup", "query"])
    metrics_cmd.add_argument("name")
    metrics_cmd.add_argument("--period", type=int, default=5,
                              help="setup: sample period in seconds (default 5)")
    metrics_cmd.add_argument("--samples", type=int, default=1200,
                              help="setup: samples to retain (default 1200 = ~100min at 5s)")
    metrics_cmd.add_argument("--metric-list", default=None,
                              help="query: comma-separated VirtualBox metric names; "
                                   "defaults to CPU load, guest RAM used, disk usage, net rate")

    diskpeek_cmd = sub.add_parser(
        "disk-peek", parents=[common],
        help="read bytes straight from a VM's virtual disk (VBoxManage mediumio --read-bytes); no boot needed",
    )
    diskpeek_cmd.add_argument("name")
    diskpeek_cmd.add_argument("--offset", type=lambda s: int(s, 0), required=True,
                               help="byte offset into the disk (decimal or 0x hex)")
    diskpeek_cmd.add_argument("--length", type=lambda s: int(s, 0), required=True,
                               help="number of bytes to read (max 16 MiB)")
    diskpeek_cmd.add_argument("--out", type=Path, default=None,
                               help="output file; defaults to runs/diskpeek/<name>-<off>-<len>.<ts>.bin")
    diskpeek_cmd.add_argument("--disk", type=Path, default=None,
                               help="explicit disk path; default is VM's primary disk (SATA-0-0)")

    throttle_cmd = sub.add_parser(
        "throttle", parents=[common],
        help="cap a VM's NIC bandwidth (VBoxManage bandwidthctl); for testing behavior on slow networks",
    )
    throttle_cmd.add_argument("name")
    throttle_cmd.add_argument("--down", type=int, default=0,
                               help="download cap in kbps (0 = no cap from this direction)")
    throttle_cmd.add_argument("--up", type=int, default=0,
                               help="upload cap in kbps (0 = no cap from this direction)")

    throttle_clear_cmd = sub.add_parser(
        "throttle-clear", parents=[common],
        help="remove the throttle bandwidth group from a VM",
    )
    throttle_clear_cmd.add_argument("name")

    guest_info_cmd = sub.add_parser(
        "guest-info", parents=[common],
        help="read guest-published properties (IP, OS, Additions) without entering the guest",
    )
    guest_info_cmd.add_argument("name")
    guest_info_cmd.add_argument("--json", action="store_true",
                                 help="emit JSON instead of key=value lines")

    cpu_profile_cmd = sub.add_parser(
        "cpu-profile", parents=[common],
        help="set the VM's reported CPU model (modifyvm --cpu-profile); VM must be stopped",
    )
    cpu_profile_cmd.add_argument("name")
    cpu_profile_cmd.add_argument("profile",
                                  help="CPU profile name; 'host' passes through, "
                                       "or e.g. 'Intel Core i7-6700K', 'AMD Ryzen 7 1800X Eight-Core'. "
                                       "`VBoxManage list cpu-profiles` enumerates what VirtualBox knows.")

    list_snap_cmd = sub.add_parser(
        "list-snapshots", parents=[common],
        help="structured snapshot list for a VM (JSON)",
    )
    list_snap_cmd.add_argument("name")
    list_snap_cmd.add_argument("--json", action="store_true",
                                help="emit JSON (the default is a compact table)")

    sub.add_parser(
        "host-info", parents=[common],
        help="host-side networking + cpu diagnostic dump (VBoxManage list hostinfo/hostonlyifs/dhcpservers/...)",
    )

    sub.add_parser(
        "panic", parents=[common],
        help="break-glass kill switch: force-poweroff every lab VM that's running/paused/stuck, no confirmation",
    )

    inetsim_cmd = sub.add_parser(
        "inetsim", parents=[common],
        help="start/stop/check the INetSim fake-internet VM over SSH (see docs/SIMULATED_INTERNET.md)",
    )
    inetsim_cmd.add_argument("action", choices=["start", "stop", "status"])
    inetsim_cmd.add_argument("--host", default=None, help="overrides config.json's inetsim_host")
    inetsim_cmd.add_argument("--user", default=None, help="overrides config.json's inetsim_ssh_user")
    inetsim_cmd.add_argument("--key", default=None, help="SSH private key path; overrides config.json's inetsim_ssh_key")

    bench_cmd = sub.add_parser(
        "benchmark", parents=[common],
        help="time snapshot/restore/start/stop/report against an existing VM (P6 performance gate)",
    )
    bench_cmd.add_argument("name")
    bench_cmd.add_argument("--yes", action="store_true",
                            help="benchmark even if the VM is not powered off "
                                 "(benchmarking restores a snapshot and power-cycles "
                                 "the VM, destroying its live session)")
    bench_cmd.add_argument("--json", action="store_true", help="print the full JSON result, not just a summary")

    gc_cmd = sub.add_parser(
        "gc", parents=[common],
        help="list (and optionally destroy) lab VMs older than the retention window",
    )
    gc_cmd.add_argument("--days", type=int, default=None,
                         help="override config.json's stale_vm_days (must be >= 0)")
    gc_cmd.add_argument("--yes", action="store_true", help="actually destroy stale VMs instead of just listing them")

    watch_cmd = sub.add_parser(
        "watch", parents=[common], help="poll a VM's state; with --auto-panic, power it off if it becomes 'stuck'")
    watch_cmd.add_argument("name")
    watch_cmd.add_argument("--interval", type=float, default=5.0, help="seconds between polls")
    watch_cmd.add_argument("--auto-panic", action="store_true",
                            help="power the VM off automatically if VBoxManage reports it 'stuck' "
                                 "-- a crash/hang tripwire, NOT a malware or exfiltration detector")
    watch_cmd.add_argument("--max-checks", type=int, default=None,
                            help="stop after this many polls instead of running until Ctrl+C")
    watch_cmd.add_argument("--tripwire-on", default=None,
                            choices=["stuck", "state-change", "egress", "dga",
                                     "network-threshold", "any"],
                            help="arm the tripwire: contain/destroy the lab VM "
                                 "when this condition fires")
    watch_cmd.add_argument("--tripwire-level", type=int, default=2,
                            choices=[2, 3],
                            help="2 = disconnect NICs + pause; 3 = self-destruct "
                                 "(destroy the disposable lab VM, evidence kept)")
    watch_cmd.add_argument("--capture-file", type=Path, default=None,
                            help="pcap to poll for egress/DGA/network tripwires")
    watch_cmd.add_argument("--network-profile", default=None,
                            help="profile the VM should be on (for egress checks)")

    for name in ("start", "stop", "restore", "snapshot", "destroy", "report"):
        command = sub.add_parser(name, parents=[common])
        command.add_argument("name")
        if name == "start":
            command.add_argument("--gui", action="store_true")
        elif name == "stop":
            command.add_argument("--hard", action="store_true")
        elif name in {"restore", "snapshot"}:
            command.add_argument("snapshot_pos", nargs="?", metavar="snapshot",
                                 help="snapshot name (default: clean); same as --snapshot")
            command.add_argument("--snapshot", default=None,
                                 help="snapshot name; alternative to the positional snapshot")
        elif name == "destroy":
            command.add_argument("--yes", action="store_true")

    vm_reset_cmd = sub.add_parser(
        "vm-reset", parents=[common],
        help="restore a VM to a snapshot AND start it in one command "
             "(the most common post-detonation workflow)",
    )
    vm_reset_cmd.add_argument("name")
    vm_reset_cmd.add_argument("--snapshot", default=None,
                                help="snapshot to restore to (default: config.base_snapshot, typically 'clean')")
    vm_reset_cmd.add_argument("--headless", action="store_true",
                                help="start headless instead of with a GUI window")
    vm_reset_cmd.add_argument("--hard", action="store_true",
                                help="if the VM is running, force-poweroff instead of ACPI")

    attach = sub.add_parser("attach-iso", parents=[common], help="attach a staged read-only ISO to a VM's optical drive")
    attach.add_argument("name")
    attach.add_argument("iso_path", type=Path)

    hash_cmd = sub.add_parser("hash", parents=[common], help="SHA-256 a submitted file without executing or copying it")
    hash_cmd.add_argument("file_path", type=Path)
    hash_cmd.add_argument("--note", default="")

    quarantine_cmd = sub.add_parser(
        "quarantine", parents=[common], help="pull a suspicious file out of circulation (.vir rename + read-only + optional encrypted zip)")
    quarantine_cmd.add_argument("file_path", type=Path)
    quarantine_cmd.add_argument("--keep", action="store_true",
                                 help="copy instead of move -- leave the original file where it was")
    quarantine_cmd.add_argument("--note", default="")

    stage = sub.add_parser("stage-iso", parents=[common], help="build a read-only ISO9660/Joliet image of a file in staging/ for attaching to a VM")
    stage.add_argument("source", type=Path)
    stage.add_argument("--name")
    stage.add_argument("--staging-dir", type=Path, default=ROOT / "staging")

    transfer_in = sub.add_parser(
        "transfer-in", parents=[common],
        help="consent-gated host-to-VM file transfer: build a read-only ISO, attach it, notify -- one-way, always")
    transfer_in.add_argument("source", type=Path)
    transfer_in.add_argument("vm_name")
    transfer_in.add_argument("--name", help="rename the file as it lands in the VM's optical drive")
    transfer_in.add_argument("--staging-dir", type=Path, default=ROOT / "staging")
    transfer_in.add_argument("--yes", action="store_true",
                              help="skip the interactive confirmation prompt (for scripted/headless use)")
    transfer_in.add_argument("--notify", action="store_true",
                              help="send a best-effort webhook notification of what was transferred "
                                   "(requires notify_webhook_url in config.json)")

    sub.add_parser("canary", parents=[common], help="harmless end-to-end smoke test of the evidence pipeline")
    sub.add_parser("evidence-status", parents=[common], help="show evidence run count, total size, and quota")
    sub.add_parser("verify-isolation", parents=[common],
                    help="report each lab VM's recorded data channels and network risk from its manifest")

    def _add_cape_submission_flags(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--package", default=None,
                             help='CAPE analysis package, e.g. "exe", "doc", "ps1" (default: CAPE auto-detects)')
        parser.add_argument("--timeout", type=int, default=None, help="analysis timeout in seconds")
        parser.add_argument("--priority", type=int, choices=(1, 2, 3), default=None, help="task priority (1-3)")
        parser.add_argument("--options", default=None,
                             help='CAPE package options string, e.g. "route=internet,human=1"')
        parser.add_argument("--machine", default=None, help="specific CAPE analysis machine label/id to use")

    cape_submit = sub.add_parser("cape-submit", parents=[common], help="submit a file to a dedicated CAPEv2 host for detonation")
    cape_submit.add_argument("file_path", type=Path)
    cape_submit.add_argument("--note", default="")
    _add_cape_submission_flags(cape_submit)

    cape_submit_url = sub.add_parser("cape-submit-url", parents=[common], help="submit a URL to a dedicated CAPEv2 host for detonation")
    cape_submit_url.add_argument("url")
    cape_submit_url.add_argument("--note", default="")
    _add_cape_submission_flags(cape_submit_url)

    cape_status = sub.add_parser("cape-status", parents=[common], help="poll task status on the CAPEv2 host")
    cape_status.add_argument("task_id", type=int)

    cape_report = sub.add_parser("cape-report", parents=[common], help="pull back only the JSON report for a task")
    cape_report.add_argument("task_id", type=int)

    sub.add_parser("cape-list", parents=[common], help="list locally recorded CAPE tasks")

    cape_summary = sub.add_parser("cape-summary", parents=[common], help="condense an already-fetched CAPE report into a short summary")
    cape_summary.add_argument("task_id", type=int)
    cape_summary.add_argument("--html", action="store_true", help="also write a static HTML summary page")
    cape_summary.add_argument("--export-iocs", action="store_true",
                               help="also write a MISP-compatible IOC export (hosts/domains only)")
    cape_summary.add_argument("--notify", action="store_true",
                               help="send a best-effort webhook notification (requires notify_webhook_url in config.json)")

    triage_cmd = sub.add_parser("triage", parents=[common], help="read-only static triage of a submitted file (no execution)")
    triage_cmd.add_argument("file_path", type=Path)
    triage_cmd.add_argument("--yara-rules", type=Path, default=None,
                             help="directory of YARA rules; scanned with the `yara` CLI if installed")
    triage_cmd.add_argument("--vt-lookup", action="store_true",
                             help="also check the file's SHA-256 against VirusTotal "
                                  "(sends only the hash, never the file; needs vt_api_key in config.json)")
    triage_cmd.add_argument("--mb-lookup", action="store_true",
                             help="also check the file's SHA-256 against abuse.ch MalwareBazaar "
                                  "(sends only the hash, never the file; no key required, "
                                  "optional mb_auth_key raises the rate limit)")
    triage_cmd.add_argument("--clamav", action="store_true",
                             help="also scan the file locally with clamscan if installed "
                                  "(free, offline; `apt install clamav` / `brew install clamav`)")
    triage_cmd.add_argument("--all-scanners", action="store_true",
                             help="shortcut: turn on --vt-lookup, --mb-lookup and --clamav at once")
    triage_cmd.add_argument("--html", action="store_true",
                             help="also write a themed HTML report (reports/triage-<prefix>.html) "
                                  "with the same look-and-feel as `lab.py dashboard`")
    triage_cmd.add_argument("--quiet", "-q", action="store_true",
                             help="skip the full JSON dump; print only the verdict summary "
                                  "and the saved-report path (handy for scripts)")

    def _add_scanner_flags(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--no-clamav", action="store_true",
                            help="skip the local ClamAV scan (on by default if clamscan is installed)")
        parser.add_argument("--no-vt-lookup", action="store_true",
                            help="skip the VirusTotal hash lookup (on by default when vt_api_key is configured; sends only the SHA-256)")
        parser.add_argument("--mb-lookup", action="store_true",
                            help="also check the SHA-256 against abuse.ch MalwareBazaar (hash only, never the file)")
        parser.add_argument("--all-scanners", action="store_true",
                            help="shortcut: force every scanner on -- ClamAV + VT + MalwareBazaar "
                                 "(equivalent to not passing --no-clamav / --no-vt-lookup and adding --mb-lookup)")
        parser.add_argument("--yara-rules", type=Path, default=None,
                            help="directory of YARA rules for static triage")
        parser.add_argument("--no-cache", action="store_true",
                            help="bypass the SHA-256 scanner-result cache "
                                 "(reports/.hash-cache.json) and re-scan")

    check_cmd = sub.add_parser(
        "check", parents=[common],
        help="malicious-findings verdict report for a file (triage + scanners, no VM, never executes it)")
    check_cmd.add_argument("file_path", type=Path, nargs="*",
                           help="one file, several files (batch), or use --folder")
    check_cmd.add_argument("--folder", type=Path, default=None,
                           help="batch-check every file in this folder")
    check_cmd.add_argument("--carve", action="store_true",
                           help="carve embedded/decoded payloads to "
                                "quarantine staging and re-check them "
                                "(never executed)")
    check_cmd.add_argument("--out", type=Path, default=None,
                           help="report bundle directory (default: reports/check-<hash>-<timestamp>/)")
    _add_scanner_flags(check_cmd)

    pcap_cmd = sub.add_parser(
        "pcap-summary", parents=[common],
        help="summarize a packet capture: flows, DNS, HTTP, TLS SNI, IOCs (no Wireshark needed)")
    pcap_cmd.add_argument("pcap_path", type=Path)
    pcap_cmd.add_argument("--json", action="store_true", help="print the full summary as JSON")

    run_cmd = sub.add_parser(
        "run", parents=[common],
        help="test a file in a clean VM end to end: check, clone, harden, ISO in, "
             "capture while you test it in the guest, verdict report bundle")
    run_cmd.add_argument("file_path", type=Path)
    run_cmd.add_argument("--name", default=None,
                         help="VM name (default: <vm_prefix>run-<timestamp>)")
    run_cmd.add_argument("--os", default=None,
                         help="named base image from config.json's base_images (e.g. win11)")
    run_cmd.add_argument("--network", default=None,
                         choices=sorted(set(network_profiles.PROFILES)
                                        | set(network_profiles.LEGACY_ALIASES)),
                         help="network profile for the test VM (default: config default_network)")
    run_cmd.add_argument("--i-understand-the-risk", action="store_true",
                         help="required for network profiles that require active capture")
    run_cmd.add_argument("--timeout", type=int, default=300,
                         help="seconds to let the VM run while you test (default 300; "
                              "Enter finishes early; 0 = wait for Enter only)")
    run_cmd.add_argument("--headless", action="store_true",
                         help="start the VM without a GUI window (default: GUI, so you can use the guest)")
    run_cmd.add_argument("--no-capture", action="store_true",
                         help="skip packet capture (no network findings in the report)")
    run_cmd.add_argument("--no-harden", action="store_true",
                         help="skip VM fingerprint hardening")
    run_cmd.add_argument("--keep-vm", action="store_true",
                         help="stop and keep the VM as-is afterwards (default: restore clean snapshot if present)")
    run_cmd.add_argument("--destroy", action="store_true",
                         help="destroy the VM afterwards instead of keeping it")
    run_cmd.add_argument("--screenshot-interval", type=int, default=30,
                         help="seconds between guest screenshots into the "
                              "bundle (0 = off; default 30)")
    run_cmd.add_argument("--guest-os", choices=["windows", "linux"],
                         default=None,
                         help="guest OS family for instructions/monitor "
                              "(default: guessed from --os)")
    run_cmd.add_argument("--out", type=Path, default=None,
                         help="evidence bundle directory (default: reports/run-<timestamp>-<hash>/)")
    _add_scanner_flags(run_cmd)

    layers_cmd = sub.add_parser(
        "layers", parents=[common],
        help="grade every protection layer for a lab VM (or host/config only); "
             "exit 2 on any FAIL")
    layers_cmd.add_argument("name", nargs="?", default=None,
                            help="lab VM name (omit for host/config layers only; "
                                 "a PC- name shows PC host-exposure instead)")
    layers_cmd.add_argument("--network", default=None,
                             choices=sorted(set(network_profiles.PROFILES)
                                            | set(network_profiles.LEGACY_ALIASES)),
                             help="network profile the VM is supposed to be on")
    layers_cmd.add_argument("--json", action="store_true",
                             help="print the full layers report as JSON")

    tripwire_cmd = sub.add_parser(
        "tripwire", parents=[common],
        help="tripwire containment for a disposable lab VM: L2 disconnect+pause, "
             "L3 self-destruct (destroy VM, evidence preserved); never PC VMs")
    tripwire_cmd.add_argument("name")
    tripwire_cmd.add_argument("--level", type=int, default=2, choices=[1, 2, 3],
                               help="1 warn, 2 contain (default), 3 self-destruct")
    tripwire_cmd.add_argument("--yes", action="store_true",
                               help="required for --level 3 (destroys the VM)")
    tripwire_cmd.add_argument("--reason", default="",
                               help="why the tripwire fired (audit-logged)")

    sub.add_parser("tools", parents=[common],
                   help="which scanners/tools are available, configured, or missing")
    sub.add_parser("guide", parents=[common],
                   help="print the quick-start guide (full guide: docs/USER_GUIDE.md)")

    pc_cmd = sub.add_parser(
        "pc", parents=[common],
        help="normal-PC mode: your persistent everyday computer VM "
             "(never for testing samples; tripwire never applies)")
    pc_sub = pc_cmd.add_subparsers(dest="pc_action", required=True)
    pc_create = pc_sub.add_parser(
        "create", parents=[common],
        help="create a persistent PC VM (full clone, NAT, clipboard/"
             "drag-drop/shared folders OFF unless you opt in)")
    pc_create.add_argument("--name", default="daily",
                           help="VM name (PC- prefix added; default PC-daily)")
    pc_create.add_argument("--os", default=None,
                           help="named base image from config base_images")
    pc_create.add_argument("--base-vm", default=None)
    pc_create.add_argument("--snapshot", default=None)
    pc_create.add_argument("--cpus", type=int, default=None,
                           help="default 4")
    pc_create.add_argument("--memory-mb", type=int, default=None,
                           help="default 8192")
    pc_create.add_argument("--network", default="nat",
                           choices=["nat", "bridged", "none"],
                           help="nat (default, guest cannot be reached from "
                                "host/LAN), bridged (VM joins your real LAN "
                                "-- explicit opt-in, riskier), none")
    pc_create.add_argument("--bridge-adapter", default=None,
                           help="host adapter name for bridged mode")
    pc_create.add_argument("--clipboard", action="store_true",
                           help="OPT-IN: bidirectional clipboard with host "
                                "(guest software can read what you copy)")
    pc_create.add_argument("--drag-drop", action="store_true",
                           help="OPT-IN: drag-and-drop files with host")
    pc_create.add_argument("--shared-folder", default=None, metavar="PATH",
                           help="OPT-IN: share this host folder as "
                                "'exchange' (default suggestion: a dedicated "
                                "exchange folder, not your whole home)")
    pc_create.add_argument("--shared-readonly", action="store_true",
                           help="make the shared folder read-only in the guest")
    pc_create.add_argument("--usb", action="store_true",
                           help="OPT-IN: USB controllers (attach devices "
                                "per-device from the VirtualBox GUI)")
    pc_create.add_argument("--no-audio", action="store_true",
                           help="disable audio (on by default in PC mode)")
    pc_create.add_argument("--accel-3d", action="store_true",
                           help="enable 3D acceleration")
    pc_create.add_argument("--no-auto-snapshot", action="store_true",
                           help="skip the auto-snapshot before first boot "
                                "(not recommended)")
    for action, help_text in (
            ("start", "start the PC VM (GUI desktop)"),
            ("stop", "shut the PC VM down cleanly (ACPI)"),
            ("panic-stop", "emergency power-off ONLY (never destroys)"),
            ("snapshot", "take a rollback snapshot (before risky installs)"),
            ("restore", "roll back to a snapshot (VM must be stopped)"),
            ("status", "state, resources, snapshots, host exposure"),
            ("layers", "what's exposed to the host/LAN")):
        pc_action = pc_sub.add_parser(action, parents=[common], help=help_text)
        pc_action.add_argument("name", help="PC VM name (PC- prefix optional)")
        if action == "start":
            pc_action.add_argument("--headless", action="store_true")
        if action == "stop":
            pc_action.add_argument("--hard", action="store_true",
                                   help="power off immediately instead of ACPI shutdown")
        if action == "snapshot":
            pc_action.add_argument("--label", default=None,
                                   help="snapshot label (default: pre-install-<timestamp>)")
        if action == "restore":
            pc_action.add_argument("label", help="snapshot label to restore")

    history_cmd = sub.add_parser(
        "history", parents=[common],
        help="search past verdict report bundles under reports/")
    history_cmd.add_argument("--verdict", default=None,
                             choices=["malicious", "suspicious",
                                      "no_findings", "unknown"])
    history_cmd.add_argument("--limit", type=int, default=20)

    memscan_cmd = sub.add_parser(
        "memscan", parents=[common],
        help="string/IOC scan of a memory dump file (see also memdump)")
    memscan_cmd.add_argument("file_path", type=Path)

    sinkhole_cmd = sub.add_parser(
        "sinkhole", parents=[common],
        help="mini fake-internet sinkhole: DNS+HTTP logging responders "
             "(localhost by default, never public)")
    sinkhole_cmd.add_argument("--bind", default="127.0.0.1",
                              help="bind address (default 127.0.0.1; use a "
                                   "host-only adapter IP for VM access)")
    sinkhole_cmd.add_argument("--dns-port", type=int, default=5353)
    sinkhole_cmd.add_argument("--http-port", type=int, default=8080)
    sinkhole_cmd.add_argument("--duration", type=int, default=300,
                              help="seconds to run (default 300)")
    sinkhole_cmd.add_argument("--log", type=Path, default=None)
    sinkhole_cmd.add_argument("--allow-nonlocal", action="store_true",
                              help="allow binding beyond loopback/private "
                                   "(host-only adapter; NEVER a public IP)")

    panel_cmd = sub.add_parser(
        "panel", parents=[common],
        help="localhost-only web control panel (127.0.0.1 enforced)")
    panel_cmd.add_argument("--port", type=int, default=8765)

    tune_cmd = sub.add_parser(
        "tune", parents=[common],
        help="apply a VM tuning preset (performance/balanced/stealth-lab/pc); "
             "never changes shared folders/clipboard/network")
    tune_cmd.add_argument("name")
    tune_cmd.add_argument("--profile", default="balanced",
                          choices=sorted(TUNE_PROFILES))

    audit_cmd = sub.add_parser("audit", parents=[common], help="show recent audit-log entries")
    audit_cmd.add_argument("--limit", type=int, default=20,
                            help="number of recent entries to show (must be >= 1)")

    audit_search_cmd = sub.add_parser(
        "audit-search", parents=[common],
        help="filter audit log by action / VM name / time range",
    )
    audit_search_cmd.add_argument("--action", default=None,
                                   help="match only this action (e.g. 'create', 'panic')")
    audit_search_cmd.add_argument("--name", default=None,
                                   help="match only this VM name (e.g. SL-test1)")
    audit_search_cmd.add_argument("--since", default=None,
                                   help="ISO-8601 UTC timestamp; only records at/after this moment")
    audit_search_cmd.add_argument("--until", default=None,
                                   help="ISO-8601 UTC timestamp; only records at/before this moment")
    audit_search_cmd.add_argument("--limit", type=int, default=100,
                                   help="max records to return (default 100)")
    audit_search_cmd.add_argument("--json", action="store_true",
                                   help="emit JSON (one array) instead of one line per record")

    audit_export_cmd = sub.add_parser(
        "audit-export", parents=[common],
        help="export audit log (filtered) to JSONL or CSV for archival / handoff",
    )
    audit_export_cmd.add_argument("--out", type=Path, required=True,
                                    help="output file path; .csv or .jsonl by convention")
    audit_export_cmd.add_argument("--fmt", choices=["jsonl", "csv"],
                                    default=None,
                                    help="output format; default: infer from --out extension")
    audit_export_cmd.add_argument("--action", default=None)
    audit_export_cmd.add_argument("--name", default=None)
    audit_export_cmd.add_argument("--since", default=None)
    audit_export_cmd.add_argument("--until", default=None)

    audit_stats_cmd = sub.add_parser(
        "audit-stats", parents=[common],
        help="aggregate stats from the audit log (top actions, top VMs, time distribution)",
    )
    audit_stats_cmd.add_argument("--action", default=None)
    audit_stats_cmd.add_argument("--name", default=None)
    audit_stats_cmd.add_argument("--since", default=None)
    audit_stats_cmd.add_argument("--until", default=None)
    audit_stats_cmd.add_argument("--json", action="store_true")
    audit_stats_cmd.add_argument("--top", type=int, default=10,
                                   help="show top-N actions/VMs (default 10)")

    ioc_extract_cmd = sub.add_parser(
        "ioc-extract", parents=[common],
        help="extract IOCs from a pcap and export as MISP/STIX/Suricata/flat list",
    )
    ioc_extract_cmd.add_argument("pcap", type=Path,
                                   help="pcap file to extract IOCs from (pcap-summary runs first)")
    ioc_extract_cmd.add_argument("--out", type=Path, required=True,
                                   help="output file")
    ioc_extract_cmd.add_argument("--fmt", choices=["misp", "stix", "suricata", "flat"],
                                   default="misp",
                                   help="output format (default: misp event JSON)")
    ioc_extract_cmd.add_argument("--info", default="sandbox-lab extracted IOCs",
                                   help="MISP event 'info' field (misp only)")

    update_cmd = sub.add_parser(
        "update", parents=[common],
        help="check for a newer sandbox-lab release on GitHub (auto-update checker)",
    )
    update_cmd.add_argument("--json", action="store_true",
                              help="emit the check result as JSON")
    update_cmd.add_argument("--owner", default=_updater.DEFAULT_OWNER,
                              help="GitHub owner to check")
    update_cmd.add_argument("--repo", default=_updater.DEFAULT_REPO,
                              help="GitHub repo to check")
    update_cmd.add_argument("--timeout", type=int, default=10,
                              help="network timeout in seconds (default 10)")
    update_cmd.add_argument("--download", action="store_true",
                              help="also download the platform-matching binary "
                                   "to runs/updates/ (never overwrites the running exe)")
    update_cmd.add_argument("--download-to", type=Path, default=None,
                              help="download destination path (with --download). "
                                   "Default: runs/updates/<asset-name>")

    shell_cmd = sub.add_parser(
        "shell", parents=[common],
        help="interactive REPL for the lab (saves typing `python3 lab.py` repeatedly)",
    )

    preflight_cmd = sub.add_parser(
        "preflight", parents=[common],
        help="comprehensive readiness check: 'is the lab ready to detonate a sample?'",
    )
    preflight_cmd.add_argument("--fix", action="store_true",
                                 help="create missing directories that are safe to create "
                                      "(runs/, reports/, evidence/, staging/, ...)")

    strings_cmd = sub.add_parser(
        "strings", parents=[common],
        help="extract printable strings from a file (pure-Python, like the Unix tool)",
    )
    strings_cmd.add_argument("file", type=Path)
    strings_cmd.add_argument("--min-length", type=int, default=5,
                               help="minimum string length to report (default 5)")
    strings_cmd.add_argument("--encoding", choices=["ascii", "utf-16le", "both"],
                               default="both",
                               help="which encoding(s) to scan (default: both)")
    strings_cmd.add_argument("--max", type=int, default=10000,
                               help="max strings to return (default 10000)")
    strings_cmd.add_argument("--json", action="store_true")

    hexdump_cmd = sub.add_parser(
        "hexdump", parents=[common],
        help="hex+ASCII dump of a byte range in a file",
    )
    hexdump_cmd.add_argument("file", type=Path)
    hexdump_cmd.add_argument("--offset", type=lambda s: int(s, 0), default=0,
                               help="byte offset (decimal or 0x hex; default 0)")
    hexdump_cmd.add_argument("--length", type=lambda s: int(s, 0), default=256,
                               help="byte count (decimal or 0x hex; default 256, max 16 MiB)")
    hexdump_cmd.add_argument("--width", type=int, choices=[8, 16, 32], default=16)

    entropy_cmd = sub.add_parser(
        "entropy-map", parents=[common],
        help="per-block Shannon entropy of a file (finds packed/encrypted regions)",
    )
    entropy_cmd.add_argument("file", type=Path)
    entropy_cmd.add_argument("--block-size", type=int, default=4096,
                               help="block size in bytes (default 4096)")
    entropy_cmd.add_argument("--max-blocks", type=int, default=4096)
    entropy_cmd.add_argument("--json", action="store_true")

    share_cmd = sub.add_parser(
        "share", parents=[common],
        help="upload a CLEAN file to gofile.io for sharing (reports, OVAs, screenshots). "
             "Refuses files under evidence/ and executables by default.",
    )
    share_cmd.add_argument("file", type=Path)
    share_cmd.add_argument("--yes-upload-to-third-party", action="store_true",
                             dest="yes_upload",
                             help="REQUIRED acknowledgment: this uploads to a public "
                                  "third-party service (gofile.io). Explicit to prevent "
                                  "accidental uploads.")
    share_cmd.add_argument("--allow-executable", action="store_true",
                             help="override the executable-refusal safety (you're "
                                  "uploading a clean release build, not a sample)")
    share_cmd.add_argument("--json", action="store_true")

    guest_install_cmd = sub.add_parser(
        "guest-install", parents=[common],
        help="install a package inside a VM via guestcontrol (apt/winget/brew auto-detected)",
    )
    guest_install_cmd.add_argument("name", help="VM name (must be running)")
    guest_install_cmd.add_argument("package", help="package name to install (one only)")
    guest_install_cmd.add_argument("--manager",
                                     choices=["auto", "apt", "winget", "choco", "brew"],
                                     default="auto",
                                     help="package manager to use (default: auto-detect by guest OS)")
    guest_install_cmd.add_argument("--username", default="sandbox")
    guest_install_cmd.add_argument("--password", default=None)
    guest_install_cmd.add_argument("--guest-os",
                                     choices=["win", "linux", "macos"],
                                     default=None,
                                     help="override OS auto-detection (from guest-info)")
    guest_install_cmd.add_argument("--timeout-ms", type=int, default=600000,
                                     help="install timeout in ms (default 600000 = 10min)")

    iocs_cmd = sub.add_parser(
        "iocs", parents=[common],
        help="extract indicators of compromise from a file (IPs, domains, URLs, "
             "emails, crypto addrs, registry keys, mutexes)",
    )
    iocs_cmd.add_argument("file", type=Path)
    iocs_cmd.add_argument("--json", action="store_true")
    iocs_cmd.add_argument("--limit", type=int, default=50,
                           help="max items shown per section (default 50)")

    yara_cmd = sub.add_parser(
        "yara-scan", parents=[common],
        help="scan a file against a YARA-rule file (pure-Python subset evaluator)",
    )
    yara_cmd.add_argument("file", type=Path, help="file to scan")
    yara_cmd.add_argument("--rules", type=Path, required=True,
                           help="path to a .yar/.yara rules file")
    yara_cmd.add_argument("--json", action="store_true")

    fuzzy_cmd = sub.add_parser(
        "fuzzy-hash", parents=[common],
        help="compute a ctph fuzzy hash for a file (like ssdeep, for "
             "correlating near-duplicate samples)",
    )
    fuzzy_cmd.add_argument("file", type=Path)
    fuzzy_cmd.add_argument("--compare", type=Path, default=None,
                            help="second file to compare against (prints similarity 0-100)")
    fuzzy_cmd.add_argument("--json", action="store_true")

    cluster_cmd = sub.add_parser(
        "cluster-samples", parents=[common],
        help="cluster a directory of samples by fuzzy-hash similarity "
             "(groups near-duplicate variants of the same family)",
    )
    cluster_cmd.add_argument("directory", type=Path,
                               help="directory of files to cluster (non-recursive by default)")
    cluster_cmd.add_argument("--min-score", type=int, default=70,
                               help="minimum similarity to group (0-100, default 70)")
    cluster_cmd.add_argument("--recursive", "-r", action="store_true",
                               help="also scan subdirectories")
    cluster_cmd.add_argument("--json", action="store_true")

    pe_info_cmd = sub.add_parser(
        "pe-info", parents=[common],
        help="parse a Windows PE/DLL file: header, sections, imports, "
             "exports, imphash, suspicious-API flags (pure Python)",
    )
    pe_info_cmd.add_argument("file", type=Path)
    pe_info_cmd.add_argument("--json", action="store_true")

    report_cmd = sub.add_parser(
        "analysis-report", parents=[common],
        help="generate a single-file HTML analysis report combining triage, IOCs, "
             "strings, entropy, and YARA scan for a file",
    )
    report_cmd.add_argument("file", type=Path, help="file to analyze")
    report_cmd.add_argument("--output", "-o", type=Path, default=None,
                             help="output HTML path (default: <file>.report.html)")
    report_cmd.add_argument("--yara-rules", type=Path, default=None,
                             help="optional YARA rules file to scan against")
    report_cmd.add_argument("--no-iocs", action="store_true",
                             help="skip IOC extraction")
    report_cmd.add_argument("--no-strings", action="store_true",
                             help="skip strings extraction")
    report_cmd.add_argument("--no-entropy", action="store_true",
                             help="skip entropy map")
    report_cmd.add_argument("--title", default=None,
                             help="report title (default: \"Analysis: <filename>\")")

    guest_exec_cmd = sub.add_parser(
        "guest-exec", parents=[common],
        help="run a program INSIDE a VM via VBoxManage guestcontrol (requires Guest Additions)",
    )
    guest_exec_cmd.add_argument("name", help="VM name (must be running)")
    guest_exec_cmd.add_argument("program", help="absolute path of the guest program to run")
    guest_exec_cmd.add_argument("args", nargs="*",
                                  help="arguments to pass to the program (argv list; no shell)")
    guest_exec_cmd.add_argument("--username", default="sandbox",
                                  help="guest username (default: sandbox)")
    guest_exec_cmd.add_argument("--password", default=None,
                                  help="guest password (prompts if absent and a terminal)")
    guest_exec_cmd.add_argument("--no-wait", action="store_true",
                                  help="fire and forget; don't wait for stdout/stderr")
    guest_exec_cmd.add_argument("--timeout-ms", type=int, default=60000,
                                  help="guest-side execution timeout in ms (default 60000)")
    guest_exec_cmd.add_argument("--workdir", default=None,
                                  help="guest working directory to run in")

    guest_copy_to_cmd = sub.add_parser(
        "guest-copy-to", parents=[common],
        help="copy a file from host into a running VM (VBoxManage guestcontrol copyto)",
    )
    guest_copy_to_cmd.add_argument("name")
    guest_copy_to_cmd.add_argument("host_file", type=Path,
                                     help="host file to copy from")
    guest_copy_to_cmd.add_argument("guest_path",
                                     help="destination path inside the guest (absolute)")
    guest_copy_to_cmd.add_argument("--username", default="sandbox")
    guest_copy_to_cmd.add_argument("--password", default=None)

    guest_copy_from_cmd = sub.add_parser(
        "guest-copy-from", parents=[common],
        help="copy a file from running VM to host (VBoxManage guestcontrol copyfrom)",
    )
    guest_copy_from_cmd.add_argument("name")
    guest_copy_from_cmd.add_argument("guest_path",
                                       help="path inside the guest (absolute)")
    guest_copy_from_cmd.add_argument("host_file", type=Path,
                                       help="host destination path")
    guest_copy_from_cmd.add_argument("--username", default="sandbox")
    guest_copy_from_cmd.add_argument("--password", default=None)

    bulk_run_cmd = sub.add_parser(
        "bulk-run", parents=[common],
        help="sequential batch detonation for a folder or list of samples",
    )
    bulk_run_cmd.add_argument("file_paths", nargs="*", type=Path,
                                help="samples to run (or use --folder)")
    bulk_run_cmd.add_argument("--folder", type=Path, default=None,
                                help="folder of samples; every file is detonated")
    bulk_run_cmd.add_argument("--out", type=Path, required=True,
                                help="parent directory for per-sample bundles")
    # Pass-through of most `run` flags so bulk-run feels the same
    bulk_run_cmd.add_argument("--os", default=None)
    bulk_run_cmd.add_argument("--network", default=None)
    bulk_run_cmd.add_argument("--i-understand-the-risk", action="store_true")
    bulk_run_cmd.add_argument("--timeout", type=int, default=0)
    bulk_run_cmd.add_argument("--headless", action="store_true")
    bulk_run_cmd.add_argument("--no-capture", action="store_true")
    bulk_run_cmd.add_argument("--no-harden", action="store_true")
    bulk_run_cmd.add_argument("--keep-vm", action="store_true")
    bulk_run_cmd.add_argument("--destroy", action="store_true")
    bulk_run_cmd.add_argument("--no-clamav", action="store_true")
    bulk_run_cmd.add_argument("--no-vt-lookup", action="store_true")
    bulk_run_cmd.add_argument("--no-cache", action="store_true")
    bulk_run_cmd.add_argument("--mb-lookup", action="store_true")
    bulk_run_cmd.add_argument("--yara-rules", type=Path, default=None)
    bulk_run_cmd.add_argument("--screenshot-interval", type=int, default=30)
    bulk_run_cmd.add_argument("--guest-os", default=None)

    screenshot_diff_cmd = sub.add_parser(
        "screenshot-diff", parents=[common],
        help="pixel-diff two (or a sequence of) PNG screenshots -- "
             "finds the biggest visible change in a timelapse",
    )
    screenshot_diff_cmd.add_argument("paths", nargs="+", type=Path,
                                       help="2 paths for a single diff, 3+ for "
                                            "sequential diff-each-pair (finds biggest change)")
    screenshot_diff_cmd.add_argument("--json", action="store_true",
                                       help="emit the full result as JSON")

    volatility_cmd = sub.add_parser(
        "volatility", parents=[common],
        help="run Volatility 3 plugins over a memdump (what `memdump` produces)",
    )
    volatility_cmd.add_argument("memdump", type=Path,
                                  help="ELF64 memdump path (from `lab.py memdump <vm>`)")
    volatility_cmd.add_argument("--plugin", action="append", default=None,
                                  dest="plugins",
                                  help="Volatility plugin to run (repeatable). "
                                       "Default: windows.info, windows.pslist, "
                                       "windows.netstat, windows.malfind")
    volatility_cmd.add_argument("--vol", default=None,
                                  help="path to volatility binary (default: 'vol' on PATH)")
    volatility_cmd.add_argument("--out-dir", type=Path, default=None,
                                  help="save each plugin's output to a file in this directory")
    volatility_cmd.add_argument("--timeout", type=int, default=300,
                                  help="per-plugin timeout in seconds (default 300)")

    setup_cmd = sub.add_parser(
        "setup", parents=[common], help="guided first-run setup: checks VBoxManage, creates config.json, optional VirusTotal key")
    setup_cmd.add_argument("--vt-key", default=None,
                            help="VirusTotal API key to store non-interactively (skips the prompt)")
    setup_cmd.add_argument("--yes", action="store_true",
                            help="skip the interactive VT-key prompt (for non-interactive/CI use)")

    mcp_cmd = sub.add_parser(
        "mcp-server", parents=[common],
        help="run this lab as an MCP (Model Context Protocol) stdio server, for Claude Desktop/Code "
             "or another MCP client -- see docs/MCP.md")
    mcp_cmd.add_argument(
        "--allow-actions", action="store_true",
        help="also expose lab_panic (stop everything) and lab_quarantine_file as tools; "
             "create/start/destroy/transfer-in/cape-submit are never exposed, with or without this flag")

    sub.add_parser("status", parents=[common], help="one-screen dashboard of this lab's current state")
    sub.add_parser("menu", parents=[common], help="interactive categorized menu -- browse commands instead of memorizing them")

    dashboard_cmd = sub.add_parser("dashboard", parents=[common], help="render a browser-viewable HTML status dashboard")
    dashboard_cmd.add_argument("--out", type=Path, default=None, help="output path (default: ROOT/dashboard.html)")
    dashboard_cmd.add_argument("--open", action="store_true", help="open the dashboard in a browser after writing it")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "create":
        if args.name and args.name_pos and args.name != args.name_pos:
            parser.error(f"create got two different names: {args.name_pos!r} and --name {args.name!r}")
        args.name = args.name or args.name_pos
    if args.command in {"restore", "snapshot"}:
        if args.snapshot and args.snapshot_pos and args.snapshot != args.snapshot_pos:
            parser.error(
                f"{args.command} got two different snapshots: "
                f"{args.snapshot_pos!r} and --snapshot {args.snapshot!r}")
        args.snapshot = args.snapshot or args.snapshot_pos or "clean"
    _Ansi.configure(getattr(args, "no_color", False))
    # An explicitly named --config must exist (setup excepted: creating it
    # is setup's job); only the built-in default may silently fall back.
    explicit_config = getattr(args, "config", None) is not None
    config_path = args.config if explicit_config else ROOT / "config.json"
    try:
        if args.command == "setup":
            return cmd_setup(args.vt_key, args.yes,
                             config_path=config_path, dry_run=args.dry_run)
        if args.command == "menu":
            # The menu dispatches through main() per choice, so config is
            # loaded (and validated) by each dispatched command; loading
            # it here would also block menu -> setup from creating a
            # not-yet-existing explicit config.
            return cmd_menu(dry_run=args.dry_run,
                            config_path=args.config if explicit_config else None)
        if args.command == "shell":
            # Same rationale as menu: shell dispatches through main()
            # per line, so don't load config here.
            return cmd_shell(
                config_path=args.config if explicit_config else None)
        if args.command == "preflight":
            # Needs config but not a live VBox (doctor-style: we *check*
            # for VBoxManage, we don't require it's already resolved).
            config = LabConfig.load(config_path, explicit=explicit_config)
            return cmd_preflight(config, fix=args.fix)
        if args.command == "strings":
            # Pure Python; no VBoxManage needed
            result = _re_tools.extract_strings(
                args.file, min_length=args.min_length,
                encoding=args.encoding, max_results=args.max)
            if args.json:
                print(json.dumps(result, indent=2, default=str))
            else:
                if not result.get("ok"):
                    print(f"ERROR: {result.get('error')}", file=sys.stderr)
                    return 1
                for s in result["strings"]:
                    print(s)
                print(f"\n({result['count']} string(s), "
                      f"{'truncated' if result['truncated'] else 'complete'})",
                      file=sys.stderr)
            return 0
        if args.command == "hexdump":
            result = _re_tools.hexdump(
                args.file, offset=args.offset, length=args.length,
                width=args.width)
            if not result.get("ok"):
                print(f"ERROR: {result.get('error')}", file=sys.stderr)
                return 1
            for line in result["lines"]:
                print(line)
            return 0
        if args.command == "entropy-map":
            result = _re_tools.entropy_map(
                args.file, block_size=args.block_size,
                max_blocks=args.max_blocks)
            if args.json:
                print(json.dumps(result, indent=2, default=str))
            else:
                if not result.get("ok"):
                    print(f"ERROR: {result.get('error')}", file=sys.stderr)
                    return 1
                print(f"{result['file']}  ({result['file_size']} bytes, "
                      f"{result['block_size']}-byte blocks)")
                for block in result["blocks"]:
                    bar_len = int(block["entropy"] * 4)  # 0-32 chars
                    bar = "#" * bar_len
                    print(f"  {block['offset']:>10}  "
                          f"{block['entropy']:>6.3f}  "
                          f"{block['rating']:<8}  {bar}")
                if result["high_ranges"]:
                    print(f"\nHigh-entropy regions (packed/encrypted?):")
                    for r in result["high_ranges"]:
                        print(f"  offset={r['start']:>10}  length={r['bytes']}")
            return 0
        if args.command == "share":
            config = LabConfig.load(config_path, explicit=explicit_config)
            if args.dry_run or not args.yes_upload:
                # Do a preflight only -- no network call
                check = _share.preflight_check(
                    args.file, ROOT,
                    allow_executable=args.allow_executable,
                    confirm_third_party=args.yes_upload)
                if args.json:
                    print(json.dumps(check, indent=2, default=str))
                elif check["ok"]:
                    print(f"DRY RUN: would upload {args.file} to gofile.io "
                          f"({check['size_bytes']} bytes). Add "
                          "--yes-upload-to-third-party to actually upload.")
                else:
                    print(f"REFUSED: {check['error']}", file=sys.stderr)
                    return 1
                return 0
            result = _share.share_file(
                args.file, ROOT,
                confirm_third_party=args.yes_upload,
                allow_executable=args.allow_executable)
            if args.json:
                print(json.dumps(result, indent=2, default=str))
            else:
                if not result.get("ok"):
                    print(f"ERROR: {result.get('error')}", file=sys.stderr)
                    return 1
                print(f"Uploaded to gofile.io:")
                print(f"  file:          {result['file']}")
                print(f"  size:          {result['size_bytes']} bytes")
                print(f"  sha256:        {result['sha256']}")
                print(f"  download page: {result['download_page']}")
                if result.get("direct_link"):
                    print(f"  direct link:   {result['direct_link']}")
                print("\nShare the download page URL with the recipient.")
                print("Verify the sha256 matches on their end to confirm integrity.")
            return 0
        if args.command == "iocs":
            report = _iocs.extract_iocs(str(args.file))
            if args.json:
                print(json.dumps(report, indent=2, default=str))
            else:
                if report.get("error"):
                    print(f"ERROR: {report['error']}", file=sys.stderr)
                    return 1
                print(_iocs.ioc_report(report, limit_per_section=args.limit))
            return 0
        if args.command == "yara-scan":
            try:
                rules = _yara.load_rules_from_file(str(args.rules))
            except (OSError, ValueError) as e:
                print(f"ERROR: failed to load YARA rules: {e}", file=sys.stderr)
                return 1
            results = _yara.scan_file(str(args.file), rules)
            if args.json:
                print(json.dumps(results, indent=2, default=str))
            else:
                print(_yara.render_scan_results(str(args.file), results))
            return 0
        if args.command == "fuzzy-hash":
            h = _fuzzy.hash_file(str(args.file))
            if h is None:
                print(f"ERROR: cannot read {args.file}", file=sys.stderr)
                return 1
            if args.compare:
                h2 = _fuzzy.hash_file(str(args.compare))
                if h2 is None:
                    print(f"ERROR: cannot read {args.compare}", file=sys.stderr)
                    return 1
                score = _fuzzy.compare_hashes(h, h2)
                if args.json:
                    print(json.dumps({
                        "file_a": str(args.file), "hash_a": h,
                        "file_b": str(args.compare), "hash_b": h2,
                        "similarity": score,
                    }, indent=2))
                else:
                    print(f"{args.file}:        {h}")
                    print(f"{args.compare}:   {h2}")
                    print(f"similarity: {score}/100")
            else:
                if args.json:
                    print(json.dumps({"file": str(args.file), "hash": h}, indent=2))
                else:
                    print(h)
            return 0
        if args.command == "cluster-samples":
            if not args.directory.is_dir():
                print(f"ERROR: not a directory: {args.directory}", file=sys.stderr)
                return 1
            # Collect files
            if args.recursive:
                paths = [str(p) for p in args.directory.rglob("*") if p.is_file()]
            else:
                paths = [str(p) for p in args.directory.iterdir() if p.is_file()]
            if not paths:
                print("no files to cluster", file=sys.stderr)
                return 0
            clusters = _fuzzy.cluster_files(paths, min_score=args.min_score)
            if args.json:
                print(json.dumps({"clusters": clusters}, indent=2))
            else:
                print(f"Clustered {len(paths)} file(s) into {len(clusters)} group(s) "
                      f"(min similarity: {args.min_score})")
                for i, group in enumerate(clusters, 1):
                    print(f"\nCluster {i} ({len(group)} file(s)):")
                    for p in group:
                        print(f"  {p}")
            return 0
        if args.command == "pe-info":
            report = _pe_parser.parse_pe(str(args.file))
            if args.json:
                print(json.dumps(report, indent=2, default=str))
            else:
                print(_pe_parser.render_pe_report(report))
                if not report.get("ok"):
                    return 1
            return 0
        if args.command == "analysis-report":
            out_path = args.output
            if out_path is None:
                out_path = args.file.parent / (args.file.name + ".report.html")
            # Collect each section; each is optional and per-flag-gated.
            ioc_data = None
            if not args.no_iocs:
                try:
                    ioc_data = _iocs.extract_iocs(str(args.file))
                except Exception as e:
                    print(f"warning: IOC extraction failed: {e}", file=sys.stderr)
            strings_data = None
            if not args.no_strings:
                try:
                    res = _re_tools.extract_strings(
                        str(args.file), min_length=6, encoding="both", max_results=500)
                    if res.get("ok"):
                        strings_data = res["strings"]
                except Exception as e:
                    print(f"warning: strings extraction failed: {e}", file=sys.stderr)
            entropy_data = None
            if not args.no_entropy:
                try:
                    res = _re_tools.entropy_map(
                        str(args.file), block_size=4096, max_blocks=256)
                    if res.get("ok"):
                        # Normalize to what html_report expects
                        entropy_data = {
                            "block_size": res["block_size"],
                            "blocks": res["blocks"],
                            "high_ranges": [
                                {"offset": r["start"], "length": r["bytes"]}
                                for r in res.get("high_ranges", [])
                            ],
                        }
                except Exception as e:
                    print(f"warning: entropy map failed: {e}", file=sys.stderr)
            yara_results = None
            if args.yara_rules:
                try:
                    rules = _yara.load_rules_from_file(str(args.yara_rules))
                    yara_results = _yara.scan_file(str(args.file), rules)
                except (OSError, ValueError) as e:
                    print(f"warning: YARA scan failed: {e}", file=sys.stderr)
            html_text = _html_report.render_report(
                str(args.file),
                ioc_data=ioc_data,
                strings_data=strings_data,
                entropy_data=entropy_data,
                yara_results=yara_results,
                title=args.title,
            )
            _html_report.save_report(str(out_path), html_text)
            print(f"Report written: {out_path}")
            print(f"  open with: xdg-open {out_path} (Linux) / "
                  f"start {out_path} (Windows)")
            return 0
        config = LabConfig.load(config_path, explicit=explicit_config)
        if args.command == "quarantine":
            return cmd_quarantine(args.file_path, args.keep, args.note,
                                  dry_run=args.dry_run)
        if args.command == "hash":
            return cmd_hash(config, args.file_path, args.note, dry_run=args.dry_run)
        if args.command == "stage-iso":
            return cmd_stage_iso(args.staging_dir, args.source, args.name,
                                 dry_run=args.dry_run)
        if args.command == "transfer-in":
            vbox = VBox(resolve_vbox(config, args.dry_run), args.dry_run)
            lab = Lab(config, vbox)
            return cmd_transfer_in(lab, config, args.source, args.vm_name, args.staging_dir,
                                    args.name, args.yes, args.notify,
                                    dry_run=args.dry_run)
        if args.command == "canary":
            return cmd_canary(config, dry_run=args.dry_run)
        if args.command == "evidence-status":
            return cmd_evidence_status(config)
        if args.command == "compare-runs":
            # Pure Python: reads two JSON files from runs/. No VBoxManage.
            lab = Lab(config, VBox("VBoxManage", dry_run=True))
            result = lab.compare_runs(args.run_a, args.run_b)
            if args.json:
                print(json.dumps(result, indent=2, default=str))
            else:
                if result["identical"]:
                    print(f"{result['run_a']} and {result['run_b']} are identical.")
                    return 0
                if result["changed"]:
                    print(f"Changed ({len(result['changed'])}):")
                    for entry in result["changed"]:
                        print(f"  {entry['key']}: {entry['a']!r} -> {entry['b']!r}")
                if result["only_in_a"]:
                    print(f"Only in {result['run_a']}: "
                          f"{', '.join(result['only_in_a'])}")
                if result["only_in_b"]:
                    print(f"Only in {result['run_b']}: "
                          f"{', '.join(result['only_in_b'])}")
                print(f"Equal: {len(result['equal'])} field(s)")
            return 0
        if args.command == "profile":
            # Profiles are a pure-Python JSON store; no VBoxManage needed.
            # `use` is special: it resolves saved args and re-enters main()
            # as if those args were passed on the command line.
            store_path = ROOT / "profiles.json"
            parsed_extra = shlex.split(args.args_str) if args.args_str else []
            if args.action == "list":
                entries = _profiles.list_profiles(store_path)
                if args.json:
                    print(json.dumps({"profiles": entries}, indent=2))
                elif not entries:
                    print("(no profiles saved yet; use `profile save <name> -- <args>`)")
                else:
                    for e in entries:
                        desc = e["description"] or ""
                        argstr = " ".join(e["args"])
                        print(f"  {e['name']:<20} {desc}")
                        print(f"  {'':<22}args: {argstr}")
                return 0
            if args.action == "show":
                if not args.name:
                    raise LabError("`profile show` requires a name")
                entry = _profiles.get_profile(store_path, args.name)
                if args.json:
                    print(json.dumps({"name": args.name, **entry}, indent=2))
                else:
                    if entry.get("description"):
                        print(f"description: {entry['description']}")
                    print(f"args: {' '.join(entry['args'])}")
                return 0
            if args.action == "save":
                if not args.name:
                    raise LabError("`profile save` requires a name")
                if not parsed_extra:
                    raise LabError(
                        "`profile save <name> --args \"...\"` needs at least "
                        "one arg inside the --args string to save.")
                _profiles.save_profile(store_path, args.name, parsed_extra,
                                       description=args.description,
                                       overwrite=args.overwrite)
                print(f"Saved profile {args.name!r} ({len(parsed_extra)} args)")
                return 0
            if args.action == "delete":
                if not args.name:
                    raise LabError("`profile delete` requires a name")
                ok = _profiles.delete_profile(store_path, args.name)
                if ok:
                    print(f"Deleted profile {args.name!r}")
                else:
                    print(f"(no profile named {args.name!r})")
                    return 2
                return 0
            if args.action == "use":
                if not args.name:
                    raise LabError("`profile use` requires a name")
                resolved = _profiles.resolve_args(store_path, args.name,
                                                  parsed_extra)
                print(f"(profile {args.name!r}: running `lab.py "
                      f"{' '.join(shlex.quote(a) for a in resolved)}`)")
                # Re-enter main() with the resolved args
                return main(resolved)
        if args.command == "repro":
            # Pure-Python: zips files under ROOT. No VBoxManage needed,
            # so route around the resolve_vbox check that would otherwise
            # refuse when VirtualBox isn't installed on the host running
            # the handoff (a remote analyst may do this without the
            # hypervisor at all).
            lab = Lab(config, VBox("VBoxManage", dry_run=True))
            result = lab.repro(args.name, out=args.out,
                               include_sample=not args.no_sample,
                               include_ova=not args.no_ova)
            print(f"Repro bundle: {result['out']}")
            print(f"  {result['files_included']} file(s), "
                  f"{result['size_bytes']} bytes")
            by_cat: dict[str, int] = {}
            for entry in result["included"]:
                if "path" in entry:
                    by_cat[entry["category"]] = by_cat.get(entry["category"], 0) + 1
            for cat, n in sorted(by_cat.items()):
                print(f"    {cat}: {n}")
            missing = [e["category"] for e in result["included"]
                       if e.get("count") == 0]
            if missing:
                print(f"  (no artifacts found for: {', '.join(sorted(set(missing)))})")
            return 0
        if args.command == "verify-ova":
            # Pure-Python too (tarfile + hashlib); same routing rationale
            # as repro above -- a remote analyst may verify an OVA we
            # shipped them without VirtualBox installed.
            lab = Lab(config, VBox("VBoxManage", dry_run=True))
            result = lab.verify_ova(args.path)
            if args.json:
                print(json.dumps(result, indent=2, default=str))
            else:
                print(f"OVA: {result['path']}")
                print(f"  {result['note']}")
                for entry in result["entries"]:
                    status = "OK" if entry["ok"] else "FAIL"
                    print(f"  [{status}] {entry['algo']} {entry['file']}")
                for extra in result["extra"]:
                    print(f"  [extra] {extra}")
            return 0 if result["ok"] else 2
        if args.command == "verify-isolation":
            return cmd_verify_isolation(Lab(config, VBox("VBoxManage", dry_run=True)))
        if args.command == "cape-submit":
            return cmd_cape_submit(config, args.file_path, args.note, args,
                                   dry_run=args.dry_run)
        if args.command == "cape-status":
            return cmd_cape_status(config, args.task_id, dry_run=args.dry_run)
        if args.command == "cape-report":
            return cmd_cape_report(config, args.task_id, dry_run=args.dry_run)
        if args.command == "cape-submit-url":
            return cmd_cape_submit_url(config, args.url, args.note, args,
                                       dry_run=args.dry_run)
        if args.command == "cape-list":
            return cmd_cape_list()
        if args.command == "cape-summary":
            return cmd_cape_summary(config, args.task_id, args.html, args.export_iocs,
                                    args.notify, dry_run=args.dry_run)
        if args.command == "check":
            # --all-scanners forces every scanner on: overrides --no-clamav /
            # --no-vt-lookup and implies --mb-lookup.
            all_on = getattr(args, "all_scanners", False)
            use_clamav = all_on or not args.no_clamav
            use_vt = all_on or not args.no_vt_lookup
            use_mb = all_on or args.mb_lookup
            if args.folder is not None or len(args.file_path) != 1:
                return cmd_check_batch(config, args.file_path,
                                       args.folder, args)
            return cmd_check(config, args.file_path[0], args.out,
                             use_clamav=use_clamav,
                             use_vt=use_vt,
                             use_mb=use_mb,
                             yara_rules=args.yara_rules,
                             dry_run=args.dry_run,
                             use_cache=not args.no_cache,
                             carve_payloads=args.carve)
        if args.command == "pcap-summary":
            return cmd_pcap_summary(args.pcap_path, args.json,
                                    dry_run=args.dry_run)
        if args.command == "run":
            if args.keep_vm and args.destroy:
                parser.error("run got both --keep-vm and --destroy; pick one")
            vbox = VBox(resolve_vbox(config, args.dry_run), args.dry_run)
            return cmd_run(Lab(config, vbox), config, args)
        if args.command == "guide":
            return cmd_guide()
        if args.command == "tools":
            return cmd_tools(config)
        if args.command == "layers":
            vbox = VBox(resolve_vbox(config, args.dry_run), args.dry_run) \
                if args.name else VBox("VBoxManage", dry_run=True)
            return cmd_layers(Lab(config, vbox), config, args.name,
                              args.network, args.json,
                              dry_run=args.dry_run)
        if args.command == "tripwire":
            vbox = VBox(resolve_vbox(config, args.dry_run), args.dry_run)
            return cmd_tripwire(Lab(config, vbox), args.name, args.level,
                                args.yes, args.reason, dry_run=args.dry_run)
        if args.command == "pc":
            vbox = VBox(resolve_vbox(config, args.dry_run), args.dry_run)
            return cmd_pc(Lab(config, vbox), config, args)
        if args.command == "history":
            return cmd_history(args.verdict, args.limit)
        if args.command == "memscan":
            return cmd_memscan(args.file_path, dry_run=args.dry_run)
        if args.command == "sinkhole":
            return cmd_sinkhole(args)
        if args.command == "panel":
            vbox = VBox(resolve_vbox(config, args.dry_run), args.dry_run)
            return cmd_panel(Lab(config, vbox), config, args)
        if args.command == "tune":
            vbox = VBox(resolve_vbox(config, args.dry_run), args.dry_run)
            return cmd_tune(Lab(config, vbox), args.name, args.profile,
                            dry_run=args.dry_run)
        if args.command == "triage":
            use_vt = args.vt_lookup or args.all_scanners
            use_mb = args.mb_lookup or args.all_scanners
            use_clam = args.clamav or args.all_scanners
            return cmd_triage(config, args.file_path, args.yara_rules,
                               use_vt, use_mb, use_clam,
                               dry_run=args.dry_run, html_out=args.html,
                               quiet=args.quiet)
        if args.command == "mcp-server":
            if args.dry_run:
                print("DRY RUN: would start the MCP stdio server"
                      + (" with action tools exposed" if args.allow_actions else "")
                      + "; nothing was started.")
                return 0
            import mcp_server  # local import: avoids a lab.py <-> mcp_server.py import cycle
            return mcp_server.run_server(config, args.allow_actions)
        if args.command == "network-profiles":
            return cmd_network_profiles()
        if args.command == "base-images":
            return cmd_base_images(config)
        if args.command == "inetsim":
            # Talks over SSH to a separate VM, not VBoxManage -- never
            # needs VirtualBox installed on this controller at all. The
            # VBox object here is a placeholder Lab requires but
            # inetsim_control never calls .run() on; its dry_run flag
            # still has to match args.dry_run, since Lab._log() (the
            # audit trail) keys off vbox.dry_run, not inetsim_control's
            # own dry_run parameter.
            lab = Lab(config, VBox("VBoxManage", dry_run=args.dry_run))
            lab.inetsim_control(args.action, args.host, args.user, args.key, args.dry_run)
            return 0
        if args.command == "audit":
            for entry in _audit_tail(args.limit):
                print(json.dumps(entry))
            return 0
        if args.command == "audit-search":
            log = audit_log()
            records = log.search(
                action=args.action, name=args.name,
                since_utc=args.since, until_utc=args.until,
                limit=args.limit)
            if args.json:
                print(json.dumps(records, indent=2, default=str))
            else:
                for record in records:
                    print(json.dumps(record, sort_keys=True, default=str))
                if not records:
                    print("(no matching records)")
            return 0
        if args.command == "audit-export":
            log = audit_log()
            fmt = args.fmt
            if fmt is None:
                # Infer from filename
                suffix = args.out.suffix.lower().lstrip(".")
                if suffix in ("jsonl", "ndjson", "json"):
                    fmt = "jsonl"
                elif suffix in ("csv", "tsv"):
                    fmt = "csv"
                else:
                    raise LabError(
                        f"Could not infer format from {args.out.suffix!r}; "
                        "pass --fmt jsonl or --fmt csv explicitly.")
            if fmt == "jsonl":
                result = log.export_jsonl(
                    args.out, action=args.action, name=args.name,
                    since_utc=args.since, until_utc=args.until)
            else:
                result = log.export_csv(
                    args.out, action=args.action, name=args.name,
                    since_utc=args.since, until_utc=args.until)
            print(f"Exported {result['records']} record(s) to {result['path']}")
            return 0
        if args.command == "update":
            result = _updater.check_latest(
                __version__, owner=args.owner, repo=args.repo,
                timeout_s=args.timeout)
            download_result = None
            if args.download and result.get("ok") and result.get("is_newer"):
                asset = result.get("platform_asset")
                if not asset:
                    print(f"No binary asset matches platform "
                          f"{result.get('platform')!r}; skipping download.",
                          file=sys.stderr)
                else:
                    dest = args.download_to or (
                        ROOT / "runs" / "updates" / asset["name"])
                    print(f"Downloading {asset['name']} ({asset.get('size', 0)} "
                          f"bytes) -> {dest} ...")
                    download_result = _updater.download_asset(
                        asset["download_url"], dest,
                        timeout_s=max(args.timeout, 300))
                    if download_result.get("ok"):
                        print(f"Downloaded {download_result['bytes']} bytes "
                              f"(sha256={download_result['sha256'][:16]}...)")
                        print(f"Saved to: {download_result['dest']}")
                        print("NOTE: this is NOT installed. Quit the running "
                              "lab.py/exe, then replace it with the downloaded "
                              "binary. We intentionally don't overwrite the "
                              "running process (Windows blocks it anyway; macOS "
                              "breaks the signature).")
                    else:
                        print(f"Download failed: {download_result.get('error')}",
                              file=sys.stderr)
            if args.json:
                out = dict(result)
                if download_result is not None:
                    out["download"] = download_result
                print(json.dumps(out, indent=2, default=str))
            else:
                print(_updater.format_check_result(result))
            # Exit codes: 0 up-to-date, 1 check failed, 10 update available
            if not result.get("ok"):
                return 1
            if args.download and download_result and not download_result.get("ok"):
                return 1
            if result.get("is_newer"):
                return 10
            return 0
        if args.command == "screenshot-diff":
            import png_diff as _pd
            if len(args.paths) < 2:
                raise LabError("screenshot-diff needs at least 2 paths")
            if len(args.paths) == 2:
                result = _pd.diff(args.paths[0], args.paths[1])
            else:
                result = _pd.diff_sequence(args.paths)
            if args.json:
                print(json.dumps(result, indent=2, default=str))
            else:
                if not result.get("ok"):
                    print(f"ERROR: {result.get('error')}", file=sys.stderr)
                    if result.get("identical_bytes"):
                        print("(file-byte hashes were still identical)")
                    return 2
                if "steps" in result:
                    for step in result["steps"]:
                        if "error" in step:
                            print(f"  {Path(step['from']).name} -> "
                                  f"{Path(step['to']).name}: "
                                  f"ERROR {step['error']}")
                        else:
                            bar = "#" * int(step["pct_different"])
                            print(f"  {Path(step['from']).name} -> "
                                  f"{Path(step['to']).name}: "
                                  f"{step['pct_different']:>6.2f}% "
                                  f"[{step['rating']:<10}] {bar}")
                    if result.get("biggest_change_index") is not None:
                        i = result["biggest_change_index"]
                        print(f"\nBiggest change: step {i} -> "
                              f"{i+1} ({result['biggest_change_pct']:.2f}%)")
                else:
                    if result.get("identical_bytes"):
                        print("Identical (file-hash match).")
                    else:
                        print(f"{result['width']}x{result['height']}, "
                              f"{result['pct_different']}% different "
                              f"({result['rating']})")
                        print(f"bytes_different={result['bytes_different']}, "
                              f"bytes_total={result['bytes_total']}")
            return 0
        if args.command == "audit-stats":
            log = audit_log()
            stats = log.stats(
                action=args.action, name=args.name,
                since_utc=args.since, until_utc=args.until)
            if args.json:
                print(json.dumps(stats, indent=2, default=str))
            else:
                print(f"Total records: {stats['total']}")
                if stats['total'] == 0:
                    return 0
                print(f"First: {stats['first_utc']}")
                print(f"Last:  {stats['last_utc']}")
                if stats.get('rate_per_hour'):
                    print(f"Rate:  {stats['rate_per_hour']}/hour")
                print(f"\nTop {args.top} actions:")
                for action_name, count in sorted(
                        stats['by_action'].items(),
                        key=lambda x: (-x[1], x[0]))[:args.top]:
                    print(f"  {action_name:<30} {count}")
                if stats['by_name']:
                    print(f"\nTop {args.top} VMs:")
                    for vm_name, count in sorted(
                            stats['by_name'].items(),
                            key=lambda x: (-x[1], x[0]))[:args.top]:
                        print(f"  {vm_name:<30} {count}")
            return 0
        if args.command == "volatility":
            # Thin wrapper over the `vol` / `volatility3` CLI. We don't
            # bundle Volatility (huge dep) -- detect and shell out. Each
            # plugin's output goes to stdout by default, or to a file in
            # --out-dir. Never raises on a missing Volatility install;
            # reports it cleanly so callers can install and retry.
            vol_bin = args.vol or shutil.which("vol") or shutil.which("vol.py") \
                or shutil.which("volatility3") or shutil.which("volatility")
            if not vol_bin:
                print("ERROR: volatility not found on PATH. Install it with:",
                      file=sys.stderr)
                print("  pip install volatility3", file=sys.stderr)
                print("  # or: git clone https://github.com/volatilityfoundation/volatility3",
                      file=sys.stderr)
                return 1
            memdump = args.memdump.expanduser().resolve()
            if not memdump.is_file():
                raise LabError(f"memdump not found: {memdump}")
            plugins = args.plugins or [
                "windows.info", "windows.pslist",
                "windows.netstat", "windows.malfind",
            ]
            # Validate plugin names so we never shell-inject
            for p in plugins:
                if not re.match(r"^[A-Za-z0-9._-]+$", p):
                    raise LabError(f"invalid plugin name: {p!r}")
            if args.out_dir:
                args.out_dir.mkdir(parents=True, exist_ok=True)
            results: list[dict] = []
            for plugin in plugins:
                print(f"\n=== {plugin} ===")
                cmd = [vol_bin, "-f", str(memdump), plugin]
                try:
                    proc = subprocess.run(
                        cmd, capture_output=True, text=True,
                        timeout=args.timeout, check=False,
                        encoding="utf-8", errors="replace")
                    if args.out_dir:
                        out_file = args.out_dir / f"{memdump.stem}.{plugin}.txt"
                        out_file.write_text(
                            proc.stdout or "", encoding="utf-8")
                        print(f"(output -> {out_file})")
                    else:
                        print(proc.stdout or "(no output)")
                    if proc.stderr:
                        print(f"[stderr]\n{proc.stderr}", file=sys.stderr)
                    results.append({"plugin": plugin,
                                    "returncode": proc.returncode,
                                    "bytes": len(proc.stdout or "")})
                except subprocess.TimeoutExpired:
                    print(f"TIMEOUT after {args.timeout}s", file=sys.stderr)
                    results.append({"plugin": plugin, "timeout": True})
                except OSError as exc:
                    print(f"ERROR running {plugin}: {exc}", file=sys.stderr)
                    results.append({"plugin": plugin, "error": str(exc)})
            failures = [r for r in results if r.get("returncode", 0) != 0
                        or r.get("timeout") or r.get("error")]
            return 2 if failures else 0
        if args.command == "ioc-extract":
            # Run pcap-summary to get a structured summary dict, then
            # hand it to ioc_export for the requested output format.
            # All pure-Python; no VBoxManage needed.
            import pcap_summary as _ps
            import ioc_export as _iocx
            try:
                summary = _ps.summarize_pcap(args.pcap)
            except (FileNotFoundError, ValueError) as exc:
                raise LabError(f"could not summarize pcap: {exc}") from None
            if args.fmt == "misp":
                out_obj = _iocx.to_misp_event(summary, info=args.info)
                args.out.parent.mkdir(parents=True, exist_ok=True)
                args.out.write_text(
                    json.dumps(out_obj, indent=2), encoding="utf-8")
            elif args.fmt == "stix":
                out_obj = _iocx.to_stix_bundle(summary)
                args.out.parent.mkdir(parents=True, exist_ok=True)
                args.out.write_text(
                    json.dumps(out_obj, indent=2), encoding="utf-8")
            elif args.fmt == "suricata":
                text = _iocx.to_suricata_rules(summary)
                args.out.parent.mkdir(parents=True, exist_ok=True)
                args.out.write_text(text, encoding="utf-8")
            else:  # flat
                lines = _iocx.to_flat_list(summary)
                args.out.parent.mkdir(parents=True, exist_ok=True)
                args.out.write_text("\n".join(lines) + "\n",
                                    encoding="utf-8")
            print(f"IOCs extracted from {args.pcap} -> {args.out} ({args.fmt})")
            return 0
        if args.command == "status":
            return cmd_status(config)
        if args.command == "dashboard":
            return cmd_dashboard(config, args.out, args.open, dry_run=args.dry_run)
        if args.command == "gc" and (args.dry_run or not args.yes):
            # Listing (and any dry-run) never touches VirtualBox -- it only
            # reads runs/*.json manifests -- so don't force a VBoxManage
            # install just to see what's stale. Only a real --yes (which
            # destroys) needs the real thing.
            lab = Lab(config, VBox("VBoxManage", dry_run=True))
            return cmd_gc(lab, config, args.days, args.yes, dry_run=args.dry_run)
        if args.command == "panic" and args.dry_run:
            # Honest dry-run: enumerating VMs would mean really calling
            # VBoxManage, so we cannot claim there is nothing to stop.
            print("DRY RUN: would force-poweroff every running/paused/stuck "
                  f"lab VM (prefix {config.vm_prefix!r}); cannot enumerate "
                  "VMs in dry-run, so which VMs would be stopped is unknown. "
                  "Nothing was stopped.")
            return 0
        if args.command == "benchmark" and args.dry_run:
            require_safe_name(args.name, config.vm_prefix)
            print(f"DRY RUN: would benchmark {args.name} (take a uniquely-named "
                  "temp snapshot, restore it, start, power off, report, delete "
                  "the temp snapshot, and write a benchmark result under "
                  f"{ROOT / 'runs'}); nothing was run or written.")
            return 0
        vbox = VBox(resolve_vbox(config, args.dry_run), args.dry_run)
        if args.command == "doctor":
            return doctor(config, vbox)
        lab = Lab(config, vbox)
        if args.command == "list":
            if args.dry_run:
                print("DRY RUN: would list lab VMs via VBoxManage; cannot "
                      "enumerate VMs in dry-run. Nothing was changed.")
            else:
                for name in lab.vm_names():
                    if name.startswith(config.vm_prefix):
                        print(name)
        elif args.command == "create":
            lab.create(args)
        elif args.command == "start":
            lab.start(args.name, args.gui)
        elif args.command == "stop":
            lab.stop(args.name, args.hard)
        elif args.command == "restore":
            lab.restore(args.name, args.snapshot)
        elif args.command == "snapshot":
            lab.snapshot(args.name, args.snapshot)
        elif args.command == "destroy":
            lab.destroy(args.name, args.yes)
        elif args.command == "report":
            lab.report(args.name)
        elif args.command == "attach-iso":
            lab.attach_iso(args.name, args.iso_path)
        elif args.command == "watch":
            return cmd_watch(lab, args.name, args.interval, args.auto_panic,
                             args.max_checks, tripwire_on=args.tripwire_on,
                             tripwire_level=args.tripwire_level,
                             capture_file=args.capture_file,
                             network_profile=args.network_profile)
        elif args.command == "capture-start":
            dest = args.dest or (ROOT / "captures" / f"{args.name}-{datetime.now().strftime('%Y%m%d-%H%M%S')}.pcap")
            lab.capture_start(args.name, args.iface, dest)
        elif args.command == "capture-stop":
            lab.capture_stop(args.name, args.iface)
        elif args.command == "harden":
            lab.harden(args.name, args.mac, paravirt=args.paravirt)
        elif args.command == "vrde":
            lab.vrde(args.name, args.state == "on", args.port, args.address)
        elif args.command == "memdump":
            lab.memdump(args.name, args.out)
        elif args.command == "guest-exec":
            result = lab.guest_exec(
                args.name, args.program, args=args.args,
                username=args.username, password=args.password,
                wait=not args.no_wait, timeout_ms=args.timeout_ms,
                working_directory=args.workdir)
            print(f"Launched {result['program']} in {result['name']} "
                  f"(args={len(result['args'])}, wait={result['wait']})")
            print(result["note"])
        elif args.command == "guest-copy-to":
            result = lab.guest_copy_to(
                args.name, args.host_file, args.guest_path,
                username=args.username, password=args.password)
            print(f"Copied {result['host']} -> {result['name']}:{result['guest']}")
        elif args.command == "guest-copy-from":
            result = lab.guest_copy_from(
                args.name, args.guest_path, args.host_file,
                username=args.username, password=args.password)
            print(f"Copied {result['name']}:{result['guest']} -> {result['host']}")
        elif args.command == "guest-install":
            # Convenience wrapper around guest-exec: run the guest's
            # native package manager with the chosen package. Auto-detect
            # the OS from guest-info unless --guest-os was given.
            manager = args.manager
            guest_os = args.guest_os
            if manager == "auto":
                # Try to detect from guest properties
                if guest_os is None:
                    try:
                        gi = lab.guest_info(args.name)
                        os_name = (gi.get("properties", {})
                                    .get("/VirtualBox/GuestInfo/OS/Product", "")).lower()
                        if "windows" in os_name:
                            guest_os = "win"
                        elif "linux" in os_name or "ubuntu" in os_name \
                                or "debian" in os_name:
                            guest_os = "linux"
                        elif "mac" in os_name or "darwin" in os_name:
                            guest_os = "macos"
                    except LabError:
                        pass
                if guest_os == "win":
                    manager = "winget"
                elif guest_os == "linux":
                    manager = "apt"
                elif guest_os == "macos":
                    manager = "brew"
                else:
                    raise LabError(
                        "Could not auto-detect guest OS. Pass --manager "
                        "(apt/winget/choco/brew) or --guest-os (win/linux/macos).")
            # Build the install argv for that manager
            # Package name safety: letters/digits/._+-/ only (covers
            # apt, winget, brew, choco package-name conventions).
            if not re.match(r"^[A-Za-z0-9._+/-]{1,128}$", args.package):
                raise LabError(
                    f"refusing package name with unexpected characters: "
                    f"{args.package!r}. Use only [A-Za-z0-9._+/-], max 128 chars.")
            if manager == "apt":
                program = "/usr/bin/apt-get"
                argv = ["install", "-y", args.package]
            elif manager == "winget":
                program = "C:\\Windows\\System32\\winget.exe"
                argv = ["install", "--silent", "--accept-source-agreements",
                        "--accept-package-agreements", args.package]
            elif manager == "choco":
                program = "C:\\ProgramData\\chocolatey\\bin\\choco.exe"
                argv = ["install", args.package, "-y"]
            else:  # brew
                program = "/usr/local/bin/brew"
                argv = ["install", args.package]
            result = lab.guest_exec(
                args.name, program, args=argv,
                username=args.username, password=args.password,
                wait=True, timeout_ms=args.timeout_ms)
            print(f"Installed {args.package!r} in {result['name']} "
                  f"via {manager}")
            print("(Exit code is surfaced by the guest's package manager; "
                  "check with `lab.py guest-info <vm>` for the updated state.)")
        elif args.command == "bulk-run":
            return cmd_bulk_run(lab, config, args.file_paths,
                                args.folder, args)
        elif args.command == "build-base":
            result = lab.build_base(
                args.name, args.iso, args.os_type,
                disk_gb=args.disk_gb, memory_mb=args.memory_mb, cpus=args.cpus,
                user=args.user, password=args.password,
                install_additions=not args.no_additions,
                start_ui=args.start)
            print(f"Started unattended install of {result['name']} "
                  f"({result['os_type']}, {result['disk_gb']} GB, "
                  f"{result['memory_mb']} MB, {result['cpus']} CPU).")
            print(result["note"])
        elif args.command == "record-start":
            result = lab.record_start(
                args.name, out=args.out, video_kbps=args.video_kbps,
                max_mb=args.max_mb, max_seconds=args.max_seconds)
            print(f"Recording {result['name']} -> {result['out']} "
                  f"@ {result['video_kbps']} kbps")
        elif args.command == "record-stop":
            result = lab.record_stop(args.name)
            print(f"Stopped recording on {result['name']}.")
        elif args.command == "export":
            result = lab.export_ova(
                args.name, args.out,
                manifest=not args.no_manifest,
                include_iso=args.include_iso)
            print(f"Exported {result['name']} -> {result['out']}")
            print(result["note"])
        elif args.command == "verify-ova":
            result = lab.verify_ova(args.path)
            if args.json:
                print(json.dumps(result, indent=2, default=str))
            else:
                print(f"OVA: {result['path']}")
                print(f"  {result['note']}")
                for entry in result["entries"]:
                    status = "OK" if entry["ok"] else "FAIL"
                    print(f"  [{status}] {entry['algo']} {entry['file']}")
                for extra in result["extra"]:
                    print(f"  [extra] {extra}")
            return 0 if result["ok"] else 2
        elif args.command == "list-ostypes":
            result = lab.list_ostypes()
            for entry in result["ostypes"]:
                bits = " (64-bit)" if entry["64bit"] else " (32-bit)"
                print(f"{entry['id']:<24} {entry['description']}{bits}")
        elif args.command == "screenshot":
            result = lab.screenshot(args.name, out=args.out,
                                    display=args.display)
            print(f"Screenshot of {result['name']} saved: {result['out']}")
        elif args.command == "vm-reset":
            result = lab.reset(args.name, snapshot=args.snapshot,
                               gui=not args.headless, hard=args.hard)
            print(f"{result['name']} restored to {result['snapshot']!r} "
                  f"and started ({'gui' if result['gui'] else 'headless'})")
        elif args.command == "screenshot-timelapse":
            result = lab.screenshot_timelapse(
                args.name, interval=args.interval, count=args.count,
                out_dir=args.out_dir, display=args.display)
            print(f"Timelapse of {result['name']}: {result['count']} shots "
                  f"@ {result['interval']}s -> {result['out_dir']}")
        elif args.command == "disk-compact":
            result = lab.disk_compact(args.name,
                                      port=args.port, device=args.device,
                                      controller=args.controller)
            print(f"Compacted {result['disk']}")
            print(result["note"])
        elif args.command == "vm-group":
            if args.action == "set":
                if not args.name:
                    raise LabError("`vm-group set` requires a VM name")
                if not args.group:
                    raise LabError("`vm-group set` requires at least one --group")
                result = lab.vm_group_set(args.name, args.group)
                print(f"{result['name']} assigned to groups: "
                      f"{', '.join(result['groups'])}")
            elif args.action == "clear":
                if not args.name:
                    raise LabError("`vm-group clear` requires a VM name")
                result = lab.vm_group_clear(args.name)
                print(f"{result['name']} removed from all groups")
            else:  # list
                result = lab.vm_group_list()
                if args.json:
                    print(json.dumps(result, indent=2))
                elif not result["groups"]:
                    print("(no groups defined)")
                else:
                    for g in result["groups"]:
                        print(g)
        elif args.command == "import":
            result = lab.import_ova(args.path, name=args.name,
                                    dry_run=args.dry_run_import)
            if result["dry_run"]:
                print(f"(dry-run) would import {result['path']}")
            else:
                print(f"Imported {result['path']}"
                      + (f" as {result['name']}" if result['name'] else ""))
            if result["warning"]:
                print(f"WARNING: {result['warning']}")
        elif args.command == "win11-preset":
            result = lab.win11_preset(args.name)
            print(f"Windows 11 platform stack applied to {result['name']}:")
            print(f"  firmware={result['firmware']}, "
                  f"chipset={result['chipset']}, "
                  f"tpm={result['tpm']}, secure-boot={'on' if result['secure_boot'] else 'off'}")
            print(result["note"])
        elif args.command == "clone-full":
            result = lab.clone_full(args.source, args.dest,
                                    snapshot=args.snapshot,
                                    register=not args.no_register)
            print(f"Full-cloned {result['source']} -> {result['dest']}"
                  + (f" (from snapshot {result['snapshot']})" if result['snapshot'] else ""))
            print(result["note"])
        elif args.command == "hostonly":
            if args.action == "create":
                result = lab.hostonly_create(ip=args.ip, netmask=args.netmask)
                print(f"Host-only interface created: {result['if_name']}"
                      + (f" ({result['ip']}/{result['netmask']})" if result['ip'] else ""))
            elif args.action == "remove":
                if not args.if_name:
                    raise LabError("`hostonly remove` requires --if-name")
                result = lab.hostonly_remove(args.if_name)
                print(f"Host-only interface removed: {result['if_name']}")
            else:  # list
                result = lab.hostonly_list()
                if args.json:
                    print(json.dumps(result, indent=2))
                elif not result["interfaces"]:
                    print("(no host-only interfaces configured)")
                else:
                    for ifc in result["interfaces"]:
                        name_v = ifc.get("Name") or "?"
                        ip_v = ifc.get("IPAddress") or ""
                        status_v = ifc.get("Status") or ""
                        print(f"{name_v:<30} {ip_v:<16} {status_v}")
        elif args.command == "firmware":
            result = lab.set_firmware(args.name, args.firmware)
            print(f"{result['name']} firmware set to {result['firmware']}")
        elif args.command == "chipset":
            result = lab.set_chipset(args.name, args.chipset)
            print(f"{result['name']} chipset set to {result['chipset']}")
        elif args.command == "boot-order":
            result = lab.set_boot_order(args.name, args.devices)
            print(f"{result['name']} boot order set to: "
                  f"{', '.join(result['devices'])}")
        elif args.command == "vm-priority":
            result = lab.set_vm_priority(args.name, args.priority)
            print(f"{result['name']} VM process priority set to {result['priority']}")
        elif args.command == "disk-throttle":
            result = lab.disk_throttle(args.name, args.mbps)
            print(f"Disk throttle on {result['name']}: "
                  f"{result['mbps']} MB/s ({result['group']})")
            print(result["note"])
        elif args.command == "disk-throttle-clear":
            result = lab.disk_throttle_clear(args.name)
            print(f"Disk throttle cleared from {result['name']} "
                  f"(group {result['group']} removed)")
        elif args.command == "snapshot-delete":
            result = lab.snapshot_delete(args.name, args.snapshot)
            print(f"Snapshot {result['snapshot']!r} deleted from {result['name']}")
        elif args.command == "snapshot-rename":
            result = lab.snapshot_rename(args.name, args.old, args.new,
                                         description=args.description)
            print(f"Snapshot {result['old']!r} -> {result['new']!r} on {result['name']}")
        elif args.command == "tpm":
            result = lab.set_tpm(args.name, args.tpm_type)
            print(f"{result['name']} TPM set to {result['tpm_type']}")
        elif args.command == "secure-boot":
            result = lab.set_secure_boot(args.name, args.state == "on")
            print(f"{result['name']} Secure Boot: {'on' if result['secure_boot'] else 'off'}")
            if result["secure_boot"]:
                print("(Microsoft UEFI keys auto-enrolled)")
        elif args.command == "snapshot-tree":
            result = lab.snapshot_tree(args.name)
            for line in result["lines"]:
                print(line)
        elif args.command == "attach-empty-dvd":
            result = lab.attach_empty_dvd(args.name,
                                          port=args.port,
                                          device=args.device,
                                          controller=args.controller)
            print(f"Empty DVD attached to {result['name']} "
                  f"({result['controller']} {result['port']}-{result['device']})")
        elif args.command == "nat-network":
            if args.action == "create":
                if not args.name or not args.network:
                    raise LabError("`nat-network create` requires name and --network")
                result = lab.nat_network_create(
                    args.name, args.network,
                    dhcp=not args.no_dhcp, ipv6=args.ipv6)
                print(f"NAT network {result['name']!r} created ({result['network']})")
            elif args.action == "remove":
                if not args.name:
                    raise LabError("`nat-network remove` requires a name")
                result = lab.nat_network_remove(args.name)
                print(f"NAT network {result['name']!r} removed")
            elif args.action == "start":
                if not args.name:
                    raise LabError("`nat-network start` requires a name")
                result = lab.nat_network_start(args.name)
                print(f"NAT network {result['name']!r} started")
            elif args.action == "stop":
                if not args.name:
                    raise LabError("`nat-network stop` requires a name")
                result = lab.nat_network_stop(args.name)
                print(f"NAT network {result['name']!r} stopped")
            else:  # list
                result = lab.nat_network_list()
                if args.json:
                    print(json.dumps(result, indent=2))
                elif not result["networks"]:
                    print("(no NAT networks configured)")
                else:
                    for net in result["networks"]:
                        name_v = (net.get("NetworkName") or
                                  net.get("networkName") or "?")
                        cidr = (net.get("Network") or
                                net.get("IP") or "")
                        print(f"{name_v:<24} {cidr}")
        elif args.command == "dhcp-server":
            if args.action == "add":
                if not args.server_ip:
                    raise LabError("`dhcp-server add` requires --server-ip")
                result = lab.dhcp_server_add(
                    args.network, args.server_ip,
                    netmask=args.netmask,
                    lower_ip=args.lower_ip, upper_ip=args.upper_ip,
                    enabled=not args.disable)
                print(f"DHCP server on {result['network']} at "
                      f"{result['server_ip']} (leases {result['lower_ip']}-"
                      f"{result['upper_ip']})")
            else:  # remove
                result = lab.dhcp_server_remove(args.network)
                print(f"DHCP server removed from {result['network']}")
        elif args.command == "vm-extra":
            if args.action == "set":
                if args.key is None or args.value is None:
                    raise LabError("`vm-extra set` requires a key and value")
                result = lab.vm_extra_set(args.name, args.key, args.value)
                print(f"{result['name']}: set {result['key']}={result['value']!r}")
            elif args.action == "get":
                if args.key is None:
                    raise LabError("`vm-extra get` requires a key")
                result = lab.vm_extra_get(args.name, args.key)
                if args.json:
                    print(json.dumps(result, indent=2))
                elif result["value"] is None:
                    print(f"(no value set for {result['key']!r} on {result['name']})")
                    return 2
                else:
                    print(result["value"])
            elif args.action == "unset":
                if args.key is None:
                    raise LabError("`vm-extra unset` requires a key")
                result = lab.vm_extra_unset(args.name, args.key)
                print(f"{result['name']}: unset {result['key']}")
            else:  # list
                result = lab.vm_extra_list(args.name)
                if args.json:
                    print(json.dumps(result, indent=2))
                elif not result["entries"]:
                    print(f"(no extradata on {result['name']})")
                else:
                    for entry in result["entries"]:
                        print(f"{entry['key']}={entry['value']}")
        elif args.command == "metrics":
            if args.action == "setup":
                result = lab.metrics_setup(
                    args.name, period_seconds=args.period,
                    samples_to_keep=args.samples)
                print(f"Metrics: {result['name']} sampling every "
                      f"{result['period_seconds']}s, keeping "
                      f"{result['samples_to_keep']} samples.")
            else:
                metrics = args.metric_list or (
                    "CPU/Load/User,CPU/Load/Kernel,Guest/RAM/Usage/Used,"
                    "Disk/Usage/Used,Net/Rate/Rx,Net/Rate/Tx")
                result = lab.metrics_query(args.name, metrics=metrics)
                if result["output"]:
                    print(result["output"])
                else:
                    print(f"(no samples yet for {result['name']}; call "
                          "`lab.py metrics setup <name>` first and wait one period)")
        elif args.command == "disk-peek":
            result = lab.disk_peek(args.name, args.offset, args.length,
                                   out=args.out, disk_path=args.disk)
            print(f"Read {result['length']} bytes from {result['disk']} "
                  f"@ offset {result['offset']:#x} -> {result['out']}")
        elif args.command == "throttle":
            result = lab.throttle(args.name,
                                  down_kbps=args.down or None,
                                  up_kbps=args.up or None)
            print(f"Throttle applied to {result['name']}: "
                  f"{result['cap_kbps']} kbps ({result['group']})")
            print(result["note"])
        elif args.command == "throttle-clear":
            result = lab.throttle_clear(args.name)
            print(f"Throttle cleared from {result['name']} (group {result['group']} removed)")
        elif args.command == "guest-info":
            result = lab.guest_info(args.name)
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                props = result["properties"]
                if not props:
                    print(f"(no guest properties reported for {result['name']}; "
                          "guest may not be running or Guest Additions are not installed)")
                else:
                    for k in sorted(props):
                        print(f"{k}={props[k]}")
        elif args.command == "cpu-profile":
            result = lab.cpu_profile(args.name, args.profile)
            print(f"{result['name']} CPU profile set to: {result['profile']}")
        elif args.command == "list-snapshots":
            result = lab.list_snapshots(args.name)
            if args.json:
                print(json.dumps(result, indent=2, default=str))
            else:
                if not result["snapshots"]:
                    print(f"(no snapshots on {result['name']})")
                else:
                    for snap in result["snapshots"]:
                        mark = "* " if snap.get("current") else "  "
                        print(f"{mark}{snap.get('name', '?')}  "
                              f"{snap.get('uuid', '')}")
        elif args.command == "host-info":
            result = lab.host_info()
            for section, text in result["sections"].items():
                print(f"--- {section} ---")
                print(text.rstrip())
                print()
        elif args.command == "panic":
            results = lab.panic()
            if not results:
                print(c_ok("Nothing to stop -- no lab VMs are running, paused, or stuck."))
            for entry in results:
                if entry["action"] == "powered-off":
                    print(c_warn(f"  {entry['name']}: was {entry['was']} -> powered off"))
                elif entry["action"] == "FAILED":
                    print(c_bad(f"  {entry['name']}: FAILED to power off ({entry['detail']})"))
                elif entry["action"] == "already-stopped":
                    print(c_dim(f"  {entry['name']}: already {entry['state']}"))
                else:
                    print(c_dim(f"  {entry['name']}: {entry['action']} ({entry.get('detail', '')})"))
            # Skipped (state unreadable) counts as failure too: panic did
            # not establish that everything is stopped.
            if any(r["action"] in {"FAILED", "skipped"} for r in results):
                return 2
        elif args.command == "benchmark":
            result = lab.benchmark(args.name, yes=args.yes)
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(f"Benchmark: {args.name} ({result['utc']})")
                print(f"  ({result['note']})")
                for label, seconds in result["timings_seconds"].items():
                    print(f"  {label:<20} {seconds}s")
                if result["disk_bytes"] is not None:
                    print(f"  disk usage          {result['disk_bytes'] / (1024 * 1024):.1f} MB")
                if result["budget_failures"]:
                    print("  OVER BUDGET:")
                    for failure in result["budget_failures"]:
                        print(f"    - {failure}")
            runs_dir = ROOT / "runs"
            runs_dir.mkdir(exist_ok=True)
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            (runs_dir / f"benchmark-{args.name}-{stamp}.json").write_text(
                json.dumps(result, indent=2), encoding="utf-8"
            )
            if result["budget_failures"]:
                return 2
        elif args.command == "gc":
            # Reached only with a real --yes (listing/dry-run return above
            # before VBoxManage is resolved).
            return cmd_gc(lab, config, args.days, yes=True)
        return 0
    except (LabError, json.JSONDecodeError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
