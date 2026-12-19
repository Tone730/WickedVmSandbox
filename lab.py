#!/usr/bin/env python3
"""Small, dependency-free controller for disposable VirtualBox lab VMs.

This is intended for ordinary application testing. For known/high-risk malware,
use a separate physical Linux analysis host running CAPEv2 + KVM (see SECURITY.md).
"""
from __future__ import annotations

import argparse
import glob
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
import dashboard_html
import evidence
import hardening
import iso9660_writer
import ioc_export
import malware_bazaar
import network_profiles
import notify
import pcap_summary
import report_html
import report_summary
import triage
import verdict
import vt_lookup

ROOT = Path(__file__).resolve().parent
__version__ = "1.1.0"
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
        require_safe_name(name, self.config.vm_prefix)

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

    def snapshot(self, name: str, snapshot: str) -> None:
        self.require_lab_vm(name)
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
                      name: str | None) -> tuple[Path, str]:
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
        if sample_name == source.name:
            iso9660_writer.build_sample_iso(source, iso_path)
        else:
            readme = (
                "WickedVmSandbox sample disc\r\n"
                f"Sample file: {sample_name}\r\n"
                f"Original name: {source.name}\r\n"
                f"Size: {source.stat().st_size} bytes\r\n"
                f"SHA-256: {evidence.sha256_file(source)}\r\n"
                "This disc is read-only. Copy the sample to the guest "
                "desktop before running it.\r\n")
            iso9660_writer.build_iso(
                [(sample_name, source), ("README.TXT", readme.encode())],
                iso_path)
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
              max_checks: int | None) -> int:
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
    if lab.vbox.dry_run:
        print(f"DRY RUN: would watch {name} every {interval}s"
              + (" with auto-panic ON (power off if it becomes 'stuck')"
                 if auto_panic else " (reporting only)")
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


def _analyze_file(config: LabConfig, file_path: Path, *, use_clamav: bool,
                  use_vt: bool, use_mb: bool,
                  yara_rules: Path | None = None) -> tuple[dict, dict, str]:
    """Static triage + scanners for one file. Returns
    (triage_result, scanners, sha256)."""
    try:
        result = triage.triage_file(file_path, yara_rules)
        digest = evidence.sha256_file(file_path)
    except (triage.TriageError, FileNotFoundError, OSError) as exc:
        raise LabError(str(exc)) from exc
    result["sha256"] = digest
    scanners = _collect_scanners(config, file_path, digest,
                                 use_clamav=use_clamav, use_vt=use_vt,
                                 use_mb=use_mb)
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


def cmd_check(config: LabConfig, file_path: Path, out_dir: Path | None,
              use_clamav: bool, use_vt: bool, use_mb: bool,
              yara_rules: Path | None = None, dry_run: bool = False) -> int:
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
        use_mb=use_mb, yara_rules=yara_rules)
    report = verdict.build_verdict(
        file_identity={"name": file_path.name,
                       "size": file_path.stat().st_size, "sha256": digest},
        triage=triage_result, scanners=scanners,
        run_metadata={"mode": "check (no VM, file not executed)"})
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    bundle = out_dir or (ROOT / "reports" / f"check-{digest[:12]}-{stamp}")
    verdict.write_report_bundle(report, bundle)
    audit_log().log("check", sha256=digest, verdict=report["verdict"],
                    score=report["score"], bundle=str(bundle))
    _print_verdict(report, bundle)
    return 0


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
    if not vm_name.startswith(config.vm_prefix):
        vm_name = config.vm_prefix + vm_name
    lab.require_lab_vm(vm_name)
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
                "(report.json/html/md) with the verdict"):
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
    try:
        print(c_bold(f"[1/6] Checking {file_path.name} before it goes near a VM..."))
        triage_result, scanners, digest = _analyze_file(
            config, file_path, use_clamav=not args.no_clamav,
            use_vt=not args.no_vt_lookup, use_mb=args.mb_lookup,
            yara_rules=args.yara_rules)
        pre = verdict.build_verdict(
            file_identity={"name": file_path.name,
                           "size": file_path.stat().st_size, "sha256": digest},
            triage=triage_result, scanners=scanners)
        print(f"  Pre-flight verdict: {pre['verdict']} (score {pre['score']})"
              " -- it still only ever runs inside the VM.")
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
        iso_path, sample_name = _stage_sample_iso(
            file_path, ROOT / "staging", None)
        lab.attach_iso(vm_name, iso_path)

        print(c_bold(f"[5/6] Starting {vm_name} "
                     f"({'headless' if args.headless else 'GUI'})..."))
        lab.start(vm_name, gui=not args.headless)
        vm_started = True
        if not args.no_capture:
            pcap_path = bundle / "capture.pcap"
            try:
                lab.capture_start(vm_name, 1, pcap_path)
                capture_on = True
            except LabError as exc:
                cleanup_notes.append(f"packet capture could not start: {exc}")
                print(c_warn(f"  WARNING: capture did not start ({exc}); "
                             "continuing without it."))
        print(c_bold("\nVM is up. To test the file:"))
        print(f"  In the guest, open the DVD drive, copy {sample_name!r} "
              "to the desktop, and run/test it there.")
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
        if vm_started:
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
            try:
                lab.stop(vm_name, hard=True)
            except LabError as exc:
                cleanup_notes.append(f"VM power-off failed: {exc}")
        disposition = "not created"
        if vm_created:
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
                          "capture": str(pcap_path) if pcap_path else None})
        verdict.write_report_bundle(report, bundle)
        audit_log().log("run", vm=vm_name, sha256=digest or None,
                        verdict=report["verdict"], score=report["score"],
                        bundle=str(bundle), error=error)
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
        try:
            for arg_name in positional:
                value = input(f"  {arg_name}: ").strip()
                argv.append(value)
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
                dry_run: bool = False) -> int:
    if dry_run:
        extras = [name for name, wanted in (("VirusTotal lookup", check_vt),
                                            ("MalwareBazaar lookup", check_mb),
                                            ("ClamAV scan", check_clamav)) if wanted]
        print(f"DRY RUN: would statically triage {file_path}"
              + (f" with {', '.join(extras)}" if extras else "")
              + f" and write a report under {ROOT / 'reports'}; "
              "nothing was scanned, looked up, or written.")
        return 0
    try:
        result = triage.triage_file(file_path, yara_rules)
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
    target = ROOT / "reports" / f"triage-{digest[:12]}.json"
    target.parent.mkdir(exist_ok=True)
    target.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    audit_log().log("triage", sha256=digest, sniffed_type=result["sniffed_type"],
                     high_entropy=result["high_entropy"],
                     vt_malicious=result.get("virustotal", {}).get("malicious"),
                     mb_found=result.get("malware_bazaar", {}).get("found"),
                     clamav_infected=result.get("clamav", {}).get("infected"))
    print(json.dumps(result, indent=2))
    print(f"Saved: {target}")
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
    clamav_path = clamav_scan.resolve_clamscan()
    print(f"ClamAV: {'installed at ' + clamav_path if clamav_path else 'not installed (optional -- `apt install clamav` / `brew install clamav`)'}")
    if os.name == "nt":
        print("WARNING: use this Windows controller only for ordinary app testing;")
        print("known/high-risk malware belongs on a separate physical CAPEv2 + KVM host.")
    return 0 if config.base_vm in names else 2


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

    def _add_scanner_flags(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--no-clamav", action="store_true",
                            help="skip the local ClamAV scan (on by default if clamscan is installed)")
        parser.add_argument("--no-vt-lookup", action="store_true",
                            help="skip the VirusTotal hash lookup (on by default when vt_api_key is configured; sends only the SHA-256)")
        parser.add_argument("--mb-lookup", action="store_true",
                            help="also check the SHA-256 against abuse.ch MalwareBazaar (hash only, never the file)")
        parser.add_argument("--yara-rules", type=Path, default=None,
                            help="directory of YARA rules for static triage")

    check_cmd = sub.add_parser(
        "check", parents=[common],
        help="malicious-findings verdict report for a file (triage + scanners, no VM, never executes it)")
    check_cmd.add_argument("file_path", type=Path)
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
    run_cmd.add_argument("--out", type=Path, default=None,
                         help="evidence bundle directory (default: reports/run-<timestamp>-<hash>/)")
    _add_scanner_flags(run_cmd)

    audit_cmd = sub.add_parser("audit", parents=[common], help="show recent audit-log entries")
    audit_cmd.add_argument("--limit", type=int, default=20,
                            help="number of recent entries to show (must be >= 1)")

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
            return cmd_check(config, args.file_path, args.out,
                             use_clamav=not args.no_clamav,
                             use_vt=not args.no_vt_lookup,
                             use_mb=args.mb_lookup,
                             yara_rules=args.yara_rules,
                             dry_run=args.dry_run)
        if args.command == "pcap-summary":
            return cmd_pcap_summary(args.pcap_path, args.json,
                                    dry_run=args.dry_run)
        if args.command == "run":
            if args.keep_vm and args.destroy:
                parser.error("run got both --keep-vm and --destroy; pick one")
            vbox = VBox(resolve_vbox(config, args.dry_run), args.dry_run)
            return cmd_run(Lab(config, vbox), config, args)
        if args.command == "triage":
            return cmd_triage(config, args.file_path, args.yara_rules,
                               args.vt_lookup, args.mb_lookup, args.clamav,
                               dry_run=args.dry_run)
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
            return cmd_watch(lab, args.name, args.interval, args.auto_panic, args.max_checks)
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
