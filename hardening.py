#!/usr/bin/env python3
"""VirtualBox anti-fingerprinting hardening (research-informed addition).

Malware routinely checks for well-known VirtualBox artifacts -- BIOS/DMI
strings, disk model names, the 08:00:27 MAC address OUI, hypervisor CPUID
bits -- before deciding whether to show its real behavior at all (see
MITRE ATT&CK T1497.001, and tools like Pafish/al-khaser that test exactly
this). This module only builds VBoxManage commands (setextradata/modifyvm)
that spoof those specific artifacts; it never touches the guest's disk and
needs no Guest Additions changes.

This is a visibility improvement, not a guarantee: a sample that checks
harder (timing attacks, core count, RAM size, network latency) will still
notice it's virtualized. Treat a "hardened" VM the same as an unhardened
one from a containment standpoint -- the SECURITY.md rules still apply.
Self-test with Pafish or al-khaser run inside the guest; this tool doesn't
run those for you.
"""
from __future__ import annotations

import random
import re

# VirtualBox's IEEE-registered OUI. A spoofed MAC must never start with this.
VBOX_OUI = "080027"

DEFAULT_DMI: dict[str, str] = {
    "DmiBIOSVendor": "Dell Inc.",
    "DmiBIOSVersion": "2.17.0",
    "DmiBIOSReleaseDate": "03/11/2024",
    "DmiSystemVendor": "Dell Inc.",
    "DmiSystemProduct": "OptiPlex 7090",
    "DmiSystemVersion": "1.0",
    "DmiSystemSerial": "7HJ3K52",
    "DmiBoardVendor": "Dell Inc.",
    "DmiBoardProduct": "0F6WM1",
}

DEFAULT_DISK_MODEL = "ST1000DM003-1CH162"


def random_non_vbox_mac(rng: random.Random | None = None) -> str:
    """A locally-administered, unicast MAC that never starts with VirtualBox's OUI."""
    rng = rng or random.Random()
    # Locally administered + unicast: second-least-significant nibble bit pattern.
    first_octet = rng.choice([0x02, 0x06, 0x0A, 0x0E, 0x12, 0x1A, 0x22, 0x2A, 0x32, 0x3A])
    octets = [first_octet] + [rng.randint(0, 255) for _ in range(5)]
    mac = "".join(f"{b:02X}" for b in octets)
    if mac[:6] == VBOX_OUI:  # astronomically unlikely, but never silently allow it
        return random_non_vbox_mac(rng)
    return mac


def build_dmi_commands(vm_name: str, dmi: dict[str, str] | None = None) -> list[list[str]]:
    dmi = dmi if dmi is not None else DEFAULT_DMI
    if not isinstance(dmi, dict):
        raise ValueError(f"dmi must be a dict of strings, got {type(dmi).__name__}")
    commands = []
    for key, value in dmi.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError("dmi keys and values must be strings")
        commands.append(
            ["setextradata", vm_name,
             f"VBoxInternal/Devices/pcbios/0/Config/{key}", value])
    return commands


def build_disk_model_command(vm_name: str, model: str = DEFAULT_DISK_MODEL) -> list[str]:
    return ["setextradata", vm_name, "VBoxInternal/Devices/piix3ide/0/Config/PrimaryMaster/ModelNumber", model]


_MAC_RE = re.compile(r"^[0-9A-Fa-f]{12}$")


def validate_mac(mac: str) -> str:
    """Normalize and validate an explicitly supplied MAC address.

    Accepts 12 hex digits, optionally colon/hyphen separated, and returns
    the canonical 12-uppercase-hex form VBoxManage expects. Rejects
    anything malformed, the all-zero and broadcast addresses, multicast
    addresses, and -- the whole point of this module -- any address in
    VirtualBox's registered 08:00:27 OUI, which would hand the guest the
    exact fingerprint hardening exists to remove."""
    if not isinstance(mac, str):
        raise ValueError(f"MAC address must be a string, got {type(mac).__name__}")
    normalized = mac.strip().replace(":", "").replace("-", "").upper()
    if not _MAC_RE.match(normalized):
        raise ValueError(f"Invalid MAC address: {mac!r} (expected 12 hex digits)")
    if normalized[:6] == VBOX_OUI:
        raise ValueError(
            f"MAC address {mac!r} starts with VirtualBox's OUI 08:00:27; "
            "refusing to use the fingerprint hardening exists to hide")
    if normalized in ("000000000000", "FFFFFFFFFFFF"):
        raise ValueError(f"Invalid MAC address: {mac!r}")
    if int(normalized[:2], 16) & 0x01:
        raise ValueError(f"MAC address {mac!r} is multicast; expected unicast")
    return normalized


def build_mac_command(vm_name: str, mac: str | None = None) -> tuple[list[str], str]:
    chosen = validate_mac(mac) if mac else random_non_vbox_mac()
    return ["modifyvm", vm_name, "--macaddress1", chosen], chosen


def build_hardening_plan(
    vm_name: str,
    mac: str | None = None,
    dmi: dict[str, str] | None = None,
    disk_model: str | None = None,
    paravirtprovider: str = "none",
) -> tuple[list[list[str]], str]:
    """Returns (list of VBoxManage argument lists, the MAC address chosen).

    paravirtprovider defaults to "none", not VirtualBox's "minimal":
    "minimal" deliberately leaves the hypervisor-present CPUID bit and
    vendor leaf visible for paravirt-aware timesync, which is the single
    most-checked sandbox-evasion signal (see research notes below)."""
    if paravirtprovider not in ("none", "minimal", "default", "legacy",
                                 "hyperv", "kvm"):
        raise ValueError(
            f"Unknown paravirtprovider {paravirtprovider!r}; expected one of "
            "none/minimal/default/legacy/hyperv/kvm")
    plan: list[list[str]] = []
    mac_command, chosen_mac = build_mac_command(vm_name, mac)
    plan.append(mac_command)
    plan.extend(build_dmi_commands(vm_name, dmi))
    plan.append(build_disk_model_command(vm_name, disk_model or DEFAULT_DISK_MODEL))
    plan.append(["modifyvm", vm_name, "--paravirtprovider", paravirtprovider])
    return plan, chosen_mac


# --- Research notes below ground the additions and the documented gaps. ---
#
# Verified and acted on:
#   * MITRE ATT&CK T1497.001 "Virtualization/Sandbox Evasion: System Checks" and
#     the Unit42/arXiv surveys confirm registry keys, BIOS/DMI strings, disk
#     model names, the 08:00:27 MAC OUI, and the CPUID hypervisor-present bit
#     (EAX=1, ECX bit 31) / hypervisor vendor leaf (EAX=0x40000000) are the
#     most common, highest-value checks malware actually runs. This module
#     already covered MAC/DMI/disk model; the CPUID leaf is new (below).
#   * A VirtualBox developer confirmed on the vbox-dev mailing list that
#     `VBoxManage modifyvm <vm> --paravirtprovider none` is what makes the
#     hypervisor-present CPUID bit AND the hypervisor vendor string disappear
#     -- the default/"minimal" providers deliberately leave them so guests can
#     query paravirt-aware timesync. That's the one-line, officially-supported
#     fix for the single most-cited sandbox-evasion check in the research.
#
# Known, real, deliberately NOT automated here (said honestly, not guessed at):
#   * ACPI table OEM IDs ("VBOX__" inside the DSDT/FADT/RSDT) are a documented
#     VirtualBox tell. VirtualBox supports replacing them via
#     `setextradata <vm> VBoxInternal/Devices/acpi/0/Config/CustomTable <path>`,
#     but that requires a real DSDT binary dumped from genuine hardware --
#     shipping a fabricated or mismatched table risks a guest that won't boot.
#     Do this by hand with your own hardware's dump if you want to go further.
#   * Raw CPUID leaf rewriting beyond the vendor/hypervisor bit (spoofing
#     family/model/stepping or the brand string via
#     VBoxInternal/CPUM/HostCPUID/...) shows up in community guides, but it
#     touches CPU feature-reporting leaves that the guest OS and its drivers
#     rely on to boot and pick code paths. Getting it wrong is a bad trade --
#     a guest that blue-screens is a worse tell than a detectable one. Not
#     automated here; `--paravirtprovider none` above gets the well-understood,
#     low-risk win without touching feature leaves.
#   * User-activity-based checks (T1497.002: mouse movement, recent documents,
#     browser history, uptime, installed software) need an in-guest agent
#     actually using the machine, not a host-side VBoxManage wrapper. Out of
#     scope for this tool; see docs/ROADMAP.md for the honest status.
#   * Guest Additions themselves (VBoxService.exe, VBoxTray.exe, vboxguest/
#     vboxmouse drivers, the "Oracle VirtualBox Guest Additions" registry key)
#     are one of the single largest sources of detectable artifacts, per
#     al-khaser and the registry/process-list evasion write-ups. The fix isn't
#     code, it's a practice: don't install Guest Additions on a VM meant to
#     run real samples. Reserve them for purpose=testing VMs where you want
#     clipboard/interactivity and don't care about anti-detection.


def describe_hardening_gaps() -> list[str]:
    """Known, real VM-detection techniques this module does NOT counter,
    with why -- printed by `lab.py harden` and `lab.py doctor` so the gaps
    are visible rather than silently assumed away."""
    return [
        "ACPI table OEM IDs ('VBOX__' in the DSDT/FADT/RSDT) -- fixable only "
        "with a real DSDT dump from genuine hardware (VBoxInternal/Devices/"
        "acpi/0/Config/CustomTable); not automated, a wrong table can stop "
        "the guest booting.",
        "CPU feature/model/stepping and brand-string spoofing beyond the "
        "vendor ID -- deliberately not done; touches leaves guest drivers "
        "rely on to boot.",
        "User-activity checks (mouse movement, recent files, browser "
        "history, uptime) -- need an in-guest humanizer agent, which this "
        "tool doesn't provide.",
        "Guest Additions, once installed, add their own process/driver/"
        "registry artifacts -- don't install them on a VM meant to run real "
        "samples.",
        "Timing-based checks (RDTSC/CPUID latency) -- inherent to running "
        "under any hypervisor; no VBoxManage setting removes them.",
    ]


def build_cpuid_hypervisor_hide_command(vm_name: str) -> list[str]:
    """The officially-confirmed fix (VirtualBox vbox-dev mailing list) for the
    single most common CPUID-based detection: EAX=1 ECX bit 31 (hypervisor
    present) and the EAX=0x40000000 hypervisor vendor leaf. 'minimal' (the
    default here) deliberately leaves these set so paravirt-aware guests can
    use them for timesync; 'none' removes them, at the cost of that
    timesync optimization. Prefer this over hand-editing CPUID leaves."""
    return ["modifyvm", vm_name, "--paravirtprovider", "none"]
