#!/usr/bin/env python3
"""Defensive containment grading and tripwire signal evaluation.

Pure functions only: this module never runs a subprocess, never calls
VirtualBox, and never touches a VM. ``lab.py`` (the caller) feeds it a
parsed ``showvminfo --machinereadable`` dict (see
``lab.parse_machine_info``) plus whatever host-side facts it has gathered,
and the caller -- not this module -- performs any action a result calls
for (pausing a VM, disconnecting a NIC, powering off, reverting a
snapshot, refusing to boot).

Two halves:

1. ``evaluate_layers`` -- a pre-flight grade (A-F) of the containment
   layers around one lab VM: network profile, shared folders, clipboard,
   drag-and-drop, VRDE, USB, audio, snapshot, sample disc, capture,
   evidence, host resources, audit hygiene, and the run manifest. Each
   layer is ``pass`` / ``warn`` / ``fail`` / ``unknown`` with a plain
   detail and a fix hint. ``unknown`` means "the caller did not supply
   this fact"; unknowns never lower the grade, but they are counted so a
   caller can refuse to trust a grade built mostly on unknowns.

2. Tripwire signal evaluation -- ``merge_tripwire_config`` validates a
   user config against ``DEFAULT_TRIPWIRE``, ``dga_like`` / ``dga_score``
   flag algorithmically-generated-looking domain names, and
   ``evaluate_signals`` turns one observation snapshot (verdict, domains,
   packet counts, VM state, ...) into deduped trigger events at three
   escalation levels: 1 = warn, 2 = contain, 3 = self-destruct (see
   ``level_name`` / ``describe_level``). Again, emitting an event does
   nothing by itself; the caller polls, feeds signals in, and acts.

Malformed input policy: ``evaluate_layers`` and ``evaluate_signals``
never raise on weird types -- values are coerced to ``str`` / numbers /
booleans where that is unambiguous and treated as ``unknown`` / absent
where it is not. The one deliberate exception is configuration:
``merge_tripwire_config`` raises ``ValueError`` naming the bad key,
because silently running with a mistyped safety threshold is worse than
refusing to start. ``evaluate_signals`` therefore also raises
``ValueError`` if handed an invalid ``cfg``.

Stdlib only, Python 3.10+, Windows and Linux.
"""
from __future__ import annotations

import math
import os
import stat
from collections import Counter
from pathlib import Path

__all__ = [
    "evaluate_layers",
    "DEFAULT_TRIPWIRE",
    "merge_tripwire_config",
    "dga_like",
    "dga_score",
    "evaluate_signals",
    "level_name",
    "describe_level",
]

# ---------------------------------------------------------------------------
# Small coercion helpers (malformed input must never crash the graders)
# ---------------------------------------------------------------------------

_TRUE_WORDS = {"true", "yes", "on", "1", "enabled", "y"}
_FALSE_WORDS = {"false", "no", "off", "0", "disabled", "n", ""}


def _as_bool(value) -> bool | None:
    """Coerce to bool, or None when the value is absent/ambiguous.

    Accepts real bools, 0/1 ints, and common string spellings. Anything
    else (including the string "maybe") is None -- unknown, not a guess.
    """
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value == 1:
            return True
        if value == 0:
            return False
        return None
    if isinstance(value, str):
        word = value.strip().lower()
        if word in _TRUE_WORDS:
            return True
        if word in _FALSE_WORDS:
            return False
    return None


def _as_number(value) -> float | None:
    """Coerce to a finite float, or None. Bools are not numbers here."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
    elif isinstance(value, str):
        try:
            number = float(value.strip())
        except ValueError:
            return None
    else:
        return None
    return number if math.isfinite(number) else None


def _as_str(value) -> str | None:
    """Coerce to a stripped string, or None when absent/empty."""
    if value is None:
        return None
    text = value if isinstance(value, str) else str(value)
    text = text.strip().strip('"').strip()
    return text or None


def _norm_token(value) -> str | None:
    """Lowercase token with separators removed, e.g. 'host-to-guest' ->
    'hosttoguest', 'HostOnly' -> 'hostonly'. None when absent/empty."""
    text = _as_str(value)
    if text is None:
        return None
    return "".join(ch for ch in text.lower() if ch.isalnum())


def _norm_profile(value) -> str | None:
    """Normalize a network profile name: lowercase, '_'/' ' -> '-'."""
    text = _as_str(value)
    if text is None:
        return None
    return "-".join(text.lower().replace("_", " ").replace("-", " ").split())


def _info_lookup(info) -> dict[str, object]:
    """Case-insensitive view of a showvminfo dict: lowercased key -> value.

    Non-dict input becomes an empty dict. Non-string keys are stringified.
    """
    if not isinstance(info, dict):
        return {}
    lookup: dict[str, object] = {}
    for key, value in info.items():
        lookup[str(key).strip().lower()] = value
    return lookup


def _first(lookup: dict, *keys: str):
    """First present value among keys (already lowercased), else None."""
    for key in keys:
        if key in lookup:
            return lookup[key]
    return None


def _layer(name: str, status: str, detail: str, fix: str = "") -> dict:
    return {"name": name, "status": status, "detail": detail, "fix": fix}


# ---------------------------------------------------------------------------
# 1. Containment layer grading
# ---------------------------------------------------------------------------

# Expected NIC mode per named profile (mirrors network_profiles.py, plus
# the legacy bare strings). Kept local so this module stays dependency-free.
_PROFILE_NIC = {
    "air-gapped": "none",
    "isolated-intnet": "intnet",
    "simulated-internet": "intnet",
    "monitored-nat": "nat",
    "isolated": "intnet",
    "none": "none",
    "nat": "nat",
}

# Relative host/LAN exposure of each NIC mode. Used to decide whether a
# mismatch is a fail (more exposure than expected) or only a warn (less
# exposure than expected -- safer, but not what was configured).
_NIC_EXPOSURE = {"none": 0, "intnet": 1, "nat": 2, "hostonly": 3, "bridged": 3}

_ON_WORDS = {"on", "true", "yes", "1", "enabled"}
_OFF_WORDS = {"off", "false", "no", "0", "disabled", "none", "null"}


def _on_off(value) -> bool | None:
    """True = on, False = off, None = unrecognized/absent."""
    token = _norm_token(value)
    if token is None:
        return None
    if token in _ON_WORDS:
        return True
    if token in _OFF_WORDS:
        return False
    return None


def _grade_lab_prefix(vm_name, vm_prefix) -> dict:
    prefix = _as_str(vm_prefix)
    if vm_name is None:
        return _layer("lab_prefix", "unknown", "VM name not supplied.",
                      "Pass vm_name so the lab prefix can be checked.")
    if prefix is None:
        return _layer("lab_prefix", "unknown",
                      "No lab prefix configured to check against.",
                      "Configure a non-empty vm_prefix (default 'SL-').")
    if vm_name.startswith(prefix):
        return _layer("lab_prefix", "pass",
                      f"VM name {vm_name!r} starts with lab prefix {prefix!r}.")
    return _layer("lab_prefix", "fail",
                  f"VM name {vm_name!r} does not start with lab prefix "
                  f"{prefix!r}; it may not be a lab VM at all.",
                  f"Only operate on VMs named {prefix}* ; rename or pick "
                  "the intended lab VM.")


def _grade_network(lookup, expected_profile) -> dict:
    raw_nic = _first(lookup, "nic1")
    nic_token = _norm_token(raw_nic)
    # natnetwork gives real egress just like nat; grade it as nat.
    nic = "nat" if nic_token == "natnetwork" else nic_token
    profile = _norm_profile(expected_profile)

    if nic in ("bridged", "hostonly"):
        return _layer(
            "network_profile", "fail",
            f"nic1 is {nic}: the guest can reach the host and/or LAN "
            "directly. This is never acceptable for a sample VM.",
            "Set nic1 to none (air-gapped), intnet (isolated/simulated), "
            "or nat (monitored) -- never bridged or hostonly.")
    if nic is None:
        return _layer("network_profile", "unknown",
                      "nic1 not present in showvminfo output.",
                      "Re-read showvminfo --machinereadable and pass the "
                      "full dict so nic1 can be checked.")
    if nic not in _NIC_EXPOSURE:
        return _layer("network_profile", "warn",
                      f"nic1 mode {raw_nic!r} is not a recognized mode; "
                      "its exposure cannot be graded.",
                      "Use a known profile: air-gapped, isolated-intnet, "
                      "simulated-internet, or monitored-nat.")
    if profile is None:
        if nic == "nat":
            return _layer("network_profile", "warn",
                          "nic1 is nat (real internet egress) and no "
                          "expected profile was supplied to justify it.",
                          "Pass expected_profile='monitored-nat' only if "
                          "live egress is deliberate and capture is armed; "
                          "otherwise switch to intnet or none.")
        return _layer("network_profile", "pass",
                      f"nic1 is {nic}: no route to host, LAN, or internet.")
    expected_nic = _PROFILE_NIC.get(profile)
    if expected_nic is None:
        return _layer("network_profile", "warn",
                      f"Expected profile {expected_profile!r} is not a "
                      f"known profile; nic1 is {nic}.",
                      "Use air-gapped, isolated-intnet, "
                      "simulated-internet, or monitored-nat.")
    if nic == expected_nic:
        return _layer("network_profile", "pass",
                      f"nic1 is {nic}, matching profile {profile!r}.")
    if _NIC_EXPOSURE[nic] > _NIC_EXPOSURE[expected_nic]:
        return _layer(
            "network_profile", "fail",
            f"nic1 is {nic} but profile {profile!r} expects "
            f"{expected_nic}: the guest has more network exposure than "
            "intended" + (" (real internet egress)." if nic == "nat" else "."),
            f"Set nic1 to {expected_nic} before booting, or deliberately "
            "re-choose the profile and re-grade.")
    return _layer(
        "network_profile", "warn",
        f"nic1 is {nic} but profile {profile!r} expects {expected_nic}: "
        "less exposure than configured, so the run will not behave as "
        "planned (but containment is not weakened).",
        f"Set nic1 to {expected_nic} if the profile was intentional.")


def _grade_shared_folders(info, lookup) -> dict:
    if not isinstance(info, dict):
        return _layer("shared_folders", "unknown",
                      "showvminfo output not supplied.",
                      "Pass the parsed showvminfo dict to check for "
                      "shared folders.")
    names = [str(value).strip() for key, value in lookup.items()
             if key.startswith("sharedfoldernamemachinemapping")
             and _as_str(value) is not None]
    if names:
        return _layer(
            "shared_folders", "fail",
            f"{len(names)} shared folder(s) mapped into the guest "
            f"({', '.join(sorted(names))}): a direct host-filesystem "
            "channel for the sample.",
            "Remove every shared folder from the VM before booting; "
            "move samples in on the read-only ISO instead.")
    return _layer("shared_folders", "pass",
                  "No shared folders mapped into the guest.")


def _grade_channel(name, lookup, keys, label) -> dict:
    raw = _first(lookup, *keys)
    token = _norm_token(raw)
    if token is None:
        return _layer(name, "unknown", f"{label} mode not present in "
                      "showvminfo output.",
                      f"Re-read showvminfo so {label} can be checked; "
                      "it must be disabled.")
    if token == "disabled":
        return _layer(name, "pass", f"{label} is disabled.")
    if token in ("bidirectional", "hosttoguest", "guesttohost"):
        return _layer(name, "fail",
                      f"{label} is {raw!r}: a host<->guest data channel "
                      "the sample can use to exfiltrate or drop files.",
                      f"Disable {label} before booting.")
    return _layer(name, "warn",
                  f"{label} mode {raw!r} is not recognized; treating it "
                  "as not-proven-disabled.",
                  f"Set {label} to disabled explicitly.")


def _grade_vrde(lookup) -> dict:
    raw = _first(lookup, "vrde", "vrde-enabled", "vrde_enabled")
    state = _on_off(raw)
    if raw is None:
        return _layer("vrde", "unknown",
                      "VRDE state not present in showvminfo output.",
                      "Re-read showvminfo so VRDE can be checked.")
    if state is False:
        return _layer("vrde", "pass", "VRDE (remote display) is off.")
    if state is None:
        return _layer("vrde", "warn",
                      f"VRDE value {raw!r} is not recognized.",
                      "Set VRDE off explicitly, or bind it to 127.0.0.1.")
    address = _as_str(_first(lookup, "vrdeaddress", "vrde-address"))
    port = _as_str(_first(lookup, "vrdeport", "vrde-port"))
    where = f" on {address}:{port}" if address and port else (
        f" on {address}" if address else "")
    if address is not None and address.lower() in ("127.0.0.1", "localhost", "::1"):
        return _layer("vrde", "warn",
                      f"VRDE is on{where} (loopback only): reachable from "
                      "this host, not the LAN, but still a guest console "
                      "exposed to anything running locally.",
                      "Turn VRDE off when not actively needed; keep it "
                      "bound to 127.0.0.1 while it is on.")
    detail_where = where if where else " with no bind address (all interfaces)"
    return _layer(
        "vrde", "fail",
        f"VRDE is on{detail_where}: the guest console is reachable "
        "beyond loopback.",
        "Turn VRDE off, or bind it to 127.0.0.1 only.")


def _grade_usb(lookup) -> dict:
    keys = ("usb-ohci", "usb-ehci", "usb-xhci",
            "usb_ohci", "usb_ehci", "usb_xhci", "usbohci", "usbehci",
            "usbxhci", "usb")
    present = [(key, lookup[key]) for key in keys if key in lookup]
    if not present:
        return _layer("usb", "unknown",
                      "USB controller state not present in showvminfo "
                      "output.",
                      "Re-read showvminfo so USB can be checked.")
    on = [key for key, value in present if _on_off(value) is True]
    weird = [key for key, value in present if _on_off(value) is None]
    if on:
        return _layer("usb", "warn",
                      f"USB controller(s) on ({', '.join(on)}): a possible "
                      "host-device passthrough channel.",
                      "Turn usb-ohci/ehci/xhci off unless a device is "
                      "deliberately being tested.")
    if weird:
        return _layer("usb", "warn",
                      f"USB value(s) for {', '.join(weird)} not recognized.",
                      "Set usb-ohci/ehci/xhci off explicitly.")
    return _layer("usb", "pass", "All USB controllers are off.")


def _grade_audio(lookup) -> dict:
    raw = _first(lookup, "audio-enabled", "audio_enabled", "audio")
    if raw is None:
        return _layer("audio", "unknown",
                      "Audio state not present in showvminfo output.",
                      "Re-read showvminfo so audio can be checked.")
    state = _on_off(raw)
    if state is False:
        return _layer("audio", "pass", "Audio is off.")
    # 'on', or a driver name (dsound/alsa/coreaudio/...): audio is live.
    return _layer("audio", "warn",
                  f"Audio is enabled ({raw!r}): an unnecessary host "
                  "channel (and a fingerprinting surface).",
                  "Turn audio off (--audio-enabled off).")


def _grade_off(name, lookup, keys, label, fix, on_status="warn"):
    """Generic attack-surface channel: pass only when explicitly off."""
    raw = _first(lookup, *keys)
    state = _on_off(raw)
    if state is None:
        return _layer(name, "unknown",
                      f"{label}: not reported by showvminfo.", fix)
    if state is False:
        return _layer(name, "pass", f"{label} is off.")
    return _layer(name, on_status,
                  f"{label} is ON: extra host attack surface a sample "
                  "does not need.", fix)


def _grade_guest_additions(lookup) -> dict:
    raw = _as_str(_first(lookup, "guestadditionsversion",
                         "guest-additions-version", "guestadditions"))
    if not raw:
        return _layer("guest_additions", "unknown",
                      "Guest Additions presence not reported.",
                      "Re-read showvminfo; lab VMs trade convenience "
                      "(resize/clipboard) against a bigger host-guest "
                      "interface -- decide deliberately.")
    if raw.lower() in ("none", "off", "0"):
        return _layer("guest_additions", "pass",
                      "Guest Additions not installed (smallest "
                      "host-guest interface).")
    return _layer("guest_additions", "warn",
                  f"Guest Additions {raw} present: convenient, but a "
                  "bigger host-guest interface and an easy VM tell.",
                  "Keep for PC mode; for lab analysis consider a base "
                  "without Guest Additions, or accept the tradeoff.")


def _grade_snapshot(info, lookup, snapshot_exists) -> dict:
    known = _as_bool(snapshot_exists)
    if known is True:
        return _layer("snapshot", "pass",
                      "A clean snapshot exists to revert to.")
    if known is False:
        return _layer("snapshot", "warn",
                      "No snapshot exists: the VM cannot be reverted to a "
                      "known-clean state after the run.",
                      "Take a clean snapshot before booting the sample.")
    if isinstance(info, dict):
        names = [str(value).strip() for key, value in lookup.items()
                 if key == "snapshotname" or key.startswith("snapshotname-")
                 if _as_str(value) is not None]
        if names:
            return _layer("snapshot", "pass",
                          f"Snapshot present in showvminfo "
                          f"({', '.join(sorted(names))}).")
    return _layer("snapshot", "unknown",
                  "Snapshot presence not supplied and no SnapshotName "
                  "in showvminfo output.",
                  "Pass snapshot_exists, or take a clean snapshot and "
                  "re-read showvminfo.")


def _grade_sample_disc(iso_path) -> dict:
    if iso_path is None:
        return _layer("sample_disc", "unknown",
                      "Sample ISO path not supplied.",
                      "Pass iso_path so the sample disc can be checked.")
    try:
        path = Path(os.fspath(iso_path))
    except (TypeError, ValueError):
        return _layer("sample_disc", "fail",
                      f"Sample ISO path {iso_path!r} is not a usable path.",
                      "Pass the path to the read-only sample ISO.")
    try:
        st = path.stat()
    except OSError:
        return _layer("sample_disc", "fail",
                      f"Sample ISO {str(path)!r} does not exist (or "
                      "cannot be stat'ed).",
                      "Build the sample ISO first, then re-grade.")
    if not stat.S_ISREG(st.st_mode):
        return _layer("sample_disc", "fail",
                      f"Sample disc path {str(path)!r} is not a regular file.",
                      "Point iso_path at the sample ISO file itself.")
    if path.suffix.lower() != ".iso":
        return _layer("sample_disc", "warn",
                      f"Sample disc {path.name!r} does not end in .iso; "
                      "it may not be the intended read-only disc image.",
                      "Use the .iso built for this run.")
    if st.st_mode & 0o222:
        return _layer("sample_disc", "warn",
                      f"Sample ISO {path.name!r} is writable: the guest "
                      "or another process could alter the sample disc "
                      "between runs. (On Windows this reflects the "
                      "read-only attribute only approximately.)",
                      "Clear the write bits / set the read-only attribute "
                      "on the ISO before attaching it.")
    return _layer("sample_disc", "pass",
                  f"Sample ISO {path.name!r} exists and is read-only.")


def _grade_capture(capture_armed, expected_profile) -> dict:
    known = _as_bool(capture_armed)
    profile = _norm_profile(expected_profile)
    if known is True:
        return _layer("capture", "pass", "Packet capture is armed.")
    if known is False:
        if profile in ("monitored-nat", "nat"):
            return _layer("capture", "fail",
                          "Packet capture is not armed but the profile "
                          "has real internet egress: live C2 traffic "
                          "would go unrecorded.",
                          "Start packet capture before booting, or switch "
                          "to an isolated profile.")
        return _layer("capture", "warn",
                      "Packet capture is not armed; network behaviour "
                      "will not be recorded.",
                      "Arm packet capture before booting if network "
                      "evidence matters for this run.")
    return _layer("capture", "unknown",
                  "Capture state not supplied.",
                  "Pass capture_armed so this layer can be graded.")


def _grade_evidence(evidence_writable) -> dict:
    known = _as_bool(evidence_writable)
    if known is True:
        return _layer("evidence_writable", "pass",
                      "Evidence directory is writable.")
    if known is False:
        return _layer("evidence_writable", "fail",
                      "Evidence directory is not writable: captures, "
                      "reports, and logs from this run would be lost.",
                      "Fix evidence directory permissions / free space "
                      "before booting.")
    return _layer("evidence_writable", "unknown",
                  "Evidence writability not supplied.",
                  "Pass evidence_writable so this layer can be graded.")


def _grade_host_resources(host_free_disk_mb, host_free_ram_mb) -> dict:
    disk = _as_number(host_free_disk_mb)
    ram = _as_number(host_free_ram_mb)
    if disk is None and ram is None:
        return _layer("host_resources", "unknown",
                      "Host free disk/RAM not supplied.",
                      "Pass host_free_disk_mb (and host_free_ram_mb) so "
                      "headroom can be graded.")
    status = "pass"
    notes = []
    if disk is not None:
        notes.append(f"{disk:.0f} MB free disk")
        if disk < 2048:
            status = "fail"
        elif disk < 10240 and status == "pass":
            status = "warn"
    if ram is not None:
        notes.append(f"{ram:.0f} MB free RAM")
        if ram < 1024:
            status = "fail"
        elif ram < 2048 and status == "pass":
            status = "warn"
    detail = "Host resources: " + ", ".join(notes) + "."
    if status == "fail":
        detail += (" Below the safe floor (disk < 2048 MB or RAM < 1024 "
                   "MB): the run can fill the host disk or starve the host.")
        fix = "Free host disk space / close host programs before booting."
    elif status == "warn":
        detail += (" Tight headroom (disk < 10240 MB or RAM < 2048 MB): "
                   "snapshots and captures grow fast.")
        fix = "Free host space if possible; watch capture/snapshot growth."
    else:
        fix = ""
    return _layer("host_resources", status, detail, fix)


def _grade_secrets(secrets_in_audit) -> dict:
    known = _as_bool(secrets_in_audit)
    if known is True:
        return _layer("secrets_in_audit", "fail",
                      "Secrets were found in the audit log: anything that "
                      "can read the log now holds them.",
                      "Rotate the exposed secret(s), scrub the log, and "
                      "fix the logging call that wrote them.")
    if known is False:
        return _layer("secrets_in_audit", "pass",
                      "No secrets found in the audit log.")
    return _layer("secrets_in_audit", "unknown",
                  "Audit-log secret scan result not supplied.",
                  "Pass secrets_in_audit from the audit scan.")


def _grade_manifest(manifest, vm_name) -> dict:
    if manifest is None:
        return _layer("manifest", "unknown",
                      "Run manifest not supplied.",
                      "Pass the run manifest so it can be matched to "
                      "the VM.")
    if not isinstance(manifest, dict):
        return _layer("manifest", "warn",
                      f"Manifest is a {type(manifest).__name__}, not a "
                      "dict; it cannot be matched to the VM.",
                      "Pass the manifest dict written at VM creation.")
    manifest_name = _as_str(_first(_info_lookup(manifest),
                                   "name", "vm_name", "vmname"))
    if manifest_name is None:
        return _layer("manifest", "warn",
                      "Manifest has no VM name recorded; it cannot be "
                      "matched to this VM.",
                      "Record the VM name in the manifest at creation.")
    if vm_name is None:
        return _layer("manifest", "unknown",
                      f"Manifest names {manifest_name!r} but no VM name "
                      "was supplied to compare it with.",
                      "Pass vm_name so the manifest can be matched.")
    if manifest_name == vm_name:
        return _layer("manifest", "pass",
                      f"Manifest matches VM {vm_name!r}.")
    return _layer("manifest", "fail",
                  f"Manifest is for {manifest_name!r}, not {vm_name!r}: "
                  "the recorded configuration does not describe this VM.",
                  "Stop and reconcile: use the manifest that belongs to "
                  "this VM, or recreate the VM so they agree.")


def evaluate_layers(info: dict | None, *, vm_name: str | None = None,
                    vm_prefix: str = "SL-",
                    expected_profile: str | None = None,
                    manifest: dict | None = None,
                    snapshot_exists: bool | None = None,
                    iso_path=None,
                    capture_armed: bool | None = None,
                    evidence_writable: bool | None = None,
                    host_free_disk_mb: float | None = None,
                    host_free_ram_mb: float | None = None,
                    secrets_in_audit: bool | None = None) -> dict:
    """Grade the containment layers around one lab VM. Pure; no I/O
    except stat'ing ``iso_path`` when given.

    ``info`` is a ``parse_machine_info`` dict of ``showvminfo
    --machinereadable`` output (or None). Recognized keys include
    ``nic1``, ``clipboard-mode``/``clipboardMode``/``clipboard``,
    ``drag-and-drop``/``dragAndDrop``, ``vrde`` + ``vrdeaddress`` /
    ``vrdeport``, ``usb-ohci``/``usb-ehci``/``usb-xhci`` (or ``usb``),
    ``audio-enabled``/``audio``, ``SharedFolderNameMachineMapping<N>``,
    and ``SnapshotName`` / ``SnapshotName-<N>``. Key matching is
    case-insensitive and values are coerced to ``str``; missing keys
    grade ``unknown`` (except shared folders, where a supplied ``info``
    dict with no mapping keys is positive evidence of none). If
    ``vm_name`` is omitted, ``info``'s ``name`` key is used when present.

    Returns ``{layers, grade, fails, warns, unknowns, passes, ok}``.
    Each layer is ``{name, status, detail, fix}`` with status one of
    pass/warn/fail/unknown, in this order: lab_prefix, network_profile,
    shared_folders, clipboard, drag_and_drop, vrde, usb, audio,
    accel_3d, audio_input, webcam, legacy_devices, cd_passthrough,
    guest_additions, snapshot, sample_disc, capture,
    evidence_writable, host_resources,
    secrets_in_audit, manifest.

    Grade: A = no warns/fails among known layers, B = warns only and
    <= 2, C = warns only and > 2, D = exactly 1 fail, F = >= 2 fails,
    ``"unknown"`` = every layer unknown. Unknowns never lower the
    grade; check ``unknowns`` before trusting an A. ``ok`` is
    ``fails == 0`` (warns and unknowns do not block by themselves --
    the caller decides how strict to be).
    """
    lookup = _info_lookup(info)
    effective_name = _as_str(vm_name)
    if effective_name is None:
        effective_name = _as_str(_first(lookup, "name", "vmname"))

    layers = [
        _grade_lab_prefix(effective_name, vm_prefix),
        _grade_network(lookup, expected_profile),
        _grade_shared_folders(info, lookup),
        _grade_channel("clipboard", lookup,
                       ("clipboard-mode", "clipboardmode", "clipboard_mode",
                        "clipboard"), "Clipboard"),
        _grade_channel("drag_and_drop", lookup,
                       ("drag-and-drop", "draganddrop", "drag_and_drop",
                        "dnd"), "Drag-and-drop"),
        _grade_vrde(lookup),
        _grade_usb(lookup),
        _grade_audio(lookup),
        _grade_off("accel_3d", lookup,
                   ("accelerate3d", "accelerate-3d", "accel3d"),
                   "3D acceleration",
                   "Turn 3D off for lab VMs (--accelerate-3d off): it "
                   "exercises host graphics drivers."),
        _grade_off("audio_input", lookup,
                   ("audio-in", "audio_in", "audioin"),
                   "Audio input (microphone)",
                   "Turn mic input off (--audio-in off) on lab VMs."),
        _grade_off("webcam", lookup, ("webcam", "webcam-enabled"),
                   "Webcam passthrough",
                   "Detach the webcam from lab VMs."),
        _grade_off("legacy_devices", lookup,
                   ("serial1", "parallel1", "floppy"),
                   "Serial/parallel/floppy devices",
                   "Remove serial/parallel/floppy controllers from "
                   "lab VMs unless the test needs them."),
        _grade_off("cd_passthrough", lookup,
                   ("passthrough", "cd-passthrough", "dvd-passthrough"),
                   "CD/DVD host passthrough",
                   "Disable host-drive passthrough; attach ISO files "
                   "read-only instead."),
        _grade_guest_additions(lookup),
        _grade_snapshot(info, lookup, snapshot_exists),
        _grade_sample_disc(iso_path),
        _grade_capture(capture_armed, expected_profile),
        _grade_evidence(evidence_writable),
        _grade_host_resources(host_free_disk_mb, host_free_ram_mb),
        _grade_secrets(secrets_in_audit),
        _grade_manifest(manifest, effective_name),
    ]

    fails = sum(1 for layer in layers if layer["status"] == "fail")
    warns = sum(1 for layer in layers if layer["status"] == "warn")
    unknowns = sum(1 for layer in layers if layer["status"] == "unknown")
    passes = sum(1 for layer in layers if layer["status"] == "pass")

    if fails >= 2:
        grade = "F"
    elif fails == 1:
        grade = "D"
    elif warns > 2:
        grade = "C"
    elif warns >= 1:
        grade = "B"
    elif passes >= 1:
        grade = "A"
    else:
        grade = "unknown"

    return {
        "layers": layers,
        "grade": grade,
        "fails": fails,
        "warns": warns,
        "unknowns": unknowns,
        "passes": passes,
        "ok": fails == 0,
    }


# ---------------------------------------------------------------------------
# 2. Tripwire configuration
# ---------------------------------------------------------------------------

DEFAULT_TRIPWIRE: dict = {
    "enabled": True,
    "malicious_verdict_action": "block",
    "max_domains": 50,
    "max_external_ips": 50,
    "network_threshold_level": 2,
    "dga_min_count": 5,
    "dga_level": 2,
    "isolated_egress_level": 3,
    "capture_growth_mb_per_min": 100.0,
    "capture_growth_level": 2,
    "state_change_level": 2,
    "timeout_level": 1,
    "poll_interval_s": 5,
}

_LEVEL_KEYS = (
    "network_threshold_level", "dga_level", "isolated_egress_level",
    "capture_growth_level", "state_change_level", "timeout_level",
)
_POSITIVE_INT_KEYS = ("max_domains", "max_external_ips", "dga_min_count")
_ACTIONS = ("block", "warn", "allow")


def merge_tripwire_config(user: dict | None) -> dict:
    """Merge a user tripwire config over ``DEFAULT_TRIPWIRE``, validated.

    ``None`` returns a copy of the defaults. Unknown keys raise
    ``ValueError`` naming the key (a typo'd safety setting must not be
    silently ignored), as do wrong types and out-of-range values:
    levels are ints 1..3, ``max_domains`` / ``max_external_ips`` /
    ``dga_min_count`` are positive ints, ``capture_growth_mb_per_min``
    is a positive number, ``poll_interval_s`` is a number in 1..60,
    ``enabled`` is a bool, and ``malicious_verdict_action`` is one of
    ``block`` / ``warn`` / ``allow`` (case-insensitive, stored
    lowercase). Bools are never accepted where a number is expected.
    The returned dict is a fresh copy; mutating it affects nothing.
    """
    config = dict(DEFAULT_TRIPWIRE)
    if user is None:
        return config
    if not isinstance(user, dict):
        raise ValueError(
            f"tripwire config must be a dict or None, got "
            f"{type(user).__name__}")
    for key, value in user.items():
        if key not in DEFAULT_TRIPWIRE:
            raise ValueError(f"unknown tripwire config key: {key!r}")
        if key == "enabled":
            if not isinstance(value, bool):
                raise ValueError(
                    f"tripwire config 'enabled' must be a bool, got {value!r}")
            config[key] = value
        elif key == "malicious_verdict_action":
            action = value.strip().lower() if isinstance(value, str) else None
            if action not in _ACTIONS:
                raise ValueError(
                    "tripwire config 'malicious_verdict_action' must be "
                    f"one of {'|'.join(_ACTIONS)}, got {value!r}")
            config[key] = action
        elif key in _LEVEL_KEYS:
            if isinstance(value, bool) or not isinstance(value, int) \
                    or not 1 <= value <= 3:
                raise ValueError(
                    f"tripwire config {key!r} must be an int level "
                    f"1..3, got {value!r}")
            config[key] = value
        elif key in _POSITIVE_INT_KEYS:
            if isinstance(value, bool) or not isinstance(value, int) \
                    or value < 1:
                raise ValueError(
                    f"tripwire config {key!r} must be a positive int, "
                    f"got {value!r}")
            config[key] = value
        elif key == "capture_growth_mb_per_min":
            number = _as_number(value) if isinstance(value, (int, float)) else None
            if number is None or number <= 0:
                raise ValueError(
                    "tripwire config 'capture_growth_mb_per_min' must be "
                    f"a positive number, got {value!r}")
            config[key] = number
        elif key == "poll_interval_s":
            number = _as_number(value) if isinstance(value, (int, float)) else None
            if number is None or not 1 <= number <= 60:
                raise ValueError(
                    "tripwire config 'poll_interval_s' must be a number "
                    f"in 1..60, got {value!r}")
            # Keep ints as ints so a round-tripped config stays tidy.
            config[key] = int(number) if float(number).is_integer() else number
    return config


# ---------------------------------------------------------------------------
# 3. DGA-like domain heuristic
# ---------------------------------------------------------------------------

# Well-known legitimate domains that must never be flagged, including
# their subdomains. Deliberately tiny: this is a false-positive guard for
# the most common update/search traffic in a Windows guest, not a
# reputation list. Anything not listed is judged by the heuristic alone.
_DGA_ALLOWLIST = (
    "google.com", "microsoft.com", "windowsupdate.com", "github.com",
    "example.com",
)

_VOWELS = set("aeiou")


def _domain_labels(domain) -> list[str]:
    """Split a domain-ish string into lowercase labels.

    Tolerates a scheme, port, path, userinfo, and trailing dot so a URL
    pasted from a capture still grades. Non-strings and IP literals
    yield [] (an IP is not a DGA domain).
    """
    if not isinstance(domain, str):
        return []
    text = domain.strip().lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    if text.startswith("["):  # IPv6 literal
        return []
    if ":" in text:
        text = text.split(":", 1)[0]
    text = text.strip(".")
    if not text:
        return []
    labels = [label for label in text.split(".") if label]
    if labels and all(label.isdigit() for label in labels):
        return []  # IPv4 literal
    return labels


def _label_score(label: str) -> float:
    """Score one label 0..1 for generated-looking randomness."""
    letters = [ch for ch in label if ch.isalpha()]
    digits = [ch for ch in label if ch.isdigit()]
    length = len(label)
    if length < 8 or not letters:
        return 0.0
    # Length: DGAs need room for entropy; short labels are rarely flagged.
    length_factor = min(1.0, (length - 8) / 14.0)  # 8 -> 0, 22+ -> 1
    vowel_ratio = sum(1 for ch in letters if ch in _VOWELS) / len(letters)
    # Human-chosen names sit near 30-45% vowels. Far below that (or, less
    # commonly, far above) looks generated.
    if vowel_ratio < 0.30:
        vowel_factor = min(1.0, (0.30 - vowel_ratio) / 0.25)
    elif vowel_ratio > 0.55:
        vowel_factor = min(1.0, (vowel_ratio - 0.55) / 0.35) * 0.6
    else:
        vowel_factor = 0.0
    # Longest consonant run: pronounceable names rarely stack 4+.
    run = longest = 0
    for ch in letters:
        run = run + 1 if ch not in _VOWELS else 0
        longest = max(longest, run)
    run_factor = min(1.0, max(0, longest - 3) / 4.0)
    # Digits mixed into a long letter label (but not a mostly-numeric
    # label, which is usually an ID/hostname, not a DGA).
    digit_ratio = len(digits) / length
    if digit_ratio == 0 or digit_ratio > 0.6:
        digit_factor = 0.0
    else:
        digit_factor = min(1.0, digit_ratio / 0.30)
    # Shannon entropy per character over the label's characters.
    counts = Counter(label)
    entropy = -sum((n / length) * math.log2(n / length)
                   for n in counts.values())
    # ~2.5 bits/char is word-like; 3.8+ is random-string territory.
    entropy_factor = min(1.0, max(0.0, (entropy - 2.6) / 1.3))
    # Vowel/consonant alternation: pronounceable names alternate a lot.
    kinds = ["v" if ch in _VOWELS else "c" for ch in letters]
    if len(kinds) > 1:
        alternation = sum(1 for a, b in zip(kinds, kinds[1:]) if a != b) \
            / (len(kinds) - 1)
    else:
        alternation = 0.0
    alternation_factor = min(1.0, max(0.0, (0.55 - alternation) / 0.45))

    score = (
        0.22 * length_factor
        + 0.26 * vowel_factor
        + 0.14 * run_factor
        + 0.12 * digit_factor
        + 0.16 * entropy_factor
        + 0.10 * alternation_factor
    )
    # A short label needs overwhelming evidence; scale down under 12.
    if length < 12:
        score *= 0.55 + 0.45 * (length - 8) / 4.0
    return max(0.0, min(1.0, score))


def dga_score(domain: str) -> float:
    """Heuristic score 0..1 that ``domain`` looks algorithmically
    generated (DGA-like). Higher is more generated-looking.

    The most suspicious label (excluding the TLD and ``www``) is scored
    on: label length (>= ~16 chars is where DGAs live), vowel ratio far
    from the ~30-45% of human-chosen names, long consonant runs, digits
    mixed into letters, per-character Shannon entropy, and low
    vowel/consonant alternation. A small allowlist of well-known
    legitimate domains (google.com, microsoft.com, windowsupdate.com,
    github.com, example.com, and their subdomains) always scores 0.

    Limits, honestly: this is a tripwire heuristic, not a classifier.
    Wordlist DGAs (``correcthorsebatterystaple``-style) score low;
    legitimate CDN/telemetry hostnames with hash-like labels score
    high; short DGAs (< 12 chars) are deliberately under-flagged to
    keep false positives down. That is why ``evaluate_signals`` only
    trips on a *count* of DGA-like names, never on one name alone, and
    why a trip means "contain and look", not "proven malicious".
    Non-strings, empty strings, and IP literals score 0.
    """
    labels = _domain_labels(domain)
    if not labels:
        return 0.0
    host = ".".join(labels)
    for allowed in _DGA_ALLOWLIST:
        if host == allowed or host.endswith("." + allowed):
            return 0.0
    candidates = labels[:-1] if len(labels) > 1 else labels
    candidates = [label for label in candidates if label != "www"] \
        or candidates
    return max((_label_score(label) for label in candidates), default=0.0)


# Threshold tuned so ordinary long words (stackoverflow, cloudflare,
# wikipedia, international) stay under it while random-letter/digit
# labels of DGA length clear it. See the tests for the sample sets.
_DGA_THRESHOLD = 0.50


def dga_like(domain: str) -> bool:
    """True when ``dga_score(domain)`` clears the tripwire threshold.
    See ``dga_score`` for the heuristic and its limits."""
    return dga_score(domain) >= _DGA_THRESHOLD


# ---------------------------------------------------------------------------
# 4. Tripwire signal evaluation
# ---------------------------------------------------------------------------

_LEVEL_NAMES = {1: "warn", 2: "contain", 3: "self-destruct"}

_LEVEL_DESCRIPTIONS = {
    1: ("Warn: log the trigger, alert the operator, and keep the VM "
        "running while a human reviews. No automatic containment."),
    2: ("Contain: pause the VM and/or disconnect its virtual NIC so it "
        "cannot reach anything, preserve the capture and evidence, and "
        "do not resume until a human has reviewed the trigger."),
    3: ("Self-destruct: power the VM off immediately, preserve the "
        "capture and evidence, then revert to the clean snapshot or "
        "delete the lab VM per policy and alert the operator. Do not "
        "resume the run."),
}


def level_name(level) -> str:
    """Name of an escalation level: 1 'warn', 2 'contain',
    3 'self-destruct'. Raises ValueError for anything else."""
    if isinstance(level, bool) or not isinstance(level, int) \
            or level not in _LEVEL_NAMES:
        raise ValueError(f"level must be 1, 2, or 3, got {level!r}")
    return _LEVEL_NAMES[level]


def describe_level(level) -> str:
    """Plain-text description of what the caller should do at this
    escalation level. This module only describes; the caller acts.
    Raises ValueError for a level outside 1..3."""
    if isinstance(level, bool) or not isinstance(level, int) \
            or level not in _LEVEL_DESCRIPTIONS:
        raise ValueError(f"level must be 1, 2, or 3, got {level!r}")
    return _LEVEL_DESCRIPTIONS[level]


def _as_list(value) -> list:
    """Coerce a signal collection: list/tuple/set -> list, a bare
    non-empty string -> one item, anything else -> []. (Counting the
    characters of a string as 'domains' would be a false trip.)"""
    if isinstance(value, (list, tuple, set, frozenset)):
        return list(value)
    if isinstance(value, str) and value.strip():
        return [value]
    return []


def _norm_state(value) -> str | None:
    token = _norm_token(value)
    if token is None:
        return None
    synonyms = {
        "poweroff": "poweroff", "poweredoff": "poweroff", "off": "poweroff",
        "running": "running", "on": "running",
        "paused": "paused", "saved": "saved", "aborted": "aborted",
        "stuck": "stuck",
    }
    return synonyms.get(token, token)


def evaluate_signals(signals: dict, cfg: dict | None = None) -> list[dict]:
    """Evaluate one observation snapshot against the tripwire config.

    Pure: returns trigger events, performs no action. Each event is
    ``{trigger, level, reason}`` with level 1/2/3 (see ``level_name``).
    Events are deduped by trigger (highest level kept) and sorted by
    level descending, then trigger name. ``cfg`` is merged over
    ``DEFAULT_TRIPWIRE`` via ``merge_tripwire_config`` (invalid config
    raises ``ValueError``). A non-dict ``signals`` yields no events;
    individual malformed signal values are treated as absent.

    ``signals`` keys (all optional): ``verdict`` (str),
    ``network_profile`` (str), ``domains`` / ``external_ips`` /
    ``dns_names`` (lists), ``packet_count`` (int), ``capture_bytes``
    (int), ``capture_elapsed_s`` (float), ``vm_state`` / ``expected_state``
    (str), ``timeout_exceeded`` / ``user_panic`` / ``override_malicious``
    / ``user_paused`` (bool).

    Rules:
    - ``user_panic`` -> level 3, trigger ``user_panic``. Always fires,
      even when the tripwire is disabled: the human's stop button is
      not configurable away.
    - If ``cfg['enabled']`` is False, only ``user_panic`` can fire.
    - ``verdict == 'malicious'`` and not ``override_malicious`` ->
      trigger ``malicious_verdict`` at a level set by
      ``malicious_verdict_action``: ``block`` -> level 2 (contain; the
      caller must ALSO refuse to boot a block-verdict sample in the
      first place -- pre-boot blocking is the caller's job, this event
      covers a verdict that turns malicious mid-run), ``warn`` ->
      level 1, ``allow`` -> no event. An explicit
      ``override_malicious`` suppresses the event entirely.
    - Egress, trigger ``isolated_egress`` at ``isolated_egress_level``:
      air-gapped/none profile with any packets, domains, or external
      IPs observed; isolated-intnet/isolated profile with external IPs
      observed. Simulated-internet traffic to the simulator is
      expected, so it never egress-trips; monitored-nat egress is the
      point of the profile, so it never egress-trips either (the
      volume/DGA rules below still apply to it).
    - ``len(domains) > max_domains`` or ``len(external_ips) >
      max_external_ips`` -> trigger ``network_threshold`` at
      ``network_threshold_level``.
    - At least ``dga_min_count`` distinct DGA-like names among
      ``dns_names`` + ``domains`` (see ``dga_like``) -> trigger
      ``dga_domains`` at ``dga_level``. A count, never a single name,
      because the heuristic has false positives.
    - Capture growth above ``capture_growth_mb_per_min`` MiB/min
      (``capture_bytes`` over ``capture_elapsed_s``; needs elapsed > 0)
      -> trigger ``capture_growth`` at ``capture_growth_level``.
    - VM state, trigger ``state_change`` at ``state_change_level``:
      ``stuck`` or ``aborted`` always; expected ``running`` but actual
      ``poweroff``/``saved``, or ``paused`` when the user did not pause
      it (``user_paused``); expected ``poweroff``/``saved`` but actual
      ``running``/``paused`` (a VM that should be off is not).
      Transient states (starting, teleporting, snapshotting) do not
      trip.
    - ``timeout_exceeded`` -> trigger ``timeout`` at ``timeout_level``.
    """
    config = merge_tripwire_config(cfg)
    if not isinstance(signals, dict):
        return []

    events: dict[str, dict] = {}

    def emit(trigger: str, level: int, reason: str) -> None:
        existing = events.get(trigger)
        if existing is None or level > existing["level"]:
            events[trigger] = {"trigger": trigger, "level": level,
                               "reason": reason}

    if _as_bool(signals.get("user_panic")) is True:
        emit("user_panic", 3,
             "Operator pressed the panic stop; shut the VM down now.")

    if not config["enabled"]:
        return sorted(events.values(),
                      key=lambda e: (-e["level"], e["trigger"]))

    domains = _as_list(signals.get("domains"))
    external_ips = _as_list(signals.get("external_ips"))
    dns_names = _as_list(signals.get("dns_names"))
    packet_count = _as_number(signals.get("packet_count"))
    profile = _norm_profile(signals.get("network_profile"))

    # Malicious verdict.
    verdict = _as_str(signals.get("verdict"))
    if verdict is not None and verdict.lower() == "malicious" \
            and _as_bool(signals.get("override_malicious")) is not True:
        action = config["malicious_verdict_action"]
        if action == "block":
            emit("malicious_verdict", 2,
                 "Verdict is malicious and action is 'block': contain "
                 "now, and do not boot this sample (pre-boot blocking "
                 "is the caller's responsibility).")
        elif action == "warn":
            emit("malicious_verdict", 1,
                 "Verdict is malicious and action is 'warn': operator "
                 "review required.")
        # action == "allow": deliberately no event.

    # Egress from a profile that should have none.
    if profile in ("air-gapped", "none"):
        if (packet_count is not None and packet_count > 0) \
                or domains or external_ips:
            emit("isolated_egress", config["isolated_egress_level"],
                 f"Profile {profile!r} has no NIC, yet network activity "
                 f"was observed ({int(packet_count) if packet_count else 0} "
                 f"packets, {len(domains)} domains, "
                 f"{len(external_ips)} external IPs): containment "
                 "assumption broken.")
    elif profile in ("isolated-intnet", "isolated"):
        if external_ips:
            emit("isolated_egress", config["isolated_egress_level"],
                 f"Profile {profile!r} is internal-only, yet "
                 f"{len(external_ips)} external IP(s) were observed: "
                 "traffic is escaping the internal network.")
    # simulated-internet: simulator traffic is expected. monitored-nat:
    # egress is deliberate. Neither egress-trips.

    # Network volume thresholds.
    if len(domains) > config["max_domains"] \
            or len(external_ips) > config["max_external_ips"]:
        emit("network_threshold", config["network_threshold_level"],
             f"Network volume over threshold: {len(domains)} domains "
             f"(max {config['max_domains']}), {len(external_ips)} "
             f"external IPs (max {config['max_external_ips']}).")

    # DGA-like names (distinct, across both name sources).
    seen: set[str] = set()
    dga_count = 0
    for name in dns_names + domains:
        if not isinstance(name, str):
            continue
        key = name.strip().lower().rstrip(".")
        if not key or key in seen:
            continue
        seen.add(key)
        if dga_like(name):
            dga_count += 1
    if dga_count >= config["dga_min_count"]:
        emit("dga_domains", config["dga_level"],
             f"{dga_count} distinct DGA-like domain names observed "
             f"(threshold {config['dga_min_count']}): possible "
             "algorithmic C2 rendezvous.")

    # Capture growth rate.
    capture_bytes = _as_number(signals.get("capture_bytes"))
    elapsed = _as_number(signals.get("capture_elapsed_s"))
    if capture_bytes is not None and elapsed is not None \
            and capture_bytes >= 0 and elapsed > 0:
        rate = (capture_bytes / (1024 * 1024)) / (elapsed / 60.0)
        if rate > config["capture_growth_mb_per_min"]:
            emit("capture_growth", config["capture_growth_level"],
                 f"Capture growing at {rate:.1f} MiB/min, over the "
                 f"{config['capture_growth_mb_per_min']:.1f} MiB/min "
                 "threshold: possible flooding/exfiltration or a "
                 "runaway guest.")

    # VM state changes.
    vm_state = _norm_state(signals.get("vm_state"))
    expected_state = _norm_state(signals.get("expected_state"))
    if vm_state in ("stuck", "aborted"):
        emit("state_change", config["state_change_level"],
             f"VM state is {vm_state!r}: the guest is not in a "
             "controlled state.")
    elif vm_state is not None and expected_state is not None \
            and vm_state != expected_state:
        concerning = False
        if expected_state == "running" and vm_state in ("poweroff", "saved"):
            concerning = True
        elif expected_state == "running" and vm_state == "paused" \
                and _as_bool(signals.get("user_paused")) is not True:
            concerning = True
        elif expected_state in ("poweroff", "saved") \
                and vm_state in ("running", "paused"):
            concerning = True
        if concerning:
            emit("state_change", config["state_change_level"],
                 f"VM state is {vm_state!r} but {expected_state!r} was "
                 "expected: unexpected state change.")

    # Timeout.
    if _as_bool(signals.get("timeout_exceeded")) is True:
        emit("timeout", config["timeout_level"],
             "Run exceeded its time budget.")

    return sorted(events.values(), key=lambda e: (-e["level"], e["trigger"]))
