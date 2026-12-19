#!/usr/bin/env python3
"""Named, audited network egress profiles (roadmap P3).

The old interface let you pick a VM's networking with a single bare string
("isolated" / "nat" / "none"). That hides the actual decision being made:
"nat" quietly means "give this guest real internet access." This module
makes each option a named, described, risk-labelled profile instead, so
picking the risky one is a deliberate, visible choice -- not a one-word
flag easy to type without thinking about it.

This module has no VirtualBox dependency and does nothing by itself; lab.py
resolves a profile name to the legacy nic-mode string that create_plan()
already understands, so create_plan's own tested behaviour is unchanged.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class NetworkProfile:
    name: str
    nic_mode: str  # "none" | "intnet" | "nat" -- what create_plan() expects
    risk: str  # "none" | "low" | "high"
    requires_capture: bool
    description: str


PROFILES: dict[str, NetworkProfile] = {
    "air-gapped": NetworkProfile(
        name="air-gapped",
        nic_mode="none",
        risk="none",
        requires_capture=False,
        description="No virtual NIC at all. The guest cannot reach any network, "
                    "including the host. Strongest isolation; use when you don't "
                    "need the sample to see a network at all.",
    ),
    "isolated-intnet": NetworkProfile(
        name="isolated-intnet",
        nic_mode="intnet",
        risk="low",
        requires_capture=False,
        description="VirtualBox internal network only. No route to the host or "
                    "the internet. Default for ordinary testing -- lets you pair "
                    "a victim VM with a controller/monitor VM on the same "
                    "internal network without any real egress.",
    ),
    "simulated-internet": NetworkProfile(
        name="simulated-internet",
        nic_mode="intnet",
        risk="low",
        requires_capture=False,
        description="Same VirtualBox internal network as isolated-intnet -- no real "
                    "egress -- but named for the classic malware-lab pattern: put an "
                    "INetSim or FakeNet-NG VM on this same internal network so the "
                    "sample resolves DNS and gets HTTP/FTP/SMTP/etc. responses from a "
                    "service that looks like the internet without actually being it. "
                    "Set up the fake-internet VM yourself (INetSim is Linux-based; "
                    "FakeNet-NG runs on Windows or Linux) -- this profile only picks "
                    "the network, it doesn't run the simulator for you.",
    ),
    "monitored-nat": NetworkProfile(
        name="monitored-nat",
        nic_mode="nat",
        risk="high",
        requires_capture=True,
        description="NAT with real internet access, so malware can reach real "
                    "C2 infrastructure. Only choose this to deliberately observe "
                    "live callback traffic, start packet capture first "
                    "(`lab.py capture-start`), and ideally front it with "
                    "FakeNet-NG or INetSim rather than the raw internet.",
    ),
}

# Earlier versions of lab.py accepted these bare strings directly; keep them
# working so existing scripts/config.json files don't break.
LEGACY_ALIASES = {"isolated": "isolated-intnet", "nat": "monitored-nat", "none": "air-gapped"}


class UnknownProfileError(KeyError):
    pass


def resolve_profile(name: str) -> NetworkProfile:
    known = ", ".join(sorted(set(PROFILES) | set(LEGACY_ALIASES)))
    if not isinstance(name, str):
        # Also covers unhashable types (list/dict), which would otherwise
        # crash the dict lookup with a bare TypeError.
        raise UnknownProfileError(
            f"Unknown network profile {name!r}; known: {known}")
    key = LEGACY_ALIASES.get(name, name)
    try:
        return PROFILES[key]
    except KeyError as exc:
        raise UnknownProfileError(f"Unknown network profile {name!r}; known: {known}") from exc


def legacy_nic_string(profile: NetworkProfile) -> str:
    """Map a profile back to the "isolated"/"nat"/"none" strings create_plan()
    already validates and tests expect, so create_plan's contract never changes."""
    nic_mode = getattr(profile, "nic_mode", None)
    try:
        return {"none": "none", "intnet": "isolated", "nat": "nat"}[nic_mode]
    except (KeyError, TypeError) as exc:
        raise UnknownProfileError(f"Unknown network profile {profile!r}") from exc
