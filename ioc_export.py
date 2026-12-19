#!/usr/bin/env python3
"""Export network indicators from a condensed CAPE summary (roadmap P5).

Takes the output of report_summary.summarize() -- never the raw report --
and writes it out as either a MISP-compatible event JSON or a flat
newline-delimited text list, for pasting into a blocklist or importing
into a threat-intel platform. Only ever handles hosts/domains (plain
strings); this module never touches file hashes of dropped binaries or
any other binary content.

Indicators are validated before export: hosts must parse as IP addresses,
domains must be well-formed hostnames, and anything containing whitespace
or newlines is rejected so a hostile indicator can never inject extra
lines into a flat blocklist. The export file is never written through a
symlink.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class IocExportError(RuntimeError):
    pass


_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


def _validate_indicators(value: Any, field: str) -> list[str]:
    """Return the indicator list, or raise IocExportError.

    None means "no indicators". A bare string is rejected rather than
    iterated character-by-character (the classic list("1.2.3.4") bug),
    as is any non-list/tuple or non-string item."""
    if value is None:
        return []
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise IocExportError(
            f"{field} must be a list of strings, got {type(value).__name__}")
    indicators: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item:
            raise IocExportError(f"{field} entries must be non-empty strings")
        if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in item):
            raise IocExportError(
                f"{field} entry contains whitespace/control characters: {item!r}")
        indicators.append(item)
    return indicators


def _validated_hosts(summary: dict[str, Any]) -> list[str]:
    hosts = _validate_indicators(summary.get("network_hosts"), "network_hosts")
    for host in hosts:
        try:
            ipaddress.ip_address(host)
        except ValueError as exc:
            raise IocExportError(f"network_hosts entry is not an IP address: {host!r}") from exc
    return hosts


def _validated_domains(summary: dict[str, Any]) -> list[str]:
    domains = _validate_indicators(summary.get("network_domains"), "network_domains")
    cleaned: list[str] = []
    for domain in domains:
        candidate = domain[:-1] if domain.endswith(".") else domain
        if not _HOSTNAME_RE.match(candidate):
            raise IocExportError(f"network_domains entry is not a valid hostname: {domain!r}")
        cleaned.append(candidate)
    return cleaned


def _require_summary(summary: Any) -> dict[str, Any]:
    if not isinstance(summary, dict):
        raise IocExportError(
            f"summary must be a dict, got {type(summary).__name__}")
    return summary


def to_misp_event(summary: dict[str, Any], info: str = "") -> dict[str, Any]:
    """Build a MISP-compatible Event JSON from a report_summary.summarize() dict.

    This is a reasonable approximation of MISP's Event/Attribute shape, not
    a guarantee of a clean import into every MISP version -- check the
    fields MISP expects for your instance before relying on it.
    """
    summary = _require_summary(summary)
    attributes: list[dict[str, Any]] = []
    for ip in _validated_hosts(summary):
        attributes.append({
            "type": "ip-dst",
            "category": "Network activity",
            "value": ip,
            "to_ids": True,
        })
    for domain in _validated_domains(summary):
        attributes.append({
            "type": "domain",
            "category": "Network activity",
            "value": domain,
            "to_ids": True,
        })
    task_id = summary.get("task_id")
    if info:
        event_info = info if isinstance(info, str) else str(info)
    elif task_id is not None:
        event_info = f"sandbox-lab CAPE task {task_id}"
    else:
        event_info = "sandbox-lab CAPE task"
    return {
        "Event": {
            "info": event_info,
            "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "threat_level_id": "2",  # medium; adjust to your own triage policy
            "analysis": "0",  # initial
            "Attribute": attributes,
        }
    }


def to_flat_list(summary: dict[str, Any]) -> list[str]:
    """One indicator per line, hosts then domains, for a quick blocklist paste."""
    summary = _require_summary(summary)
    return _validated_hosts(summary) + _validated_domains(summary)


def export(summary: dict[str, Any], dest_path: Path, fmt: str = "misp") -> Path:
    summary = _require_summary(summary)
    if fmt == "misp":
        payload = json.dumps(to_misp_event(summary), indent=2) + "\n"
    elif fmt == "flat":
        indicators = to_flat_list(summary)
        # Zero indicators -> empty file, not a stray blank line that a
        # blocklist consumer might read as an empty indicator.
        payload = "\n".join(indicators) + ("\n" if indicators else "")
    else:
        raise IocExportError(f"Unknown IOC export format: {fmt!r} (use 'misp' or 'flat')")
    dest_path = Path(dest_path)
    if dest_path.is_symlink():
        raise IocExportError(f"Refusing to write IOC export through symlink: {dest_path}")
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(dest_path, flags, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(payload)
    return dest_path
