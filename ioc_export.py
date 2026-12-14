#!/usr/bin/env python3
"""Export network indicators from a condensed CAPE summary (roadmap P5).

Takes the output of report_summary.summarize() -- never the raw report --
and writes it out as either a MISP-compatible event JSON or a flat
newline-delimited text list, for pasting into a blocklist or importing
into a threat-intel platform. Only ever handles hosts/domains (plain
strings); this module never touches file hashes of dropped binaries or
any other binary content.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class IocExportError(RuntimeError):
    pass


def to_misp_event(summary: dict[str, Any], info: str = "") -> dict[str, Any]:
    """Build a MISP-compatible Event JSON from a report_summary.summarize() dict.

    This is a reasonable approximation of MISP's Event/Attribute shape, not
    a guarantee of a clean import into every MISP version -- check the
    fields MISP expects for your instance before relying on it.
    """
    attributes: list[dict[str, Any]] = []
    for ip in summary.get("network_hosts", []):
        attributes.append({
            "type": "ip-dst",
            "category": "Network activity",
            "value": ip,
            "to_ids": True,
        })
    for domain in summary.get("network_domains", []):
        attributes.append({
            "type": "domain",
            "category": "Network activity",
            "value": domain,
            "to_ids": True,
        })
    task_id = summary.get("task_id")
    event_info = info or f"sandbox-lab CAPE task {task_id}" if task_id is not None else "sandbox-lab CAPE task"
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
    return list(summary.get("network_hosts", [])) + list(summary.get("network_domains", []))


def export(summary: dict[str, Any], dest_path: Path, fmt: str = "misp") -> Path:
    if fmt == "misp":
        payload = json.dumps(to_misp_event(summary), indent=2) + "\n"
    elif fmt == "flat":
        payload = "\n".join(to_flat_list(summary)) + ("\n" if summary else "")
    else:
        raise IocExportError(f"Unknown IOC export format: {fmt!r} (use 'misp' or 'flat')")
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    dest_path.write_text(payload, encoding="utf-8")
    return dest_path
