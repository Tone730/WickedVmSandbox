#!/usr/bin/env python3
"""Condense a CAPEv2 JSON report into a short, readable summary (roadmap P5, partial).

Reads a report already pulled by `lab.py cape-report` -- never fetches
anything new and never touches the extracted-file/dropped-file/PCAP
endpoints CAPE also offers. The output is deliberately narrow: a score,
the signatures that fired, and network indicators (hosts/domains only,
as plain strings) -- never the raw report, and never any binary content.
"""
from __future__ import annotations

import json
from pathlib import Path


class ReportSummaryError(RuntimeError):
    pass


def _as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _as_list(value) -> list:
    return value if isinstance(value, list) else []


def summarize(report_path: Path) -> dict:
    if not report_path.is_file():
        raise ReportSummaryError(f"No such report: {report_path}")
    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ReportSummaryError(f"Report at {report_path} is not valid JSON") from exc
    data = _as_dict(data)

    info = _as_dict(data.get("info"))
    network = _as_dict(data.get("network"))

    signatures = []
    for sig in _as_list(data.get("signatures")):
        sig = _as_dict(sig)
        if not sig:
            continue
        signatures.append({
            "name": sig.get("name"),
            "severity": sig.get("severity"),
            "description": sig.get("description"),
        })
    signatures.sort(key=lambda s: (s.get("severity") or 0), reverse=True)

    hosts = sorted({
        h.get("ip") for h in _as_list(network.get("hosts")) if isinstance(h, dict) and h.get("ip")
    })
    domains = sorted({
        d.get("domain") for d in _as_list(network.get("domains")) if isinstance(d, dict) and d.get("domain")
    })

    return {
        "task_id": info.get("id"),
        "score": info.get("score"),
        "category": info.get("category"),
        "duration_seconds": info.get("duration"),
        "signature_count": len(signatures),
        "signatures": signatures,
        "network_hosts": hosts,
        "network_domains": domains,
    }
