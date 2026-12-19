#!/usr/bin/env python3
"""Condense a CAPEv2 JSON report into a short, readable summary (roadmap P5, partial).

Reads a report already pulled by `lab.py cape-report` -- never fetches
anything new and never touches the extracted-file/dropped-file/PCAP
endpoints CAPE also offers. The output is deliberately narrow: a score,
the signatures that fired, and network indicators (hosts/domains only,
as plain strings) -- never the raw report, and never any binary content.

The report is attacker-influenced data (it describes a detonation), so
every level is type-checked: mixed-type severities sort safely,
unhashable/non-string indicators are dropped, and a non-UTF-8 or
non-JSON file raises ReportSummaryError rather than crashing.
"""
from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any


class ReportSummaryError(RuntimeError):
    pass


def _as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _as_list(value) -> list:
    return value if isinstance(value, list) else []


def _severity_key(sig: dict) -> float:
    """Numeric sort key for a severity of unknown type: numbers sort by
    value, numeric strings by their value, everything else (None, bool,
    dict, list, NaN/inf) sorts as 0 instead of crashing the comparison."""
    value = sig.get("severity")
    if isinstance(value, bool):
        return 0.0
    if isinstance(value, (int, float)):
        return float(value) if math.isfinite(value) else 0.0
    if isinstance(value, str):
        try:
            parsed = float(value)
        except ValueError:
            return 0.0
        return parsed if math.isfinite(parsed) else 0.0
    return 0.0


def _as_optional_str(value: Any) -> str | None:
    if value is None or isinstance(value, str):
        return value
    return str(value)


def _indicators(entries: list, key: str) -> list[str]:
    values = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        value = entry.get(key)
        if isinstance(value, str) and value.strip():
            values.add(value.strip())
    return sorted(values)


def summarize(report_path: Path) -> dict:
    report_path = Path(report_path)
    if not report_path.is_file():
        raise ReportSummaryError(f"No such report: {report_path}")
    try:
        raw = report_path.read_bytes()
    except OSError as exc:
        raise ReportSummaryError(f"Could not read report at {report_path}: {exc}") from exc
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReportSummaryError(f"Report at {report_path} is not valid UTF-8") from exc
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ReportSummaryError(f"Report at {report_path} is not valid JSON") from exc
    data = _as_dict(data)

    info = _as_dict(data.get("info"))
    network = _as_dict(data.get("network"))

    signatures = []
    for sig in _as_list(data.get("signatures")):
        if not isinstance(sig, dict) or not sig:
            continue
        signatures.append({
            "name": _as_optional_str(sig.get("name")),
            "severity": sig.get("severity"),
            "description": _as_optional_str(sig.get("description")),
        })
    signatures.sort(key=_severity_key, reverse=True)

    hosts = _indicators(_as_list(network.get("hosts")), "ip")
    domains = _indicators(_as_list(network.get("domains")), "domain")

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
