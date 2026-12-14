#!/usr/bin/env python3
"""Append-only audit log for sandbox-lab (roadmap addition alongside P2).

A tool that clones VMs, attaches staged files, and talks to a remote
analysis host should leave a record of what it did and when — useful for
reconstructing a timeline after something goes wrong, and for basic
defensible-process hygiene around malware handling. This is intentionally
dumb: one JSON object per line, append-only, no secrets ever written to it.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_LOG_NAME = "audit.jsonl"

# Append-only logs grow forever by design, which is fine until someone leaves
# this running for a year. Rotate the live file once it crosses this size
# rather than let it grow unbounded -- the previous file is kept (one
# generation of history), older ones are not, since this is an operational
# log, not an evidence record (evidence.py handles that separately, with its
# own quota).
DEFAULT_MAX_BYTES = 10 * 1024 * 1024  # 10 MB ~ tens of thousands of entries

# Field names that must never be written to the audit log, even if a caller
# passes them in by mistake (e.g. accidentally forwarding a whole config
# dict). Matched case-insensitively against key names.
_FORBIDDEN_SUBSTRINGS = ("key", "token", "password", "secret", "credential")


def _scrub(fields: dict[str, Any]) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    for key, value in fields.items():
        lowered = key.lower()
        if any(bad in lowered for bad in _FORBIDDEN_SUBSTRINGS):
            continue
        clean[key] = value
    return clean


class AuditLog:
    def __init__(self, log_dir: Path, max_bytes: int = DEFAULT_MAX_BYTES):
        self.log_dir = log_dir
        self.path = log_dir / DEFAULT_LOG_NAME
        self.max_bytes = max_bytes

    def _rotate_if_needed(self) -> None:
        if self.max_bytes <= 0:
            return
        try:
            size = self.path.stat().st_size
        except FileNotFoundError:
            return
        if size < self.max_bytes:
            return
        rotated = self.log_dir / (DEFAULT_LOG_NAME + ".1")
        rotated.unlink(missing_ok=True)
        self.path.replace(rotated)

    def log(self, action: str, **fields: Any) -> dict:
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self._rotate_if_needed()
        entry = {
            "utc": datetime.now(timezone.utc).isoformat(),
            "action": action,
            **_scrub(fields),
        }
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def tail(self, limit: int = 20) -> list[dict]:
        if not self.path.exists():
            return []
        lines = self.path.read_text(encoding="utf-8").splitlines()
        records = []
        for line in lines[-limit:]:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return records
