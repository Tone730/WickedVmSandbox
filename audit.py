#!/usr/bin/env python3
"""Append-only audit log for sandbox-lab (roadmap addition alongside P2).

A tool that clones VMs, attaches staged files, and talks to a remote
analysis host should leave a record of what it did and when — useful for
reconstructing a timeline after something goes wrong, and for basic
defensible-process hygiene around malware handling. This is intentionally
dumb: one JSON object per line, append-only, no secrets ever written to it.
Secret-looking fields are scrubbed recursively (nested dicts/lists too),
the canonical utc/action fields cannot be spoofed by caller fields, and
the log file is never written through a symlink.
"""
from __future__ import annotations

import json
import math
import os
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
# dict). Matched case-insensitively as substrings of key names, at any
# nesting depth.
_FORBIDDEN_SUBSTRINGS = (
    "key", "token", "password", "passwd", "secret", "credential",
    "auth", "cookie", "session", "bearer", "webhook", "api_key", "apikey",
)

_MAX_SCRUB_DEPTH = 32
_MAX_TAIL_LIMIT = 10000


def _scrub_value(value: Any, depth: int, seen: set[int]) -> Any:
    if depth > _MAX_SCRUB_DEPTH:
        return "<truncated>"
    if isinstance(value, dict):
        if id(value) in seen:
            return "<cycle>"
        seen.add(id(value))
        try:
            return _scrub(value, depth + 1, seen)
        finally:
            seen.discard(id(value))
    if isinstance(value, (list, tuple)):
        if id(value) in seen:
            return "<cycle>"
        seen.add(id(value))
        try:
            return [_scrub_value(item, depth + 1, seen) for item in value]
        finally:
            seen.discard(id(value))
    if isinstance(value, (set, frozenset)):
        return sorted(
            (_scrub_value(item, depth + 1, seen) for item in value),
            key=repr,
        )
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        # NaN/inf would serialize as invalid JSON tokens.
        return value if math.isfinite(value) else str(value)
    # Paths, datetimes, arbitrary objects: stringify here so the returned
    # entry is exactly what was written, and json.dumps can never crash.
    return str(value)


def _scrub(fields: dict[str, Any], _depth: int = 0,
           _seen: set[int] | None = None) -> dict[str, Any]:
    seen = _seen if _seen is not None else set()
    clean: dict[str, Any] = {}
    for key, value in fields.items():
        key_str = key if isinstance(key, str) else str(key)
        lowered = key_str.lower()
        if any(bad in lowered for bad in _FORBIDDEN_SUBSTRINGS):
            continue
        clean[key_str] = _scrub_value(value, _depth, seen)
    return clean


class AuditLog:
    def __init__(self, log_dir: Path, max_bytes: int = DEFAULT_MAX_BYTES):
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, (int, float)):
            raise ValueError(f"max_bytes must be a number, got {max_bytes!r}")
        self.log_dir = Path(log_dir)
        self.path = self.log_dir / DEFAULT_LOG_NAME
        self.max_bytes = max_bytes

    def _check_not_symlink(self) -> None:
        if self.path.is_symlink():
            raise OSError(
                f"Refusing to write audit log through symlink: {self.path}")

    def _rotate_if_needed(self) -> None:
        if self.max_bytes <= 0:
            return
        self._check_not_symlink()
        try:
            size = self.path.stat().st_size
        except FileNotFoundError:
            return
        if size < self.max_bytes:
            return
        rotated = self.log_dir / (DEFAULT_LOG_NAME + ".1")
        # unlink removes a symlink itself rather than following it, and
        # replace() then lands on a fresh path.
        rotated.unlink(missing_ok=True)
        self.path.replace(rotated)

    def log(self, action: str, /, **fields: Any) -> dict:
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self._check_not_symlink()
        self._rotate_if_needed()
        # Canonical fields are set AFTER merging caller fields, so a
        # caller-supplied utc/action can never spoof the real ones.
        entry = {
            **_scrub(fields),
            "utc": datetime.now(timezone.utc).isoformat(),
            "action": action if isinstance(action, str) else str(action),
        }
        line = json.dumps(entry, sort_keys=True, default=str) + "\n"
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND \
            | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self.path, flags, 0o644)
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(line)
        return entry

    def tail(self, limit: int = 20) -> list[dict]:
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise TypeError(f"limit must be an integer, got {limit!r}")
        limit = max(0, min(limit, _MAX_TAIL_LIMIT))
        if limit == 0 or not self.path.exists():
            return []
        # errors="replace": one invalid-UTF-8 byte (torn write, manual
        # edit) must not make the whole log unreadable.
        lines = self.path.read_bytes().decode("utf-8", errors="replace").splitlines()
        records = []
        for line in lines[-limit:]:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except (json.JSONDecodeError, RecursionError):
                continue
            if isinstance(record, dict):
                records.append(record)
        return records
