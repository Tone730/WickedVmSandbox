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

    def iter_all(self):
        """Yield every record in the log (and the .1 rotated tier)
        oldest-first, one dict per line. Skips blank, non-JSON, and
        non-object lines silently -- a torn write shouldn't make the
        whole log unreadable.

        Reads both the current log and the rotated .1 file so search
        covers the whole visible history (older rotations are gone;
        we keep one tier)."""
        rotated = self.log_dir / (DEFAULT_LOG_NAME + ".1")
        for path in (rotated, self.path):
            if not path.exists():
                continue
            try:
                text = path.read_bytes().decode("utf-8", errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except (json.JSONDecodeError, RecursionError):
                    continue
                if isinstance(record, dict):
                    yield record

    def search(self, action: str | None = None,
               name: str | None = None,
               since_utc: str | None = None,
               until_utc: str | None = None,
               limit: int = 1000) -> list[dict]:
        """Filter audit records by action, by VM name, and/or by UTC
        timestamp range. All filters are conjunctive (AND). Timestamps
        are ISO 8601 strings compared lexicographically -- which works
        for ISO 8601 by design. Returns up to ``limit`` records
        newest-first.

        None of the filters raise on a mismatch -- a records-present
        query with a since-date in the future just returns an empty
        list.
        """
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise ValueError(f"limit must be a non-negative int, got {limit!r}")
        if limit == 0:
            return []
        limit = min(limit, _MAX_TAIL_LIMIT)
        results: list[dict] = []
        for record in self.iter_all():
            if action is not None and record.get("action") != action:
                continue
            if name is not None and record.get("name") != name:
                continue
            ts = record.get("utc", "")
            if since_utc is not None and ts < since_utc:
                continue
            if until_utc is not None and ts > until_utc:
                continue
            results.append(record)
        # Newest-first
        results.sort(key=lambda r: r.get("utc", ""), reverse=True)
        return results[:limit]

    def export_jsonl(self, dest: Path,
                     action: str | None = None,
                     name: str | None = None,
                     since_utc: str | None = None,
                     until_utc: str | None = None) -> dict:
        """Export matching records to a JSONL file (one JSON object per
        line). Same filters as ``search``; no limit because exports are
        for archival/handoff, not for on-screen display.
        """
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        count = 0
        with dest.open("w", encoding="utf-8") as handle:
            for record in self.iter_all():
                if action is not None and record.get("action") != action:
                    continue
                if name is not None and record.get("name") != name:
                    continue
                ts = record.get("utc", "")
                if since_utc is not None and ts < since_utc:
                    continue
                if until_utc is not None and ts > until_utc:
                    continue
                handle.write(json.dumps(record, sort_keys=True, default=str) + "\n")
                count += 1
        return {"path": str(dest), "records": count}

    def stats(self, action: str | None = None,
              name: str | None = None,
              since_utc: str | None = None,
              until_utc: str | None = None) -> dict:
        """Aggregate statistics from the audit log, with the same
        filters as search/export. Returns:

          {
            "total": int,
            "by_action": {"create": 42, "destroy": 41, ...},
            "by_name": {"SL-demo": 17, ...},
            "first_utc": str | None,
            "last_utc": str | None,
            "by_hour_utc": {"2027-01-01T08": 5, ...},
            "rate_per_hour": float,  # total / hours_spanned, if >1 hour
          }

        Useful for 'what has this lab been doing this week?' questions
        without trawling the raw log.
        """
        by_action: dict[str, int] = {}
        by_name: dict[str, int] = {}
        by_hour: dict[str, int] = {}
        first_utc: str | None = None
        last_utc: str | None = None
        total = 0
        for record in self.iter_all():
            # Apply the same filters search/export use
            if action is not None and record.get("action") != action:
                continue
            if name is not None and record.get("name") != name:
                continue
            ts = record.get("utc", "")
            if since_utc is not None and ts < since_utc:
                continue
            if until_utc is not None and ts > until_utc:
                continue
            total += 1
            act = record.get("action", "?")
            if isinstance(act, str):
                by_action[act] = by_action.get(act, 0) + 1
            vm = record.get("name")
            if isinstance(vm, str):
                by_name[vm] = by_name.get(vm, 0) + 1
            if isinstance(ts, str) and len(ts) >= 13:
                hour = ts[:13]  # "YYYY-MM-DDTHH"
                by_hour[hour] = by_hour.get(hour, 0) + 1
            if isinstance(ts, str):
                if first_utc is None or ts < first_utc:
                    first_utc = ts
                if last_utc is None or ts > last_utc:
                    last_utc = ts
        rate_per_hour = 0.0
        if total > 0 and first_utc and last_utc and first_utc != last_utc:
            # Approximate: use timestamp lexical span, which works for
            # ISO 8601 only on the same-century range. For production
            # we'd parse them, but the lexical ratio is close enough for
            # "throughput rate" signalling.
            try:
                from datetime import datetime as _dt
                a = _dt.fromisoformat(first_utc.replace("Z", "+00:00"))
                b = _dt.fromisoformat(last_utc.replace("Z", "+00:00"))
                hours = max(1 / 3600, (b - a).total_seconds() / 3600)
                rate_per_hour = round(total / hours, 3)
            except (ValueError, TypeError):
                rate_per_hour = 0.0
        return {
            "total": total,
            "by_action": by_action,
            "by_name": by_name,
            "by_hour_utc": by_hour,
            "first_utc": first_utc,
            "last_utc": last_utc,
            "rate_per_hour": rate_per_hour,
        }

    def export_csv(self, dest: Path,
                   action: str | None = None,
                   name: str | None = None,
                   since_utc: str | None = None,
                   until_utc: str | None = None) -> dict:
        """Export matching records to a CSV. Column set is the union
        of every field that appears in any matched record, with
        ``utc`` and ``action`` first (they're on every record). Nested
        values are JSON-stringified in their cell."""
        import csv as _csv
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        matched: list[dict] = []
        for record in self.iter_all():
            if action is not None and record.get("action") != action:
                continue
            if name is not None and record.get("name") != name:
                continue
            ts = record.get("utc", "")
            if since_utc is not None and ts < since_utc:
                continue
            if until_utc is not None and ts > until_utc:
                continue
            matched.append(record)
        all_keys: set[str] = set()
        for record in matched:
            all_keys.update(record.keys())
        # Canonical fields first, then the rest alphabetically
        ordered = ["utc", "action"] + sorted(
            k for k in all_keys if k not in {"utc", "action"})
        with dest.open("w", encoding="utf-8", newline="") as handle:
            writer = _csv.DictWriter(handle, fieldnames=ordered,
                                     extrasaction="ignore")
            writer.writeheader()
            for record in matched:
                row = {}
                for k in ordered:
                    v = record.get(k, "")
                    if isinstance(v, (dict, list, tuple)):
                        v = json.dumps(v, sort_keys=True, default=str)
                    row[k] = v
                writer.writerow(row)
        return {"path": str(dest), "records": len(matched),
                "columns": ordered}
