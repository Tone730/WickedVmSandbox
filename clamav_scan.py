#!/usr/bin/env python3
"""Optional ClamAV integration for sandbox-lab's triage pipeline.

ClamAV is the standard open-source antivirus engine; its `clamscan` CLI
takes a file and prints one line per path with either `OK` or `<SIGNATURE>
FOUND`. If it's installed (checked via `shutil.which`), sandbox-lab's
`triage --clamav` runs it against the submitted file and includes the
result in the triage report alongside YARA and the optional VT/MB hash
lookups -- that way a hit from any one of these scanners (or none) gives a
human a reality check against the entropy/PE-structure heuristics.

Like the YARA integration already in triage.py, this is purely additive:
`available: false` with a reason (clamscan not installed, timed out, etc.)
rather than a raised exception, so a missing scanner never breaks the rest
of the triage. We call clamscan on the file directly -- no upload, nothing
network -- and cap wall-clock time at 60s so a stuck scan can't hang the
command forever.

clamscan exit codes (from `man clamscan`):
  0 = no infection found
  1 = virus(es) found
  2 = error
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

DEFAULT_TIMEOUT_S = 60


def resolve_clamscan() -> str | None:
    """Return the full path to clamscan if it's on PATH, else None."""
    return shutil.which("clamscan")


def scan_file(file_path: Path, timeout_s: int = DEFAULT_TIMEOUT_S) -> dict:
    """Scan a single file with clamscan. Never raises: every failure mode
    (missing binary, timeout, OS error, unexpected exit code) comes back
    as a field in the returned dict."""
    binary = resolve_clamscan()
    if binary is None:
        return {"available": False, "error": "clamscan not installed (apt install clamav / brew install clamav)"}
    if not file_path.is_file():
        return {"available": True, "error": f"no such file: {file_path}"}

    try:
        result = subprocess.run(
            [binary, "--no-summary", "--stdout", str(file_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"available": True, "error": f"clamscan timed out after {timeout_s}s"}
    except OSError as exc:
        return {"available": True, "error": f"could not run clamscan: {exc}"}

    # Line form: "<path>: OK" or "<path>: <SIGNATURE> FOUND"
    # The path itself may contain a colon, so split from the right.
    signature = None
    infected = False
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        match = re.match(r"^(.*): ([^:]+) FOUND$", line)
        if match:
            signature = match.group(2).strip()
            infected = True
            break

    if result.returncode == 0:
        return {"available": True, "error": None, "infected": False, "signature": None,
                "binary": binary}
    if result.returncode == 1:
        return {"available": True, "error": None, "infected": True,
                "signature": signature or "unknown (clamscan reported infected but no FOUND line parsed)",
                "binary": binary}
    # Exit 2 = clamscan error; surface stderr without raising.
    return {
        "available": True,
        "error": f"clamscan exited {result.returncode}: {result.stderr.strip() or result.stdout.strip() or 'no output'}",
        "infected": None,
        "signature": None,
        "binary": binary,
    }
