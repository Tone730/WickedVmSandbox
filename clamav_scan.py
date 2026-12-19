#!/usr/bin/env python3
"""Optional ClamAV integration for sandbox-lab's triage pipeline.

ClamAV is the standard open-source antivirus engine; its `clamscan` CLI
takes a file and prints one line per path with either `OK` or `<SIGNATURE>
FOUND`. If it's installed (checked via `shutil.which`), sandbox-lab's
`triage --clamav` runs it against the submitted file and includes the
result in the triage report alongside YARA and the optional VT/MB hash
lookups.

Like the YARA integration already in triage.py, this is purely additive:
`available: false` with a reason (clamscan not installed, timed out, etc.)
rather than a raised exception, so a missing scanner never breaks the rest
of the triage. We call clamscan on the file directly -- no upload, nothing
network -- and cap wall-clock time at 60s so a stuck scan can't hang the
command forever. The file is passed as a resolved absolute path so a
dash-prefixed filename can never be parsed as a clamscan option, stdin
is closed, and scanner output surfaced in the result is truncated.

clamscan exit codes (from `man clamscan`):
  0 = no infection found
  1 = virus(es) found
  2 = error
"""
from __future__ import annotations

import math
import re
import shutil
import subprocess
from pathlib import Path

DEFAULT_TIMEOUT_S = 60
_MAX_OUTPUT_CHARS = 2000


def resolve_clamscan() -> str | None:
    """Return the full path to clamscan if it's on PATH, else None."""
    return shutil.which("clamscan")


def _bounded(text: str | None) -> str:
    return (text or "").strip()[:_MAX_OUTPUT_CHARS]


def scan_file(file_path: Path, timeout_s: int = DEFAULT_TIMEOUT_S) -> dict:
    """Scan a single file with clamscan. Never raises: every failure mode
    (missing binary, bad timeout, timeout, OS error, unexpected exit
    code) comes back as a field in the returned dict."""
    binary = resolve_clamscan()
    if binary is None:
        return {"available": False, "error": "clamscan not installed (apt install clamav / brew install clamav)"}
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) \
            or not math.isfinite(timeout_s) or timeout_s <= 0:
        return {"available": True, "error": f"invalid timeout: {timeout_s!r}"}
    if not isinstance(file_path, (str, Path)):
        return {"available": True, "error": f"invalid file path: {type(file_path).__name__}"}
    # Resolved absolute path: a relative name like "-r" or "--database=x"
    # can never be interpreted as a clamscan flag.
    try:
        resolved = Path(file_path).resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        return {"available": True, "error": f"invalid file path: {exc}"}
    if not resolved.is_file():
        return {"available": True, "error": f"no such file: {file_path}"}

    try:
        result = subprocess.run(
            [binary, "--no-summary", "--stdout", str(resolved)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            shell=False,
            check=False,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        return {"available": True, "error": f"clamscan timed out after {timeout_s}s"}
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return {"available": True, "error": f"could not run clamscan: {exc}"}

    stdout = result.stdout or ""
    stderr = result.stderr or ""
    # Line form: "<path>: OK" or "<path>: <SIGNATURE> FOUND"
    # The path itself may contain a colon, so split from the right.
    signature = None
    infected = False
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        match = re.match(r"^(.*): ([^:]+) FOUND$", line)
        if match:
            signature = match.group(2).strip()[:_MAX_OUTPUT_CHARS]
            infected = True
            break

    if result.returncode == 0:
        return {"available": True, "error": None, "infected": False, "signature": None,
                "binary": binary}
    if result.returncode == 1:
        return {"available": True, "error": None, "infected": True,
                "signature": signature or "unknown (clamscan reported infected but no FOUND line parsed)",
                "binary": binary}
    # Exit 2 = clamscan error; surface (bounded) stderr without raising.
    detail = _bounded(stderr) or _bounded(stdout) or "no output"
    return {
        "available": True,
        "error": f"clamscan exited {result.returncode}: {detail}",
        "infected": None,
        "signature": None,
        "binary": binary,
    }
