#!/usr/bin/env python3
"""Pure-Python reverse-engineering helpers for sandbox-lab: strings,
hex dumps, entropy maps. All read-only, bounded, and never execute the
file they look at.

These exist because every malware analyst reaches for them constantly
and the project shouldn't require a separate install of ``strings`` +
``xxd`` + an entropy tool just to poke at a binary. They complement
the richer triage / detection / triage-html pipeline; nothing here
replaces those for a verdict.

Safety profile (same as triage.py):
- Reads capped at ``READ_LIMIT`` so a malicious huge file can't OOM us
- ``strings`` walks bytes linearly; no parsing that could crash on
  crafted headers
- ``hexdump`` bounds offset + length and validates against file size
- ``entropy-map`` uses the same Shannon formula triage.py uses
"""
from __future__ import annotations

import math
from pathlib import Path


READ_LIMIT = 64 * 1024 * 1024   # 64 MiB cap on what we'll load into memory
HEX_MAX_LEN = 16 * 1024 * 1024  # 16 MiB single-hexdump cap


def extract_strings(path: Path, min_length: int = 5,
                    encoding: str = "ascii",
                    max_results: int = 10000) -> dict:
    """Extract printable strings from a file. Like the Unix ``strings``
    tool: walks bytes and emits any run of ``min_length`` or more
    printable characters.

    ``encoding``:
      ``ascii``   — 7-bit printable ASCII (0x20-0x7E) + tab
      ``utf-16le`` — UTF-16 little-endian (Windows wide strings)
      ``both``    — both passes, merged + deduped

    Returns ``{"ok": bool, "file": str, "size_bytes": int,
    "count": int, "strings": [str], "truncated": bool}``.
    Never raises: bad file -> {"ok": False, "error": str}.
    """
    path = Path(path)
    if not path.is_file():
        return {"ok": False, "error": f"not a file: {path}"}
    if min_length < 2 or min_length > 256:
        return {"ok": False,
                "error": f"min_length must be 2-256, got {min_length}"}
    if encoding not in ("ascii", "utf-16le", "both"):
        return {"ok": False,
                "error": f"encoding must be ascii/utf-16le/both, got {encoding!r}"}
    try:
        size = path.stat().st_size
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    try:
        with path.open("rb") as handle:
            data = handle.read(READ_LIMIT)
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    truncated = size > len(data)

    found: list[str] = []
    seen: set[str] = set()

    def _add(s: str) -> None:
        if len(found) >= max_results:
            return
        if s not in seen:
            seen.add(s)
            found.append(s)

    if encoding in ("ascii", "both"):
        current: list[int] = []
        for byte in data:
            if 0x20 <= byte < 0x7F or byte == 0x09:
                current.append(byte)
            else:
                if len(current) >= min_length:
                    _add(bytes(current).decode("ascii", errors="replace"))
                current = []
        if len(current) >= min_length:
            _add(bytes(current).decode("ascii", errors="replace"))

    if encoding in ("utf-16le", "both"):
        # UTF-16 LE: every other byte is null for plain ASCII content
        current = []
        i = 0
        while i + 1 < len(data):
            lo, hi = data[i], data[i + 1]
            if hi == 0 and (0x20 <= lo < 0x7F or lo == 0x09):
                current.append(lo)
                i += 2
            else:
                if len(current) >= min_length:
                    _add(bytes(current).decode("ascii", errors="replace"))
                current = []
                i += 2
        if len(current) >= min_length:
            _add(bytes(current).decode("ascii", errors="replace"))

    return {
        "ok": True,
        "file": str(path),
        "size_bytes": size,
        "bytes_scanned": len(data),
        "count": len(found),
        "strings": found,
        "truncated": truncated or len(found) >= max_results,
        "encoding": encoding,
        "min_length": min_length,
    }


def hexdump(path: Path, offset: int = 0, length: int | None = 256,
            width: int = 16) -> dict:
    """Hex + ASCII dump of a byte range. Bounded at ``HEX_MAX_LEN``
    bytes per call (16 MiB) so a range error can't ship back a
    runaway dump.

    Returns ``{"ok": bool, "lines": [str], "offset": int, "length": int}``.
    ``lines`` is the rendered dump ready to print, one line per row.
    """
    path = Path(path)
    if not path.is_file():
        return {"ok": False, "error": f"not a file: {path}"}
    if offset < 0:
        return {"ok": False, "error": f"offset must be >= 0, got {offset}"}
    if width not in (8, 16, 32):
        return {"ok": False, "error": f"width must be 8, 16, or 32; got {width}"}
    try:
        size = path.stat().st_size
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    if offset >= size:
        return {"ok": False,
                "error": f"offset {offset} past file size {size}"}
    if length is None:
        length = min(256, size - offset)
    if length < 1:
        return {"ok": False, "error": f"length must be >= 1, got {length}"}
    if length > HEX_MAX_LEN:
        return {"ok": False,
                "error": f"length {length} exceeds {HEX_MAX_LEN}-byte cap"}
    length = min(length, size - offset)
    try:
        with path.open("rb") as handle:
            handle.seek(offset)
            data = handle.read(length)
    except OSError as exc:
        return {"ok": False, "error": str(exc)}

    lines: list[str] = []
    for row_start in range(0, len(data), width):
        row = data[row_start:row_start + width]
        hex_part = " ".join(f"{b:02x}" for b in row)
        # pad hex_part so ASCII column lines up for short rows
        hex_part = hex_part.ljust(width * 3 - 1)
        ascii_part = "".join(
            chr(b) if 0x20 <= b < 0x7F else "." for b in row)
        lines.append(f"{offset + row_start:08x}  {hex_part}  |{ascii_part}|")
    return {
        "ok": True,
        "file": str(path),
        "offset": offset,
        "length": len(data),
        "lines": lines,
    }


def _shannon(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    e = 0.0
    for c in counts:
        if c:
            p = c / n
            e -= p * math.log2(p)
    return e


def entropy_map(path: Path, block_size: int = 4096,
                max_blocks: int = 4096) -> dict:
    """Walk the file block-by-block, computing Shannon entropy per
    block, to visualize where packed/encrypted regions sit. A packed
    PE section or an encrypted C2 config stands out as a high-entropy
    stripe (>7.0) against the mostly-text/low-entropy body of a
    normal binary.

    Returns ``{"ok": bool, "blocks": [{offset, entropy, rating}],
    "block_size": int, "file_size": int, "high_ranges": [(start, end)]}``.

    ``rating`` per block: "low" (<3), "medium" (3-6.5), "high" (6.5-7.2),
    "packed" (>7.2). ``high_ranges`` merges consecutive high/packed
    blocks so callers can point at regions, not individual blocks.
    """
    path = Path(path)
    if not path.is_file():
        return {"ok": False, "error": f"not a file: {path}"}
    if block_size < 64 or block_size > 1024 * 1024:
        return {"ok": False,
                "error": f"block_size must be 64-1048576, got {block_size}"}
    if max_blocks < 1 or max_blocks > 100000:
        return {"ok": False,
                "error": f"max_blocks must be 1-100000, got {max_blocks}"}
    try:
        size = path.stat().st_size
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    blocks: list[dict] = []
    high_ranges: list[tuple[int, int]] = []
    cur_high_start: int | None = None
    try:
        with path.open("rb") as handle:
            offset = 0
            for _ in range(max_blocks):
                chunk = handle.read(block_size)
                if not chunk:
                    break
                e = _shannon(chunk)
                if e < 3:
                    rating = "low"
                elif e < 6.5:
                    rating = "medium"
                elif e < 7.2:
                    rating = "high"
                else:
                    rating = "packed"
                blocks.append({"offset": offset,
                               "entropy": round(e, 3),
                               "rating": rating})
                if rating in ("high", "packed"):
                    if cur_high_start is None:
                        cur_high_start = offset
                else:
                    if cur_high_start is not None:
                        high_ranges.append((cur_high_start, offset))
                        cur_high_start = None
                offset += len(chunk)
            if cur_high_start is not None:
                high_ranges.append((cur_high_start, offset))
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "file": str(path),
        "file_size": size,
        "block_size": block_size,
        "blocks_scanned": len(blocks),
        "truncated": offset < size,
        "blocks": blocks,
        "high_ranges": [{"start": s, "end": e, "bytes": e - s}
                        for s, e in high_ranges],
    }
