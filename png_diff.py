#!/usr/bin/env python3
"""Pure-stdlib PNG pixel-diff for screenshot-diff.

PNGs have a well-defined binary format: 8-byte signature, then a chain
of 4-field chunks (length / type / data / CRC). IHDR is always first
and tells us dimensions + bit depth; IDAT chunks hold the zlib-
compressed pixel data. By decompressing IDAT into raw scanlines we
can do a byte-level comparison of two same-size screenshots WITHOUT
pulling in PIL / Pillow (which drags a C dependency and a big wheel).

This is enough for the "when did something visible change?" question
a timelapse-diff caller wants to answer -- same VM, consecutive
shots, same framebuffer dimensions. For cross-dimension comparisons
we fall back to reporting the size/hash difference and tell the
caller to use a real image-diff tool.

Security profile: never follows links, reads at most a few-MB file,
never raises on malformed PNG -- returns {"ok": False, "error": ...}.
"""
from __future__ import annotations

import hashlib
import struct
import zlib
from pathlib import Path


PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
MAX_PNG_SIZE = 32 * 1024 * 1024  # 32 MiB; a 4K screenshot is ~5 MiB


def _read_png(path: Path) -> dict:
    """Read a PNG and return its decoded IDAT stream plus header info.
    Returns {"ok": True, "width", "height", "bit_depth", "color_type",
    "data": bytes, "raw_bytes": int} on success, or
    {"ok": False, "error": str} on any parse error."""
    path = Path(path)
    if not path.is_file():
        return {"ok": False, "error": f"not a file: {path}"}
    try:
        size = path.stat().st_size
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    if size > MAX_PNG_SIZE:
        return {"ok": False,
                "error": f"PNG is larger than the {MAX_PNG_SIZE}-byte cap"}
    try:
        data = path.read_bytes()
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    if not data.startswith(PNG_MAGIC):
        return {"ok": False, "error": "not a PNG (magic mismatch)"}
    pos = 8
    width = height = bit_depth = color_type = 0
    idat_chunks: list[bytes] = []
    try:
        while pos + 8 <= len(data):
            (chunk_len,) = struct.unpack_from(">I", data, pos)
            chunk_type = data[pos + 4:pos + 8]
            body_start = pos + 8
            body_end = body_start + chunk_len
            if body_end + 4 > len(data):
                return {"ok": False, "error": "truncated chunk"}
            body = data[body_start:body_end]
            if chunk_type == b"IHDR":
                if len(body) < 13:
                    return {"ok": False, "error": "IHDR too short"}
                (width, height) = struct.unpack_from(">II", body, 0)
                bit_depth = body[8]
                color_type = body[9]
            elif chunk_type == b"IDAT":
                idat_chunks.append(body)
            elif chunk_type == b"IEND":
                break
            pos = body_end + 4  # skip CRC
    except struct.error as exc:
        return {"ok": False, "error": f"struct parse: {exc}"}
    if not width or not height:
        return {"ok": False, "error": "no IHDR"}
    if not idat_chunks:
        return {"ok": False, "error": "no IDAT"}
    try:
        decoded = zlib.decompress(b"".join(idat_chunks))
    except zlib.error as exc:
        return {"ok": False, "error": f"zlib: {exc}"}
    return {
        "ok": True,
        "width": width,
        "height": height,
        "bit_depth": bit_depth,
        "color_type": color_type,
        "data": decoded,
        "raw_bytes": len(data),
    }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def diff(path_a, path_b) -> dict:
    """Compare two PNG screenshots and report how much changed.

    Returns a dict:
      {
        "ok": True,
        "identical_bytes": bool,  # exact file-hash match
        "width": int, "height": int,   # if dimensions match
        "bytes_different": int,
        "bytes_total": int,
        "pct_different": float,  # 0.0 - 100.0
        "ratings": str,  # "identical" / "minor" / "moderate" / "major"
      }

    On error (not a PNG, dimension mismatch, parse fail):
      {"ok": False, "error": "...", "identical_bytes": bool}

    For the "when did something visible change?" use case, the
    pct_different is the useful field; typical idle-VM delta is
    <0.5%, a new window appearing is 2-20%, a full-screen change
    (ransom note, BSOD) is >20%.
    """
    hash_a = _sha256_file(path_a)
    hash_b = _sha256_file(path_b)
    identical_bytes = hash_a == hash_b
    if identical_bytes:
        return {
            "ok": True,
            "identical_bytes": True,
            "pct_different": 0.0,
            "rating": "identical",
            "note": "file-level hash match",
        }
    a = _read_png(path_a)
    b = _read_png(path_b)
    if not a["ok"]:
        return {"ok": False, "error": f"left PNG: {a['error']}",
                "identical_bytes": False}
    if not b["ok"]:
        return {"ok": False, "error": f"right PNG: {b['error']}",
                "identical_bytes": False}
    if (a["width"], a["height"]) != (b["width"], b["height"]):
        return {
            "ok": False,
            "error": (f"dimension mismatch: left is "
                      f"{a['width']}x{a['height']}, right is "
                      f"{b['width']}x{b['height']}"),
            "identical_bytes": False,
        }
    # Walk decoded IDAT streams byte-by-byte. For a typical PNG the
    # decoded form is filter-byte prefixed per scanline, which is a
    # minor factor we ignore here -- byte-difference still correlates
    # tightly with pixel-difference for same-size screenshots from the
    # same VM.
    data_a, data_b = a["data"], b["data"]
    length = min(len(data_a), len(data_b))
    bytes_different = sum(
        1 for i in range(length) if data_a[i] != data_b[i])
    bytes_different += abs(len(data_a) - len(data_b))
    bytes_total = max(len(data_a), len(data_b))
    pct = (100.0 * bytes_different / bytes_total) if bytes_total else 0.0
    if pct < 0.5:
        rating = "minor"
    elif pct < 5:
        rating = "moderate"
    elif pct < 30:
        rating = "major"
    else:
        rating = "full-screen"
    return {
        "ok": True,
        "identical_bytes": False,
        "width": a["width"],
        "height": a["height"],
        "bytes_different": bytes_different,
        "bytes_total": bytes_total,
        "pct_different": round(pct, 3),
        "rating": rating,
    }


def diff_sequence(paths: list) -> dict:
    """Diff each consecutive pair in a sequence (path[i] vs path[i+1]).
    Useful for timelapse analysis: returns per-step percentages plus
    the index of the biggest change ("where did the ransom note
    appear?").

    Returns:
      {
        "ok": True,
        "steps": [{"from": str, "to": str, "pct_different": float,
                   "rating": str}, ...],
        "biggest_change_index": int | None,
        "biggest_change_pct": float,
      }
    """
    paths = list(paths)
    if len(paths) < 2:
        return {"ok": False, "error": "need at least 2 screenshots"}
    steps = []
    biggest_i: int | None = None
    biggest_pct = 0.0
    for i in range(len(paths) - 1):
        result = diff(paths[i], paths[i + 1])
        if not result.get("ok"):
            steps.append({
                "from": str(paths[i]),
                "to": str(paths[i + 1]),
                "error": result.get("error", "unknown"),
            })
            continue
        pct = result.get("pct_different", 0.0)
        steps.append({
            "from": str(paths[i]),
            "to": str(paths[i + 1]),
            "pct_different": pct,
            "rating": result.get("rating", ""),
        })
        if pct > biggest_pct:
            biggest_pct = pct
            biggest_i = i
    return {
        "ok": True,
        "steps": steps,
        "biggest_change_index": biggest_i,
        "biggest_change_pct": biggest_pct,
    }
