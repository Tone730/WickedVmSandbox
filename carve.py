#!/usr/bin/env python3
"""Payload carving: extract embedded payloads as inert bytes.

Samples routinely carry a second stage inside themselves: a PE in the
overlay, a base64 blob in a script, a hex string, files inside a zip
container. This module carves those payloads out so they can be
triaged/hashed/scanned like any other sample -- it NEVER executes,
loads, or interprets carved content, and carved files are written
read-only (0o444) with neutral ``carved-<n>-<kind>.bin`` names (never
the original entry name or an executable extension, so nothing carved
can be double-clicked into running).

Carved kinds:
    embedded_pe  MZ at offset > 0 with a valid PE signature at
                 e_lfanew; carved to the section-computed end when
                 that is sane, else to EOF (bounded).
    base64       base64 blob >= 200 chars, decoded one level, kept
                 only if the decoded bytes look like a PE / script /
                 other high-value payload.
    hex          hex blob (plain, spaced, or \\xNN-escaped) >= 200
                 hex chars, same high-value gate.
    zip_entry    entries of a zip container, extracted with path
                 traversal protection (../, absolute paths, drive
                 letters, and symlink entries are rejected), size
                 caps, and nested zips followed one level.

Bounds: at most ``max_payloads`` files and ``max_total_bytes`` total
(defaults 20 / 64 MiB); a payload that would exceed the remaining
budget is skipped, never truncated into a misleading half-file.
Duplicate payloads (same SHA-256) are carved once. A symlinked output
directory is refused (ValueError, mirroring verdict.write_report_bundle).
Malformed input data never raises -- it simply carves nothing.

Stdlib only, Python 3.10+, Windows and Linux.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import io
import os
import re
import struct
import zipfile
from pathlib import Path
from typing import Any

_DEFAULT_MAX_PAYLOADS = 20
_DEFAULT_MAX_TOTAL_BYTES = 64 * 1024 * 1024
_MIN_BLOB_CHARS = 200
_MAX_CANDIDATES = 200          # base64/hex candidates examined
_MAX_MZ_CANDIDATES = 10000     # MZ offsets examined
_MAX_ZIP_ENTRIES = 200         # entries examined per zip level
_ANALYZE_READ_LIMIT = 8 * 1024 * 1024

# Decoded-blob gate: keep a base64/hex decode only if it looks like a
# payload worth triaging, not random text that happened to decode.
_HIGH_VALUE_KEYWORDS = (
    b"powershell", b"invoke-expression", b"invoke-command",
    b"downloadstring", b"downloadfile", b"frombase64string",
    b"encodedcommand", b"net.webclient", b"start-process",
    b"new-object", b"cmd.exe", b"cmd /c", b"wscript", b"cscript",
    b"mshta", b"rundll32", b"regsvr32", b"certutil", b"bitsadmin",
    b"http://", b"https://", b"<script", b"eval(", b"exec(",
    b"socket", b"/bin/sh", b"/bin/bash",
)

# Base64 candidates: one long contiguous token, a line-wrapped blob
# (the classic 76-column MIME shape), or a URL-safe token. Strict
# decode + the high-value gate filter coincidental matches.
_B64_RE = re.compile(rb"[A-Za-z0-9+/]{200,}={0,2}")
_B64_WRAPPED_RE = re.compile(
    rb"(?:[A-Za-z0-9+/]{20,}={0,2}[ \t]*\r?\n){4,}[A-Za-z0-9+/]*={0,2}")
_B64_URLSAFE_RE = re.compile(rb"[A-Za-z0-9\-_]{200,}={0,2}")
_HEX_RE = re.compile(rb"[0-9a-fA-F]{200,}")
_HEX_SPACED_RE = re.compile(rb"(?:[0-9a-fA-F]{2}[ \t]){99,}[0-9a-fA-F]{2}")
_HEX_ESCAPED_RE = re.compile(rb"(?:\\x[0-9a-fA-F]{2}){100,}")
_PURE_HEX_RE = re.compile(rb"[0-9a-fA-F]+")

_PE_MACHINES = {0x014C, 0x8664, 0x01C0, 0x01C4, 0xAA64, 0x0200, 0x0166,
                0x01A2, 0x01A6, 0x01A8, 0x01D3, 0x01F0, 0x01F1, 0x9041,
                0xA641, 0x6264}
_PE_OPTIONAL_MAGICS = {0x10B, 0x20B, 0x107}  # PE32, PE32+, ROM


# --------------------------------------------------------------------------
# PE validation
# --------------------------------------------------------------------------

def _pe_end(data: bytes, offset: int) -> int | None:
    """If a valid PE starts at ``offset``, return its end offset
    (section-computed when sane, else EOF); otherwise None."""
    if offset < 0 or len(data) - offset < 64:
        return None
    if data[offset:offset + 2] != b"MZ":
        return None
    (e_lfanew,) = struct.unpack_from("<I", data, offset + 0x3C)
    # e_lfanew is a small header offset in every real PE; a wild value
    # means this MZ is coincidence, not a header.
    if e_lfanew < 64 or e_lfanew > 4096:
        return None
    pe_header = offset + e_lfanew
    if pe_header + 24 > len(data):
        return None
    if data[pe_header:pe_header + 4] != b"PE\x00\x00":
        return None
    machine, num_sections = struct.unpack_from("<HH", data, pe_header + 4)
    (size_optional,) = struct.unpack_from("<H", data, pe_header + 20)
    if machine not in _PE_MACHINES or not (1 <= num_sections <= 96):
        return None
    if size_optional > 1024:
        return None
    optional = pe_header + 24
    if size_optional >= 2:
        if optional + 2 > len(data):
            return None
        (magic,) = struct.unpack_from("<H", data, optional)
        if magic not in _PE_OPTIONAL_MAGICS:
            return None
    section_table = optional + size_optional
    if section_table + num_sections * 40 > len(data):
        return None
    end = section_table + num_sections * 40
    for index in range(num_sections):
        entry = section_table + index * 40
        raw_size, raw_ptr = struct.unpack_from("<II", data, entry + 16)
        if raw_ptr and raw_size:
            end = max(end, offset + raw_ptr + raw_size)
    if end <= offset + 64:
        return None
    # Section table pointing past EOF: clamp to what actually exists
    # rather than trusting the header's arithmetic.
    return min(end, len(data))


def _looks_high_value(blob: bytes) -> str | None:
    """Why a decoded blob is worth keeping, or None to discard it."""
    if len(blob) < 16:
        return None
    if blob.startswith(b"MZ") and _pe_end(blob, 0) is not None:
        return "decoded bytes are a PE executable"
    if blob.startswith(b"MZ"):
        return "decoded bytes start with MZ (possible PE)"
    if blob.startswith(b"#!"):
        return "decoded bytes are a script (shebang)"
    if blob.startswith(b"\x7fELF"):
        return "decoded bytes are an ELF executable"
    if blob.startswith(b"PK\x03\x04"):
        return "decoded bytes are a zip container"
    head = blob[:65536].lower()
    for keyword in _HIGH_VALUE_KEYWORDS:
        if keyword in head:
            return f"decoded bytes contain {keyword.decode()!r}"
    # PowerShell -EncodedCommand style: UTF-16LE text.
    if blob.count(b"\x00") > len(blob) // 4:
        try:
            text = blob[:65536].decode("utf-16-le", "ignore").lower()
        except (UnicodeDecodeError, ValueError):
            text = ""
        for keyword in _HIGH_VALUE_KEYWORDS:
            if keyword.decode() in text:
                return f"decoded UTF-16 text contains {keyword.decode()!r}"
    return None


# --------------------------------------------------------------------------
# Carving
# --------------------------------------------------------------------------

class _CarveState:
    def __init__(self, out_dir: Path, max_payloads: int,
                 max_total_bytes: int) -> None:
        self.out_dir = out_dir
        self.max_payloads = max_payloads
        self.max_total_bytes = max_total_bytes
        self.carved: list[dict] = []
        self.total_bytes = 0
        self.seen_hashes: set[str] = set()
        self.counter = 0

    @property
    def remaining(self) -> int:
        return self.max_total_bytes - self.total_bytes

    @property
    def full(self) -> bool:
        return len(self.carved) >= self.max_payloads or self.remaining <= 0

    def add(self, kind: str, offset: int, payload: bytes, note: str) -> bool:
        """Write one carved payload read-only; False if skipped
        (duplicate, over budget, or unwritable)."""
        if self.full or not payload:
            return False
        if len(payload) > self.remaining:
            return False
        digest = hashlib.sha256(payload).hexdigest()
        if digest in self.seen_hashes:
            return False
        self.counter += 1
        name = f"carved-{self.counter}-{kind}.bin"
        path = self.out_dir / name
        suffix = 1
        while path.exists() or path.is_symlink():
            suffix += 1
            path = self.out_dir / f"carved-{self.counter}-{kind}-{suffix}.bin"
        flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_BINARY", 0))
        try:
            fd = os.open(path, flags, 0o444)
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(payload)
            except BaseException:
                path.unlink(missing_ok=True)
                raise
            os.chmod(path, 0o444)  # umask may have stripped bits
        except OSError:
            return False
        self.seen_hashes.add(digest)
        self.total_bytes += len(payload)
        self.carved.append({
            "kind": kind,
            "offset": int(offset),
            "size": len(payload),
            "sha256": digest,
            "path": str(path),
            "note": note,
        })
        return True


def _carve_embedded_pes(data: bytes, state: _CarveState) -> None:
    carved_ranges: list[tuple[int, int]] = []
    start = 1  # offset 0 is the sample itself, not an embedded payload
    examined = 0
    while not state.full and examined < _MAX_MZ_CANDIDATES:
        offset = data.find(b"MZ", start)
        if offset < 0:
            return
        start = offset + 1
        examined += 1
        if any(begin <= offset < end for begin, end in carved_ranges):
            continue  # MZ inside an already-carved PE (its sections)
        end = _pe_end(data, offset)
        if end is None:
            continue
        payload = data[offset:end]
        note = ("embedded PE at offset "
                f"{offset} ({'section-computed end' if end < len(data) else 'to EOF'})")
        if state.add("embedded_pe", offset, payload, note):
            carved_ranges.append((offset, end))


def _decode_base64(candidate: bytes) -> bytes | None:
    compact = re.sub(rb"\s+", b"", candidate)
    # Trim to a decodable length; padding only at the very end.
    compact = compact.rstrip(b"=")
    if len(compact) < _MIN_BLOB_CHARS:
        return None
    if _PURE_HEX_RE.fullmatch(compact):
        return None  # hex handler's job; avoid double-carving
    compact += b"=" * (-len(compact) % 4)
    for altchars in (None, b"-_"):
        try:
            return base64.b64decode(compact, altchars=altchars,
                                    validate=altchars is None)
        except (binascii.Error, ValueError):
            continue
    return None


def _carve_encoded_blobs(data: bytes, state: _CarveState) -> None:
    # Base64 (standard alphabet, whitespace-tolerant; then URL-safe).
    examined = 0
    for pattern in (_B64_RE, _B64_WRAPPED_RE, _B64_URLSAFE_RE):
        for match in pattern.finditer(data):
            if state.full or examined >= _MAX_CANDIDATES:
                break
            examined += 1
            blob = match.group(0)
            # A blob far larger than the remaining budget cannot fit.
            if len(blob) > (state.remaining + 1024) * 2:
                continue
            decoded = _decode_base64(blob)
            if decoded is None:
                continue
            reason = _looks_high_value(decoded)
            if reason:
                state.add("base64", match.start(), decoded,
                          f"base64 blob decoded one level; {reason}")

    # Hex: plain, spaced pairs, and \xNN-escaped.
    examined = 0
    for pattern, strip in ((_HEX_RE, None),
                           (_HEX_SPACED_RE, rb"\s+"),
                           (_HEX_ESCAPED_RE, rb"\\x")):
        for match in pattern.finditer(data):
            if state.full or examined >= _MAX_CANDIDATES:
                break
            examined += 1
            compact = match.group(0)
            if strip:
                compact = re.sub(strip, b"", compact)
            if len(compact) % 2:
                compact = compact[:-1]
            if len(compact) < _MIN_BLOB_CHARS:
                continue
            if len(compact) // 2 > state.remaining:
                continue
            try:
                decoded = bytes.fromhex(compact.decode("ascii"))
            except (ValueError, UnicodeDecodeError):
                continue
            reason = _looks_high_value(decoded)
            if reason:
                state.add("hex", match.start(), decoded,
                          f"hex blob decoded one level; {reason}")


def _zip_entry_is_safe(info: zipfile.ZipInfo) -> str | None:
    """None if the entry may be extracted, else the rejection reason.
    The entry name is never used as a filesystem path (carved files
    get neutral names), but traversal/symlink entries are rejected
    outright rather than silently renamed."""
    name = info.filename
    if not name or name.endswith(("/", "\\")):
        return "directory entry"
    if "\x00" in name:
        return "NUL byte in entry name"
    if name.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", name):
        return "absolute entry path"
    parts = re.split(r"[/\\]", name)
    if any(part == ".." for part in parts):
        return "path traversal in entry name"
    unix_mode = (info.external_attr >> 16) & 0o170000
    if unix_mode == 0o120000:
        return "symlink entry"
    if info.flag_bits & 0x1:
        return "encrypted entry"
    return None


def _carve_zip(data: bytes, state: _CarveState, depth: int = 0) -> None:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        infos = archive.infolist()
    except (zipfile.BadZipFile, OSError, ValueError):
        return
    for info in infos[:_MAX_ZIP_ENTRIES]:
        if state.full:
            return
        if _zip_entry_is_safe(info) is not None:
            continue
        if info.file_size <= 0 or info.file_size > state.remaining:
            continue  # empty, or declared size over budget (zip bomb)
        try:
            with archive.open(info) as handle:
                # Bounded read: never trust the declared size alone.
                payload = handle.read(state.remaining + 1)
        except (OSError, RuntimeError, zipfile.BadZipFile,
                NotImplementedError, EOFError):
            continue
        if not payload or len(payload) > state.remaining:
            continue
        safe_name = info.filename.replace("\\", "/")[-200:]
        note = f"zip entry {safe_name!r}" + (
            " (nested zip, one level)" if depth else "")
        added = state.add("zip_entry", int(info.header_offset), payload, note)
        # Nested zip: follow one level, whether or not the container
        # itself was carved (it may have been a duplicate).
        if depth == 0 and payload.startswith(b"PK\x03\x04"):
            _carve_zip(payload, state, depth=1)
        elif not added:
            continue


def carve_payloads(data: bytes, out_dir: Path, *,
                   max_payloads: int = _DEFAULT_MAX_PAYLOADS,
                   max_total_bytes: int = _DEFAULT_MAX_TOTAL_BYTES,
                   ) -> list[dict]:
    """Carve embedded payloads from ``data`` into ``out_dir``.

    Returns [{kind, offset, size, sha256, path, note}]. Carved files
    are read-only ``carved-<n>-<kind>.bin``; nothing is executed.
    Raises ValueError for a symlinked (or non-directory) ``out_dir``;
    malformed ``data`` carves nothing and never raises.
    """
    directory = Path(out_dir)
    if directory.is_symlink():
        raise ValueError(
            f"refusing to carve into a symlinked directory: {directory}")
    if directory.exists() and not directory.is_dir():
        raise ValueError(
            f"output path exists and is not a directory: {directory}")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return []
    blob = bytes(data)
    if not blob:
        return []
    try:
        payload_cap = int(max_payloads)
        byte_cap = int(max_total_bytes)
    except (TypeError, ValueError):
        return []
    if payload_cap <= 0 or byte_cap <= 0:
        return []
    directory.mkdir(parents=True, exist_ok=True)
    if directory.is_symlink():  # planted between check and mkdir
        raise ValueError(
            f"refusing to carve into a symlinked directory: {directory}")

    state = _CarveState(directory, payload_cap, byte_cap)
    try:
        # Zip first: a stored entry's bytes are also visible to the
        # embedded-PE scan, and "zip_entry" is the accurate kind (the
        # duplicate hash then suppresses the embedded copy).
        if blob.startswith(b"PK\x03\x04") or zipfile.is_zipfile(
                io.BytesIO(blob)):
            _carve_zip(blob, state)
        _carve_embedded_pes(blob, state)
        _carve_encoded_blobs(blob, state)
    except Exception:
        # Carving is best-effort over hostile bytes; whatever was
        # safely written before a failure is still reported.
        pass
    return state.carved


def analyze_carved(carved: list, detection_module: Any = None) -> list[dict]:
    """Run detection.analyze_sample over each carved file (bounded
    read, never through a symlink) and annotate copies of the entries
    with findings_count and top_rules. Input entries are not mutated.
    If detection is unavailable, entries are returned unannotated."""
    module = detection_module
    if module is None:
        try:
            import detection as module  # sibling module, lazy
        except Exception:
            return [dict(entry) for entry in carved
                    if isinstance(entry, dict)]
    analyze = getattr(module, "analyze_sample", None)
    results: list[dict] = []
    for entry in carved or []:
        if not isinstance(entry, dict):
            continue
        annotated = dict(entry)
        results.append(annotated)
        if analyze is None:
            continue
        try:
            path = Path(str(entry.get("path") or ""))
            if path.is_symlink() or not path.is_file():
                continue
            with path.open("rb") as handle:
                blob = handle.read(_ANALYZE_READ_LIMIT)
            result = analyze(blob, path.name)
            findings = result.get("findings") if isinstance(result, dict) else []
            findings = [f for f in (findings or []) if isinstance(f, dict)]
            annotated["findings_count"] = len(findings)
            severity_rank = {"critical": 4, "high": 3, "medium": 2,
                             "low": 1, "info": 0}
            ranked = sorted(
                findings,
                key=lambda f: (severity_rank.get(str(f.get("severity")), 0),
                               f.get("score") if isinstance(
                                   f.get("score"), (int, float)) else 0),
                reverse=True)
            annotated["top_rules"] = [
                str(f.get("rule_id") or f.get("title") or "finding")
                for f in ranked[:5]]
        except Exception:
            continue  # annotation is best-effort; carving already done
    return results
