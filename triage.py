#!/usr/bin/env python3
"""Static pre-detonation triage for sandbox-lab.

Everything here reads a submitted file's bytes to look at them -- it never
executes, unpacks, decompresses, or otherwise interprets the file as the
format it claims to be. That's the same safety boundary evidence.py uses
for hashing: looking at bytes is safe, running code that parses or acts on
them is not. Think of this as a cheap pre-filter for whether a sample is
worth the time of spinning up a VM at all -- never as a verdict. A clean
triage result proves nothing; a suspicious one is just a reason to look
closer before you burn a detonation.
"""
from __future__ import annotations

import hashlib
import math
import re
import shutil
import struct
import subprocess
from pathlib import Path

import detection

HASH_READ_CHUNK = 1024 * 1024  # streamed over the whole file, unlike the capped entropy/indicator scan

READ_LIMIT = 4 * 1024 * 1024  # cap how much of a large file we scan for entropy/strings
HIGH_ENTROPY_THRESHOLD = 7.2  # common rule-of-thumb cutoff for packed/encrypted content

MAGIC_SIGNATURES: list[tuple[bytes, str]] = [
    (b"MZ", "pe_exe_or_dll"),
    (b"\x7fELF", "elf"),
    (b"PK\x03\x04", "zip_or_office_or_jar"),
    (b"%PDF", "pdf"),
    (b"\xca\xfe\xba\xbe", "mach_o_fat_or_java_class"),
    (b"\xfe\xed\xfa\xce", "mach_o_32"),
    (b"\xfe\xed\xfa\xcf", "mach_o_64"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole_legacy_office"),
    (b"#!", "script_shebang"),
    (b"\x1f\x8b", "gzip"),
    (b"Rar!", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7zip"),
]

URL_RE = re.compile(rb"https?://[\w\-\.:/\?&=%#]{4,200}")
IPV4_RE = re.compile(rb"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)")


class TriageError(RuntimeError):
    pass


def sniff_file_type(data: bytes) -> str:
    for magic, label in MAGIC_SIGNATURES:
        if data.startswith(magic):
            return label
    return "unknown"


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return entropy


def extract_indicators(data: bytes, limit: int = 20) -> dict[str, list[str]]:
    """Extract up to *limit* URLs and IPs. A negative or non-integer
    limit raises ValueError (a negative slice would silently mean
    "all but the last N", which is never what a caller intends);
    limit=0 returns no indicators."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError(f"limit must be a non-negative integer, got {limit!r}")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"data must be bytes, got {type(data).__name__}")
    data = bytes(data)
    urls = sorted({m.decode("latin1") for m in URL_RE.findall(data)})[:limit]
    ips = sorted({m.decode("latin1") for m in IPV4_RE.findall(data)})[:limit]
    return {"urls": urls, "ips": ips}


def compute_hashes(file_path: Path) -> dict[str, str]:
    """MD5+SHA1+SHA256 of the WHOLE file (streamed, not capped like the entropy
    scan above) -- these are the lookup keys VirusTotal/MalwareBazaar/etc.
    index by, so a human triaging a hit gets something to search with
    immediately instead of having to hash the file themselves. MD5/SHA1 are
    included purely as lookup keys, never for integrity -- evidence.py's
    sha256_file is still what the chain-of-custody record relies on."""
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(HASH_READ_CHUNK), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def _rva_to_offset(rva: int, sections: list[dict]) -> int | None:
    for section in sections:
        start = section["virtual_address"]
        size = max(section["virtual_size"], section["raw_size"])
        if start <= rva < start + size:
            return section["pointer_to_raw_data"] + (rva - start)
    return None


def _read_cstring(data: bytes, offset: int, max_len: int = 256) -> str | None:
    if offset < 0 or offset >= len(data):
        return None
    end = data.find(b"\x00", offset, offset + max_len)
    if end == -1:
        end = min(offset + max_len, len(data))
    try:
        return data[offset:end].decode("ascii")
    except UnicodeDecodeError:
        return None


def parse_pe_overview(data: bytes) -> dict | None:
    """Lightweight, dependency-free PE header reader: section table (with
    per-section entropy -- a single packed section among mostly-normal ones
    is a much stronger signal than one aggregate entropy number for the
    whole file) and the imported DLL names. Returns None if this isn't a PE
    at all; returns what it could parse (with a 'parse_error' note) rather
    than raising, since a malformed or hand-crafted header is itself a
    signal worth surfacing, not a reason to lose the rest of the triage.

    Deliberately NOT a full PE parser (no resource/cert/relocation parsing,
    no imphash) -- this exists to reduce false positives by giving a human
    more context than a bare entropy score, not to replace a real analysis
    toolchain."""
    if not data.startswith(b"MZ") or len(data) < 0x40:
        return None
    try:
        (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
        if e_lfanew <= 0 or e_lfanew + 24 > len(data):
            return None
        if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return None
        coff_off = e_lfanew + 4
        (machine, num_sections, timestamp, _symtab, _nsyms,
         opt_hdr_size, characteristics) = struct.unpack_from(
            "<HHIIIHH", data, coff_off)
        opt_hdr_off = coff_off + 20
        is_64bit = False
        if opt_hdr_size >= 2 and opt_hdr_off + 2 <= len(data):
            (magic,) = struct.unpack_from("<H", data, opt_hdr_off)
            is_64bit = magic == 0x20B
        import_dir_rva = import_dir_size = 0
        entry_point_rva = 0
        dll_characteristics = 0
        cert_size = 0
        tls_dir_rva = tls_dir_size = 0
        if opt_hdr_off + 20 <= len(data):
            (entry_point_rva,) = struct.unpack_from("<I", data, opt_hdr_off + 16)
        # DllCharacteristics sits at offset 70 in both PE32/PE32+ optional headers.
        if opt_hdr_off + 72 <= len(data):
            (dll_characteristics,) = struct.unpack_from("<H", data, opt_hdr_off + 70)
        # Data directories start 96 bytes into a PE32 optional header, 112 into PE32+;
        # each entry is (RVA, Size), 8 bytes. 1=Import, 4=Certificate (file
        # offset, not RVA), 9=TLS.
        dir_base = opt_hdr_off + (112 if is_64bit else 96)
        def _directory(index):
            off = dir_base + index * 8
            if off + 8 <= len(data):
                return struct.unpack_from("<II", data, off)
            return (0, 0)
        import_dir_rva, import_dir_size = _directory(1)
        _cert_off, cert_size = _directory(4)
        tls_dir_rva, tls_dir_size = _directory(9)

        section_off = opt_hdr_off + opt_hdr_size
        sections: list[dict] = []
        for i in range(min(num_sections, 96)):  # sane cap against a corrupt section count
            base = section_off + i * 40
            if base + 40 > len(data):
                break
            raw = struct.unpack_from("<8sIIIIIIHHI", data, base)
            name = raw[0].rstrip(b"\x00").decode("latin1", errors="replace")
            virtual_size, virtual_address, raw_size, ptr_raw = raw[1], raw[2], raw[3], raw[4]
            section_bytes = data[ptr_raw:ptr_raw + raw_size] if raw_size else b""
            sections.append({
                "name": name,
                "virtual_size": virtual_size,
                "virtual_address": virtual_address,
                "raw_size": raw_size,
                "pointer_to_raw_data": ptr_raw,
                "entropy": round(shannon_entropy(section_bytes), 3) if section_bytes else 0.0,
                "characteristics": raw[9],
            })

        imported_dlls: list[str] = []
        imported_functions: dict[str, list[str]] = {}
        parse_error = None
        if import_dir_rva and import_dir_size:
            try:
                offset = _rva_to_offset(import_dir_rva, sections)
                seen = 0
                while offset is not None and offset + 20 <= len(data) and seen < 200:
                    entry = struct.unpack_from("<IIIII", data, offset)
                    if all(field == 0 for field in entry):
                        break
                    name_rva = entry[3]
                    name_off = _rva_to_offset(name_rva, sections) if name_rva else None
                    name = _read_cstring(data, name_off) if name_off is not None else None
                    if name:
                        imported_dlls.append(name)
                        # Walk the import lookup table for function names
                        # (OriginalFirstThunk, falling back to FirstThunk).
                        # Bounded; ordinal imports are recorded as #N.
                        functions: list[str] = []
                        thunk_rva = entry[0] or entry[4]
                        thunk_off = (_rva_to_offset(thunk_rva, sections)
                                     if thunk_rva else None)
                        step = 8 if is_64bit else 4
                        fmt = "<Q" if is_64bit else "<I"
                        ordinal_flag = 1 << (63 if is_64bit else 31)
                        seen_fn = 0
                        while (thunk_off is not None
                               and thunk_off + step <= len(data)
                               and seen_fn < 512):
                            (thunk,) = struct.unpack_from(fmt, data, thunk_off)
                            if thunk == 0:
                                break
                            if thunk & ordinal_flag:
                                functions.append(f"#{thunk & 0xFFFF}")
                            else:
                                hint_off = _rva_to_offset(
                                    thunk & 0x7FFFFFFF, sections)
                                fn = (_read_cstring(data, hint_off + 2)
                                      if hint_off is not None else None)
                                if fn:
                                    functions.append(fn)
                            thunk_off += step
                            seen_fn += 1
                        imported_functions[name] = sorted(set(functions))
                    offset += 20
                    seen += 1
            except struct.error as exc:
                parse_error = f"import table parse failed: {exc}"

        # Overlay = bytes after the last section's raw data (excluding a
        # trailing certificate table): appended payloads hide there.
        overlay_size = 0
        if sections:
            last_end = max(sec["pointer_to_raw_data"] + sec["raw_size"]
                           for sec in sections)
            overlay_size = max(0, len(data) - last_end - cert_size)
        overview = {
            "is_64bit": is_64bit,
            "machine": machine,
            "timestamp": timestamp,
            "characteristics": characteristics,
            "entry_point_rva": entry_point_rva,
            "dll_characteristics": dll_characteristics,
            "cert_present": cert_size > 0,
            "tls_callbacks": bool(tls_dir_rva and tls_dir_size),
            "overlay_size": overlay_size,
            "number_of_sections": len(sections),
            "sections": sections,
            "imported_dlls": sorted(set(imported_dlls)),
            "imported_functions": imported_functions,
        }
        if parse_error:
            overview["parse_error"] = parse_error
        return overview
    except struct.error as exc:
        return {"parse_error": f"PE header parse failed: {exc}"}


def resolve_yara() -> str | None:
    return shutil.which("yara")


def run_yara(yara_binary: str, rules_dir: Path, file_path: Path, timeout_s: int = 30) -> dict:
    """Run YARA over a file. Never raises for scanner problems. Both
    paths are passed resolved/absolute so a dash-prefixed name can never
    be parsed as a yara option, stdin is closed, and surfaced output is
    bounded."""
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) \
            or not math.isfinite(timeout_s) or timeout_s <= 0:
        return {"available": True, "error": f"invalid timeout: {timeout_s!r}"}
    if not isinstance(yara_binary, str) or not yara_binary:
        return {"available": False, "reason": "no yara binary given"}
    try:
        rules_resolved = Path(rules_dir).resolve()
        file_resolved = Path(file_path).resolve()
    except (OSError, RuntimeError, ValueError, TypeError) as exc:
        return {"available": True, "error": f"invalid path: {exc}"}
    if not rules_resolved.is_dir():
        return {"available": False, "reason": f"No such rules directory: {rules_dir}"}
    try:
        result = subprocess.run(
            [yara_binary, "-r", str(rules_resolved), str(file_resolved)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout_s, shell=False, check=False,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        return {"available": True, "error": "yara scan timed out"}
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return {"available": True, "error": str(exc)[:2000]}
    stdout = result.stdout or ""
    matches = [line.split()[0][:500] for line in stdout.splitlines()
               if line.strip()][:1000]
    outcome = {"available": True, "matches": matches,
               "returncode": result.returncode}
    stderr = (result.stderr or "").strip()
    if stderr:
        outcome["stderr"] = stderr[:2000]
    return outcome


def triage_file(file_path: Path, yara_rules_dir: Path | None = None,
                custom_rules: list | None = None) -> dict:
    """Read-only static triage. Raises TriageError if the file can't be read."""
    file_path = Path(file_path)
    if not file_path.is_file():
        raise TriageError(f"No such file: {file_path}")
    try:
        with file_path.open("rb") as handle:
            sample = handle.read(READ_LIMIT)
    except OSError as exc:
        raise TriageError(f"Could not read {file_path}: {exc}") from exc

    full_size = file_path.stat().st_size
    entropy = shannon_entropy(sample)
    sniffed_type = sniff_file_type(sample)
    result: dict = {
        "file_name": file_path.name,
        "size_bytes": full_size,
        "bytes_scanned": len(sample),
        "truncated": full_size > len(sample),
        "sniffed_type": sniffed_type,
        "entropy": round(entropy, 3),
        "high_entropy": entropy > HIGH_ENTROPY_THRESHOLD,
        "indicators": extract_indicators(sample),
        "hashes": compute_hashes(file_path),
        "yara": {"available": False, "reason": "yara not installed or no rules directory given"},
    }

    # More context than a single entropy number: a packed-but-legitimate
    # installer and a packed trojan both read as "high entropy" overall, but
    # their section layout and imports usually look very different. This is
    # extra signal for a human to weigh, not a verdict by itself.
    if sniffed_type == "pe_exe_or_dll":
        pe_overview = parse_pe_overview(sample)
        if pe_overview is not None:
            result["pe"] = pe_overview

    # Layered built-in detection rules (detection.py): PE structure,
    # dangerous API/string combos, script analysis, container listing,
    # and anti-VM/anti-debug *detection* findings. Read-only, bounded,
    # never raises on sample content.
    try:
        result["detection"] = detection.analyze_sample(
            sample, file_path.name, pe=result.get("pe"),
            file_path=file_path, custom_rules=custom_rules)
    except Exception as exc:  # detection must never kill triage
        result["detection"] = {"findings": [], "layer_scores": {},
                               "evasion_techniques": [],
                               "indicators": {"urls": [], "ips": [], "domains": []},
                               "archive": None, "error": str(exc)[:500]}

    yara_binary = resolve_yara()
    if yara_binary and yara_rules_dir is not None:
        result["yara"] = run_yara(yara_binary, yara_rules_dir, file_path)

    return result
