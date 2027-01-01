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
    (b"\xfe\xed\xfa\xce", "mach_o_32"),     # big-endian 32-bit
    (b"\xce\xfa\xed\xfe", "mach_o_32"),     # little-endian 32-bit (x86)
    (b"\xfe\xed\xfa\xcf", "mach_o_64"),     # big-endian 64-bit
    (b"\xcf\xfa\xed\xfe", "mach_o_64"),     # little-endian 64-bit (x86_64, arm64)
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


# ELF machine-ID and OSABI tables (subset: the common ones; unknowns
# fall through as their numeric id). See System V ABI / elf.h.
_ELF_MACHINES: dict[int, str] = {
    0: "none", 2: "sparc", 3: "i386", 4: "m68k", 7: "i860",
    8: "mips", 18: "sparc32plus", 20: "ppc", 21: "ppc64", 22: "s390",
    40: "arm", 42: "sh", 43: "sparcv9", 50: "ia64", 62: "x86_64",
    183: "aarch64", 243: "riscv",
}
_ELF_OSABI: dict[int, str] = {
    0: "sysv", 1: "hpux", 2: "netbsd", 3: "linux", 6: "solaris",
    7: "aix", 9: "freebsd", 12: "openbsd", 13: "arm_eabi",
}
_ELF_TYPE: dict[int, str] = {
    0: "none", 1: "rel", 2: "exec", 3: "dyn", 4: "core",
}


def parse_elf_overview(data: bytes) -> dict | None:
    """Lightweight, dependency-free ELF header reader: identifies 32/64-bit
    and endianness, reads the ELF header, walks the section table to report
    sections (with per-section entropy), and pulls DT_NEEDED entries out of
    .dynamic so we surface what shared libraries this binary wants at load
    time. Returns None if this isn't an ELF.

    Mirrors ``parse_pe_overview``'s shape (name, entropy, size per section;
    top-level imported-library list) so triage HTML/JSON rendering stays
    uniform across PE and ELF samples. Deliberately NOT a full ELF
    parser -- no relocations, no DWARF, no symbol resolution -- just the
    same "is this packed? what does it link against?" signal PE gets.
    """
    if not data.startswith(b"\x7fELF") or len(data) < 52:
        return None
    try:
        ei_class = data[4]   # 1=ELF32, 2=ELF64
        ei_data = data[5]    # 1=little, 2=big
        ei_osabi = data[7]
        if ei_class not in (1, 2) or ei_data not in (1, 2):
            return {"parse_error": f"unknown ei_class={ei_class} ei_data={ei_data}"}
        endian = "<" if ei_data == 1 else ">"
        is_64 = ei_class == 2
        # Header layout is different sizes for 32 vs 64 bit.
        if is_64:
            # e_type H, e_machine H, e_version I, e_entry Q, e_phoff Q,
            # e_shoff Q, e_flags I, e_ehsize H, e_phentsize H, e_phnum H,
            # e_shentsize H, e_shnum H, e_shstrndx H
            if len(data) < 64:
                return {"parse_error": "truncated ELF64 header"}
            (e_type, e_machine, _e_version, e_entry, _e_phoff, e_shoff,
             _e_flags, _e_ehsize, _e_phentsize, _e_phnum, e_shentsize,
             e_shnum, e_shstrndx) = struct.unpack_from(
                f"{endian}HHIQQQIHHHHHH", data, 16)
        else:
            if len(data) < 52:
                return {"parse_error": "truncated ELF32 header"}
            (e_type, e_machine, _e_version, e_entry, _e_phoff, e_shoff,
             _e_flags, _e_ehsize, _e_phentsize, _e_phnum, e_shentsize,
             e_shnum, e_shstrndx) = struct.unpack_from(
                f"{endian}HHIIIIIHHHHHH", data, 16)
        sections: list[dict] = []
        shstrtab_data = b""
        # Section header table: e_shoff + e_shnum * e_shentsize
        if e_shoff and e_shnum and e_shentsize:
            # First pass: locate .shstrtab (index e_shstrndx) so section names
            # resolve. Same shape whether 32 or 64 bit -- sh_offset/sh_size
            # are at different byte offsets but both within the sh header.
            if e_shstrndx < e_shnum:
                sh_base = e_shoff + e_shstrndx * e_shentsize
                if sh_base + e_shentsize <= len(data):
                    if is_64:
                        _n, _t, _fl, _a, sh_off, sh_size = struct.unpack_from(
                            f"{endian}IIQQQQ", data, sh_base)
                    else:
                        _n, _t, _fl, _a, sh_off, sh_size = struct.unpack_from(
                            f"{endian}IIIIII", data, sh_base)
                    if sh_off and sh_off + sh_size <= len(data):
                        shstrtab_data = data[sh_off:sh_off + sh_size]
            # Second pass: enumerate sections (capped, same sanity bound
            # as the PE parser).
            for i in range(min(e_shnum, 96)):
                sh_base = e_shoff + i * e_shentsize
                if sh_base + e_shentsize > len(data):
                    break
                if is_64:
                    sh_name, sh_type, sh_flags, _sh_addr, sh_off, sh_size = \
                        struct.unpack_from(f"{endian}IIQQQQ", data, sh_base)
                else:
                    sh_name, sh_type, sh_flags, _sh_addr, sh_off, sh_size = \
                        struct.unpack_from(f"{endian}IIIIII", data, sh_base)
                name = "?"
                if shstrtab_data and sh_name < len(shstrtab_data):
                    end = shstrtab_data.find(b"\x00", sh_name)
                    if end != -1:
                        name = shstrtab_data[sh_name:end].decode(
                            "latin1", errors="replace")
                section_bytes = (
                    data[sh_off:sh_off + sh_size]
                    if sh_off and sh_type != 8 else b"")  # SHT_NOBITS=8
                sections.append({
                    "name": name,
                    "type": sh_type,
                    "flags": sh_flags,
                    "offset": sh_off,
                    "size": sh_size,
                    "entropy": round(shannon_entropy(section_bytes), 3)
                    if section_bytes else 0.0,
                })
        # Walk .dynstr + .dynamic to pull DT_NEEDED (imported shared
        # libraries). DT_NEEDED=1; d_un points into .dynstr as an offset.
        needed: list[str] = []
        dynamic_section = next(
            (s for s in sections if s["name"] == ".dynamic"), None)
        dynstr_section = next(
            (s for s in sections if s["name"] == ".dynstr"), None)
        if dynamic_section and dynstr_section:
            dyn_off = dynamic_section["offset"]
            dyn_size = dynamic_section["size"]
            dynstr_off = dynstr_section["offset"]
            dynstr_size = dynstr_section["size"]
            entry_fmt = f"{endian}qQ" if is_64 else f"{endian}iI"
            entry_size = struct.calcsize(entry_fmt)
            pos = dyn_off
            end = min(dyn_off + dyn_size, len(data))
            dynstr = data[dynstr_off:dynstr_off + dynstr_size]
            while pos + entry_size <= end:
                d_tag, d_val = struct.unpack_from(entry_fmt, data, pos)
                pos += entry_size
                if d_tag == 0:  # DT_NULL terminator
                    break
                if d_tag == 1 and d_val < len(dynstr):  # DT_NEEDED
                    nend = dynstr.find(b"\x00", d_val)
                    if nend != -1:
                        needed.append(dynstr[d_val:nend].decode(
                            "latin1", errors="replace"))
        return {
            "ei_class": "ELF64" if is_64 else "ELF32",
            "ei_data": "little" if ei_data == 1 else "big",
            "osabi": _ELF_OSABI.get(ei_osabi, f"unknown({ei_osabi})"),
            "type": _ELF_TYPE.get(e_type, f"unknown({e_type})"),
            "machine": _ELF_MACHINES.get(e_machine, f"unknown({e_machine})"),
            "entry_point": e_entry,
            "sections": sections,
            "needed": sorted(set(needed)),
        }
    except struct.error as exc:
        return {"parse_error": f"ELF header parse failed: {exc}"}


# Mach-O subset: the common CPU types and file types; others fall through
# as numeric ids. See mach/machine.h and mach-o/loader.h.
_MACHO_CPUS: dict[int, str] = {
    7: "x86", 0x01000007: "x86_64",
    12: "arm", 0x0100000c: "arm64",
    14: "sparc", 18: "powerpc", 0x01000012: "powerpc64",
}
_MACHO_FILETYPES: dict[int, str] = {
    1: "object", 2: "execute", 3: "fvmlib", 4: "core", 5: "preload",
    6: "dylib", 7: "dylinker", 8: "bundle", 9: "dylib_stub",
    10: "dsym", 11: "kext_bundle",
}
# Load-command constants (subset of what we surface)
_LC_SEGMENT = 0x01
_LC_SEGMENT_64 = 0x19
_LC_LOAD_DYLIB = 0x0c
_LC_LOAD_WEAK_DYLIB = 0x80000018
_LC_REEXPORT_DYLIB = 0x8000001f


def parse_macho_overview(data: bytes) -> dict | None:
    """Lightweight, dependency-free Mach-O header reader: recognizes FAT
    and thin binaries (32/64-bit, either endian), walks load commands to
    report segments/sections with entropy, and pulls LC_LOAD_DYLIB entries
    as the imported-libraries list. Returns None if this isn't a Mach-O.

    For a FAT binary we parse the first architecture slice -- reporting
    all slices individually is possible but adds a lot of noise for the
    "is this sample suspicious" decision this file is here to inform.
    The ``fat_arch_count`` field surfaces that there are more slices.
    """
    if len(data) < 28:
        return None
    magic = data[:4]
    fat_arch_count = 0
    slice_offset = 0
    # FAT binary: parse fat_header (big-endian), then recurse into the
    # first slice's offset.
    if magic in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        # We match only on ca fe ba be (big-endian, which is the format
        # `file` reports as "Mach-O universal binary"). The big-endian
        # magic is universal here; 0xbebafeca is Java class files
        # (filtered above in sniff_file_type) but also valid as a
        # little-endian FAT header, which exists but is rare.
        try:
            nfat, = struct.unpack_from(">I", data, 4)
            if nfat > 0 and nfat < 32:  # sanity
                fat_arch_count = nfat
                # fat_arch: cputype, cpusubtype, offset, size, align (5x uint32)
                if 8 + 20 <= len(data):
                    _ct, _cs, slice_offset, _sz, _al = struct.unpack_from(
                        ">IIIII", data, 8)
        except struct.error:
            return {"parse_error": "FAT header parse failed"}
        if slice_offset >= len(data):
            return {
                "fat_arch_count": fat_arch_count,
                "parse_error": "FAT slice offset outside file",
            }
        data = data[slice_offset:]
        if len(data) < 28:
            return {"fat_arch_count": fat_arch_count,
                    "parse_error": "FAT slice truncated"}
        magic = data[:4]
    endian, is_64 = None, None
    if magic == b"\xfe\xed\xfa\xce":
        endian, is_64 = ">", False
    elif magic == b"\xce\xfa\xed\xfe":
        endian, is_64 = "<", False
    elif magic == b"\xfe\xed\xfa\xcf":
        endian, is_64 = ">", True
    elif magic == b"\xcf\xfa\xed\xfe":
        endian, is_64 = "<", True
    else:
        return None
    try:
        # mach_header: magic I, cputype I, cpusubtype I, filetype I,
        # ncmds I, sizeofcmds I, flags I (+ reserved I for 64-bit)
        hdr_size = 32 if is_64 else 28
        if len(data) < hdr_size:
            return {"parse_error": "truncated Mach-O header"}
        _magic, cputype, _cpusubtype, filetype, ncmds, _sizeofcmds, flags = \
            struct.unpack_from(f"{endian}IIIIIII", data, 0)
        pos = hdr_size
        segments: list[dict] = []
        dylibs: list[str] = []
        entry_point = 0
        # Walk load commands; cap iterations to sanity bound
        for _ in range(min(ncmds, 512)):
            if pos + 8 > len(data):
                break
            cmd, cmdsize = struct.unpack_from(f"{endian}II", data, pos)
            if cmdsize < 8 or pos + cmdsize > len(data):
                break
            body = data[pos:pos + cmdsize]
            if cmd == _LC_SEGMENT or cmd == _LC_SEGMENT_64:
                # segment_command(_64):
                #   cmd, cmdsize, segname[16], vmaddr, vmsize, fileoff,
                #   filesize, maxprot, initprot, nsects, flags
                # sizes differ 32/64 for the address/size fields
                try:
                    if cmd == _LC_SEGMENT_64:
                        name_b = body[8:24]
                        _vmaddr, _vmsize, fileoff, filesize = \
                            struct.unpack_from(f"{endian}QQQQ", body, 24)
                    else:
                        name_b = body[8:24]
                        _vmaddr, _vmsize, fileoff, filesize = \
                            struct.unpack_from(f"{endian}IIII", body, 24)
                    segname = name_b.rstrip(b"\x00").decode(
                        "latin1", errors="replace")
                    section_bytes = (
                        data[fileoff:fileoff + filesize]
                        if fileoff and filesize and
                        fileoff + filesize <= len(data) else b"")
                    segments.append({
                        "segname": segname,
                        "offset": fileoff,
                        "size": filesize,
                        "entropy": round(shannon_entropy(section_bytes), 3)
                        if section_bytes else 0.0,
                    })
                except struct.error:
                    pass
            elif cmd in (_LC_LOAD_DYLIB, _LC_LOAD_WEAK_DYLIB,
                         _LC_REEXPORT_DYLIB):
                # dylib_command: cmd, cmdsize, dylib_name offset (I),
                # timestamp, current_version, compat_version
                try:
                    (_, _, name_off) = struct.unpack_from(
                        f"{endian}III", body, 0)
                    end = body.find(b"\x00", name_off)
                    if end != -1:
                        dylibs.append(body[name_off:end].decode(
                            "latin1", errors="replace"))
                except struct.error:
                    pass
            elif cmd == 0x80000028:  # LC_MAIN: sets entry point
                try:
                    (_, _, entry, _stacksize) = struct.unpack_from(
                        f"{endian}IIQQ", body, 0)
                    entry_point = entry
                except struct.error:
                    pass
            pos += cmdsize
        result = {
            "bits": 64 if is_64 else 32,
            "endian": "little" if endian == "<" else "big",
            "cpu": _MACHO_CPUS.get(cputype, f"unknown({cputype})"),
            "filetype": _MACHO_FILETYPES.get(filetype, f"unknown({filetype})"),
            "flags": flags,
            "ncmds": ncmds,
            "entry_point": entry_point,
            "segments": segments,
            "dylibs": sorted(set(dylibs)),
        }
        if fat_arch_count:
            result["fat_arch_count"] = fat_arch_count
            result["fat_slice_offset"] = slice_offset
        return result
    except struct.error as exc:
        return {"parse_error": f"Mach-O header parse failed: {exc}"}


_SCRIPT_EXTS: dict[str, str] = {
    ".ps1": "powershell", ".psm1": "powershell", ".psd1": "powershell",
    ".js": "javascript", ".jse": "javascript",
    ".vbs": "vbscript", ".vbe": "vbscript",
    ".py": "python", ".pyw": "python",
    ".sh": "bash", ".bash": "bash",
    ".bat": "batch", ".cmd": "batch",
    ".hta": "hta",
    ".wsf": "wsh", ".wsh": "wsh",
}

# Patterns that strongly suggest a script is obfuscated or loader-like.
# These are deliberately broad (one hit doesn't prove malice, but a
# handful together is a lot more suspicious than a plain script).
_SCRIPT_OBFUSCATION_PATTERNS: list[tuple[str, bytes, str]] = [
    # (language subset, regex bytes, human label)
    ("powershell", rb"(?i)frombase64string\s*\(", "base64 decode"),
    ("powershell", rb"(?i)-encodedcommand\b", "EncodedCommand"),
    ("powershell", rb"(?i)invoke-expression\b|\biex\b", "Invoke-Expression"),
    ("powershell", rb"(?i)downloadstring\s*\(", "WebClient.DownloadString"),
    ("powershell", rb"(?i)add-type\s+-assemblyname", "Add-Type reflection"),
    ("powershell", rb"(?i)\[convert\]::frombase64string", "[Convert]::FromBase64String"),
    ("powershell", rb"(?i)gzipstream|deflatestream", "gzip/deflate inline decompression"),
    ("powershell", rb"-join\s*\(", "character-array join (possible string obfuscation)"),
    ("powershell", rb"-bxor\s+", "byte XOR (possible string obfuscation)"),
    ("javascript", rb"(?i)eval\s*\(", "eval()"),
    ("javascript", rb"(?i)unescape\s*\(", "unescape()"),
    ("javascript", rb"(?i)atob\s*\(", "atob() base64 decode"),
    ("javascript", rb"(?i)fromcharcode\s*\(", "String.fromCharCode"),
    ("javascript", rb"(?i)document\s*\.\s*write\s*\(", "document.write (loader pattern)"),
    ("javascript", rb"(?i)activexobject\s*\(", "ActiveXObject (WSH/VBS bridge)"),
    ("vbscript", rb"(?i)createobject\s*\(", "CreateObject (COM)"),
    ("vbscript", rb"(?i)wscript\.shell", "WScript.Shell"),
    ("vbscript", rb"(?i)\bchrw?\s*\(", "Chr()/ChrW() (possible string obfuscation)"),
    ("python", rb"(?i)\bexec\s*\(|\beval\s*\(", "exec()/eval()"),
    ("python", rb"(?i)base64\s*\.\s*b64decode\s*\(", "base64.b64decode"),
    ("python", rb"(?i)compile\s*\(", "compile()"),
    ("python", rb"(?i)marshal\s*\.\s*loads\s*\(", "marshal.loads (compiled code loader)"),
    ("python", rb"(?i)__import__\s*\(", "__import__() (dynamic import)"),
    ("bash", rb"\bbase64\s+-d\b|\bbase64\s+--decode\b", "base64 -d"),
    ("bash", rb"\beval\s+\"?\$", "eval of variable"),
    ("bash", rb"curl\s+[^\s|;]+\s*\|\s*(ba)?sh\b", "curl | sh"),
    ("bash", rb"wget\s+[^\s|;]+\s*-O-?\s*\|\s*(ba)?sh\b", "wget | sh"),
    ("batch", rb"(?i)powershell(?:\.exe)?\s+-(?:enc|encodedcommand)", "powershell -enc"),
    ("batch", rb"(?i)mshta\s+", "mshta (HTA loader)"),
    ("batch", rb"(?i)rundll32\s+", "rundll32 (DLL loader)"),
]

_SCRIPT_B64_BLOB = re.compile(rb"[A-Za-z0-9+/=]{128,}")


def _detect_script_language(file_path: Path | None, data: bytes) -> str | None:
    """Best-effort: filename extension first, shebang second."""
    if file_path is not None:
        ext = Path(file_path).suffix.lower()
        if ext in _SCRIPT_EXTS:
            return _SCRIPT_EXTS[ext]
    if data.startswith(b"#!"):
        first_line = data.split(b"\n", 1)[0].lower()
        if b"python" in first_line:
            return "python"
        if b"bash" in first_line or b"/sh" in first_line:
            return "bash"
        if b"node" in first_line:
            return "javascript"
        if b"pwsh" in first_line or b"powershell" in first_line:
            return "powershell"
    return None


def parse_script_overview(data: bytes,
                          file_path: Path | None = None) -> dict | None:
    """Static structure overview for script files (PowerShell, JavaScript,
    Python, Bash, VBScript, Batch, HTA, WSH). Mirrors the shape of the
    PE/ELF/Mach-O overviews so report rendering stays uniform across
    binary and script samples.

    Returns a dict with:
    - ``language`` (best guess from extension + shebang)
    - ``lines`` (total, non-blank, comment)
    - ``longest_line`` (lines longer than ~2000 chars are a strong
      obfuscation signal -- one-line-scripts that unpack the real
      payload show up here)
    - ``obfuscation_hits`` (named patterns matched, with counts)
    - ``b64_blobs`` (standalone base64-looking blobs >=128 chars --
      common dropper pattern)
    - ``charset`` (ascii / mostly_ascii / non_ascii -- non-ASCII-heavy
      scripts are rare outside obfuscation)

    Returns None if the file doesn't look like a script (unknown extension
    AND no shebang), so the caller can treat it as "not a script."
    """
    language = _detect_script_language(file_path, data)
    if language is None:
        return None
    total_lines = data.count(b"\n") + (0 if data.endswith(b"\n") else 1)
    non_blank_lines = 0
    comment_lines = 0
    longest_line = 0
    comment_prefixes = {
        "powershell": (b"#",),
        "javascript": (b"//", b"/*"),
        "vbscript": (b"'", b"REM "),
        "python": (b"#",),
        "bash": (b"#",),
        "batch": (b"REM ", b"::", b"rem "),
        "hta": (b"<!--",),
        "wsh": (b"//", b"<!--"),
    }.get(language, (b"#",))
    for raw_line in data.split(b"\n"):
        line = raw_line.strip()
        if len(raw_line) > longest_line:
            longest_line = len(raw_line)
        if not line:
            continue
        non_blank_lines += 1
        if any(line.startswith(p) for p in comment_prefixes):
            comment_lines += 1
    # Count obfuscation hits; scan only patterns for this language plus
    # the "any-language" ones (none defined here, but kept for future).
    hits: dict[str, int] = {}
    for lang, pattern, label in _SCRIPT_OBFUSCATION_PATTERNS:
        if lang != language:
            continue
        try:
            matches = re.findall(pattern, data)
        except re.error:
            continue
        if matches:
            hits[label] = len(matches)
    b64_blobs = _SCRIPT_B64_BLOB.findall(data)
    # Charset estimate (sampling up to first 64KB to keep this cheap)
    sample = data[:65536]
    printable_ascii = sum(
        1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    if not sample:
        charset = "empty"
    elif printable_ascii == len(sample):
        charset = "ascii"
    elif printable_ascii / len(sample) > 0.95:
        charset = "mostly_ascii"
    else:
        charset = "non_ascii"
    return {
        "language": language,
        "lines": {
            "total": total_lines,
            "non_blank": non_blank_lines,
            "comment": comment_lines,
        },
        "longest_line": longest_line,
        "obfuscation_hits": hits,
        "obfuscation_score": sum(hits.values()) + min(5, len(b64_blobs)),
        "b64_blobs": len(b64_blobs),
        "b64_blob_max_length": max((len(b) for b in b64_blobs), default=0),
        "charset": charset,
        "size_bytes": len(data),
    }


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
    elif sniffed_type == "elf":
        elf_overview = parse_elf_overview(sample)
        if elf_overview is not None:
            result["elf"] = elf_overview
    elif sniffed_type in ("mach_o_32", "mach_o_64",
                          "mach_o_fat_or_java_class"):
        # The FAT/Java-class magic is ambiguous; parse_macho_overview
        # returns None for Java class files (no Mach-O header at slice 0).
        macho_overview = parse_macho_overview(sample)
        if macho_overview is not None:
            result["macho"] = macho_overview
    # Scripts can have any sniffed_type (script_shebang, unknown, or even
    # a matched binary magic for polyglots); dispatch by extension + shebang
    # regardless of the magic-based sniff, so .ps1 with no shebang still works.
    script_overview = parse_script_overview(sample, file_path=file_path)
    if script_overview is not None:
        result["script"] = script_overview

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
