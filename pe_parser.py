"""pe_parser.py — Pure-Python PE (Windows executable) parser.

Extracts what analysts actually want to see about a PE/DLL:
  - machine type (x86, x64, ARM64, etc.)
  - timestamp (from the COFF header -- often useful, sometimes faked)
  - sections (name, virtual address, size, flags)
  - imports (DLL name + list of imported functions per DLL)
  - exports (name, ordinal, address)
  - suspicious imports markers (API-level heuristics)

Pure stdlib (struct, hashlib). Never executes the file. Never raises
from parse_pe(); malformed files return a dict with an "error" key.

Covers PE32 and PE32+ (64-bit) headers. Import and export tables are
resolved by mapping RVAs through the section table to file offsets.

imphash (MD5 of the sorted import list) is computed the same way as
pefile's imphash() -- useful for grouping related samples.
"""
from __future__ import annotations

import hashlib
import struct
from typing import Any, Dict, List, Optional, Tuple

MAX_BYTES = 256 * 1024 * 1024

# APIs that commonly appear in malware. Not a verdict, just a flag.
_SUSPICIOUS_APIS = frozenset((
    # Code injection
    "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
    "NtUnmapViewOfSection", "NtMapViewOfSection", "NtWriteVirtualMemory",
    "QueueUserAPC", "SetWindowsHookEx", "SetThreadContext",
    # Persistence
    "RegSetValueEx", "RegSetValueExA", "RegSetValueExW",
    "CreateServiceA", "CreateServiceW", "StartServiceA", "StartServiceW",
    # Anti-analysis
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
    "GetTickCount", "QueryPerformanceCounter", "OutputDebugString",
    "FindWindowA", "FindWindowW", "NtSetInformationThread",
    # Crypto / obfuscation
    "CryptAcquireContext", "CryptEncrypt", "CryptDecrypt", "CryptCreateHash",
    "BCryptEncrypt", "BCryptDecrypt",
    # Network
    "InternetOpen", "InternetOpenA", "InternetOpenW", "HttpSendRequest",
    "HttpSendRequestA", "HttpSendRequestW", "WinHttpOpen", "WinHttpSendRequest",
    "WSAStartup", "socket", "connect", "send", "recv", "gethostbyname",
    "getaddrinfo",
    # Process creation
    "CreateProcess", "CreateProcessA", "CreateProcessW", "ShellExecute",
    "ShellExecuteA", "ShellExecuteW", "WinExec",
    # File ops useful for droppers / ransomware
    "WriteFile", "CreateFile", "CryptEncrypt", "DeleteFile",
    "EncryptFile", "MoveFileEx",
))


def _read_bounded(path: str) -> bytes:
    import os
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        return f.read(min(size, MAX_BYTES))


def _rva_to_offset(rva: int, sections: List[Dict[str, Any]]) -> Optional[int]:
    """Convert a Relative Virtual Address to a file offset using the section table."""
    for sec in sections:
        va = sec["virtual_address"]
        vs = max(sec["virtual_size"], sec["raw_size"])
        if va <= rva < va + vs:
            return rva - va + sec["raw_offset"]
    return None


def _read_asciiz(data: bytes, offset: int, max_len: int = 256) -> str:
    """Read a null-terminated ASCII string."""
    end = data.find(b"\x00", offset, offset + max_len)
    if end < 0:
        end = min(offset + max_len, len(data))
    return data[offset:end].decode("ascii", errors="replace")


_MACHINE_NAMES = {
    0x014c: "i386 (x86)",
    0x0200: "IA64",
    0x8664: "x86_64 (AMD64)",
    0xAA64: "ARM64",
    0x01c0: "ARM",
    0x01c4: "ARMv7 Thumb",
    0x6264: "RISC-V 64",
}

_SUBSYSTEM_NAMES = {
    1: "native", 2: "GUI", 3: "console", 5: "OS/2", 7: "POSIX",
    9: "Windows CE", 10: "EFI", 11: "EFI boot service",
    12: "EFI runtime", 13: "EFI ROM", 14: "XBOX", 16: "Windows Boot App",
}


def parse_pe(path: str) -> Dict[str, Any]:
    """Parse a PE file at `path`. Returns a dict with header info,
    sections, imports, exports, and imphash. Never raises.
    On a malformed file returns {"ok": False, "error": "..."}."""
    report: Dict[str, Any] = {"ok": False, "path": path}
    try:
        data = _read_bounded(path)
    except OSError as e:
        report["error"] = f"cannot read: {e}"
        return report
    if len(data) < 64:
        report["error"] = "file too small for a PE"
        return report
    if data[:2] != b"MZ":
        report["error"] = "not a PE (missing MZ magic)"
        return report

    # Locate NT header via e_lfanew at DOS offset 0x3c
    try:
        pe_off = struct.unpack_from("<I", data, 0x3c)[0]
    except struct.error:
        report["error"] = "malformed DOS header"
        return report
    if pe_off + 24 > len(data):
        report["error"] = "e_lfanew points past EOF"
        return report
    if data[pe_off:pe_off + 4] != b"PE\x00\x00":
        report["error"] = "not a PE (missing PE signature)"
        return report

    # COFF header (20 bytes after "PE\0\0")
    coff_off = pe_off + 4
    try:
        machine, n_sections, timestamp, _sym, _nsym, opt_size, chars = struct.unpack_from(
            "<HHIIIHH", data, coff_off)
    except struct.error:
        report["error"] = "malformed COFF header"
        return report

    report["machine_id"] = machine
    report["machine"] = _MACHINE_NAMES.get(machine, f"unknown (0x{machine:04x})")
    report["timestamp"] = timestamp
    report["n_sections"] = n_sections
    report["characteristics"] = chars
    report["is_dll"] = bool(chars & 0x2000)
    report["is_exe"] = bool(chars & 0x0002) and not report["is_dll"]

    # Optional header starts after COFF
    opt_off = coff_off + 20
    if opt_off + opt_size > len(data):
        report["error"] = "optional header truncated"
        return report

    # Magic: 0x10b = PE32, 0x20b = PE32+
    try:
        opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    except struct.error:
        report["error"] = "malformed optional header"
        return report
    if opt_magic == 0x10b:
        report["pe_format"] = "PE32"
        is_pe64 = False
        dir_off = opt_off + 96  # data directories start here
    elif opt_magic == 0x20b:
        report["pe_format"] = "PE32+"
        is_pe64 = True
        dir_off = opt_off + 112
    else:
        report["error"] = f"unknown optional header magic 0x{opt_magic:x}"
        return report

    try:
        entry_point = struct.unpack_from("<I", data, opt_off + 16)[0]
        image_base = struct.unpack_from("<Q" if is_pe64 else "<I", data,
                                         opt_off + (24 if is_pe64 else 28))[0]
        subsystem = struct.unpack_from("<H", data,
                                        opt_off + (68 if is_pe64 else 68))[0]
    except struct.error:
        entry_point, image_base, subsystem = 0, 0, 0
    report["entry_point"] = entry_point
    report["image_base"] = image_base
    report["subsystem_id"] = subsystem
    report["subsystem"] = _SUBSYSTEM_NAMES.get(subsystem, f"unknown ({subsystem})")

    # Data directories: 16 of them, each 8 bytes (RVA + size)
    try:
        n_dirs = struct.unpack_from("<I", data, opt_off + (108 if is_pe64 else 92))[0]
    except struct.error:
        n_dirs = 0
    n_dirs = min(n_dirs, 16)
    data_dirs: List[Tuple[int, int]] = []
    for i in range(n_dirs):
        off = dir_off + i * 8
        if off + 8 > len(data):
            break
        rva, size = struct.unpack_from("<II", data, off)
        data_dirs.append((rva, size))

    # Section table
    sec_off = opt_off + opt_size
    sections: List[Dict[str, Any]] = []
    for i in range(n_sections):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        try:
            raw = struct.unpack_from("<8sIIIIIIHHI", data, off)
        except struct.error:
            break
        name = raw[0].rstrip(b"\x00").decode("ascii", errors="replace")
        sections.append({
            "name": name,
            "virtual_size": raw[1],
            "virtual_address": raw[2],
            "raw_size": raw[3],
            "raw_offset": raw[4],
            "characteristics": raw[8],
        })
    report["sections"] = sections

    # Import table (data directory 1)
    imports: List[Dict[str, Any]] = []
    if len(data_dirs) > 1:
        imp_rva, imp_size = data_dirs[1]
        if imp_rva and imp_size:
            imp_off = _rva_to_offset(imp_rva, sections)
            if imp_off is not None:
                imports = _parse_imports(data, imp_off, sections, is_pe64)
    report["imports"] = imports
    report["imphash"] = _compute_imphash(imports)

    # Export table (data directory 0)
    exports: Dict[str, Any] = {"functions": []}
    if data_dirs:
        exp_rva, exp_size = data_dirs[0]
        if exp_rva and exp_size:
            exp_off = _rva_to_offset(exp_rva, sections)
            if exp_off is not None:
                exports = _parse_exports(data, exp_off, sections)
    report["exports"] = exports

    # Flag suspicious imports
    report["suspicious_api_count"] = sum(
        1
        for dll in imports
        for fn in dll.get("functions", [])
        if fn.get("name") in _SUSPICIOUS_APIS
    )
    report["ok"] = True
    report["file_size"] = len(data)
    report["sha256"] = hashlib.sha256(data).hexdigest()
    return report


def _parse_imports(data: bytes, imp_off: int, sections: List[Dict[str, Any]],
                    is_pe64: bool) -> List[Dict[str, Any]]:
    imports: List[Dict[str, Any]] = []
    # Walk import descriptors (20 bytes each) until an all-zero terminator
    entry_size = 20
    max_descriptors = 256  # sanity cap
    for i in range(max_descriptors):
        off = imp_off + i * entry_size
        if off + entry_size > len(data):
            break
        try:
            orig_thunk, _time, _fwd, name_rva, first_thunk = struct.unpack_from(
                "<IIIII", data, off)
        except struct.error:
            break
        if orig_thunk == 0 and name_rva == 0 and first_thunk == 0:
            break
        name_off = _rva_to_offset(name_rva, sections)
        dll_name = _read_asciiz(data, name_off) if name_off is not None else "<unknown>"
        # Use the original thunk if present, else first_thunk
        thunk_rva = orig_thunk if orig_thunk else first_thunk
        thunk_off = _rva_to_offset(thunk_rva, sections) if thunk_rva else None
        functions = []
        if thunk_off is not None:
            functions = _parse_thunk_table(data, thunk_off, sections, is_pe64)
        imports.append({"dll": dll_name, "functions": functions})
    return imports


def _parse_thunk_table(data: bytes, thunk_off: int,
                        sections: List[Dict[str, Any]],
                        is_pe64: bool) -> List[Dict[str, Any]]:
    functions: List[Dict[str, Any]] = []
    entry_size = 8 if is_pe64 else 4
    fmt = "<Q" if is_pe64 else "<I"
    ordinal_flag = 0x8000000000000000 if is_pe64 else 0x80000000
    max_entries = 4096
    for i in range(max_entries):
        off = thunk_off + i * entry_size
        if off + entry_size > len(data):
            break
        try:
            entry = struct.unpack_from(fmt, data, off)[0]
        except struct.error:
            break
        if entry == 0:
            break
        if entry & ordinal_flag:
            functions.append({"ordinal": entry & 0xffff, "name": None})
        else:
            # Import by name: RVA points to a hint/name table entry (hint = 2 bytes, name = asciiz)
            hnt_off = _rva_to_offset(entry & 0x7fffffff, sections)
            if hnt_off is None or hnt_off + 2 > len(data):
                continue
            name = _read_asciiz(data, hnt_off + 2)
            functions.append({"ordinal": None, "name": name})
    return functions


def _parse_exports(data: bytes, exp_off: int,
                    sections: List[Dict[str, Any]]) -> Dict[str, Any]:
    if exp_off + 40 > len(data):
        return {"functions": []}
    try:
        (_flags, _timestamp, _major, _minor, _name_rva, ordinal_base,
         n_functions, n_names, _addr_table_rva, names_rva, ordinals_rva) = struct.unpack_from(
            "<IIHHIIIIIII", data, exp_off)
    except struct.error:
        return {"functions": []}
    names_off = _rva_to_offset(names_rva, sections) if names_rva else None
    ords_off = _rva_to_offset(ordinals_rva, sections) if ordinals_rva else None
    functions: List[Dict[str, Any]] = []
    if names_off is not None and ords_off is not None:
        n_names = min(n_names, 16384)
        for i in range(n_names):
            n_off = names_off + i * 4
            o_off = ords_off + i * 2
            if n_off + 4 > len(data) or o_off + 2 > len(data):
                break
            try:
                name_rva = struct.unpack_from("<I", data, n_off)[0]
                ordinal = struct.unpack_from("<H", data, o_off)[0] + ordinal_base
            except struct.error:
                break
            name_off = _rva_to_offset(name_rva, sections)
            name = _read_asciiz(data, name_off) if name_off is not None else "<?>"
            functions.append({"name": name, "ordinal": ordinal})
    return {"functions": functions, "count": len(functions)}


def _compute_imphash(imports: List[Dict[str, Any]]) -> str:
    """Compute the imphash the way pefile does it: MD5 of
    lowercased, sorted 'dll.functionname' strings (ordinals become
    'dll.ord<n>')."""
    rows: List[str] = []
    for dll in imports:
        # Strip common extensions for the canonical form (pefile-style)
        dll_name = dll["dll"].lower()
        for ext in (".dll", ".sys", ".ocx"):
            if dll_name.endswith(ext):
                dll_name = dll_name[:-len(ext)]
                break
        for fn in dll["functions"]:
            if fn.get("name"):
                rows.append(f"{dll_name}.{fn['name'].lower()}")
            elif fn.get("ordinal") is not None:
                rows.append(f"{dll_name}.ord{fn['ordinal']}")
    # pefile sorts by DLL order (preserving within-DLL order), then joins with ","
    joined = ",".join(rows)
    return hashlib.md5(joined.encode("utf-8")).hexdigest()


def render_pe_report(report: Dict[str, Any]) -> str:
    """Format parse_pe output as a human-readable text report."""
    lines: List[str] = []
    lines.append(f"PE report for {report.get('path', '?')}")
    if not report.get("ok"):
        lines.append(f"  ERROR: {report.get('error', 'unknown')}")
        return "\n".join(lines)
    lines.append(f"  Size:         {report['file_size']} bytes")
    lines.append(f"  SHA-256:      {report['sha256']}")
    lines.append(f"  Format:       {report['pe_format']}")
    lines.append(f"  Machine:      {report['machine']}")
    lines.append(f"  Subsystem:    {report['subsystem']}")
    lines.append(f"  Kind:         {'DLL' if report['is_dll'] else 'EXE'}")
    lines.append(f"  Timestamp:    {report['timestamp']} (0x{report['timestamp']:08x})")
    lines.append(f"  Entry point:  0x{report['entry_point']:x}")
    lines.append(f"  Image base:   0x{report['image_base']:x}")
    lines.append(f"  imphash:      {report['imphash']}")

    if report.get("sections"):
        lines.append("")
        lines.append(f"Sections ({len(report['sections'])}):")
        for sec in report["sections"]:
            lines.append(f"  {sec['name']:<10} VA=0x{sec['virtual_address']:08x} "
                         f"VSize={sec['virtual_size']} "
                         f"RawOff=0x{sec['raw_offset']:08x} "
                         f"RawSize={sec['raw_size']}")

    if report.get("imports"):
        lines.append("")
        lines.append(f"Imports from {len(report['imports'])} DLL(s):")
        for dll in report["imports"]:
            lines.append(f"  {dll['dll']} ({len(dll['functions'])} functions):")
            for fn in dll["functions"][:20]:
                if fn.get("name"):
                    sus = " [SUSPICIOUS]" if fn["name"] in _SUSPICIOUS_APIS else ""
                    lines.append(f"    {fn['name']}{sus}")
                else:
                    lines.append(f"    ord:{fn['ordinal']}")
            if len(dll["functions"]) > 20:
                lines.append(f"    ... and {len(dll['functions']) - 20} more")
        if report.get("suspicious_api_count"):
            lines.append("")
            lines.append(f"  {report['suspicious_api_count']} suspicious API(s) detected")

    if report.get("exports", {}).get("functions"):
        exp = report["exports"]
        lines.append("")
        lines.append(f"Exports ({exp['count']}):")
        for fn in exp["functions"][:20]:
            lines.append(f"  {fn['ordinal']:>5}  {fn['name']}")
        if exp["count"] > 20:
            lines.append(f"  ... and {exp['count'] - 20} more")

    return "\n".join(lines)
