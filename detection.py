#!/usr/bin/env python3
"""Defensive static detection for submitted samples.

This module only *looks* at bytes, metadata supplied by the caller, archive
member names, and (for ``scan_autorun_artifacts``) text files under a folder
the caller points it at.  It never executes, extracts, unpacks, or interprets
a sample.  A PowerShell encoded-command blob is decoded one level as inert
text (capped) purely so its keywords can be reported; the decoded text is
never run.  Findings are leads for an analyst, not verdicts: every finding
carries a false-positive note for exactly that reason.

Stdlib only, Python 3.10+, Windows and Linux.
"""
from __future__ import annotations

import base64
import binascii
import io
import json
import math
import os
import re
import time
import zipfile
from pathlib import Path
from urllib.parse import urlparse

__all__ = ["analyze_sample", "extract_strings", "HashCache",
           "scan_autorun_artifacts", "LAYERS", "SEVERITIES"]

LAYERS = ("identity", "static_rules", "pe_structure", "scripts",
          "container", "evasion_detection")
SEVERITIES = ("info", "low", "medium", "high", "critical")

_MAX_SCAN = 8 * 1024 * 1024       # bytes of sample scanned for strings
_MAX_EVIDENCE = 200
_MAX_FINDINGS = 200
_MAX_INDICATORS = 50
_DECODE_CAP = 64 * 1024           # one-level PowerShell decode cap


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def _bound(text: object, limit: int = _MAX_EVIDENCE) -> str:
    s = "" if text is None else str(text)
    s = "".join(ch if ch.isprintable() else " " for ch in s)
    return s[:limit]


def _finding(rule_id, layer, severity, score, title, detail, evidence,
             false_positive) -> dict:
    if severity not in SEVERITIES:
        severity = "info"
    try:
        score = int(score)
    except (TypeError, ValueError):
        score = 0
    return {
        "rule_id": _bound(rule_id, 80) or "unnamed",
        "layer": str(layer),
        "severity": severity,
        "score": max(0, min(100, score)),
        "title": _bound(title, 160),
        "detail": _bound(detail, 400),
        "evidence": _bound(evidence),
        "false_positive": _bound(false_positive, 300),
    }


def _num(value, default=0.0) -> float:
    try:
        if isinstance(value, bool):
            return default
        return float(value)
    except (TypeError, ValueError):
        return default


def _entropy_text(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


_ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def extract_strings(data: bytes, min_len: int = 4, cap: int = 5000) -> list[str]:
    """Printable ASCII and UTF-16LE strings, bounded. Never raises."""
    try:
        if not isinstance(data, (bytes, bytearray)):
            return []
        min_len = max(1, int(min_len))
        cap = max(0, int(cap))
        blob = bytes(data[:_MAX_SCAN])
        out: list[str] = []
        seen: set[str] = set()
        ascii_re = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
        utf16_re = re.compile(
            rb"(?<![\x20-\x7e])(?:[\x20-\x7e]\x00){%d,}" % min_len)
        for m in ascii_re.finditer(blob):
            s = m.group().decode("ascii", "ignore")[:512]
            if s not in seen:
                seen.add(s)
                out.append(s)
                if len(out) >= cap:
                    return out
        for m in utf16_re.finditer(blob):
            s = m.group().decode("utf-16-le", "ignore")[:512]
            if s not in seen:
                seen.add(s)
                out.append(s)
                if len(out) >= cap:
                    return out
        return out
    except Exception:
        return []


# --------------------------------------------------------------------------
# Rule tables (data, not code paths)
# --------------------------------------------------------------------------

# (rule_id, severity, score, title, false_positive, [groups]) -- every group
# must have at least one alternative present (imported name or string).
API_COMBO_RULES = [
    ("injection_api_combo", "high", 35, "Process-injection API combination",
     "Debuggers, profilers and some updaters inject into processes legitimately.",
     [["virtualallocex"], ["writeprocessmemory"],
      ["createremotethread", "ntcreatethreadex", "rtlcreateuserthread"]]),
    ("process_hollowing_combo", "high", 35, "Process-hollowing API combination",
     "Rare in legitimate software; some protectors hollow their own child process.",
     [["ntunmapviewofsection", "zwunmapviewofsection"], ["writeprocessmemory"]]),
    ("keylogging_combo", "high", 30, "Keylogging API combination",
     "Accessibility tools, hotkey managers and games poll key state with hooks.",
     [["setwindowshookex"], ["getasynckeystate", "getkeystate"]]),
    ("dynamic_resolution", "medium", 15, "Dynamic API resolution",
     "Very common in legitimate software, plug-in loaders and packers alike.",
     [["getprocaddress"], ["loadlibrary"]]),
    ("shellcode_alloc_combo", "high", 30, "Executable-memory allocation strings",
     "JIT engines and emulators allocate RWX memory legitimately.",
     [["virtualalloc"], ["page_execute_readwrite"]]),
]

# (rule_id, severity, score, title, false_positive, [substring patterns])
STRING_RULES = [
    ("credential_access_strings", "high", 30, "Credential-access strings",
     "Backup, migration and password-manager tools reference the same stores.",
     ["lsass", "sekurlsa", "mimikatz", "sam\\", "login data", "logins.json",
      "wallet.dat", "seed phrase"]),
    ("persistence_strings", "medium", 20, "Persistence mechanism strings",
     "Installers and updaters legitimately register autostart entries.",
     ["currentversion\\run", "schtasks /create", "sc create",
      "start menu\\programs\\startup", "\\startup\\", "systemd", "crontab",
      "/etc/cron"]),
    ("defense_impairment_strings", "critical", 45, "Defense-impairment strings",
     "Enterprise management tools may change these settings by policy.",
     ["disablerealtimemonitoring", "set-mppreference",
      "netsh advfirewall set allprofiles state off", "disableantispyware",
      "enablelua", "vssadmin delete shadows", "bcdedit /set recoveryenabled no",
      "wbadmin delete"]),
    ("download_execute_strings", "medium", 20, "Download-and-execute strings",
     "Updaters and installers download then launch payloads routinely.",
     ["urldownloadtofile", "internetopenurl"]),
    ("anti_debug_apis", "medium", 15, "Anti-debug API references",
     "Licensing and anti-cheat components also check for debuggers.",
     ["isdebuggerpresent", "checkremotedebuggerpresent",
      "ntqueryinformationprocess", "outputdebugstring"]),
    ("ransomware_strings", "critical", 45, "Ransomware / extortion strings",
     "Awareness training material and backups may quote ransom notes.",
     ["your files have been encrypted", "your files are encrypted",
      "all your files have been encrypted", "decrypt your files",
      "pay the ransom"]),
]

PACKER_SECTION_NAMES = {
    "upx0", "upx1", "upx2", ".aspack", ".adata", "mpress1", "mpress2",
    ".vmp0", ".vmp1", ".vmp2", ".themida", ".enigma1", ".enigma2",
    ".petite", "nsp0", "nsp1", ".packed", ".packer", "pec1", "pec2",
    ".yoda", ".shrink", ".boom", ".gentee", ".neolite", ".perplex",
}

# (rule_id, regex, severity, score, title, false_positive)
SCRIPT_RULES = [
    ("ps_invoke_expression", r"\b(iex|invoke-expression)\b", "high", 30,
     "PowerShell Invoke-Expression (IEX)",
     "Admin scripts use IEX, but it executes text as code."),
    ("ps_download_string", r"\b(downloadstring|downloadfile|downloadbytes)\b",
     "high", 30, "PowerShell download cradle method",
     "Deployment scripts download payloads this way."),
    ("certutil_urlcache", r"certutil(\.exe)?\b[^\n]*-(urlcache|decode|decodehex)\b",
     "high", 30, "certutil download/decode abuse pattern",
     "certutil is a legitimate certificate tool; -urlcache/-decode on data is not its normal use."),
    ("bitsadmin_transfer", r"bitsadmin(\.exe)?\b[^\n]*/transfer\b", "high", 25,
     "BITSAdmin file transfer", "Software distribution uses BITS legitimately."),
    ("mshta_remote", r"mshta(\.exe)?\b[^\n]*(https?://|javascript:|vbscript:)",
     "high", 30, "mshta loading remote/script content",
     "Legacy HTA apps exist, but remote mshta is a classic LOLBin pattern."),
    ("rundll32_script", r"rundll32(\.exe)?\b[^\n]*(javascript:|url\.dll|shell32\.dll)",
     "high", 25, "rundll32 script/URL handler pattern",
     "rundll32 has legitimate uses; javascript:/url.dll invocations rarely do."),
    ("regsvr32_remote", r"regsvr32(\.exe)?\b[^\n]*/i\s*:\s*https?://", "high", 30,
     "regsvr32 remote scriptlet pattern",
     "Registering a local DLL is normal; /i:http is the squiblydoo pattern."),
    ("script_host", r"\b(wscript|cscript)(\.exe)?\b", "low", 8,
     "Windows Script Host invocation",
     "Logon scripts and legacy automation use WSH."),
    ("curl_pipe_shell", r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba)?sh\b",
     "high", 30, "Download piped directly to a shell",
     "Some installers document this, but it runs unreviewed remote code."),
    ("from_base64_string", r"frombase64string", "medium", 15,
     "Base64 decode-to-execute helper (FromBase64String)",
     "Legitimate code decodes base64 data; combined with IEX it is a cradle."),
    ("ps_hidden_window", r"-(windowstyle|w)\s+hidden\b", "medium", 15,
     "Hidden PowerShell window", "Background admin tasks hide windows too."),
    ("ps_quiet_flags", r"-noprofile\b[^\n]*-noninteractive\b|-noninteractive\b[^\n]*-noprofile\b",
     "low", 8, "PowerShell -noprofile -noninteractive combination",
     "Common in legitimate automation; notable mainly with other flags."),
    ("batch_hidden_powershell",
     r"powershell(\.exe)?\b[^\n]*(-windowstyle\s+hidden|-w\s+hidden|-enc\b|-encodedcommand\b)",
     "high", 25, "Batch launching hidden/encoded PowerShell",
     "Installers sometimes wrap PowerShell this way."),
    ("batch_comspec", r"%comspec%", "low", 8, "Batch %COMSPEC% reference",
     "Normal in batch files; notable when spawning hidden shells."),
    ("vbs_shell_run", r"createobject\s*\(\s*[\"']wscript\.shell[\"']\s*\)",
     "medium", 15, "VBScript WScript.Shell creation",
     "Legacy automation uses WScript.Shell legitimately."),
    ("vbs_run_hidden", r"\.run\s+[^\n]*,\s*0\s*(,|\n|$)", "medium", 15,
     "VBScript Run with hidden window style",
     "Background scripts hide their windows legitimately."),
]

# technique name -> substring patterns (evasion *detection*: sample appears
# to check for an analysis environment; severity capped at medium)
EVASION_RULES = [
    ("VirtualBox artifact check", ["vboxguest", "vboxservice", "vboxmouse",
     "vboxvideo", "ven_80ee", "080027", "innotek", "vbox harddisk",
     "virtualbox"]),
    ("VMware artifact check", ["vmtoolsd", "vmhgfs", "vmware", "ven_15ad",
     "000c29", "vmware virtual"]),
    ("QEMU artifact check", ["qemu harddisk", "qemu", "ven_1af4", "bochs"]),
    ("Hyper-V artifact check", ["hyper-v", "hyperv", "vmbus", "microsoft hv"]),
    ("Sandbox user/hostname check", ["sandbox", "cuckoo", "anubis",
     "malware", "virus", "sample", "test-pc", "john-pc"]),
    ("User-activity / recent-files check", ["getcursorpos", "getlastinputinfo",
     "recentdocs", "\\recent\\", "shaddtorecentdocs"]),
    ("Debugger check", ["isdebuggerpresent", "checkremotedebuggerpresent",
     "beingdebugged", "ntglobalflag"]),
    ("Timing / sleep check", ["ntdelayexecution", "zwdelayexecution"]),
    ("CPUID / RDTSC check", ["cpuid", "rdtsc"]),
]

_URL_RE = re.compile(r"https?://[^\s\"'<>\)\]\}]{4,300}", re.I)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|info|biz|xyz|top|club|site|online|ru|cn|su|pw|"
    r"cc|me|tv|gov|edu|mil|int|onion|bit|tk|ml|ga|cf|gq|work|live|"
    r"pro|name|mobi|asia|eu|de|uk|us|ca|au|fr|nl|br|in|jp|kr|it|es)\b", re.I)
_BTC_RE = re.compile(r"\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
_ONION_RE = re.compile(r"\b[a-z2-7]{16,56}\.onion\b", re.I)
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/]{100,}={0,2}")
_FILE_EXT_TLDS = {"dll", "exe", "sys", "ocx", "dat", "bin", "tmp", "log",
                  "txt", "ini", "cfg", "json", "xml", "bat", "ps1", "vbs"}


# --------------------------------------------------------------------------
# Identity layer
# --------------------------------------------------------------------------

_MAGIC = [
    (b"MZ", "pe"), (b"\x7fELF", "elf"), (b"PK\x03\x04", "zip"),
    (b"%PDF", "pdf"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (b"\xff\xd8\xff", "jpeg"), (b"\x89PNG", "png"), (b"GIF8", "gif"),
    (b"Rar!", "rar"), (b"7z\xbc\xaf\x27\x1c", "7zip"), (b"\x1f\x8b", "gzip"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "lnk"), (b"#!", "script"),
]
_KIND_EXTS = {
    "pe": {"exe", "dll", "sys", "scr", "com", "ocx", "cpl"},
    "elf": {"elf", "so", "bin", ""},
    "zip": {"zip", "docx", "xlsx", "pptx", "jar", "apk", "epub", "odt",
            "ods", "odp", "nupkg", "vsix"},
    "pdf": {"pdf"}, "ole": {"doc", "xls", "ppt", "msg", "msi"},
    "jpeg": {"jpg", "jpeg"}, "png": {"png"}, "gif": {"gif"},
    "rar": {"rar"}, "7zip": {"7z"}, "gzip": {"gz", "tgz"},
    "lnk": {"lnk"}, "script": {"sh", "py", "pl", "rb", "ps1", "bat", "cmd"},
}
_EXEC_EXTS = {"exe", "scr", "com", "bat", "cmd", "ps1", "vbs", "js", "jse",
              "wsf", "hta", "msi", "jar", "lnk"}
_DOC_EXTS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt",
             "jpg", "jpeg", "png", "gif", "mp3", "mp4", "zip", "rtf", "csv"}


def _ext(name: str) -> str:
    base = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base.rsplit(".", 1)[-1] if "." in base[1:] else ""


def _double_extension(name: str) -> str | None:
    base = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    parts = base.split(".")
    if len(parts) >= 3 and parts[-2] in _DOC_EXTS and parts[-1] in _EXEC_EXTS:
        return ".".join(parts[-2:])
    return None


def _zip_entry_names(data: bytes, file_path) -> list[str]:
    """Member names only -- never extracts. [] if not a readable zip."""
    try:
        src = None
        if file_path is not None and zipfile.is_zipfile(str(file_path)):
            src = str(file_path)
        elif data[:4] == b"PK\x03\x04":
            src = io.BytesIO(data)
        if src is None:
            return []
        with zipfile.ZipFile(src) as zf:
            return [i.filename for i in zf.infolist()[:5000]]
    except Exception:
        return []


def _identity(data, file_name, file_path, add):
    ext = _ext(file_name)
    kind = next((k for magic, k in _MAGIC if data.startswith(magic)), "unknown")
    fp = "Renamed files and polyglots occur legitimately; confirm provenance."

    dbl = _double_extension(file_name)
    if dbl:
        add("double_extension", "identity", "high", 35,
            "Double extension disguising an executable",
            f"Name ends in .{dbl}: a document-looking extension hides an "
            "executable/script extension.", file_name, fp)

    if kind == "pe" and ext and ext not in _KIND_EXTS["pe"]:
        sev = "high" if ext in _DOC_EXTS else "medium"
        add("extension_magic_mismatch", "identity", sev, 35,
            "Executable (PE) content with a non-executable extension",
            f"Content starts with MZ/PE magic but is named .{ext}.",
            f"{file_name} magic=MZ", fp)
    elif kind not in ("unknown", "pe") and ext in _KIND_EXTS.get(kind, set()):
        pass  # consistent
    elif kind not in ("unknown",) and ext and ext not in _KIND_EXTS.get(kind, set()):
        add("extension_magic_mismatch", "identity", "medium", 20,
            "Extension does not match file content",
            f"Content looks like {kind} but is named .{ext}.",
            f"{file_name} magic={kind}", fp)

    if ext in ("exe", "dll", "scr", "com") and kind != "pe" and data:
        sample = data[:65536]
        printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127)
        text = sample.decode("latin1", "ignore").lower()
        scripty = any(k in text for k in
                      ("powershell", "wscript", "createobject", "cmd /c",
                       "@echo", "invoke-", "function ", "#!/"))
        if printable / max(1, len(sample)) > 0.9 and scripty:
            add("script_named_executable", "identity", "high", 30,
                "Script/text content named as an executable",
                f"Named .{ext} but content is readable script text, not a PE.",
                file_name, fp)

    if kind == "lnk" or ext == "lnk":
        add("lnk_shortcut", "identity", "medium", 15,
            "Windows shortcut (.lnk) file",
            "Shortcuts can launch arbitrary commands and are a common "
            "delivery vehicle; inspect the target before opening.",
            file_name,
            "Shortcuts are everyday Windows files; risk depends on the target.")

    if kind == "ole":
        add("ole_legacy_office", "identity", "medium", 15,
            "Legacy OLE Office document (macro-capable)",
            "OLE compound documents (old .doc/.xls/.ppt) can carry VBA macros.",
            file_name,
            "Legacy Office files are still common in business archives.")

    names = _zip_entry_names(data, file_path)
    macro = [n for n in names
             if "vbaproject.bin" in n.lower() or "/macros/" in n.lower()
             or n.lower().endswith((".docm", ".xlsm", ".pptm"))]
    if macro:
        add("office_macro_entries", "identity", "high", 30,
            "Office document contains macro parts",
            "Archive member names indicate VBA macros are present.",
            ", ".join(macro[:5]),
            "Macro-enabled templates are legitimate in some workflows.")
    return kind


# --------------------------------------------------------------------------
# PE structure layer
# --------------------------------------------------------------------------

def _pe_structure(pe, file_name, data, add):
    if not isinstance(pe, dict) or not pe:
        return 0.0
    ext = _ext(file_name)
    sections = [s for s in (pe.get("sections") or []) if isinstance(s, dict)]
    max_entropy = max((_num(s.get("entropy")) for s in sections), default=0.0)
    fp_pack = "Installers, games and protectors legitimately pack sections."

    for s in sections:
        name = str(s.get("name") or "")
        ent = _num(s.get("entropy"))
        if ent >= 7.2:
            add("high_entropy_section", "pe_structure",
                "high" if ent >= 7.8 else "medium", 25,
                "High-entropy (packed/encrypted-looking) section",
                f"Section {name or '?'} entropy {ent:.2f} suggests packing "
                "or encryption.", f"{name} entropy={ent:.2f}", fp_pack)
        chars = int(_num(s.get("characteristics")))
        if chars & 0x20000000 and chars & 0x40000000 and chars & 0x80000000:
            add("rwx_section", "pe_structure", "high", 30,
                "Section is readable, writable and executable (RWX)",
                f"Section {name or '?'} has EXECUTE|READ|WRITE characteristics.",
                f"{name} characteristics=0x{chars:08x}",
                "JITs and some protectors use RWX sections.")
        if name.strip().lower().rstrip("\x00") in PACKER_SECTION_NAMES or \
                any(name.strip().lower().startswith(p)
                    for p in (".vmp", ".themida", "upx", "mpress")):
            add("packer_section_name", "pe_structure", "medium", 20,
                "Known packer/protector section name",
                f"Section name {name!r} is associated with a packer/protector.",
                name, fp_pack)

    dlls = pe.get("imported_dlls") or []
    funcs = pe.get("imported_functions") or {}
    total_funcs = 0
    if isinstance(funcs, dict):
        total_funcs = sum(len(v) for v in funcs.values()
                          if isinstance(v, (list, tuple, set)))
    n_dlls = len(dlls) if isinstance(dlls, (list, tuple)) else 0
    if sections and max_entropy >= 7.0 and (total_funcs <= 3 or n_dlls <= 1):
        add("tiny_imports_high_entropy", "pe_structure", "high", 30,
            "Tiny import table with high-entropy sections",
            f"{n_dlls} imported DLL(s), {total_funcs} imported function(s), "
            f"max section entropy {max_entropy:.2f}: classic packed profile.",
            f"dlls={n_dlls} funcs={total_funcs} entropy={max_entropy:.2f}",
            fp_pack)

    overlay = _num(pe.get("overlay_size"))
    if overlay > 0 and overlay >= max(8192, 0.10 * max(1, len(data))):
        add("large_overlay", "pe_structure", "medium", 20,
            "Large data overlay after the PE image",
            f"{int(overlay)} bytes appended beyond the last section can "
            "hide a second payload.", f"overlay_size={int(overlay)}",
            "Self-extracting installers and signed files carry overlays.")

    if pe.get("tls_callbacks"):
        add("tls_callbacks", "pe_structure", "medium", 15,
            "TLS callbacks present",
            "Code runs via TLS callbacks before the entry point, a known "
            "place to hide early execution.", "tls_callbacks=True",
            "Some runtimes and protectors register TLS callbacks legitimately.")

    if pe.get("cert_present") is False and ext in ("exe", "scr"):
        add("unsigned_executable", "pe_structure", "low", 5,
            "Executable is not Authenticode-signed",
            "No certificate table present.", file_name,
            "Most small/open-source executables are unsigned.")

    ts = _num(pe.get("timestamp"), -1)
    if ts == 0:
        add("timestamp_zero", "pe_structure", "low", 5,
            "PE timestamp is zero",
            "Zeroed timestamps occur in reproducible builds and in samples "
            "trying to hide build time.", "timestamp=0",
            "Reproducible-build toolchains zero timestamps deliberately.")
    elif ts > time.time() + 86400:
        add("timestamp_future", "pe_structure", "medium", 15,
            "PE timestamp is in the future",
            "Build timestamp is ahead of the current date.",
            f"timestamp={int(ts)}",
            "Clock skew on build machines happens, rarely by much.")
    elif 0 < ts < 946684800:  # before 2000-01-01
        add("timestamp_pre2000", "pe_structure", "low", 8,
            "PE timestamp predates 2000",
            "Very old build timestamp on a modern-looking binary can be forged.",
            f"timestamp={int(ts)}",
            "Genuinely old software still circulates.")

    ep = pe.get("entry_point_rva")
    if ep is not None and sections:
        ep = _num(ep)
        ranges = []
        for s in sections:
            va = _num(s.get("virtual_address"))
            size = _num(s.get("virtual_size")) or _num(s.get("raw_size"))
            ranges.append((va, va + size, str(s.get("name") or "")))
        inside = [r for r in ranges if r[0] <= ep < r[1]]
        if not inside:
            add("entry_point_outside_sections", "pe_structure", "medium", 20,
                "Entry point lies outside all sections",
                f"Entry RVA 0x{int(ep):x} is not inside any section.",
                f"entry_point_rva=0x{int(ep):x}",
                "Header/entry tricks also appear in protectors.")
        elif len(ranges) > 1:
            last = max(ranges, key=lambda r: r[0])
            if inside[0] is last or inside[0][0] == last[0]:
                add("entry_point_last_section", "pe_structure", "medium", 15,
                    "Entry point is in the last section",
                    "Execution starting in the final section is typical of "
                    "appended packer stubs.", f"section={inside[0][2]}",
                    "Some linkers/protectors place startup code last.")

    dll_chars = pe.get("dll_characteristics")
    if dll_chars is not None:
        dc = int(_num(dll_chars))
        missing = []
        if not dc & 0x0040:
            missing.append("ASLR (DYNAMIC_BASE)")
        if not dc & 0x0100:
            missing.append("DEP (NX_COMPAT)")
        if missing:
            add("missing_mitigations", "pe_structure", "low", 5,
                "Missing exploit mitigations",
                "Not opted into: " + ", ".join(missing) + ".",
                f"dll_characteristics=0x{dc:04x}",
                "Older compilers and some drivers omit these flags.")
    return max_entropy


# --------------------------------------------------------------------------
# Static rules + scripts + evasion
# --------------------------------------------------------------------------

def _static_rules(haystack, imported_names, data, max_entropy, add):
    present = set(imported_names)

    def has(term: str) -> bool:
        return term in present or term in haystack

    for rule_id, sev, score, title, fp, groups in API_COMBO_RULES:
        matched = []
        for group in groups:
            hit = next((t for t in group if has(t)), None)
            if hit is None:
                break
            matched.append(hit)
        else:
            detail = "Combination present: " + ", ".join(matched) + "."
            if rule_id == "dynamic_resolution" and max_entropy >= 7.0:
                detail += (f" Combined with high section entropy "
                           f"({max_entropy:.2f}), imports may be hidden.")
                sev, score = "high", 25
            add(rule_id, "static_rules", sev, score, title, detail,
                ", ".join(matched), fp)

    for rule_id, sev, score, title, fp, patterns in STRING_RULES:
        hits = [p for p in patterns if p in haystack]
        if hits:
            add(rule_id, "static_rules", sev, score, title,
                "Matched string(s): " + ", ".join(hits[:6]) + ".",
                ", ".join(hits[:6]), fp)

    if ("winexec" in present or "shellexecute" in present
            or "winexec" in haystack or "shellexecute" in haystack) \
            and ("http://" in haystack or "https://" in haystack):
        add("download_and_execute", "static_rules", "high", 25,
            "Execution API alongside a URL string",
            "WinExec/ShellExecute present together with an http(s) URL.",
            "WinExec/ShellExecute + http", "Updaters do exactly this.")

    # Embedded PE: MZ at offset > 0 whose e_lfanew points at a PE signature.
    blob = data[:_MAX_SCAN]
    start = 1
    while True:
        idx = blob.find(b"MZ", start)
        if idx < 0 or idx + 0x40 > len(blob):
            break
        e_lfanew = int.from_bytes(blob[idx + 0x3C:idx + 0x40], "little")
        sig = idx + e_lfanew
        if 0 < e_lfanew < 4096 and blob[sig:sig + 4] == b"PE\x00\x00":
            add("embedded_pe", "static_rules", "high", 30,
                "Embedded PE image inside the file",
                f"A second MZ/PE header starts at offset {idx}.",
                f"offset={idx}",
                "Installers and droppers-for-legit-software embed binaries.")
            break
        start = idx + 1

    btc = _BTC_RE.search(haystack)
    onion = _ONION_RE.search(haystack)
    if btc or onion or ("vssadmin" in haystack and ".onion" in haystack):
        ev = (btc.group() if btc else "") or (onion.group() if onion else "vssadmin + .onion")
        add("extortion_payment_indicator", "static_rules", "high", 30,
            "Cryptocurrency / .onion payment indicator",
            "Bitcoin-address-shaped or .onion string present.",
            ev, "Donation addresses and Tor references occur legitimately.")


def _script_text(blob: bytes, strings_text: str) -> str:
    """Raw text for script-like samples; extracted strings for binaries
    (so a binary's lack of newlines is not a 'long line')."""
    sample = blob[:_MAX_SCAN]
    if sample:
        printable = sum(1 for b in sample
                        if b in (9, 10, 13) or 32 <= b < 127)
        if printable / len(sample) > 0.85:
            return sample.decode("latin1", "ignore") + "\n" + strings_text
    return strings_text


def _scripts(text, add):
    low = text.lower()
    for rule_id, pattern, sev, score, title, fp in SCRIPT_RULES:
        m = re.search(pattern, low)
        if m:
            add(rule_id, "scripts", sev, score, title,
                "Script pattern matched in sample text.", m.group(0), fp)

    # PowerShell -enc / -EncodedCommand: decode ONE level as inert text.
    for m in re.finditer(
            r"-(?:enc|encodedcommand|e)\s+([A-Za-z0-9+/=]{20,})", text, re.I):
        blob = m.group(1)
        decoded = ""
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4),
                                   validate=False)[:_DECODE_CAP]
            for enc in ("utf-16-le", "latin1"):
                cand = raw.decode(enc, "ignore")
                if sum(ch.isprintable() or ch in "\r\n\t" for ch in cand) \
                        > 0.9 * max(1, len(cand)):
                    decoded = cand
                    break
        except (binascii.Error, ValueError):
            decoded = ""
        dlow = decoded.lower()
        suspicious = [k for k in ("iex", "invoke-expression", "downloadstring",
                                  "downloadfile", "frombase64string", "mz",
                                  "hidden", "bypass", "http")
                      if k in dlow]
        add("ps_encoded_command", "scripts",
            "high" if suspicious else "medium", 30 if suspicious else 18,
            "PowerShell encoded command",
            "Base64 -EncodedCommand blob decoded one level as text"
            + (f"; decoded text mentions: {', '.join(suspicious)}."
               if suspicious else "; decoded text showed no known keywords."),
            (decoded[:160] or blob[:160]),
            "Encoded commands are used by some management tooling.")
        break  # one finding is enough

    for m in _B64_TOKEN_RE.finditer(text):
        token = m.group(0)
        if _entropy_text(token) >= 4.5:
            add("base64_obfuscation", "scripts", "medium", 15,
                "Long high-entropy base64 blob",
                f"A {len(token)}-character base64-looking blob suggests an "
                "encoded payload.", token[:80] + "...",
                "Certificates, images and embedded resources are base64 too.")
            break

    for line in text.splitlines():
        if len(line) > 1000:
            add("long_line_obfuscation", "scripts", "medium", 15,
                "Very long single line (obfuscation indicator)",
                f"One line is {len(line)} characters long.",
                line[:160],
                "Minified scripts and embedded data produce long lines.")
            break


def _evasion(haystack, add) -> list[str]:
    techniques: list[str] = []
    fp = ("Legitimate software also detects VMs/debuggers (licensing, "
          "anti-cheat, compatibility); this alone is not malicious.")
    for technique, patterns in EVASION_RULES:
        hits = [p for p in patterns if p in haystack]
        # 'sandbox'/'malware' etc. alone are weak; require the group to be
        # the sandbox group only when a stronger term is present.
        if technique.startswith("Sandbox") and hits and \
                not any(h in hits for h in ("sandbox", "cuckoo", "anubis")):
            hits = []
        if hits:
            techniques.append(technique)
            add("evasion_" + re.sub(r"[^a-z0-9]+", "_", technique.lower()),
                "evasion_detection", "medium", 12,
                f"Possible {technique.lower()}",
                "Sample contains strings associated with checking for an "
                "analysis environment: " + ", ".join(hits[:5]) + ".",
                ", ".join(hits[:5]), fp)
    if "sleep" in haystack and ("gettickcount" in haystack
                                 or "queryperformancecounter" in haystack):
        techniques.append("Timing / sleep check")
        add("evasion_timing_sleep", "evasion_detection", "medium", 12,
            "Possible timing / sleep check",
            "Sleep combined with GetTickCount/QueryPerformanceCounter can "
            "measure whether time was accelerated or skipped.",
            "Sleep + tick counter", fp)
    return techniques


# --------------------------------------------------------------------------
# Container layer (list only, never extract)
# --------------------------------------------------------------------------

def _container(file_path, add):
    if file_path is None:
        return None
    try:
        if not zipfile.is_zipfile(str(file_path)):
            return None
        with zipfile.ZipFile(str(file_path)) as zf:
            infos = zf.infolist()[:10000]
    except Exception:
        return None

    names = [i.filename for i in infos]
    total_uncomp = sum(i.file_size for i in infos)
    total_comp = sum(i.compress_size for i in infos)
    ratio = (total_uncomp / total_comp) if total_comp else 0.0
    nested = [n for n in names if _ext(n) in ("zip", "rar", "7z", "iso", "img")]
    executables = [n for n in names if _ext(n) in _EXEC_EXTS | {"dll", "sys"}]
    double_ext = [n for n in names if _double_extension(n)]
    encrypted = [i.filename for i in infos if i.flag_bits & 0x1]
    traversal = [n for n in names
                 if n.startswith(("/", "\\")) or "../" in n.replace("\\", "/")
                 or n.replace("\\", "/").startswith("../")]
    macros = [n for n in names if "vbaproject.bin" in n.lower()
              or "/macros/" in n.lower()]
    archive = {
        "entry_count": len(infos),
        "total_uncompressed": total_uncomp,
        "total_compressed": total_comp,
        "compression_ratio": round(ratio, 2),
        "entries": names[:100],
        "nested_archives": nested[:50],
        "executable_entries": executables[:50],
        "double_extension_entries": double_ext[:50],
        "encrypted_entries": encrypted[:50],
        "path_traversal_entries": traversal[:50],
        "macro_entries": macros[:50],
    }
    fp = "Software bundles and backups legitimately contain archives/executables."
    if (ratio >= 50 and total_uncomp >= 1024 * 1024) or ratio >= 200:
        add("zip_bomb_ratio", "container", "high", 35,
            "Extreme compression ratio (possible zip bomb)",
            f"{total_uncomp} bytes uncompressed from {total_comp} "
            f"(ratio {ratio:.1f}x). Do not extract blindly.",
            f"ratio={ratio:.1f}", "Highly compressible data (logs, zeros) ratios legitimately.")
    if nested:
        add("nested_archive_entries", "container", "medium", 15,
            "Archive contains nested archives/images",
            "Nested containers can hide content from shallow scanners.",
            ", ".join(nested[:5]), fp)
    if executables:
        add("executable_entries", "container", "medium", 18,
            "Archive contains executable/script entries",
            f"{len(executables)} executable-looking member(s).",
            ", ".join(executables[:5]), fp)
    if double_ext:
        add("double_extension_entries", "container", "high", 30,
            "Archive entries with double extensions",
            "Document-looking names hiding executable extensions.",
            ", ".join(double_ext[:5]), fp)
    if encrypted:
        add("encrypted_entries", "container", "medium", 18,
            "Password-encrypted archive entries",
            "Encrypted members cannot be scanned until decrypted; a "
            "password in the delivery message is a classic lure.",
            ", ".join(encrypted[:5]),
            "Encrypted archives protect sensitive documents legitimately.")
    if traversal:
        add("path_traversal_entries", "container", "high", 35,
            "Archive entries with path traversal",
            "Member names escape the extraction folder (../ or absolute).",
            ", ".join(traversal[:5]),
            "Rarely legitimate; some old archivers wrote odd paths.")
    if macros:
        add("macro_entries", "container", "high", 25,
            "Archive contains Office macro parts",
            "VBA macro members present.", ", ".join(macros[:5]),
            "Macro templates are legitimate in some workflows.")
    return archive


# --------------------------------------------------------------------------
# Indicators
# --------------------------------------------------------------------------

def _indicators(text: str) -> dict:
    urls: list[str] = []
    ips: list[str] = []
    domains: list[str] = []
    for m in _URL_RE.finditer(text):
        url = m.group(0).rstrip(".,;:!?")
        if url not in urls and len(urls) < _MAX_INDICATORS:
            urls.append(url[:300])
            host = (urlparse(url).hostname or "").lower()
            if host and host not in domains and _valid_domain(host) \
                    and len(domains) < _MAX_INDICATORS:
                domains.append(host)
    for m in _IP_RE.finditer(text):
        ip = m.group(0)
        parts = ip.split(".")
        if all(p.isdigit() and 0 <= int(p) <= 255 for p in parts) \
                and ip not in ("0.0.0.0", "255.255.255.255") \
                and not ip.startswith("0.") and ip not in ips \
                and len(ips) < _MAX_INDICATORS:
            ips.append(ip)
    for m in _DOMAIN_RE.finditer(text):
        d = m.group(0).lower().rstrip(".")
        if _valid_domain(d) and d not in domains \
                and len(domains) < _MAX_INDICATORS:
            domains.append(d)
    return {"urls": urls, "ips": ips, "domains": domains}


def _valid_domain(d: str) -> bool:
    if "." not in d or len(d) > 253:
        return False
    labels = d.split(".")
    tld = labels[-1]
    if tld in _FILE_EXT_TLDS or not tld.isalpha() or len(tld) < 2:
        return False
    if all(label.isdigit() for label in labels):  # version/IP-like
        return False
    return all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
               for label in labels)


# --------------------------------------------------------------------------
# Public entry point
# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# Document/PDF indicators + URL analysis (never fetches anything)
# --------------------------------------------------------------------------

_PDF_RULES = [
    ("/javascript", "pdf_javascript", "high", 35,
     "PDF contains JavaScript", "Embedded script runs when the PDF opens in a reader."),
    ("/js ", "pdf_js", "medium", 25,
     "PDF /JS action", "JavaScript action dictionary present."),
    ("/openaction", "pdf_openaction", "medium", 25,
     "PDF OpenAction", "Something runs automatically when the document opens."),
    ("/aa ", "pdf_additional_actions", "medium", 20,
     "PDF additional actions (/AA)", "Actions trigger on document events."),
    ("/embeddedfile", "pdf_embedded_file", "high", 35,
     "PDF embedded file", "A file is embedded inside the PDF (dropper pattern)."),
    ("/launch", "pdf_launch", "critical", 50,
     "PDF Launch action", "Attempts to launch an external program."),
    ("/submitform", "pdf_submit_form", "medium", 20,
     "PDF SubmitForm action", "Form data can be sent to a remote server."),
    ("/richmedia", "pdf_rich_media", "low", 10,
     "PDF RichMedia", "Embedded rich media content."),
]
_OFFICE_MACRO_STRINGS = [
    ("autoopen", "Office AutoOpen macro"),
    ("document_open", "Office Document_Open macro"),
    ("workbook_open", "Office Workbook_Open macro"),
    ("autoexec", "Office AutoExec macro"),
    ("shell(", "VBA Shell() call"),
    ("createobject(", "VBA CreateObject call"),
    ("urldownloadtofile", "VBA URLDownloadToFile"),
    ("powershell", "Office document references PowerShell"),
]


def _documents(blob: bytes, file_name: str, haystack: str, add) -> None:
    """Static document indicators: PDF actions, Office auto-macros.
    String-level only -- the document is never rendered or opened."""
    is_pdf = blob.startswith(b"%PDF") or file_name.lower().endswith(".pdf")
    if is_pdf:
        text = blob[:_MAX_SCAN].decode("latin1", "ignore").lower()
        for needle, rule_id, severity, score, title, detail in _PDF_RULES:
            if needle in text:
                add(rule_id, "static_rules", severity, score, title, detail,
                    needle.strip(),
                    "Interactive forms/legit PDFs can use some of these; "
                    "combinations (JS + OpenAction + embedded file) are "
                    "the classic malicious pattern.")
        if "/objstm" in text and "/javascript" in text:
            add("pdf_objstm_js", "static_rules", "medium", 20,
                "PDF object streams hiding JavaScript",
                "Compressed object streams make the JS harder to inspect.",
                "/ObjStm + /JavaScript",
                "Modern PDF producers use object streams routinely.")
    lower_name = file_name.lower()
    if lower_name.endswith((".doc", ".docm", ".xls", ".xlsm", ".ppt",
                            ".pptm", ".dotm", ".xltm")) or \
            blob.startswith(b"\xd0\xcf\x11\xe0"):
        for needle, title in _OFFICE_MACRO_STRINGS:
            if needle in haystack:
                add("office_macro_" + needle.strip("()").replace(" ", "_"),
                    "static_rules", "high" if "auto" in needle or
                    "document_open" in needle else "medium",
                    35 if "auto" in needle else 25,
                    title,
                    "Macro code that runs or acts when the document opens.",
                    needle,
                    "Legitimate business documents use macros; unsigned "
                    "macros from email/downloads are the risk.")
        # MacroRaptor-style heuristic: auto-exec trigger + write/execute
        # capability in the same document is the classic dropper shape.
        triggers = [n for n in ("autoopen", "document_open",
                                "workbook_open", "autoexec")
                    if n in haystack]
        actions = [n for n in ("shell(", "createobject(",
                               "urldownloadtofile", "powershell",
                               "adodb.stream", "wscript.shell",
                               "environ(", "callbyname")
                   if n in haystack]
        if triggers and actions:
            add("macro_autoexec_plus_action", "static_rules", "critical",
                60, "Macro auto-runs AND can execute/download "
                "(MacroRaptor heuristic)",
                f"Auto-exec trigger(s) {triggers} combined with "
                f"action(s) {actions}: the document acts on open "
                "without asking.",
                ", ".join(triggers + actions),
                "Some legit macro suites auto-run and shell out; "
                "unsigned + from email/download is the danger.")


_SUSPICIOUS_TLDS = {"zip", "mov", "top", "xyz", "click", "gq", "tk", "ml",
                    "cf", "work", "buzz", "rest", "icu", "cam", "monster"}
_URL_EXEC_EXTS = (".exe", ".dll", ".scr", ".bat", ".ps1", ".vbs", ".js",
              ".jar", ".msi", ".hta", ".lnk", ".com")


def defang(value: str) -> str:
    """Make a URL/domain/IP safe to paste anywhere: hxxp + [.]."""
    text = str(value)
    text = text.replace("http://", "hxxp://").replace("https://", "hxxps://")
    return text.replace(".", "[.]")


def analyze_urls(urls) -> list[dict]:
    """Offline URL indicator analysis. Extracts and scores; NEVER
    fetches, resolves, or connects to anything."""
    results = []
    for url in list(urls or [])[:50]:
        if not isinstance(url, str):
            continue
        notes: list[str] = []
        score = 0
        lowered = url.lower()
        host = ""
        rest = lowered.split("://", 1)[-1]
        host = rest.split("/", 1)[0].split("?", 1)[0]
        if "@" in host:
            notes.append("credentials/@ in URL (real host is after the @)")
            score += 20
            host = host.rsplit("@", 1)[-1]
        host = host.split(":", 1)[0]
        labels = host.split(".")
        tld = labels[-1] if labels else ""
        if tld in _SUSPICIOUS_TLDS:
            notes.append(f"suspicious TLD .{tld}")
            score += 10
        if host.replace(".", "").isdigit() and host.count(".") == 3:
            notes.append("bare IP host (no domain name)")
            score += 15
        if "xn--" in host:
            notes.append("punycode host (possible lookalike domain)")
            score += 15
        if len(labels) >= 5:
            notes.append("many subdomains (possible brand impersonation)")
            score += 10
        if any(lowered.split("?", 1)[0].endswith(ext) for ext in _URL_EXEC_EXTS):
            notes.append("URL path ends in an executable extension")
            score += 15
        if len(url) > 200:
            notes.append("very long URL (possible obfuscation)")
            score += 5
        results.append({"url": url, "defanged": defang(url), "host": host,
                        "score": score, "notes": notes})
    return results


def analyze_sample(data: bytes, file_name: str, pe: dict | None = None,
                   file_path=None, custom_rules: list | None = None) -> dict:
    """Run all detection layers over one sample. Never raises."""
    findings: list[dict] = []

    def add(rule_id, layer, severity, score, title, detail, evidence, fp):
        if len(findings) < _MAX_FINDINGS:
            findings.append(_finding(rule_id, layer, severity, score,
                                     title, detail, evidence, fp))

    try:
        blob = bytes(data) if isinstance(data, (bytes, bytearray)) else b""
    except Exception:
        blob = b""
    name = str(file_name or "")
    archive = None
    techniques: list[str] = []
    indicators = {"urls": [], "ips": [], "domains": []}

    strings: list[str] = []
    text = ""
    try:
        strings = extract_strings(blob)
        text = "\n".join(strings)
        # Raw latin1 view catches short/odd strings; capped like the rest.
        raw_text = blob[:_MAX_SCAN].decode("latin1", "ignore")
        haystack = (text + "\n" + raw_text).lower()
    except Exception:
        haystack = ""

    imported_names: set[str] = set()
    try:
        funcs = (pe or {}).get("imported_functions") if isinstance(pe, dict) else None
        if isinstance(funcs, dict):
            for names in funcs.values():
                if isinstance(names, (list, tuple, set)):
                    imported_names.update(str(n).lower() for n in names)
    except Exception:
        imported_names = set()

    max_entropy = 0.0
    for layer_fn in (
            lambda: _identity(blob, name, file_path, add),
            lambda: _pe_structure(pe, name, blob, add),
            lambda: _static_rules(haystack, imported_names, blob,
                                  max_entropy, add),
            lambda: _scripts(_script_text(blob, text), add),
            lambda: _container(file_path, add),
            lambda: _documents(blob, name, haystack, add),
            lambda: _evasion(haystack, add)):
        try:
            result = layer_fn()
            if isinstance(result, float):
                max_entropy = result
            elif isinstance(result, dict):
                archive = result
            elif isinstance(result, list):
                techniques = result
        except Exception:
            continue  # a layer failing must not lose the others

    # Re-run dynamic-resolution entropy note is handled inside static rules
    # via max_entropy from the PE layer (it runs before static rules).

    # Custom rules: substring, case-insensitive; invalid entries ignored.
    try:
        for rule in (custom_rules or [])[:200]:
            try:
                if not isinstance(rule, dict):
                    continue
                pattern = rule.get("pattern")
                severity = rule.get("severity")
                if not isinstance(pattern, str) or not pattern.strip() \
                        or len(pattern) > 500 or severity not in SEVERITIES:
                    continue
                score = rule.get("score")
                if not isinstance(score, (int, float)) or isinstance(score, bool):
                    continue
                if pattern.lower() in haystack:
                    add(str(rule.get("id") or "custom_rule"), "static_rules",
                        severity, int(score),
                        str(rule.get("title") or "Custom rule match"),
                        "Custom substring rule matched sample strings.",
                        pattern,
                        "Custom rule: false-positive rate depends on the pattern.")
            except Exception:
                continue
    except Exception:
        pass

    url_analysis: list[dict] = []
    try:
        indicators = _indicators(text)
        url_analysis = analyze_urls(indicators.get("urls"))
        for item in url_analysis:
            if item["score"] >= 25:
                add("suspicious_url", "static_rules", "medium",
                    min(30, item["score"]), "Suspicious embedded URL",
                    "; ".join(item["notes"]), item["defanged"],
                    "CDNs and trackers produce odd URLs too; this is "
                    "offline analysis only, nothing was fetched.")
    except Exception:
        pass

    findings = findings[:_MAX_FINDINGS]
    layer_scores = {layer: 0 for layer in LAYERS}
    for f in findings:
        if f["layer"] in layer_scores:
            layer_scores[f["layer"]] += f["score"]
    return {
        "findings": findings,
        "layer_scores": layer_scores,
        "evasion_techniques": techniques[:50],
        "indicators": indicators,
        "url_analysis": url_analysis,
        "archive": archive,
    }


# --------------------------------------------------------------------------
# Hash cache
# --------------------------------------------------------------------------

class HashCache:
    """Tiny JSON cache of per-hash analysis records with a TTL.

    Corrupt/unreadable cache files are tolerated (treated as empty and
    overwritten on the next ``put``).  Writes are atomic-ish: write to a
    sibling temp file, then ``os.replace``.
    """

    def __init__(self, path):
        self.path = Path(path)

    def _load(self) -> dict:
        try:
            raw = self.path.read_text(encoding="utf-8")
            data = json.loads(raw)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def get(self, sha256: str, ttl_days: float = 30) -> dict | None:
        try:
            entry = self._load().get(str(sha256).lower())
            if not isinstance(entry, dict):
                return None
            stored = _num(entry.get("_cached_at"), 0)
            if ttl_days is not None and stored and \
                    time.time() - stored > float(ttl_days) * 86400:
                return None
            record = entry.get("record")
            return record if isinstance(record, dict) else None
        except Exception:
            return None

    def put(self, sha256: str, record: dict) -> None:
        try:
            if not isinstance(record, dict):
                return
            data = self._load()
            data[str(sha256).lower()] = {"_cached_at": time.time(),
                                         "record": record}
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_name(self.path.name + ".tmp")
            tmp.write_text(json.dumps(data), encoding="utf-8")
            os.replace(tmp, self.path)
        except Exception:
            pass  # cache is an optimisation; never break analysis


# --------------------------------------------------------------------------
# Autorun artifact scan
# --------------------------------------------------------------------------

def scan_autorun_artifacts(root: Path) -> list[dict]:
    """Scan a folder (bounded) for persistence/autorun artifacts.

    Reads text files only (<=256 KB each, <=2000 files), never executes or
    follows symlinks.  Findings use layer ``"autorun"``.
    """
    findings: list[dict] = []

    def add(rule_id, severity, score, title, detail, evidence, fp):
        if len(findings) < _MAX_FINDINGS:
            findings.append(_finding(rule_id, "autorun", severity, score,
                                     title, detail, evidence, fp))

    try:
        root = Path(root)
        if not root.is_dir():
            return []
    except Exception:
        return []

    fp = "Legitimate software installs autostart entries; verify the target."
    count = 0
    try:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [d for d in dirnames
                           if not os.path.islink(os.path.join(dirpath, d))]
            for fname in filenames:
                if count >= 2000 or len(findings) >= _MAX_FINDINGS:
                    return findings
                count += 1
                path = Path(dirpath) / fname
                try:
                    if path.is_symlink():
                        continue
                    rel = str(path.relative_to(root))
                    low_rel = rel.lower().replace("\\", "/")
                    ext = _ext(fname)
                    text = ""
                    try:
                        if path.stat().st_size <= 256 * 1024:
                            text = path.read_bytes().decode("latin1", "ignore")
                    except Exception:
                        text = ""
                    low = text.lower()

                    if fname.lower() == "autorun.inf" and (
                            "open=" in low or "shellexecute" in low):
                        add("autorun_inf", "high", 30,
                            "autorun.inf launching a program",
                            "Removable-media autorun entry present.",
                            rel, fp)
                    elif "/startup/" in f"/{low_rel}" and ext in (
                            "lnk", "bat", "ps1", "cmd", "vbs", "exe"):
                        add("startup_folder_entry", "medium", 20,
                            "Program in a Startup folder",
                            "Runs automatically at logon.", rel, fp)
                    elif ext == "reg" and "currentversion\\run" in low:
                        add("registry_run_key", "medium", 20,
                            "Registry Run key in .reg file",
                            "Importing this file adds an autostart entry.",
                            rel, fp)
                    elif ext == "xml" and "<exec>" in low.replace(" ", "") \
                            or (ext == "xml" and "<command>" in low
                                and "task" in low):
                        add("scheduled_task_xml", "medium", 20,
                            "Scheduled-task XML with an Exec action",
                            "Task definition runs a command on a schedule.",
                            rel, fp)
                    elif ext == "service" and "execstart" in low:
                        add("systemd_service", "medium", 20,
                            "systemd service with ExecStart",
                            "Service unit (user services persist across logins).",
                            rel, fp)
                    elif ("cron" in low_rel or fname.lower() == "crontab") \
                            and re.search(r"^\s*(@\w+|[\d\*/,-]+\s+[\d\*/,-]+"
                                          r"\s+[\d\*/,-]+\s+[\d\*/,-]+\s+"
                                          r"[\d\*/,-]+)\s+\S", text, re.M):
                        add("cron_entry", "medium", 20,
                            "Cron schedule entry",
                            "Command runs on a cron schedule.", rel, fp)
                    elif ext == "desktop" and "exec=" in low and (
                            "autostart" in low_rel
                            or "x-gnome-autostart-enabled" in low):
                        add("desktop_autostart", "medium", 15,
                            ".desktop entry with Exec",
                            "Desktop autostart entries run at login.",
                            rel, fp)
                except Exception:
                    continue
    except Exception:
        pass
    return findings
