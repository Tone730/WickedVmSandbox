"""iocs.py — Pure-Python IOC (indicator of compromise) extraction.

Parses bytes out of a file and surfaces things an analyst cares about:
  - IPv4 addresses (with RFC1918/loopback/multicast markers)
  - Domain names (with TLD sanity check)
  - URLs (http, https, ftp, file, ws, wss)
  - Email addresses
  - Bitcoin, Ethereum, Monero addresses (format-validated only)
  - Windows registry keys (HKEY_... paths)
  - Windows PE section names, Mutex names (CreateMutex-style)
  - Common Windows file paths (C:\..., %APPDATA%, etc.)

No dependencies. Never executes the file. 64 MiB read cap. Returns a
structured dict; `ioc_report` renders it as text.
"""
from __future__ import annotations

import ipaddress
import os
import re
from typing import Any, Dict, Iterable, List

MAX_BYTES = 64 * 1024 * 1024

# Common TLDs for domain validation — not exhaustive, just avoids
# pulling in random gibberish.ending-in-dots as "domains"
_COMMON_TLDS = frozenset((
    "com", "net", "org", "io", "dev", "co", "uk", "de", "fr", "nl", "ru",
    "cn", "jp", "kr", "in", "br", "mx", "au", "nz", "ca", "us", "ch", "se",
    "no", "fi", "dk", "pl", "it", "es", "pt", "be", "at", "ie", "il", "za",
    "info", "biz", "name", "pro", "app", "tech", "xyz", "site", "online",
    "cloud", "host", "website", "store", "blog", "news", "me", "tv", "cc",
    "ws", "la", "to", "gg", "su", "onion", "i2p", "bit", "eth", "link",
    "edu", "gov", "mil", "int", "ai", "ml", "tk", "ga", "cf", "pw",
    "top", "club", "vip", "live", "world", "space", "shop", "work",
    "lol", "wtf", "fun", "cool", "help", "chat", "group", "team",
))

# ASCII strings only — the entire file as a bytes buffer, then we pick patterns out
_ASCII = re.compile(rb"[\x20-\x7e]{4,}")

# IPv4 — strict four-octet match; we'll validate in code
_IPV4 = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# URL — common schemes, up to the next whitespace/control/quote
_URL = re.compile(rb"\b(?:https?|ftps?|wss?|file)://[^\s\x00-\x1f\"'<>]{4,2048}", re.IGNORECASE)

# Email — conservative: local@sub.domain.tld
_EMAIL = re.compile(rb"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b")

# Domain — label.label...tld — must end in a plausible TLD; require at least one dot
# We use a looser regex and validate via _COMMON_TLDS
_DOMAIN = re.compile(rb"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}[a-z]{2,24}\b", re.IGNORECASE)

# Bitcoin — legacy P2PKH/P2SH (base58, 26-35) and bech32 (bc1...)
_BTC_LEGACY = re.compile(rb"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b")
_BTC_BECH32 = re.compile(rb"\bbc1[qp][a-z0-9]{38,58}\b")

# Ethereum — 0x + 40 hex chars
_ETH = re.compile(rb"\b0x[a-fA-F0-9]{40}\b")

# Monero — 4 or 8 prefix + 94 base58 chars
_XMR = re.compile(rb"\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")

# Windows registry key
_REGKEY = re.compile(
    rb"\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU|HKCR|HKU|HKCC)\\[A-Za-z0-9 _\\.\\-]{2,256}",
)

# Windows file path — C:\, D:\, %ENVVAR%
_WIN_PATH = re.compile(
    rb"(?:\b[A-Z]:\\|%[A-Z_]+%\\)[A-Za-z0-9 _\\.\\-]{3,256}\.(?:exe|dll|sys|bat|cmd|ps1|vbs|js|jar|scr|cpl|ocx|msi|msc|lnk|pif|reg|tmp|dat)\b",
    re.IGNORECASE,
)

# Mutex/event names (common pattern)
_MUTEX = re.compile(rb"(?:Global\\|Local\\)[A-Za-z0-9_.-]{3,128}")


def _read_bounded(path: str) -> bytes:
    size = os.path.getsize(path)
    if size == 0:
        return b""
    with open(path, "rb") as f:
        return f.read(min(size, MAX_BYTES))


def _classify_ip(ip_text: str) -> Dict[str, Any]:
    """Return {'ip': ..., 'scope': 'public'|'private'|'loopback'|'link-local'|'multicast'|'invalid'}."""
    try:
        addr = ipaddress.IPv4Address(ip_text)
    except (ipaddress.AddressValueError, ValueError):
        return {"ip": ip_text, "scope": "invalid"}
    if addr.is_loopback:
        scope = "loopback"
    elif addr.is_private:
        scope = "private"
    elif addr.is_link_local:
        scope = "link-local"
    elif addr.is_multicast:
        scope = "multicast"
    elif addr.is_unspecified or addr.is_reserved:
        scope = "reserved"
    else:
        scope = "public"
    return {"ip": str(addr), "scope": scope}


def _dedup_preserve_order(items: Iterable[str]) -> List[str]:
    seen = set()
    out: List[str] = []
    for x in items:
        if x in seen:
            continue
        seen.add(x)
        out.append(x)
    return out


def _decode(b: bytes) -> str:
    try:
        return b.decode("ascii")
    except UnicodeDecodeError:
        return b.decode("ascii", errors="replace")


def _is_plausible_domain(text: str) -> bool:
    """Reject garbage that the regex matches but that isn't a real domain."""
    if "." not in text:
        return False
    tld = text.rsplit(".", 1)[-1].lower()
    if tld not in _COMMON_TLDS:
        return False
    # Reject if it looks like a float or version number
    parts = text.split(".")
    if all(p.isdigit() for p in parts):
        return False
    if len(parts) < 2:
        return False
    # Skip domains that are just numeric except for the TLD (e.g. "1.2.com"
    # is fine, but "1.2.3.4.5.com" is more likely an IP-ish string)
    if len(parts) > 4 and sum(1 for p in parts if p.isdigit()) >= len(parts) - 1:
        return False
    return True


def extract_iocs(path: str) -> Dict[str, Any]:
    """Extract IOCs from the file at `path`. Never raises."""
    report: Dict[str, Any] = {
        "path": path,
        "size_bytes": 0,
        "truncated": False,
        "ips": [],  # list of {"ip": ..., "scope": ...}
        "domains": [],
        "urls": [],
        "emails": [],
        "bitcoin": [],
        "ethereum": [],
        "monero": [],
        "registry_keys": [],
        "file_paths": [],
        "mutexes": [],
    }
    try:
        size = os.path.getsize(path)
    except OSError as e:
        report["error"] = f"cannot stat: {e}"
        return report
    report["size_bytes"] = size
    if size > MAX_BYTES:
        report["truncated"] = True
    try:
        data = _read_bounded(path)
    except OSError as e:
        report["error"] = f"cannot read: {e}"
        return report
    if not data:
        return report

    # Also collect UTF-16LE strings -- but only from regions where odd bytes
    # are actually 0x00 (the UTF-16LE high byte for ASCII chars). Walking
    # every other byte of ASCII data produces phantom IPs and domains.
    utf16le_chunks: List[bytes] = []
    i = 0
    dlen = len(data)
    while i < dlen - 1:
        # Look for runs: printable byte at i, 0x00 at i+1
        if data[i + 1] == 0 and 0x20 <= data[i] < 0x7f:
            start = i
            while (i < dlen - 1 and data[i + 1] == 0
                   and 0x20 <= data[i] < 0x7f):
                i += 2
            end = i
            # Need at least 4 chars (8 bytes) to consider it a UTF-16LE string
            if (end - start) >= 8:
                utf16le_chunks.append(
                    bytes(data[j] for j in range(start, end, 2)))
        else:
            i += 1
    data_utf16le = b"\x00".join(utf16le_chunks)

    # Scan both the raw bytes and the utf-16-extracted ASCII
    for blob in (data, data_utf16le):
        # IPs
        for m in _IPV4.finditer(blob):
            info = _classify_ip(_decode(m.group(0)))
            if info["scope"] != "invalid":
                report["ips"].append(info)
        # URLs
        for m in _URL.finditer(blob):
            report["urls"].append(_decode(m.group(0)))
        # Emails
        for m in _EMAIL.finditer(blob):
            report["emails"].append(_decode(m.group(0)).lower())
        # Domains
        for m in _DOMAIN.finditer(blob):
            dom = _decode(m.group(0)).lower()
            if _is_plausible_domain(dom):
                report["domains"].append(dom)
        # Crypto addresses
        for m in _BTC_LEGACY.finditer(blob):
            report["bitcoin"].append(_decode(m.group(0)))
        for m in _BTC_BECH32.finditer(blob):
            report["bitcoin"].append(_decode(m.group(0)))
        for m in _ETH.finditer(blob):
            report["ethereum"].append(_decode(m.group(0)).lower())
        for m in _XMR.finditer(blob):
            report["monero"].append(_decode(m.group(0)))
        # Registry keys
        for m in _REGKEY.finditer(blob):
            report["registry_keys"].append(_decode(m.group(0)))
        # Windows file paths
        for m in _WIN_PATH.finditer(blob):
            report["file_paths"].append(_decode(m.group(0)))
        # Mutexes
        for m in _MUTEX.finditer(blob):
            report["mutexes"].append(_decode(m.group(0)))

    # Dedup
    # For IPs we dedup by "ip" field
    seen_ips = set()
    uniq_ips = []
    for info in report["ips"]:
        if info["ip"] in seen_ips:
            continue
        seen_ips.add(info["ip"])
        uniq_ips.append(info)
    report["ips"] = uniq_ips
    for key in ("domains", "urls", "emails", "bitcoin", "ethereum",
                "monero", "registry_keys", "file_paths", "mutexes"):
        report[key] = _dedup_preserve_order(report[key])

    # Derive domains from URLs
    url_domains = []
    for url in report["urls"]:
        try:
            host_part = url.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
            if host_part and _is_plausible_domain(host_part):
                url_domains.append(host_part.lower())
        except (IndexError, ValueError):
            pass
    for d in url_domains:
        if d not in report["domains"]:
            report["domains"].append(d)

    return report


def ioc_report(report: Dict[str, Any], limit_per_section: int = 50) -> str:
    """Render the IOC dict as a plain-text report."""
    lines: List[str] = []
    lines.append(f"IOC report for {report['path']}")
    lines.append(f"  Size: {report['size_bytes']} bytes"
                 + (" (truncated to 64 MiB)" if report.get("truncated") else ""))
    if report.get("error"):
        lines.append(f"  ERROR: {report['error']}")
        return "\n".join(lines)

    def _section(name: str, items: List[Any], render=str) -> None:
        if not items:
            return
        lines.append("")
        lines.append(f"{name} ({len(items)}):")
        shown = items[:limit_per_section]
        for it in shown:
            lines.append(f"  {render(it)}")
        if len(items) > limit_per_section:
            lines.append(f"  ... and {len(items) - limit_per_section} more")

    _section("IPv4 addresses", report["ips"],
             lambda x: f"{x['ip']:<16} [{x['scope']}]")
    _section("Domains", report["domains"])
    _section("URLs", report["urls"])
    _section("Email addresses", report["emails"])
    _section("Bitcoin addresses", report["bitcoin"])
    _section("Ethereum addresses", report["ethereum"])
    _section("Monero addresses", report["monero"])
    _section("Registry keys", report["registry_keys"])
    _section("Windows file paths", report["file_paths"])
    _section("Mutex/event names", report["mutexes"])

    total = (len(report["ips"]) + len(report["domains"]) + len(report["urls"])
             + len(report["emails"]) + len(report["bitcoin"]) + len(report["ethereum"])
             + len(report["monero"]) + len(report["registry_keys"])
             + len(report["file_paths"]) + len(report["mutexes"]))
    lines.append("")
    lines.append(f"Total IOCs found: {total}")
    return "\n".join(lines)
