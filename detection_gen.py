#!/usr/bin/env python3
"""Generate defensive detection artifacts from a verdict report.

Takes a verdict.build_verdict() report dict (tolerantly -- any subset
of its shape, plus a few obvious aliases) and renders shareable
detection content:

    sigma_rule(report)      Sigma YAML (status: test) selecting on
                            IOC domains / IPs / file hash, with
                            MITRE ATT&CK references when the report
                            carries them.
    yara_rule(report)       YARA rule with literal domain/IP/URL
                            strings (a file hash cannot be a YARA
                            string -- it is matched via the hash
                            module instead).
    suricata_rules(report)  Suricata alert rules, reusing
                            ioc_export.to_suricata_rules.
    write_detection_bundle(report, out_dir)
                            sigma.yml / yara.yar / suricata.rules,
                            refusing symlinked dirs/files like
                            verdict.write_report_bundle.

Indicators are pulled from report["network"] (pcap summary),
report["triage"]["indicators"] / ["detection"]["indicators"],
report["indicators"], and report["file"] hashes; each is validated
(hostname / IP / hash shape) and capped before it reaches a rule, so
a hostile indicator string cannot inject rule syntax. Defanged IOCs
(hxxp, [.]) are re-fanged for the rules themselves -- a detection
rule must contain the literal value to match it -- so treat the
generated files as containing live IOCs and handle them as text.

With no IOCs, each artifact is comment-only and says so, rather than
emitting a rule that matches nothing (or everything).

Stdlib only, Python 3.10+, Windows and Linux. Nothing here fetches,
resolves, or connects to any indicator.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import ioc_export

_MAX_INDICATORS = 50
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
_ATTACK_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

_LEVELS = {"malicious": "high", "suspicious": "medium",
           "no_findings": "low", "unknown": "low"}


# --------------------------------------------------------------------------
# Indicator extraction (tolerant, validated, capped)
# --------------------------------------------------------------------------

def _refang(value: str) -> str:
    text = value.strip()
    text = re.sub(r"^hxxps://", "https://", text, flags=re.IGNORECASE)
    text = re.sub(r"^hxxp://", "http://", text, flags=re.IGNORECASE)
    return text.replace("[.]", ".").replace("(.)", ".")


def _clean_items(value: Any) -> list[str]:
    """String items from a list/tuple; a bare string is one item.
    Dict items contribute their obvious value fields (dns_queries,
    http_requests, tls_sni shapes)."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if not isinstance(value, (list, tuple)):
        return []
    items: list[str] = []
    for item in value:
        if isinstance(item, str):
            items.append(item)
        elif isinstance(item, dict):
            for key in ("domain", "host", "hostname", "query", "name",
                        "sni", "ip", "address", "url", "value"):
                if isinstance(item.get(key), str) and item[key]:
                    items.append(item[key])
                    break
    return items


def _valid_domain(value: str) -> str | None:
    candidate = _refang(value).rstrip(".").lower()
    if any(ch.isspace() or ord(ch) < 0x20 for ch in candidate):
        return None
    return candidate if _HOSTNAME_RE.match(candidate) else None


def _valid_ip(value: str) -> str | None:
    candidate = _refang(value)
    # Strip a :port suffix from host:port shapes (not IPv6 literals).
    if candidate.count(":") == 1 and not candidate.startswith("["):
        candidate = candidate.rsplit(":", 1)[0]
    candidate = candidate.strip("[]")
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if address.is_unspecified or address.is_multicast:
        return None
    return str(address)


def _valid_url(value: str) -> str | None:
    candidate = _refang(value)
    if len(candidate) > 500 or any(
            ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F
            for ch in candidate):
        return None
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    return candidate


def _dedupe_capped(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            result.append(value)
            if len(result) >= _MAX_INDICATORS:
                break
    return result


def extract_iocs(report: Any) -> dict:
    """Validated IOCs from a verdict report: {domains, ips, urls,
    hashes {sha256/md5/sha1}, attack [{id, name}], verdict, name}."""
    report = report if isinstance(report, dict) else {}
    network = report.get("network") if isinstance(report.get("network"), dict) else {}
    triage = report.get("triage") if isinstance(report.get("triage"), dict) else {}
    detection = triage.get("detection") if isinstance(triage.get("detection"), dict) else {}
    indicator_dicts = [
        d for d in (report.get("indicators"), report.get("iocs"),
                    triage.get("indicators"), detection.get("indicators"))
        if isinstance(d, dict)]

    raw_domains: list[str] = []
    raw_ips: list[str] = []
    raw_urls: list[str] = []
    for source in (network, *indicator_dicts):
        raw_domains += _clean_items(source.get("domains"))
        raw_domains += _clean_items(source.get("network_domains"))
        raw_domains += _clean_items(source.get("dns_queries"))
        raw_domains += _clean_items(source.get("tls_sni"))
        raw_ips += _clean_items(source.get("ips"))
        raw_ips += _clean_items(source.get("network_hosts"))
        raw_ips += _clean_items(source.get("hosts"))
        raw_urls += _clean_items(source.get("urls"))
    for request in _clean_items(network.get("http_requests")):
        host = _valid_domain(request) or _valid_ip(request)
        if host:
            (raw_ips if _valid_ip(request) else raw_domains).append(host)
    for url in list(raw_urls):
        host = urlparse(_refang(url)).hostname or ""
        if _valid_ip(host):
            raw_ips.append(host)
        elif _valid_domain(host):
            raw_domains.append(host)

    domains = _dedupe_capped(
        [d for d in (_valid_domain(v) for v in raw_domains) if d])
    ips = _dedupe_capped([i for i in (_valid_ip(v) for v in raw_ips) if i])
    urls = _dedupe_capped([u for u in (_valid_url(v) for v in raw_urls) if u])

    file_info = report.get("file") if isinstance(report.get("file"), dict) else {}
    hashes: dict[str, str] = {}
    hash_sources = [file_info, report,
                    file_info.get("hashes") if isinstance(
                        file_info.get("hashes"), dict) else {}]
    for algo in ("sha256", "sha1", "md5"):
        for source in hash_sources:
            value = source.get(algo)
            if isinstance(value, str) and _HASH_RE.match(value.strip()):
                hashes[algo] = value.strip().lower()
                break

    attack: list[dict] = []
    seen_attack: set[str] = set()

    def add_attack(entry: Any) -> None:
        if isinstance(entry, dict):
            tech_id, name = str(entry.get("id") or ""), str(entry.get("name") or "")
        elif isinstance(entry, str):
            tech_id, name = entry.strip(), ""
        else:
            return
        tech_id = tech_id.strip().upper()
        if _ATTACK_ID_RE.match(tech_id) and tech_id not in seen_attack:
            seen_attack.add(tech_id)
            attack.append({"id": tech_id, "name": name[:120]})

    for entry in _clean_items(report.get("attack_techniques")):
        add_attack(entry)
    if isinstance(report.get("attack_techniques"), (list, tuple)):
        for entry in report["attack_techniques"]:
            add_attack(entry)
    for finding in report.get("findings") or []:
        if isinstance(finding, dict):
            for entry in finding.get("attack") or []:
                add_attack(entry)

    verdict = str(report.get("verdict") or "unknown").strip().lower()
    if verdict not in _LEVELS:
        verdict = "unknown"
    name = file_info.get("name") or file_info.get("file_name") or ""
    return {
        "domains": domains, "ips": ips, "urls": urls, "hashes": hashes,
        "attack": attack[:20], "verdict": verdict,
        "name": str(name)[:200],
    }


def _has_iocs(iocs: dict) -> bool:
    return bool(iocs["domains"] or iocs["ips"] or iocs["urls"]
                or iocs["hashes"])


def _yaml_str(value: str) -> str:
    """Double-quoted YAML scalar; JSON string escaping is valid YAML."""
    return json.dumps(str(value), ensure_ascii=True)


def _attack_url(tech_id: str) -> str:
    return "https://attack.mitre.org/techniques/" + tech_id.replace(".", "/") + "/"


# --------------------------------------------------------------------------
# Sigma
# --------------------------------------------------------------------------

def sigma_rule(report: dict) -> str:
    """Sigma YAML (status: test) for the report's IOCs, or a
    comment-only file when the report carries no IOCs."""
    iocs = extract_iocs(report)
    if not _has_iocs(iocs):
        return ("# WickedVmSandbox: no IOCs in this report, so no Sigma "
                "rule was generated.\n"
                "# (A rule with no selection would match nothing -- or, "
                "worse, everything.)\n")
    label = iocs["name"] or (iocs["hashes"].get("sha256", "")[:12]
                             or "sandbox sample")
    level = _LEVELS[iocs["verdict"]]
    if iocs["verdict"] == "unknown":
        level = "medium"  # IOCs exist even though the verdict is open
    if iocs["domains"]:
        logsource = "    category: dns_query"
    elif iocs["ips"]:
        logsource = "    category: network_connection"
    else:
        logsource = "    category: process_creation"
    lines = [
        f"title: {_yaml_str('WickedVmSandbox IOC detection: ' + label)}",
        f"id: {uuid.uuid4()}",
        "status: test",
        "description: " + _yaml_str(
            f"Generated by WickedVmSandbox from a sandbox verdict "
            f"({iocs['verdict']}). Matches IOC domains/IPs/file hash "
            f"observed for this sample. Field names follow common "
            f"Sigma taxonomy; map them to your log source and review "
            f"before deploying."),
    ]
    if iocs["attack"]:
        lines.append("references:")
        for tech in iocs["attack"]:
            lines.append(f"    - {_attack_url(tech['id'])}")
    lines += [
        "author: WickedVmSandbox",
        f"date: {datetime.now(timezone.utc).strftime('%Y/%m/%d')}",
        "logsource:",
        logsource,
        "detection:",
    ]
    if iocs["domains"]:
        lines.append("    selection_dns:")
        lines.append("        QueryName|contains:")
        lines += [f"            - {_yaml_str(d)}" for d in iocs["domains"]]
    if iocs["urls"]:
        lines.append("    selection_url:")
        lines.append("        c-uri|contains:")
        lines += [f"            - {_yaml_str(u)}" for u in iocs["urls"]]
    if iocs["ips"]:
        lines.append("    selection_ip:")
        lines.append("        DestinationIp:")
        lines += [f"            - {_yaml_str(ip)}" for ip in iocs["ips"]]
    if iocs["hashes"]:
        lines.append("    selection_hash:")
        lines.append("        Hashes|contains:")
        lines += [f"            - {_yaml_str(h)}"
                  for h in iocs["hashes"].values()]
    lines.append("    condition: 1 of selection_*")
    lines.append("falsepositives:")
    lines.append("    - Legitimate software contacting the same "
                 "infrastructure; verify before alerting on it")
    if iocs["attack"]:
        lines.append("tags:")
        lines += [f"    - attack.{tech['id'].lower()}"
                  for tech in iocs["attack"]]
    lines.append(f"level: {level}")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# YARA
# --------------------------------------------------------------------------

def _yara_escape(value: str) -> str:
    out: list[str] = []
    for char in value:
        if char == "\\":
            out.append("\\\\")
        elif char == '"':
            out.append('\\"')
        elif 0x20 <= ord(char) < 0x7F:
            out.append(char)
        else:
            for byte in char.encode("utf-8", "ignore"):
                out.append(f"\\x{byte:02x}")
    return "".join(out)


def _yara_rule_name(iocs: dict) -> str:
    stem = re.sub(r"\.[A-Za-z0-9]{1,8}$", "", iocs["name"])
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", stem).strip("_")
    if not cleaned:
        cleaned = (iocs["hashes"].get("sha256", "")[:12] or "sample")
    if cleaned[0].isdigit():
        cleaned = "sample_" + cleaned
    return ("WickedVmSandbox_" + cleaned)[:64]


def yara_rule(report: dict) -> str:
    """YARA rule for the report's IOCs, or a comment-only file when
    the report carries no IOCs. Domain/IP/URL IOCs become literal
    strings; the file hash is matched with the hash module (a hash
    of the file cannot appear as a string inside the file)."""
    iocs = extract_iocs(report)
    if not _has_iocs(iocs):
        return ("// WickedVmSandbox: no IOCs in this report, so no YARA "
                "rule was generated.\n")
    strings: list[tuple[str, str]] = []
    for index, domain in enumerate(iocs["domains"], 1):
        strings.append((f"$domain{index}", domain))
    for index, ip in enumerate(iocs["ips"], 1):
        strings.append((f"$ip{index}", ip))
    for index, url in enumerate(iocs["urls"], 1):
        strings.append((f"$url{index}", url))

    sha256 = iocs["hashes"].get("sha256")
    lines = [
        "// Generated by WickedVmSandbox from a sandbox verdict "
        f"({iocs['verdict']}).",
        "// Contains live IOC strings; handle as text, review before use.",
    ]
    if sha256:
        lines.append('import "hash"')
        lines.append("")
    lines.append(f"rule {_yara_rule_name(iocs)}")
    lines.append("{")
    lines.append("    meta:")
    lines.append('        description = "WickedVmSandbox IOC detection '
                 f'for { _yara_escape(iocs["name"] or "sandbox sample")}"')
    lines.append('        author = "WickedVmSandbox"')
    lines.append(f'        date = "{datetime.now(timezone.utc).strftime("%Y-%m-%d")}"')
    lines.append(f'        verdict = "{iocs["verdict"]}"')
    for algo, value in iocs["hashes"].items():
        lines.append(f'        {algo} = "{value}"')
    if iocs["attack"]:
        techniques = ", ".join(tech["id"] for tech in iocs["attack"])
        lines.append(f'        attack = "{techniques}"')
    if strings:
        lines.append("    strings:")
        for identifier, value in strings:
            lines.append(f'        {identifier} = '
                         f'"{_yara_escape(value)}" ascii wide nocase')
    lines.append("    condition:")
    conditions: list[str] = []
    if strings:
        conditions.append("any of them")
    if sha256:
        conditions.append(f'hash.sha256(0, filesize) == "{sha256}"')
    if not conditions:
        # Only md5/sha1 known and no strings: match on those hashes.
        for algo in ("md5", "sha1"):
            if algo in iocs["hashes"]:
                conditions.append(
                    f'hash.{algo}(0, filesize) == "{iocs["hashes"][algo]}"')
        if conditions and 'import "hash"' not in lines:
            lines.insert(2, 'import "hash"')
            lines.insert(3, "")
    lines.append("        " + " or ".join(conditions))
    lines.append("}")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Suricata
# --------------------------------------------------------------------------

def suricata_rules(report: dict) -> str:
    """Suricata alert rules for the report's network IOCs, via
    ioc_export.to_suricata_rules."""
    iocs = extract_iocs(report)
    if not iocs["domains"] and not iocs["ips"]:
        return ("# WickedVmSandbox: no network IOCs (domains/IPs) in "
                "this report, so no Suricata rules were generated.\n")
    summary = {"network_domains": iocs["domains"],
               "network_hosts": iocs["ips"]}
    try:
        return ioc_export.to_suricata_rules(summary)
    except ioc_export.IocExportError as exc:
        return (f"# WickedVmSandbox: Suricata export rejected the "
                f"indicators ({exc}); no rules generated.\n")


# --------------------------------------------------------------------------
# Bundle writer
# --------------------------------------------------------------------------

def write_detection_bundle(report: dict, out_dir: str | Path) -> dict[str, Path]:
    """Write sigma.yml / yara.yar / suricata.rules into ``out_dir``.

    Returns {"sigma": Path, "yara": Path, "suricata": Path}. Refuses
    symlinked directories/files, mirroring verdict.write_report_bundle;
    each file is written to a temporary sibling and moved into place.
    """
    directory = Path(out_dir)
    if directory.is_symlink():
        raise ValueError(
            f"refusing to write into a symlinked directory: {directory}")
    if directory.exists() and not directory.is_dir():
        raise ValueError(
            f"output path exists and is not a directory: {directory}")
    directory.mkdir(parents=True, exist_ok=True)
    if directory.is_symlink():  # planted between check and mkdir
        raise ValueError(
            f"refusing to write into a symlinked directory: {directory}")

    contents = {
        "sigma": ("sigma.yml", sigma_rule(report)),
        "yara": ("yara.yar", yara_rule(report)),
        "suricata": ("suricata.rules", suricata_rules(report)),
    }
    written: dict[str, Path] = {}
    for key, (filename, text) in contents.items():
        dest = directory / filename
        if dest.is_symlink():
            raise ValueError(f"refusing to write through a symlink: {dest}")
        handle = tempfile.NamedTemporaryFile(
            dir=directory, prefix=filename + ".", suffix=".tmp",
            mode="w", encoding="utf-8", delete=False)
        tmp_path = Path(handle.name)
        try:
            with handle:
                handle.write(text)
            if dest.is_symlink():
                raise ValueError(
                    f"refusing to write through a symlink: {dest}")
            os.replace(tmp_path, dest)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
        written[key] = dest
    return written
