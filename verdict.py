#!/usr/bin/env python3
"""Combine triage + scanner + network evidence into one verdict report.

This is the layer that answers "so is it bad?" -- conservatively, and
with its reasoning attached. Inputs are the dicts the existing modules
already produce (triage.triage_file, clamav_scan.scan_file,
vt_lookup.lookup_hash, malware_bazaar.lookup_hash) plus, optionally, a
pcap_summary.summarize_pcap dict and free-form run metadata. Nothing
here runs, opens, or uploads the sample; it only weighs evidence other
modules gathered.

Verdict vocabulary (deliberately no "safe"/"clean" -- absence of
evidence is not evidence of absence):

    malicious    a scanner/reputation source positively identified it
                 (ClamAV signature, MalwareBazaar corpus hit, or >=3
                 VirusTotal engines calling it malicious)
    suspicious   weaker positive signals: 1-2 VT malicious engines, VT
                 "suspicious" engines, a YARA match, or a combination
                 of strong static/network indicators
    no_findings  at least one real scanner actually examined it (ClamAV
                 ran, or VT had the hash with engine results) and
                 nothing -- scanner, triage, or network -- flagged it
                 beyond weak, below-threshold indicators. This is NOT
                 a guarantee the file is harmless.
    unknown      no scanner produced a usable result (not configured,
                 errored, hash not in any corpus) and no strong
                 indicators fired. We simply don't know.

A hash that VirusTotal/MalwareBazaar has never seen is "not_found", not
a pass: brand-new malware is exactly what isn't in a corpus yet. Only
ClamAV actually scanning the bytes, or VT returning engine results for
the hash, counts as a scanner having examined the file.

API
---
build_verdict(file_identity=None, triage=None, scanners=None,
              pcap_summary=None, run_metadata=None) -> dict
    file_identity: {name/file_name, size/size_bytes, sha256, md5, sha1,
                    type/sniffed_type/file_type, hashes:{...}} -- any
                    subset; missing pieces are filled from ``triage``.
    triage:        triage.triage_file() dict, or None.
    scanners:      {"clamav": ..., "virustotal": ..., "malwarebazaar": ...}
                   (aliases "vt"/"mb" accepted); each value is that
                   module's result dict, a generic
                   {"status": "detected"|"clean"|"skipped"|"error"|
                    "not_configured", ...} dict, or None.
    pcap_summary:  pcap_summary.summarize_pcap() dict, or None.
    run_metadata:  free-form dict (vm name, duration, exit code, ...).
    Returns the report dict: {verdict, score, reasons, findings, file,
    scanners (normalized), scanner_results (as given), triage, network,
    run, generated_at_utc, disclaimer}. findings entries are
    {source, severity, title, detail} with severity in
    info|low|medium|high|critical.

render_markdown(report) -> str
render_html(report) -> str        self-contained, everything escaped
write_report_bundle(report, output_dir) -> {"json": Path, "html": Path,
                                            "markdown": Path}
    Writes report.json / report.html / report.md. Refuses a symlinked
    output directory or symlinked report files (never writes through a
    symlink), mirroring iso9660_writer's output rule.
"""
from __future__ import annotations

import html
import ipaddress
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VERDICTS = ("malicious", "suspicious", "no_findings", "unknown")

# Score thresholds. A single hard detection is 100 by construction; the
# suspicious band starts where two medium static indicators, or one
# YARA match, or a lone VT engine land.
_MALICIOUS_SCORE = 100
_SUSPICIOUS_SCORE = 25

_DISCLAIMER = (
    "This verdict weighs only the evidence listed below. 'no_findings' "
    "means nothing examined flagged the file -- it is not a guarantee "
    "the file is harmless, and 'unknown' means no scanner produced a "
    "usable result. Keep treating the sample as hostile outside the VM."
)

# Section names that are a strong packing signal on their own.
_PACKER_SECTIONS = {"upx0", "upx1", "upx2", ".aspack", "aspack", ".petite",
                    ".nsp0", ".nsp1", ".themida", ".vmp0", ".vmp1", "mpress1"}
# Imported DLLs that are common in benign software too -- noted only in
# combination, never as a finding by themselves.
_NETWORK_DLLS = {"ws2_32.dll", "wininet.dll", "winhttp.dll", "urlmon.dll"}
_EXECUTABLE_TYPES = {"pe_exe_or_dll", "elf", "mach_o_32", "mach_o_64",
                     "mach_o_fat_or_java_class", "script_shebang"}
# Extensions that claim "document/media" -- a mismatch with an executable
# sniffed type is a classic disguise.
_DOCUMENT_EXTS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
                  ".txt", ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4"}


def _finding(findings: list[dict], source: str, severity: str,
             title: str, detail: str = "") -> None:
    findings.append({"source": source, "severity": severity,
                     "title": title, "detail": detail})


# MITRE ATT&CK mapping by finding keywords (defensive reporting: which
# adversary technique a finding resembles). Best-effort labels, not
# attribution.
_ATTACK_MAP = [
    (("injection", "hollowing", "remote thread"), "T1055", "Process Injection"),
    (("keylog", "hook"), "T1056.001", "Input Capture: Keylogging"),
    (("credential", "lsass", "mimikatz", "sekurlsa", "wallet", "login data"),
     "T1003", "OS Credential Dumping"),
    (("persistence", "run key", "scheduled task", "schtasks", "startup",
      "service create", "sc create", "cron", "systemd"),
     "T1547", "Boot or Logon Autostart Execution"),
    (("defense", "defender", "firewall", "disable", "uac", "amsi"),
     "T1562", "Impair Defenses"),
    (("shadow", "vssadmin", "ransom", "encrypted"),
     "T1490", "Inhibit System Recovery"),
    (("download", "cradle", "downloadstring", "certutil", "bitsadmin",
      "mshta", "lolbin"), "T1105", "Ingress Tool Transfer"),
    (("powershell", "encodedcommand", "-enc", "invoke-expression", "iex"),
     "T1059.001", "Command and Scripting Interpreter: PowerShell"),
    (("anti-vm", "anti-sandbox", "anti-debug", "virtualbox", "vmware",
      "debugger", "sandbox check", "evasion"),
     "T1497", "Virtualization/Sandbox Evasion"),
    (("packed", "packer", "entropy", "obfuscat", "base64"),
     "T1027", "Obfuscated Files or Information"),
    (("macro", "office", "document_open", "autoopen"),
     "T1204.002", "User Execution: Malicious File"),
    (("pdf", "javascript"), "T1204.002", "User Execution: Malicious File"),
    (("double extension", "mismatch", "disguis", "lnk", "shortcut"),
     "T1036", "Masquerading"),
    (("bare ip", "http request", "domain", "dns", "tls sni", "network"),
     "T1071", "Application Layer Protocol"),
    (("embedded pe", "embedded file", "overlay", "carved"),
     "T1027.009", "Obfuscated Files: Embedded Payloads"),
    (("sleep", "timing", "delay"), "T1497.003", "Virtualization/Sandbox Evasion: Time Based Evasion"),
    (("autorun",), "T1547.001", "Registry Run Keys / Startup Folder"),
]


def attack_for_finding(finding: dict) -> list[dict]:
    text = " ".join(str(finding.get(k) or "") for k in
                    ("title", "detail", "source")).lower()
    out, seen = [], set()
    for keywords, tech_id, name in _ATTACK_MAP:
        if tech_id in seen:
            continue
        if any(keyword in text for keyword in keywords):
            seen.add(tech_id)
            out.append({"id": tech_id, "name": name})
    return out


def defang(value) -> str:
    text = str(value)
    text = text.replace("http://", "hxxp://").replace("https://", "hxxps://")
    return text.replace(".", "[.]")


# --------------------------------------------------------------------------
# Input normalization
# --------------------------------------------------------------------------

def _normalize_identity(file_identity: dict | None,
                        triage: dict | None) -> dict:
    identity = dict(file_identity or {})
    triage = triage or {}
    hashes = {}
    for source in (triage.get("hashes") or {}, identity.get("hashes") or {}):
        if isinstance(source, dict):
            hashes.update({k: v for k, v in source.items() if v})
    for key in ("sha256", "sha1", "md5"):
        if identity.get(key):
            hashes[key] = identity[key]
    return {
        "name": identity.get("name") or identity.get("file_name")
                or identity.get("original_name") or triage.get("file_name"),
        "size_bytes": identity.get("size_bytes", identity.get("size",
                                                           triage.get("size_bytes"))),
        "sha256": hashes.get("sha256"),
        "sha1": hashes.get("sha1"),
        "md5": hashes.get("md5"),
        "type": identity.get("type") or identity.get("sniffed_type")
                or identity.get("file_type") or triage.get("sniffed_type"),
    }


def _generic_status(result: dict) -> str | None:
    """Map a generic {"status": ...} scanner dict to a normalized
    status, or None if it doesn't carry one."""
    status = str(result.get("status") or "").strip().lower().replace("-", "_")
    return {
        "detected": "detected", "malicious": "detected", "infected": "detected",
        "found": "detected",
        "clean": "no_detection", "no_detection": "no_detection",
        "ok": "no_detection", "undetected": "no_detection",
        "not_found": "not_found", "unknown_hash": "not_found",
        "skipped": "skipped", "not_run": "skipped",
        "not_configured": "not_configured", "unconfigured": "not_configured",
        "error": "error", "failed": "error",
    }.get(status)


def _normalize_scanners(scanners: dict | None) -> dict[str, dict]:
    """Normalize each scanner result to
    {status, detail, examined} where status is one of detected /
    suspicious / no_detection / not_found / error / not_configured /
    skipped / not_run, and ``examined`` means a real scan/engine result
    backs a no_detection (see module docstring)."""
    scanners = scanners or {}
    raw = {
        "clamav": scanners.get("clamav"),
        "virustotal": scanners.get("virustotal", scanners.get("vt")),
        "malwarebazaar": scanners.get("malwarebazaar",
                                      scanners.get("mb", scanners.get("malware_bazaar"))),
    }
    normalized: dict[str, dict] = {}
    for name, result in raw.items():
        if result is None:
            normalized[name] = {"status": "not_run", "detail": "not run",
                                "examined": False}
            continue
        if not isinstance(result, dict):
            normalized[name] = {"status": "error",
                                "detail": f"unrecognized result: {result!r}",
                                "examined": False}
            continue
        # Scanner-specific shapes win over the generic {"status": ...}
        # form: MalwareBazaar's status "ok" means "found in corpus",
        # which a generic reading would invert.
        specific_shape = (
            (name == "clamav" and ("available" in result or "infected" in result))
            or (name == "virustotal"
                and ("configured" in result or "malicious" in result))
            or (name == "malwarebazaar" and "found" in result)
        )
        generic = None if specific_shape else _generic_status(result)
        if generic is not None:
            detail = str(result.get("detail") or result.get("signature")
                         or result.get("error") or generic)
            normalized[name] = {
                "status": generic, "detail": detail,
                "examined": generic in ("detected", "no_detection"),
            }
            continue
        if name == "clamav":
            normalized[name] = _normalize_clamav(result)
        elif name == "virustotal":
            normalized[name] = _normalize_vt(result)
        else:
            normalized[name] = _normalize_mb(result)
    return normalized


def _normalize_clamav(result: dict) -> dict:
    if result.get("available") is False:
        return {"status": "not_configured",
                "detail": str(result.get("error") or "clamscan not available"),
                "examined": False}
    if result.get("error"):
        return {"status": "error", "detail": str(result["error"]),
                "examined": False}
    if result.get("infected"):
        return {"status": "detected",
                "detail": f"signature: {result.get('signature') or 'unknown'}",
                "examined": True}
    if result.get("infected") is False:
        return {"status": "no_detection", "detail": "clamscan found no signature",
                "examined": True}
    return {"status": "error", "detail": "clamscan result had no infected flag",
            "examined": False}


def _normalize_vt(result: dict) -> dict:
    if result.get("configured") is False:
        return {"status": "not_configured",
                "detail": str(result.get("error") or "vt_api_key not set"),
                "examined": False}
    if result.get("error"):
        return {"status": "error", "detail": str(result["error"]),
                "examined": False}
    if not result.get("found"):
        return {"status": "not_found",
                "detail": "hash not in VirusTotal corpus",
                "examined": False}
    malicious = int(result.get("malicious") or 0)
    suspicious = int(result.get("suspicious") or 0)
    total = result.get("total_engines")
    detail = (f"{malicious} malicious / {suspicious} suspicious"
              + (f" of {total} engines" if total else " engines"))
    if malicious >= 3:
        status = "detected"
    elif malicious >= 1 or suspicious >= 1:
        status = "suspicious"
    else:
        status = "no_detection"
    return {"status": status, "detail": detail, "examined": True,
            "malicious": malicious, "suspicious": suspicious}


def _normalize_mb(result: dict) -> dict:
    if result.get("error"):
        return {"status": "error", "detail": str(result["error"]),
                "examined": False}
    if result.get("found"):
        bits = [str(result[k]) for k in ("signature",) if result.get(k)]
        tags = result.get("tags") or []
        if tags:
            bits.append("tags: " + ", ".join(str(t) for t in tags[:10]))
        return {"status": "detected",
                "detail": "in MalwareBazaar corpus"
                          + (f" ({'; '.join(bits)})" if bits else ""),
                "examined": True}
    if "found" in result:
        return {"status": "not_found",
                "detail": "hash not in MalwareBazaar corpus",
                "examined": False}
    return {"status": "error", "detail": "unrecognized MalwareBazaar result",
            "examined": False}


# --------------------------------------------------------------------------
# Evidence weighing
# --------------------------------------------------------------------------

def _weigh_scanners(normalized: dict[str, dict], findings: list[dict],
                    reasons: list[str]) -> int:
    score = 0
    labels = {"clamav": "ClamAV", "virustotal": "VirusTotal",
              "malwarebazaar": "MalwareBazaar"}
    for name, result in normalized.items():
        label, status = labels[name], result["status"]
        if status == "detected":
            score += 100
            _finding(findings, name, "critical",
                     f"{label} detected the file", result["detail"])
            reasons.append(f"{label} positively detected the file ({result['detail']}).")
        elif status == "suspicious":
            points = 50 if result.get("malicious") else 30
            score += points
            _finding(findings, name, "high",
                     f"{label} engines flagged the file", result["detail"])
            reasons.append(f"{label} flag is below the hard-detection "
                           f"threshold but positive ({result['detail']}).")
        elif status == "no_detection":
            _finding(findings, name, "info",
                     f"{label}: no detection", result["detail"])
        elif status in ("not_found", "not_configured", "skipped", "error"):
            _finding(findings, name, "info",
                     f"{label}: no usable result ({status})", result["detail"])
    return score


def _weigh_triage(triage: dict | None, identity: dict,
                  findings: list[dict], reasons: list[str]) -> int:
    if not triage:
        return 0
    score = 0

    yara = triage.get("yara") or {}
    matches = yara.get("matches") or []
    if matches:
        score += 50
        _finding(findings, "triage", "high", "YARA rule match",
                 ", ".join(str(m) for m in matches[:20]))
        reasons.append(f"YARA matched: {', '.join(str(m) for m in matches[:5])}.")

    if triage.get("high_entropy"):
        score += 15
        _finding(findings, "triage", "low", "High overall entropy",
                 f"entropy {triage.get('entropy')} (packed/encrypted content "
                 "looks like this; so do some legitimate installers)")

    pe = triage.get("pe") or {}
    if pe.get("parse_error"):
        score += 10
        _finding(findings, "triage", "low", "Malformed PE header",
                 str(pe["parse_error"]))
    sections = pe.get("sections") or []
    packer = [s.get("name") for s in sections
              if str(s.get("name") or "").strip().lower() in _PACKER_SECTIONS]
    if packer:
        score += 30
        _finding(findings, "triage", "medium", "Packer section names",
                 ", ".join(str(p) for p in packer))
        reasons.append(f"PE sections look packed ({', '.join(str(p) for p in packer)}).")
    hot_sections = [s for s in sections
                    if isinstance(s.get("entropy"), (int, float))
                    and s["entropy"] > 7.2 and (s.get("raw_size") or 0) > 0]
    if hot_sections and not triage.get("high_entropy"):
        score += 15
        _finding(findings, "triage", "low", "High-entropy PE section(s)",
                 ", ".join(f"{s.get('name')} ({s.get('entropy')})"
                           for s in hot_sections[:5]))
    network_dlls = [d for d in (pe.get("imported_dlls") or [])
                    if str(d).lower() in _NETWORK_DLLS]
    if network_dlls:
        _finding(findings, "triage", "info", "Imports networking DLLs",
                 ", ".join(str(d) for d in network_dlls))

    indicators = triage.get("indicators") or {}
    urls = indicators.get("urls") or []
    ips = indicators.get("ips") or []
    if urls or ips:
        score += 10
        bits = []
        if urls:
            bits.append("URLs: " + ", ".join(str(u) for u in urls[:5]))
        if ips:
            bits.append("IPs: " + ", ".join(str(i) for i in ips[:5]))
        _finding(findings, "triage", "low",
                 "Network indicators embedded in file", "; ".join(bits))

    name = str(identity.get("name") or "")
    ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
    sniffed = identity.get("type") or triage.get("sniffed_type")
    if ext in _DOCUMENT_EXTS and sniffed in _EXECUTABLE_TYPES:
        score += 25
        _finding(findings, "triage", "medium",
                 "Extension/type mismatch",
                 f"named like a document ({ext}) but content sniffs as {sniffed}")
        reasons.append("File extension disguises executable content.")

    # Built-in detection rules (detection.py via triage). Each layer's
    # contribution is capped so one noisy layer cannot single-handedly
    # manufacture a "malicious" score -- that stays reserved for
    # scanner/reputation detections. Evasion-detection findings are
    # capped lower still: plenty of legitimate software checks its
    # environment.
    detection = triage.get("detection") or {}
    det_findings = detection.get("findings") or []
    layer_caps = {"identity": 40, "static_rules": 60, "pe_structure": 40,
                  "scripts": 60, "container": 40, "evasion_detection": 25,
                  "autorun": 40}
    per_layer: dict[str, int] = {}
    for item in det_findings:
        if not isinstance(item, dict):
            continue
        layer = str(item.get("layer") or "static_rules")
        points = item.get("score")
        points = points if isinstance(points, int) and not isinstance(points, bool) else 0
        per_layer[layer] = per_layer.get(layer, 0) + max(0, points)
        detail = str(item.get("detail") or "")
        evidence = str(item.get("evidence") or "")
        if evidence:
            detail = f"{detail} [{evidence}]" if detail else evidence
        _finding(findings, f"detection:{layer}",
                 str(item.get("severity") or "low"),
                 str(item.get("title") or item.get("rule_id") or "detection"),
                 detail)
    for layer, points in per_layer.items():
        score += min(points, layer_caps.get(layer, 40))
    strong = [f for f in det_findings if isinstance(f, dict)
              and f.get("severity") in ("high", "critical")]
    for item in strong[:3]:
        reasons.append(f"Detection rule: {item.get('title')} "
                       f"({item.get('layer')}).")
    techniques = detection.get("evasion_techniques") or []
    if techniques:
        reasons.append("Sample contains anti-VM/anti-sandbox/anti-debug "
                       "checks: " + ", ".join(str(t) for t in techniques[:6])
                       + " (detected, not assisted; legitimate software "
                       "sometimes checks its environment too).")
    return score


def _is_external_ip(value: Any) -> bool:
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        return False
    return not (address.is_private or address.is_loopback
                or address.is_link_local or address.is_multicast
                or address.is_reserved or address.is_unspecified)


def _weigh_network(pcap: dict | None, findings: list[dict],
                   reasons: list[str]) -> int:
    if not pcap:
        return 0
    score = 0
    domains = pcap.get("domains") or []
    http = pcap.get("http_requests") or []
    dns = pcap.get("dns_queries") or []
    sni = pcap.get("tls_sni") or []
    external_ips = [ip for ip in (pcap.get("ips") or []) if _is_external_ip(ip)]

    if domains or external_ips:
        _finding(findings, "network", "info", "Network activity in capture",
                 f"{len(domains)} domain(s), {len(external_ips)} external IP(s), "
                 f"{len(dns)} DNS message(s), {len(http)} HTTP request(s), "
                 f"{len(sni)} TLS SNI name(s)")
    # Plain-HTTP to a bare IP (no hostname) is a classic C2/download
    # shape; ordinary browsing almost always carries a Host name.
    bare_ip_http = []
    for request in http:
        if not isinstance(request, dict):
            continue
        host = str(request.get("host") or "").strip()
        host_ip = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        try:
            literal = ipaddress.ip_address(host_ip.strip("[]"))
            is_bare_ip = not literal.is_loopback
        except ValueError:
            is_bare_ip = False
        if not host or is_bare_ip:
            bare_ip_http.append(request)
    if bare_ip_http:
        score += 25
        examples = ", ".join(
            f"{r.get('method')} {r.get('host') or r.get('dst')}{r.get('uri')}"
            for r in bare_ip_http[:3])
        _finding(findings, "network", "medium",
                 "HTTP request(s) to a bare IP / without a hostname", examples)
        reasons.append("Sample made HTTP request(s) with no hostname, "
                       "a common C2/download pattern.")
    if len(domains) >= 20:
        score += 10
        _finding(findings, "network", "low", "Many distinct domains contacted",
                 f"{len(domains)} domains in one run")
    return score


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------

def build_verdict(file_identity: dict | None = None,
                  triage: dict | None = None,
                  scanners: dict | None = None,
                  pcap_summary: dict | None = None,
                  run_metadata: dict | None = None) -> dict:
    """Weigh the evidence and return the report dict (module docstring)."""
    identity = _normalize_identity(file_identity, triage)
    normalized = _normalize_scanners(scanners)
    findings: list[dict] = []
    reasons: list[str] = []

    score = _weigh_scanners(normalized, findings, reasons)
    score += _weigh_triage(triage, identity, findings, reasons)
    score += _weigh_network(pcap_summary, findings, reasons)

    examined_clean = any(r["status"] == "no_detection" and r["examined"]
                         for r in normalized.values())
    if score >= _MALICIOUS_SCORE:
        verdict = "malicious"
    elif score >= _SUSPICIOUS_SCORE:
        verdict = "suspicious"
        if not reasons:
            reasons.append("Combined indicators crossed the suspicious threshold.")
    elif examined_clean:
        verdict = "no_findings"
        reasons.append("At least one scanner examined the file and nothing "
                       "flagged it beyond weak, below-threshold indicators.")
    else:
        verdict = "unknown"
        reasons.append("No scanner produced a usable result (not configured, "
                       "errored, or the hash is unknown to every corpus) and "
                       "no strong indicators fired.")
        if score:
            reasons.append("Weak indicators were present but below the "
                           "suspicious threshold; without a scanner result "
                           "that is not enough to call either way.")

    # Per-layer score contributions, so the report shows WHERE the
    # score came from instead of one opaque number.
    layers: dict[str, dict] = {}
    for finding in findings:
        source = str(finding.get("source") or "unknown")
        layer = source.split(":", 1)[1] if source.startswith("detection:") else source
        entry = layers.setdefault(layer, {"findings": 0, "severities": {}})
        entry["findings"] += 1
        sev = str(finding.get("severity") or "info")
        entry["severities"][sev] = entry["severities"].get(sev, 0) + 1
    detection = (triage or {}).get("detection") or {}
    for layer, points in (detection.get("layer_scores") or {}).items():
        if layer in layers and isinstance(points, int):
            layers[layer]["score"] = points
    if verdict == "malicious":
        confidence = "high"
    elif verdict == "suspicious":
        confidence = "medium"
    elif verdict == "no_findings":
        confidence = "medium"
    else:
        confidence = "low"

    # Family/threat-name tagging from reputation sources when present.
    family_tags: list[str] = []
    raw_scanners = scanners or {}
    vt_raw = raw_scanners.get("virustotal") or raw_scanners.get("vt") or {}
    if isinstance(vt_raw, dict) and vt_raw.get("threat_label"):
        family_tags.append(f"VirusTotal: {vt_raw['threat_label']}")
    mb_raw = raw_scanners.get("malwarebazaar") or raw_scanners.get("mb") or {}
    if isinstance(mb_raw, dict):
        if mb_raw.get("signature"):
            family_tags.append(f"MalwareBazaar: {mb_raw['signature']}")
        for tag in (mb_raw.get("tags") or [])[:10]:
            family_tags.append(f"MalwareBazaar tag: {tag}")
    clam_raw = raw_scanners.get("clamav") or {}
    if isinstance(clam_raw, dict) and clam_raw.get("signature"):
        family_tags.append(f"ClamAV: {clam_raw['signature']}")
    for finding in findings:
        finding["attack"] = attack_for_finding(finding)
    attack_techniques: dict[str, str] = {}
    for finding in findings:
        for tech in finding.get("attack") or []:
            attack_techniques[tech["id"]] = tech["name"]

    return {
        "verdict": verdict,
        "family_tags": family_tags,
        "attack_techniques": [
            {"id": tid, "name": attack_techniques[tid]}
            for tid in sorted(attack_techniques)],
        "score": score,
        "confidence": confidence,
        "layers": layers,
        "evasion_techniques": detection.get("evasion_techniques") or [],
        "reasons": reasons,
        "findings": findings,
        "file": identity,
        "scanners": normalized,
        "scanner_results": scanners or {},
        "triage": triage,
        "network": pcap_summary,
        "run": run_metadata,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "disclaimer": _DISCLAIMER,
    }


# --------------------------------------------------------------------------
# Renderers
# --------------------------------------------------------------------------

def _md_escape(value: Any) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\\", "\\\\").replace("|", "\\|").replace("`", "\\`")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    return " ".join(text.splitlines())


def render_markdown(report: dict) -> str:
    file_info = report.get("file") or {}
    lines = [
        f"# Sandbox verdict: {report.get('verdict', 'unknown')}",
        "",
        f"- File: {_md_escape(file_info.get('name') or 'unknown')}",
        f"- Size: {_md_escape(file_info.get('size_bytes'))} bytes",
        f"- Type: {_md_escape(file_info.get('type') or 'unknown')}",
        f"- SHA-256: `{_md_escape(file_info.get('sha256') or 'unknown')}`",
    ]
    if file_info.get("md5"):
        lines.append(f"- MD5: `{_md_escape(file_info['md5'])}`")
    lines += [f"- Score: {_md_escape(report.get('score'))}",
              f"- Generated: {_md_escape(report.get('generated_at_utc'))}",
              "", "## Reasons", ""]
    lines += [f"- {_md_escape(r)}" for r in report.get("reasons") or []] \
        or ["- (none recorded)"]
    if report.get("confidence"):
        lines.insert(lines.index("## Reasons") - 1,
                     f"- Confidence: {_md_escape(report.get('confidence'))}")
    layers = report.get("layers") or {}
    if layers:
        lines += ["", "## Detection layers", "",
                  "| Layer | Findings | Score | Severities |",
                  "|---|---|---|---|"]
        for layer in sorted(layers):
            entry = layers[layer] if isinstance(layers[layer], dict) else {}
            sevs = ", ".join(f"{k}:{v}" for k, v in
                             sorted((entry.get("severities") or {}).items()))
            lines.append(f"| {_md_escape(layer)} | {_md_escape(entry.get('findings'))} "
                         f"| {_md_escape(entry.get('score', ''))} | {_md_escape(sevs)} |")
    techniques = report.get("evasion_techniques") or []
    if techniques:
        lines += ["", "## Anti-VM / anti-sandbox checks detected in sample", ""]
        lines += [f"- {_md_escape(t)}" for t in techniques]
        lines.append("")
        lines.append("_Detected and reported only. Legitimate software "
                     "sometimes checks its environment; weigh with the "
                     "other findings._")
    if report.get("family_tags"):
        lines += ["", "## Family / threat tags", ""]
        lines += [f"- {_md_escape(t)}" for t in report["family_tags"]]
    if report.get("attack_techniques"):
        lines += ["", "## MITRE ATT&CK techniques (mapped from findings)", ""]
        lines += [f"- {_md_escape(t.get('id'))} {_md_escape(t.get('name'))}"
                  for t in report["attack_techniques"]
                  if isinstance(t, dict)]
    run_meta = report.get("run") or {}
    timeline = run_meta.get("timeline") if isinstance(run_meta, dict) else None
    if timeline:
        lines += ["", "## Event timeline", ""]
        for event in timeline:
            if isinstance(event, dict):
                lines.append(f"- {_md_escape(event.get('t'))} "
                             f"{_md_escape(event.get('event'))}")
    lines += ["", "## Findings", ""]
    findings = report.get("findings") or []
    if findings:
        lines += ["| Severity | Source | Finding | Detail |",
                  "|---|---|---|---|"]
        for finding in findings:
            lines.append(
                f"| {_md_escape(finding.get('severity'))} "
                f"| {_md_escape(finding.get('source'))} "
                f"| {_md_escape(finding.get('title'))} "
                f"| {_md_escape(finding.get('detail'))} |")
    else:
        lines.append("No findings recorded.")
    lines += ["", "## Scanners", ""]
    for name, result in (report.get("scanners") or {}).items():
        if isinstance(result, dict):
            lines.append(f"- {_md_escape(name)}: {_md_escape(result.get('status'))}"
                         f" -- {_md_escape(result.get('detail'))}")
    network = report.get("network")
    if network:
        lines += ["", "## Network", "",
                  f"- Packets: {_md_escape(network.get('packet_count'))} "
                  f"({_md_escape(network.get('malformed'))} malformed)",
                  "- Domains: " + (", ".join(_md_escape(d) for d in
                                              network.get("domains") or [])
                                    or "none"),
                  "- IPs: " + (", ".join(_md_escape(i) for i in
                                          network.get("ips") or []) or "none")]
        for request in (network.get("http_requests") or [])[:20]:
            if isinstance(request, dict):
                lines.append(f"- HTTP {_md_escape(request.get('method'))} "
                             f"{_md_escape(request.get('host'))}"
                             f"{_md_escape(request.get('uri'))}")
    run = report.get("run")
    if run:
        lines += ["", "## Run", ""]
        lines += [f"- {_md_escape(k)}: {_md_escape(v)}"
                  for k, v in run.items()]
    lines += ["", f"_{_md_escape(report.get('disclaimer') or _DISCLAIMER)}_", ""]
    return "\n".join(lines)


_HTML_STYLE = """
body { font-family: system-ui, sans-serif; margin: 2rem; color: #1a1a1a; background: #fafafa; }
h1 { font-size: 1.3rem; }
.verdict { font-size: 2rem; font-weight: bold; }
.verdict.malicious { color: #b00020; }
.verdict.suspicious { color: #b26a00; }
.verdict.no_findings { color: #1a7a1a; }
.verdict.unknown { color: #555; }
table { border-collapse: collapse; width: 100%; margin: 1rem 0; }
th, td { border: 1px solid #ddd; padding: 0.4rem 0.6rem; text-align: left; font-size: 0.9rem; }
th { background: #eee; }
code { background: #eee; padding: 0.1rem 0.3rem; border-radius: 3px; word-break: break-all; }
.sev-critical, .sev-high { color: #b00020; font-weight: bold; }
.sev-medium { color: #b26a00; }
.empty { color: #888; font-style: italic; }
"""


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def render_html(report: dict) -> str:
    """Render a verdict report as a themed HTML page.

    Uses report_style.py so the verdict bundle, the dashboard, and the
    triage HTML report all share one visual design system (dark/light
    theme, card layout, pills, typography)."""
    import report_style as _rs  # local import avoids a circular at module load

    verdict = report.get("verdict") if report.get("verdict") in VERDICTS else "unknown"
    file_info = report.get("file") or {}
    verdict_kind = {"malicious": "bad", "suspicious": "warn",
                    "no_findings": "ok", "unknown": "muted"}[verdict]
    score = report.get("score") or 0
    try:
        score_int = int(score)
    except (TypeError, ValueError):
        score_int = 0
    ring_pct = max(0, min(100, score_int))
    ring_color = ("var(--bad)" if score_int >= 100 else
                  "var(--warn)" if score_int >= 50 else
                  "var(--accent)" if score_int > 0 else "var(--ok)")

    def _row(label: str, value: Any) -> str:
        if value is None or value == "":
            value_html = '<span class="empty" style="padding:0;background:none;border:none;text-align:left">unknown</span>'
        else:
            value_html = _esc(value)
        return f"<dt>{_esc(label)}</dt><dd>{value_html}</dd>"

    hero = f"""
    <div class="panel" style="display:grid;grid-template-columns:1fr auto;gap:1.5rem;align-items:center;margin-bottom:1.5rem">
      <div>
        <h2 style="font-family:var(--mono);color:var(--text-strong);font-size:1.05rem;margin:0 0 0.3rem;text-transform:none;letter-spacing:0;word-break:break-all">{_esc(file_info.get('name') or 'unknown')}</h2>
        <div style="color:var(--muted);font-size:0.82rem;font-family:var(--mono);margin-bottom:0.7rem">{_esc(file_info.get('size_bytes'))} bytes &middot; {_esc(file_info.get('type') or 'unknown')}</div>
        <div style="color:var(--muted);font-size:0.75rem;font-family:var(--mono);word-break:break-all">{_esc(file_info.get('sha256') or '')}</div>
      </div>
      <div style="display:flex;flex-direction:column;align-items:center;gap:0.3rem;min-width:140px">
        <div style="--size:110px;--thickness:10px;width:var(--size);height:var(--size);border-radius:50%;
                    display:inline-flex;align-items:center;justify-content:center;position:relative;
                    background:conic-gradient({ring_color} calc({ring_pct} * 1%),var(--surface-2) 0)">
          <div style="position:absolute;inset:10px;border-radius:50%;background:var(--surface)"></div>
          <div style="position:relative;z-index:1;font-family:var(--mono);font-weight:700;font-size:1.7rem;color:var(--text-strong);letter-spacing:-0.02em">{_esc(score_int)}<span style="font-size:1rem;color:var(--muted);font-weight:500">/100</span></div>
        </div>
        <div>{_rs.pill(verdict.upper(), verdict_kind)}</div>
        <div style="color:var(--muted);font-size:0.72rem;font-family:var(--mono)">confidence: {_esc(report.get('confidence') or 'unknown')}</div>
      </div>
    </div>"""

    identity_kv = (
        _row("File", file_info.get('name'))
        + _row("Size", f"{file_info.get('size_bytes')} bytes" if file_info.get('size_bytes') else None)
        + _row("Type", file_info.get('type'))
        + _row("SHA-256", file_info.get('sha256'))
        + _row("Generated", report.get('generated_at_utc'))
    )
    identity_panel = f'<div class="panel"><dl class="kv">{identity_kv}</dl></div>'

    reasons_items = "".join(f"<li>{_esc(r)}</li>" for r in report.get("reasons") or []) \
        or '<li class="empty" style="padding:0;background:none;border:none;text-align:left">none recorded</li>'
    reasons_panel = f'<div class="panel"><ul style="margin:0;padding-left:1.2rem">{reasons_items}</ul></div>'

    findings = report.get("findings") or []
    finding_rows = "".join(
        f'<tr><td class="sev-{_esc(f.get("severity"))}">{_esc(f.get("severity"))}</td>'
        f"<td>{_esc(f.get('source'))}</td><td>{_esc(f.get('title'))}</td>"
        f"<td class=\"prose\">{_esc(f.get('detail'))}</td></tr>"
        for f in findings if isinstance(f, dict)
    )
    findings_html = (f'<table class="sl"><thead><tr><th>Severity</th><th>Source</th>'
                     f'<th>Finding</th><th>Detail</th></tr></thead><tbody>{finding_rows}</tbody></table>'
                     if finding_rows else '<div class="empty">No findings recorded.</div>')

    def _scanner_status_pill(status: str) -> str:
        kind = {"detection": "bad", "no_detection": "ok", "error": "warn",
                "not_configured": "muted", "not_examined": "muted"}.get(status, "muted")
        return _rs.pill(status, kind)

    scanner_rows = "".join(
        f"<tr><td>{_esc(name)}</td><td>{_scanner_status_pill(str(result.get('status')))}</td>"
        f"<td class=\"prose\">{_esc(result.get('detail'))}</td></tr>"
        for name, result in (report.get("scanners") or {}).items()
        if isinstance(result, dict)
    )
    scanners_html = (f'<table class="sl"><thead><tr><th>Scanner</th><th>Status</th>'
                     f'<th>Detail</th></tr></thead><tbody>{scanner_rows}</tbody></table>'
                     if scanner_rows else '<div class="empty">No scanners run.</div>')

    # Layers table
    layers = report.get("layers") or {}
    layer_rows = "".join(
        f"<tr><td>{_esc(layer)}</td><td>{_esc(entry.get('findings'))}</td>"
        f"<td>{_esc(entry.get('score', ''))}</td><td class=\"prose\">"
        + _esc(", ".join(f"{k}:{v}" for k, v in
                         sorted((entry.get("severities") or {}).items())))
        + "</td></tr>"
        for layer, entry in sorted(layers.items()) if isinstance(entry, dict))
    layers_html = (f'<section><h2>{_rs.icon("overview")} Detection layers</h2>'
                   f'<table class="sl"><thead><tr><th>Layer</th><th>Findings</th>'
                   f'<th>Score</th><th>Severities</th></tr></thead><tbody>{layer_rows}</tbody></table></section>'
                   if layer_rows else "")

    techniques = report.get("evasion_techniques") or []
    technique_html = ""
    if techniques:
        items = "".join(f"<li>{_esc(t)}</li>" for t in techniques)
        technique_html = (f'<section><h2>{_rs.icon("bug")} Anti-VM / anti-sandbox checks</h2>'
                          f'<div class="panel"><ul style="margin:0;padding-left:1.2rem">{items}</ul>'
                          f'<p style="color:var(--muted);font-style:italic;margin:0.7rem 0 0">Detected and reported only. '
                          f'Legitimate software sometimes checks its environment.</p></div></section>')

    tags_html = ""
    if report.get("family_tags"):
        items = "".join(f"<li>{_esc(t)}</li>" for t in report["family_tags"])
        tags_html = (f'<section><h2>{_rs.icon("flag")} Family / threat tags</h2>'
                     f'<div class="panel"><ul style="margin:0;padding-left:1.2rem">{items}</ul></div></section>')

    attack_html = ""
    if report.get("attack_techniques"):
        items = "".join(f"<li><code>{_esc(t.get('id'))}</code> {_esc(t.get('name'))}</li>"
                         for t in report["attack_techniques"] if isinstance(t, dict))
        attack_html = (f'<section><h2>{_rs.icon("shield")} MITRE ATT&amp;CK techniques</h2>'
                       f'<div class="panel"><ul style="margin:0;padding-left:1.2rem">{items}</ul></div></section>')

    network_html = ""
    network = report.get("network")
    if network:
        domain_items = "".join(f"<li><code>{_esc(d)}</code></li>"
                                for d in network.get("domains") or []) \
            or '<li class="empty" style="padding:0;background:none;border:none;text-align:left">none</li>'
        ip_items = "".join(f"<li><code>{_esc(i)}</code></li>"
                            for i in network.get("ips") or []) \
            or '<li class="empty" style="padding:0;background:none;border:none;text-align:left">none</li>'
        http_items = "".join(
            f"<li>{_esc(r.get('method'))} <code>{_esc(r.get('host'))}{_esc(r.get('uri'))}</code></li>"
            for r in (network.get("http_requests") or [])[:20]
            if isinstance(r, dict)
        ) or '<li class="empty" style="padding:0;background:none;border:none;text-align:left">none</li>'
        network_html = (
            f'<section><h2>{_rs.icon("network")} Network</h2>'
            f'<div class="panel">'
            f'<p style="margin:0 0 0.7rem;color:var(--muted);font-size:0.82rem">'
            f'Packets: <b>{_esc(network.get("packet_count"))}</b>'
            f' ({_esc(network.get("malformed"))} malformed)</p>'
            f'<h3>Domains</h3><ul style="margin:0 0 0.7rem;padding-left:1.2rem">{domain_items}</ul>'
            f'<h3>IPs</h3><ul style="margin:0 0 0.7rem;padding-left:1.2rem">{ip_items}</ul>'
            f'<h3>HTTP requests</h3><ul style="margin:0;padding-left:1.2rem">{http_items}</ul>'
            f'</div></section>'
        )

    _run_meta = report.get("run") or {}
    _timeline = _run_meta.get("timeline") if isinstance(_run_meta, dict) else None
    timeline_html = ""
    if _timeline:
        items = "".join(
            f'<li><span style="color:var(--muted);font-family:var(--mono);font-size:0.72rem;margin-right:0.6rem">{_esc(e.get("t"))}</span>'
            f'<span style="font-family:var(--mono);color:var(--text-strong)">{_esc(e.get("event"))}</span></li>'
            for e in _timeline if isinstance(e, dict)
        )
        timeline_html = (f'<section><h2>{_rs.icon("clock")} Event timeline</h2>'
                         f'<div class="panel"><ul style="margin:0;padding-left:1.2rem;list-style:none">{items}</ul></div></section>')

    run_html = ""
    run = report.get("run")
    if run and isinstance(run, dict):
        rows = "".join(f"<tr><td>{_esc(k)}</td><td class=\"prose\">{_esc(v)}</td></tr>"
                        for k, v in run.items())
        if rows:
            run_html = (f'<section><h2>{_rs.icon("server")} Run</h2>'
                        f'<table class="sl"><tbody>{rows}</tbody></table></section>')

    body = (
        _rs.header_html("sandbox-lab verdict", report.get('generated_at_utc') or '')
        + hero
        + f'<section><h2>{_rs.icon("file")} File identity</h2>{identity_panel}</section>'
        + f'<section><h2>{_rs.icon("activity")} Reasons</h2>{reasons_panel}</section>'
        + layers_html + technique_html + tags_html + attack_html
        + f'<section><h2>{_rs.icon("flag")} Findings</h2>{findings_html}</section>'
        + f'<section><h2>{_rs.icon("scan")} Scanners</h2>{scanners_html}</section>'
        + network_html + run_html + timeline_html
        + f'<section><h2>{_rs.icon("shield")} Disclaimer</h2>'
        + f'<div class="panel"><p style="margin:0;color:var(--muted);font-size:0.82rem">{_esc(report.get("disclaimer") or _DISCLAIMER)}</p></div></section>'
    )

    return _rs.full_page(
        title=f"verdict: {verdict}",
        body_html=body,
        footer_note="Verdict bundle generated by lab.py check / run.",
    )


def write_report_bundle(report: dict, output_dir: str | Path) -> dict[str, Path]:
    """Write report.json/report.html/report.md into ``output_dir``.

    Refuses symlinked directories/files; each file is written to a
    temporary sibling and moved into place so readers never see a
    half-written report.
    """
    directory = Path(output_dir)
    if directory.is_symlink():
        raise ValueError(f"refusing to write into a symlinked directory: {directory}")
    if directory.exists() and not directory.is_dir():
        raise ValueError(f"output path exists and is not a directory: {directory}")
    directory.mkdir(parents=True, exist_ok=True)
    if directory.is_symlink():  # planted between check and mkdir
        raise ValueError(f"refusing to write into a symlinked directory: {directory}")

    contents = {
        "json": ("report.json",
                 json.dumps(report, indent=2, sort_keys=True,
                            ensure_ascii=False, default=str) + "\n"),
        "html": ("report.html", render_html(report)),
        "markdown": ("report.md", render_markdown(report)),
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
                raise ValueError(f"refusing to write through a symlink: {dest}")
            os.replace(tmp_path, dest)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
        written[key] = dest
    return written
