#!/usr/bin/env python3
"""Pure-Python classic-pcap summarizer for sandbox-lab.

Reads a packet capture taken while a sample ran in the VM (VirtualBox /
tcpdump / Wireshark export) and reduces it to the indicators a human
actually wants: flows, DNS names, HTTP requests, TLS SNI hostnames, and
the unique IPs/domains touched. Standard library only, no tshark/scapy
dependency, and it never sends anything anywhere -- it only reads the
capture file's bytes.

Robustness contract: packet *content* can never make this raise. Captures
of malware traffic are full of truncated, fragmented, and deliberately
malformed packets; those are counted in ``malformed`` and parsing moves
on. The only raise is ``ValueError`` when the file is not a classic pcap
at all (bad/short magic -- including pcapng, which is a different format
this module deliberately does not pretend to read). A missing file raises
the usual ``OSError`` from open().

Supported: both byte orders, microsecond and nanosecond timestamp
magics; Ethernet linktype (including stacked 802.1Q/802.1ad VLAN tags),
raw-IP (101), Linux cooked (113), and BSD loopback (0) linktypes;
IPv4/IPv6 (with common IPv6 extension headers and fragment awareness);
TCP/UDP; DNS over UDP or TCP port 53 (questions and A/AAAA/CNAME-style
answers, with name-compression handling); HTTP requests on *any* TCP/UDP
port when the payload actually looks like HTTP; TLS ClientHello SNI.

API
---
summarize_pcap(path) -> dict with keys:
    packet_count   packet records read (including malformed ones)
    malformed      records that were truncated or failed to parse
    total_bytes    sum of captured packet lengths
    linktype       pcap linktype number
    first_timestamp / last_timestamp   epoch seconds (float) or None
    flows          [{src, dst, sport, dport, proto, packets, bytes}]
                   directional; sport/dport are None for non-TCP/UDP or
                   fragmented traffic; bytes = captured frame bytes
    dns_queries    [{name, qtype, qtype_name, is_response, answers,
                      src, dst}]  (answers: [{name, type, data}])
    http_requests  [{method, host, uri, src, dst, sport, dport}]
    tls_sni        [{sni, src, dst, sport, dport}]
    ips            sorted unique IP addresses seen (strings)
    domains        sorted unique hostnames from DNS/HTTP/TLS
    truncated      {flows: bool, dns_queries: bool, ...} -- True where a
                   stored list hit its cap (counts above stay exact)

format_summary_text(summary) -> str   human-readable rendering.
"""
from __future__ import annotations

import ipaddress
import re
import struct
from pathlib import Path
from typing import Any

# Caps on stored detail. Counts (packet_count, flow packets/bytes) are
# always exact; only the per-item lists are bounded so a huge capture
# can't produce a huge report.
MAX_FLOWS = 1000
MAX_DNS = 500
MAX_HTTP = 500
MAX_TLS_SNI = 500
MAX_IPS = 1000
MAX_DOMAINS = 1000
MAX_ANSWERS_PER_MESSAGE = 32

# A single captured packet larger than this is treated as a corrupt
# record header rather than an allocation instruction.
_MAX_PACKET_LEN = 64 * 1024 * 1024

# magic bytes -> (struct endian prefix, timestamp fraction divisor)
_MAGICS = {
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),     # big-endian, microseconds
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),     # little-endian, microseconds
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),  # big-endian, nanoseconds
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),  # little-endian, nanoseconds
}

_LINKTYPE_NULL = 0
_LINKTYPE_ETHERNET = 1
_LINKTYPE_RAW = 101
_LINKTYPE_LINUX_SLL = 113

_PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6", 47: "gre", 50: "esp"}

_DNS_QTYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
    16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY",
}

_HTTP_METHODS = (b"GET", b"POST", b"PUT", b"DELETE", b"HEAD", b"OPTIONS",
                 b"PATCH", b"TRACE", b"CONNECT")
_HTTP_REQUEST_RE = re.compile(
    rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT) "
    rb"([^ \r\n]{1,2048}) HTTP/1\.[01]\r?\n"
)
_HOST_RE = re.compile(rb"(?im)^host:[ \t]*([^\r\n]{1,512})")


class _Malformed(Exception):
    """Internal: this packet cannot be parsed; count it and move on."""


# --------------------------------------------------------------------------
# DNS
# --------------------------------------------------------------------------

def _dns_name(message: bytes, offset: int) -> tuple[str, int]:
    """Decode a (possibly compressed) DNS name at ``offset``.

    Returns (name, offset_after_name_in_the_original_stream). Pointer
    loops and out-of-bounds labels raise _Malformed instead of looping.
    """
    labels: list[str] = []
    jumped = False
    end_offset = offset
    visited: set[int] = set()
    while True:
        if offset >= len(message):
            raise _Malformed("dns name past end of message")
        length = message[offset]
        if length == 0:
            if not jumped:
                end_offset = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(message):
                raise _Malformed("truncated dns compression pointer")
            pointer = ((length & 0x3F) << 8) | message[offset + 1]
            if pointer in visited or pointer >= len(message):
                raise _Malformed("dns compression pointer loop/range")
            visited.add(pointer)
            if not jumped:
                end_offset = offset + 2
                jumped = True
            offset = pointer
            continue
        if length & 0xC0:
            raise _Malformed("invalid dns label type")
        offset += 1
        if offset + length > len(message):
            raise _Malformed("dns label past end of message")
        labels.append(message[offset:offset + length].decode("utf-8", errors="replace"))
        offset += length
        if sum(len(label) for label in labels) > 255:
            raise _Malformed("dns name too long")
    return ".".join(labels), end_offset


def _parse_dns(payload: bytes, src: str, dst: str,
               out: list[dict], domains: set[str]) -> None:
    """Parse one DNS message; append one entry per question."""
    if len(payload) < 12:
        raise _Malformed("short dns message")
    _ident, flags, qdcount, ancount, _ns, _ar = struct.unpack_from(">HHHHHH", payload)
    is_response = bool(flags & 0x8000)
    offset = 12
    questions: list[tuple[str, int]] = []
    for _ in range(min(qdcount, 64)):
        name, offset = _dns_name(payload, offset)
        if offset + 4 > len(payload):
            raise _Malformed("truncated dns question")
        qtype, _qclass = struct.unpack_from(">HH", payload, offset)
        offset += 4
        questions.append((name, qtype))
        if name:
            domains.add(name.rstrip(".").lower())

    answers: list[dict] = []
    for _ in range(min(ancount, MAX_ANSWERS_PER_MESSAGE)):
        try:
            name, offset = _dns_name(payload, offset)
            if offset + 10 > len(payload):
                break
            rtype, _rclass, _ttl, rdlength = struct.unpack_from(">HHIH", payload, offset)
            offset += 10
            rdata = payload[offset:offset + rdlength]
            if len(rdata) < rdlength:
                break
            data: str | None = None
            if rtype == 1 and rdlength == 4:
                data = str(ipaddress.IPv4Address(rdata))
            elif rtype == 28 and rdlength == 16:
                data = str(ipaddress.IPv6Address(rdata))
            elif rtype in (2, 5, 12):  # NS / CNAME / PTR: a name
                data, _ = _dns_name(payload, offset)
                if data:
                    domains.add(data.rstrip(".").lower())
            elif rtype == 15 and rdlength > 2:  # MX: preference + name
                data, _ = _dns_name(payload, offset + 2)
                if data:
                    domains.add(data.rstrip(".").lower())
            if data is not None:
                answers.append({
                    "name": name,
                    "type": _DNS_QTYPES.get(rtype, str(rtype)),
                    "data": data,
                })
            offset += rdlength
        except _Malformed:
            break  # keep whatever answers parsed cleanly so far

    for name, qtype in questions:
        out.append({
            "name": name,
            "qtype": qtype,
            "qtype_name": _DNS_QTYPES.get(qtype, str(qtype)),
            "is_response": is_response,
            "answers": answers if is_response else [],
            "src": src,
            "dst": dst,
        })


# --------------------------------------------------------------------------
# HTTP / TLS payload sniffing
# --------------------------------------------------------------------------

def _parse_http(payload: bytes) -> tuple[str, str | None, str] | None:
    """(method, host, uri) if the payload starts with an HTTP request."""
    match = _HTTP_REQUEST_RE.match(payload)
    if not match:
        return None
    method = match.group(1).decode("ascii")
    uri = match.group(2).decode("utf-8", errors="replace")
    host = None
    host_match = _HOST_RE.search(payload, match.end(), match.end() + 8192)
    if host_match:
        host = host_match.group(1).strip().decode("utf-8", errors="replace") or None
    return method, host, uri


def _host_to_domain(host: str) -> str | None:
    host = host.strip()
    if host.startswith("["):  # IPv6 literal: not a domain
        return None
    domain = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    domain = domain.rstrip(".").lower()
    if not domain:
        return None
    try:
        ipaddress.ip_address(domain)
        return None  # bare IP, already covered by the ips list
    except ValueError:
        return domain


def _parse_tls_sni(payload: bytes) -> str | None:
    """Server Name Indication from a TLS ClientHello, or None.

    Walks record -> handshake -> ClientHello -> extensions -> SNI with
    strict bounds checks at every step; anything unexpected is simply
    "not a ClientHello we can read", never an exception.
    """
    try:
        if len(payload) < 5 or payload[0] != 0x16:  # handshake record
            return None
        record_len = struct.unpack_from(">H", payload, 3)[0]
        body = payload[5:5 + record_len]
        if len(body) < 4 or body[0] != 0x01:  # ClientHello
            return None
        hello_len = int.from_bytes(body[1:4], "big")
        hello = body[4:4 + hello_len]
        offset = 2 + 32  # client version + random
        if offset >= len(hello):
            return None
        offset += 1 + hello[offset]  # session id
        if offset + 2 > len(hello):
            return None
        offset += 2 + struct.unpack_from(">H", hello, offset)[0]  # cipher suites
        if offset >= len(hello):
            return None
        offset += 1 + hello[offset]  # compression methods
        if offset + 2 > len(hello):
            return None
        extensions_len = struct.unpack_from(">H", hello, offset)[0]
        offset += 2
        extensions_end = min(len(hello), offset + extensions_len)
        while offset + 4 <= extensions_end:
            ext_type, ext_len = struct.unpack_from(">HH", hello, offset)
            offset += 4
            ext_data = hello[offset:offset + ext_len]
            if len(ext_data) < ext_len:
                return None
            if ext_type == 0:  # server_name
                return _parse_sni_extension(ext_data)
            offset += ext_len
        return None
    except (struct.error, IndexError):
        return None


def _parse_sni_extension(data: bytes) -> str | None:
    try:
        if len(data) < 2:
            return None
        list_len = struct.unpack_from(">H", data, 0)[0]
        entries = data[2:2 + list_len]
        offset = 0
        while offset + 3 <= len(entries):
            name_type = entries[offset]
            name_len = struct.unpack_from(">H", entries, offset + 1)[0]
            offset += 3
            name = entries[offset:offset + name_len]
            if len(name) < name_len:
                return None
            if name_type == 0 and name:
                return name.decode("utf-8", errors="replace").rstrip(".").lower()
            offset += name_len
        return None
    except (struct.error, IndexError):
        return None


# --------------------------------------------------------------------------
# Packet decoding
# --------------------------------------------------------------------------

def _decode_link(linktype: int, frame: bytes) -> tuple[int, bytes]:
    """(ethertype-or-IP-version-marker, IP packet bytes). Ethertype
    0x0800/0x86DD for IP; anything else is returned as-is with the rest
    of the frame so the caller can count/skip it."""
    if linktype == _LINKTYPE_ETHERNET:
        if len(frame) < 14:
            raise _Malformed("short ethernet frame")
        ethertype = struct.unpack_from(">H", frame, 12)[0]
        offset = 14
        while ethertype in (0x8100, 0x88A8):  # VLAN tags, possibly stacked
            if offset + 4 > len(frame):
                raise _Malformed("truncated vlan tag")
            ethertype = struct.unpack_from(">H", frame, offset + 2)[0]
            offset += 4
        return ethertype, frame[offset:]
    if linktype == _LINKTYPE_RAW:
        if not frame:
            raise _Malformed("empty raw packet")
        version = frame[0] >> 4
        return (0x0800 if version == 4 else 0x86DD if version == 6 else 0), frame
    if linktype == _LINKTYPE_LINUX_SLL:
        if len(frame) < 16:
            raise _Malformed("short linux cooked frame")
        return struct.unpack_from(">H", frame, 14)[0], frame[16:]
    if linktype == _LINKTYPE_NULL:
        if len(frame) < 4:
            raise _Malformed("short loopback frame")
        family = struct.unpack_from("<I", frame, 0)[0]
        if family == 2:
            return 0x0800, frame[4:]
        if family in (10, 24, 28, 30):  # AF_INET6, various BSDs/Linux
            return 0x86DD, frame[4:]
        return 0, frame[4:]
    raise _Malformed(f"unsupported linktype {linktype}")


def _decode_ipv4(packet: bytes) -> tuple[str, str, int, bytes, bool]:
    """(src, dst, protocol, payload, fragmented)"""
    if len(packet) < 20:
        raise _Malformed("short ipv4 header")
    version, ihl = packet[0] >> 4, (packet[0] & 0x0F) * 4
    if version != 4 or ihl < 20:
        raise _Malformed("bad ipv4 version/ihl")
    if ihl > len(packet):
        raise _Malformed("ipv4 header past end of packet")
    total_length = struct.unpack_from(">H", packet, 2)[0]
    flags_frag = struct.unpack_from(">H", packet, 6)[0]
    fragmented = bool(flags_frag & 0x2000) or bool(flags_frag & 0x1FFF)
    protocol = packet[9]
    src = str(ipaddress.IPv4Address(packet[12:16]))
    dst = str(ipaddress.IPv4Address(packet[16:20]))
    end = min(len(packet), total_length) if total_length >= ihl else len(packet)
    return src, dst, protocol, packet[ihl:end], fragmented


def _decode_ipv6(packet: bytes) -> tuple[str, str, int, bytes, bool]:
    if len(packet) < 40:
        raise _Malformed("short ipv6 header")
    if packet[0] >> 4 != 6:
        raise _Malformed("bad ipv6 version")
    payload_length = struct.unpack_from(">H", packet, 4)[0]
    next_header = packet[6]
    src = str(ipaddress.IPv6Address(packet[8:24]))
    dst = str(ipaddress.IPv6Address(packet[24:40]))
    end = min(len(packet), 40 + payload_length) if payload_length else len(packet)
    payload = packet[40:end]
    fragmented = False
    # Walk the common extension headers to reach TCP/UDP.
    for _ in range(16):
        if next_header in (0, 43, 60):  # hop-by-hop, routing, dest opts
            if len(payload) < 2:
                raise _Malformed("truncated ipv6 extension header")
            following, ext_len = payload[0], (payload[1] + 1) * 8
            if ext_len > len(payload):
                raise _Malformed("ipv6 extension header past end")
            payload, next_header = payload[ext_len:], following
        elif next_header == 51:  # authentication header
            if len(payload) < 2:
                raise _Malformed("truncated ipv6 ah header")
            following, ext_len = payload[0], (payload[1] + 2) * 4
            if ext_len > len(payload):
                raise _Malformed("ipv6 ah header past end")
            payload, next_header = payload[ext_len:], following
        elif next_header == 44:  # fragment
            if len(payload) < 8:
                raise _Malformed("truncated ipv6 fragment header")
            following = payload[0]
            frag_field = struct.unpack_from(">H", payload, 2)[0]
            fragmented = bool(frag_field & 0xFFF9)
            payload, next_header = payload[8:], following
            if fragmented:
                break  # ports/payload parsing would be guesswork
        else:
            break
    return src, dst, next_header, payload, fragmented


def _decode_transport(protocol: int, payload: bytes) -> tuple[int | None, int | None, bytes]:
    """(sport, dport, application payload) for TCP/UDP; (None, None, b'')
    for anything else."""
    if protocol == 6:  # TCP
        if len(payload) < 20:
            raise _Malformed("short tcp header")
        sport, dport = struct.unpack_from(">HH", payload, 0)
        data_offset = (payload[12] >> 4) * 4
        if data_offset < 20 or data_offset > len(payload):
            raise _Malformed("bad tcp data offset")
        return sport, dport, payload[data_offset:]
    if protocol == 17:  # UDP
        if len(payload) < 8:
            raise _Malformed("short udp header")
        sport, dport, length = struct.unpack_from(">HHH", payload, 0)
        end = min(len(payload), length) if length >= 8 else len(payload)
        return sport, dport, payload[8:end]
    return None, None, b""


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------

def summarize_pcap(path: str | Path) -> dict[str, Any]:
    """Summarize a classic pcap file. See module docstring for the
    return shape and the robustness contract."""
    data = Path(path).read_bytes()
    if len(data) < 24:
        raise ValueError(f"not a pcap file (only {len(data)} bytes): {path}")
    magic = data[:4]
    if magic not in _MAGICS:
        hint = " (pcapng is not supported; export as classic pcap)" \
            if magic == b"\x0a\x0d\x0d\x0a" else ""
        raise ValueError(f"not a classic pcap file (bad magic {magic.hex()}){hint}: {path}")
    endian, fraction_divisor = _MAGICS[magic]
    _major, _minor, _thiszone, _sigfigs, _snaplen, linktype = struct.unpack_from(
        endian + "HHIIII", data, 4)

    packet_count = 0
    malformed = 0
    total_bytes = 0
    first_timestamp: float | None = None
    last_timestamp: float | None = None
    flows: dict[tuple, dict] = {}
    dns_queries: list[dict] = []
    http_requests: list[dict] = []
    tls_sni: list[dict] = []
    ips: set[str] = set()
    domains: set[str] = set()

    offset = 24
    while offset < len(data):
        if offset + 16 > len(data):
            # Truncated final record header: one malformed packet, done.
            packet_count += 1
            malformed += 1
            break
        ts_sec, ts_frac, incl_len, _orig_len = struct.unpack_from(
            endian + "IIII", data, offset)
        offset += 16
        packet_count += 1
        if incl_len > _MAX_PACKET_LEN or offset + incl_len > len(data):
            malformed += 1
            break  # cannot resynchronize to a next record
        frame = data[offset:offset + incl_len]
        offset += incl_len
        total_bytes += incl_len
        timestamp = ts_sec + ts_frac / fraction_divisor
        if first_timestamp is None:
            first_timestamp = timestamp
        last_timestamp = timestamp

        try:
            ethertype, ip_packet = _decode_link(linktype, frame)
            if ethertype == 0x0800:
                src, dst, protocol, payload, fragmented = _decode_ipv4(ip_packet)
            elif ethertype == 0x86DD:
                src, dst, protocol, payload, fragmented = _decode_ipv6(ip_packet)
            else:
                continue  # ARP etc.: a real packet, just not IP
            ips.add(src)
            ips.add(dst)
            if fragmented:
                sport = dport = None
                app_payload = b""
            else:
                sport, dport, app_payload = _decode_transport(protocol, payload)
        except _Malformed:
            malformed += 1
            continue
        except Exception:  # packet content must never raise out of here
            malformed += 1
            continue

        proto_name = _PROTO_NAMES.get(protocol, str(protocol))
        key = (src, dst, sport, dport, proto_name)
        flow = flows.get(key)
        if flow is None:
            flow = {"src": src, "dst": dst, "sport": sport, "dport": dport,
                    "proto": proto_name, "packets": 0, "bytes": 0}
            flows[key] = flow
        flow["packets"] += 1
        flow["bytes"] += incl_len

        if not app_payload:
            continue
        try:
            if protocol in (6, 17) and (sport == 53 or dport == 53):
                dns_payload = app_payload
                if protocol == 6 and len(dns_payload) >= 2:
                    # DNS-over-TCP carries a 2-byte length prefix.
                    declared = struct.unpack_from(">H", dns_payload, 0)[0]
                    if declared == len(dns_payload) - 2:
                        dns_payload = dns_payload[2:]
                _parse_dns(dns_payload, src, dst, dns_queries, domains)
            http = _parse_http(app_payload) if app_payload[:8].split(b" ")[0] in _HTTP_METHODS else None
            if http is not None:
                method, host, uri = http
                http_requests.append({
                    "method": method, "host": host, "uri": uri,
                    "src": src, "dst": dst, "sport": sport, "dport": dport,
                })
                if host:
                    domain = _host_to_domain(host)
                    if domain:
                        domains.add(domain)
            if protocol == 6:
                sni = _parse_tls_sni(app_payload)
                if sni:
                    tls_sni.append({"sni": sni, "src": src, "dst": dst,
                                    "sport": sport, "dport": dport})
                    domains.add(sni)
        except _Malformed:
            malformed += 1
        except Exception:  # see robustness contract above
            malformed += 1

    flow_list = sorted(flows.values(),
                       key=lambda f: (-f["bytes"], f["src"], f["dst"],
                                      f["sport"] or 0, f["dport"] or 0))
    sorted_ips = sorted(ips)
    sorted_domains = sorted(domains)
    return {
        "packet_count": packet_count,
        "malformed": malformed,
        "total_bytes": total_bytes,
        "linktype": linktype,
        "first_timestamp": first_timestamp,
        "last_timestamp": last_timestamp,
        "flows": flow_list[:MAX_FLOWS],
        "dns_queries": dns_queries[:MAX_DNS],
        "http_requests": http_requests[:MAX_HTTP],
        "tls_sni": tls_sni[:MAX_TLS_SNI],
        "ips": sorted_ips[:MAX_IPS],
        "domains": sorted_domains[:MAX_DOMAINS],
        "truncated": {
            "flows": len(flow_list) > MAX_FLOWS,
            "dns_queries": len(dns_queries) > MAX_DNS,
            "http_requests": len(http_requests) > MAX_HTTP,
            "tls_sni": len(tls_sni) > MAX_TLS_SNI,
            "ips": len(sorted_ips) > MAX_IPS,
            "domains": len(sorted_domains) > MAX_DOMAINS,
        },
    }


def format_summary_text(summary: dict[str, Any]) -> str:
    """Render summarize_pcap() output as plain text for a report/log."""
    lines = [
        f"Packets: {summary.get('packet_count', 0)} "
        f"({summary.get('malformed', 0)} malformed, "
        f"{summary.get('total_bytes', 0)} captured bytes)",
    ]
    flows = summary.get("flows") or []
    lines.append(f"Flows: {len(flows)}")
    for flow in flows[:20]:
        lines.append(
            f"  {flow['src']}:{flow['sport']} -> {flow['dst']}:{flow['dport']} "
            f"{flow['proto']} {flow['packets']} pkts {flow['bytes']} bytes")
    dns = summary.get("dns_queries") or []
    lines.append(f"DNS messages: {len(dns)}")
    for entry in dns[:20]:
        kind = "response" if entry.get("is_response") else "query"
        lines.append(f"  {kind} {entry.get('qtype_name')} {entry.get('name')}")
        for answer in (entry.get("answers") or [])[:5]:
            lines.append(f"    -> {answer.get('type')} {answer.get('data')}")
    http = summary.get("http_requests") or []
    lines.append(f"HTTP requests: {len(http)}")
    for entry in http[:20]:
        lines.append(f"  {entry.get('method')} {entry.get('host') or ''}{entry.get('uri')}")
    sni = summary.get("tls_sni") or []
    lines.append(f"TLS SNI: {len(sni)}")
    for entry in sni[:20]:
        name = entry.get("sni") if isinstance(entry, dict) else entry
        lines.append(f"  {name}")
    lines.append("IPs: " + (", ".join(summary.get("ips") or []) or "none"))
    lines.append("Domains: " + (", ".join(summary.get("domains") or []) or "none"))
    return "\n".join(lines) + "\n"
