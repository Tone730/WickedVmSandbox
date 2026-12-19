"""Mini fake-internet sinkhole for isolated malware-analysis VMs.

Defensive use only: point a *guest VM's* DNS at this responder so samples
that try to resolve command-and-control or download hosts get a harmless
local answer, and any HTTP request they then make lands on a tiny local
responder that logs it and returns a fixed banner.  Nothing is forwarded
anywhere; there is no upstream resolver and no proxying.

Bind guidance (read before changing defaults)
----------------------------------------------
* Default bind is ``127.0.0.1`` (loopback).  That only serves processes on
  this host -- useful for testing the sinkhole itself.
* For a guest VM, bind explicitly to the *host-only / internal adapter*
  address of the host (e.g. ``192.168.56.1`` for a VirtualBox host-only
  network) and configure the guest to use that address as its DNS server.
  Private (RFC 1918) bind addresses are allowed for exactly this reason.
* NEVER bind to a public interface.  A sinkhole answering on the real
  internet would hand fake answers to strangers.  Non-loopback,
  non-private binds (including ``0.0.0.0`` / ``::`` "all interfaces") are
  refused unless you pass ``allow_nonlocal=True`` explicitly -- and even
  then, think twice.
* DNS normally lives on port 53, which needs privilege (root/admin) on
  Windows and Linux.  The default here is the unprivileged ``5353``; pass
  ``dns_port=53`` only from an elevated shell on the isolated host, or
  forward guest port 53 to 5353 on the host-only adapter.
* HTTP defaults to ``8080`` for the same privilege reason.

Stdlib only, Python 3.10+, Windows + Linux.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import struct
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional, Union

__all__ = ["Sinkhole", "parse_dns_query", "build_dns_response", "run_sinkhole"]

# DNS record types we name in logs / handle specially.
QTYPE_NAMES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
}
_QTYPE_A = 1
_QTYPE_AAAA = 28
_CLASS_IN = 1
_TTL = 60
_HTTP_BANNER = b"WickedVmSandbox sinkhole"
# Only this subset of request headers is recorded, truncated, so a hostile
# guest cannot bloat the log with arbitrary header junk.
_LOGGED_HEADERS = ("host", "user-agent", "content-type", "content-length",
                   "referer", "accept")
_MAX_HEADER_VALUE = 512
_MAX_HTTP_BODY_DRAIN = 1024 * 1024


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


# --------------------------------------------------------------------------
# DNS packet helpers
# --------------------------------------------------------------------------

def parse_dns_query(packet: bytes) -> Optional[dict]:
    """Parse one DNS query packet.  Return a dict, or None if malformed.

    The dict carries ``id``, ``flags``, ``rd`` (recursion-desired),
    ``name``/``qname`` (dotted, no trailing dot), ``qtype``,
    ``qtype_name``, ``qclass`` and ``question`` (the raw question-section
    bytes, echoed verbatim in the response).  Never raises on bad input:
    truncated headers, missing questions, overlong/looping labels and
    compression pointers in the question all yield ``None``.
    """
    if not isinstance(packet, (bytes, bytearray)) or len(packet) < 12:
        return None
    packet = bytes(packet)
    try:
        txid, flags, qdcount, _an, _ns, _ar = struct.unpack(">HHHHHH", packet[:12])
    except struct.error:
        return None
    if qdcount < 1:
        return None

    labels: list[str] = []
    offset = 12
    total = 0
    while True:
        if offset >= len(packet):
            return None  # ran off the end mid-name
        length = packet[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0:
            # Compression pointer (or reserved bits) in a question name:
            # legitimate queries do not do this; refuse rather than chase.
            return None
        if length > 63:
            return None
        offset += 1
        if offset + length > len(packet):
            return None
        raw = packet[offset:offset + length]
        labels.append(raw.decode("utf-8", errors="replace"))
        total += length + 1
        if total > 255:
            return None
        offset += length

    if offset + 4 > len(packet):
        return None
    qtype, qclass = struct.unpack(">HH", packet[offset:offset + 4])
    offset += 4

    name = ".".join(labels)
    return {
        "id": txid,
        "flags": flags,
        "rd": bool(flags & 0x0100),
        "name": name,
        "qname": name,
        "qtype": qtype,
        "qtype_name": QTYPE_NAMES.get(qtype, str(qtype)),
        "qclass": qclass,
        "question": packet[12:offset],
    }


def _encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        raw = label.encode("utf-8", errors="replace")[:63]
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def build_dns_response(query: Union[dict, bytes], answer_ip: str = "127.0.0.1") -> bytes:
    """Build a NOERROR response for a parsed query (or raw query packet).

    ``A`` queries get ``answer_ip``; ``AAAA`` queries get ``::1``; every
    other qtype (and non-IN class) gets an empty NOERROR answer -- the
    name "exists" but has no such record, which keeps resolvers from
    retrying other servers.  Returns ``b""`` for a malformed raw packet
    (meaning: send nothing).  Raises ``ValueError`` for a bad
    ``answer_ip`` or a query dict missing required fields.
    """
    if isinstance(query, (bytes, bytearray)):
        parsed = parse_dns_query(bytes(query))
        if parsed is None:
            return b""
        query = parsed
    if not isinstance(query, dict):
        raise ValueError("query must be a dict from parse_dns_query() or raw bytes")
    try:
        txid = int(query["id"])
        qtype = int(query["qtype"])
        qclass = int(query.get("qclass", _CLASS_IN))
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"query dict missing/invalid id/qtype: {exc}") from exc

    try:
        answer = ipaddress.IPv4Address(answer_ip)
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise ValueError(f"answer_ip must be an IPv4 address, got {answer_ip!r}") from exc

    question = query.get("question")
    if not isinstance(question, (bytes, bytearray)) or not question:
        name = query.get("name") or query.get("qname") or ""
        question = _encode_name(str(name)) + struct.pack(">HH", qtype, qclass)

    # QR=1, opcode copied, AA=1, RD copied, RA=1, RCODE=0 (NOERROR).
    flags = 0x8000 | (int(query.get("flags", 0)) & 0x7800) | 0x0400 | 0x0080
    if query.get("rd"):
        flags |= 0x0100

    answer_rr = b""
    if qclass == _CLASS_IN and qtype == _QTYPE_A:
        rdata = answer.packed
        answer_rr = struct.pack(">HHHIH", 0xC00C, _QTYPE_A, _CLASS_IN, _TTL,
                                len(rdata)) + rdata
    elif qclass == _CLASS_IN and qtype == _QTYPE_AAAA:
        rdata = ipaddress.IPv6Address("::1").packed
        answer_rr = struct.pack(">HHHIH", 0xC00C, _QTYPE_AAAA, _CLASS_IN, _TTL,
                                len(rdata)) + rdata

    header = struct.pack(">HHHHHH", txid & 0xFFFF, flags, 1,
                         1 if answer_rr else 0, 0, 0)
    return header + bytes(question) + answer_rr


# --------------------------------------------------------------------------
# Bind validation
# --------------------------------------------------------------------------

# Explicitly allowed non-loopback ranges: RFC 1918 + link-local (v4),
# unique-local + link-local (v6).  ipaddress' is_private is NOT used: it
# also covers documentation/reserved ranges (192.0.2.0/24 etc.), which
# must not silently count as a safe lab bind.
_ALLOWED_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
    "fc00::/7", "fe80::/10",
))


def _is_safe_bind(ip: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    if ip.is_unspecified or ip.is_multicast:
        return False
    if ip.is_loopback:
        return True
    return any(ip.version == net.version and ip in net for net in _ALLOWED_NETWORKS)


def _validate_bind(bind: str, allow_nonlocal: bool) -> tuple[str, int]:
    """Return (host_to_bind, ip_version).  Refuse unsafe binds by default."""
    if not isinstance(bind, str) or not bind.strip():
        raise ValueError(f"bind must be an IP address string, got {bind!r}")
    bind = bind.strip()
    if bind.lower() == "localhost":
        return "127.0.0.1", 4
    try:
        ip = ipaddress.ip_address(bind)
    except ValueError as exc:
        raise ValueError(
            f"bind must be an IP literal (or 'localhost'), got {bind!r}; "
            "hostnames are refused so the sinkhole can never end up on an "
            "unexpected interface"
        ) from exc
    if not allow_nonlocal:
        if not _is_safe_bind(ip):
            raise ValueError(
                f"refusing to bind sinkhole to {bind}: only loopback "
                "(127.0.0.1 / ::1) and private host-only adapter addresses "
                "(e.g. 192.168.56.1) are allowed by default. Binding a "
                "public or all-interfaces address would serve fake DNS/HTTP "
                "answers beyond your isolated lab. Pass "
                "allow_nonlocal=True only if you truly mean it."
            )
    return bind, ip.version


def _validate_port(name: str, port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
        raise ValueError(f"{name} must be an int in 0..65535, got {port!r}")
    return port


# --------------------------------------------------------------------------
# Sinkhole
# --------------------------------------------------------------------------

class Sinkhole:
    """Threaded fake DNS + HTTP responder.  See module docstring for binds.

    ``dns_port``/``http_port`` may be 0 (ephemeral, for tests); after
    :meth:`start` they hold the actual bound ports.  Observed traffic is
    appended to :attr:`events` (list of dicts) and, if ``log_path`` is
    given, appended as JSON Lines to that file.
    """

    def __init__(self, bind: str = "127.0.0.1", dns_port: int = 5353,
                 http_port: int = 8080, log_path: Optional[Union[str, Path]] = None,
                 answer_ip: str = "127.0.0.1", allow_nonlocal: bool = False):
        self.bind = bind
        self._bind_host, self._ip_version = _validate_bind(bind, allow_nonlocal)
        self._requested_dns_port = _validate_port("dns_port", dns_port)
        self._requested_http_port = _validate_port("http_port", http_port)
        self.dns_port = self._requested_dns_port
        self.http_port = self._requested_http_port
        try:
            ipaddress.IPv4Address(answer_ip)
        except (ipaddress.AddressValueError, ValueError) as exc:
            raise ValueError(
                f"answer_ip must be an IPv4 address, got {answer_ip!r}") from exc
        self.answer_ip = answer_ip
        self.log_path = Path(log_path) if log_path is not None else None
        self.events: list[dict] = []
        self._lock = threading.Lock()
        self._running = False
        self._dns_sock: Optional[socket.socket] = None
        self._dns_thread: Optional[threading.Thread] = None
        self._http_server: Optional[ThreadingHTTPServer] = None
        self._http_thread: Optional[threading.Thread] = None

    # -- event recording ---------------------------------------------------
    def _record(self, event: dict) -> None:
        event = {"timestamp": _utc_now(), **event}
        with self._lock:
            self.events.append(event)
            if self.log_path is not None:
                try:
                    self.log_path.parent.mkdir(parents=True, exist_ok=True)
                    with self.log_path.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(event, default=str) + "\n")
                except OSError:
                    # Logging must never take the responder down.
                    pass

    # -- lifecycle ---------------------------------------------------------
    @property
    def running(self) -> bool:
        return self._running

    def start(self) -> "Sinkhole":
        if self._running:
            return self
        family = socket.AF_INET6 if self._ip_version == 6 else socket.AF_INET
        dns_sock = socket.socket(family, socket.SOCK_DGRAM)
        # Windows: exclusive bind (no hijack via SO_REUSEADDR).  Elsewhere
        # SO_REUSEADDR permits the connected-socket reply fallback below
        # to co-bind this port in restricted sandboxes.
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            dns_sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            dns_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            dns_sock.bind((self._bind_host, self._requested_dns_port))
        except OSError:
            dns_sock.close()
            raise
        dns_sock.settimeout(0.2)
        self.dns_port = dns_sock.getsockname()[1]

        sinkhole = self

        class _Handler(BaseHTTPRequestHandler):
            server_version = "WickedVmSandboxSinkhole"
            sys_version = ""
            protocol_version = "HTTP/1.0"

            def _handle(self) -> None:
                headers = {}
                for key, value in self.headers.items():
                    if key.lower() in _LOGGED_HEADERS:
                        headers[key.lower()] = value[:_MAX_HEADER_VALUE]
                # Drain (bounded) request body so POSTs don't wedge.
                try:
                    remaining = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    remaining = 0
                remaining = max(0, min(remaining, _MAX_HTTP_BODY_DRAIN))
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                sinkhole._record({
                    "type": "http_request",
                    "client_ip": self.client_address[0],
                    "client_port": self.client_address[1],
                    "method": self.command,
                    "host": headers.get("host", ""),
                    "path": self.path,
                    "headers": headers,
                })
                body = _HTTP_BANNER
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                if self.command != "HEAD":
                    try:
                        self.wfile.write(body)
                    except (BrokenPipeError, ConnectionResetError):
                        pass

            do_GET = _handle
            do_POST = _handle
            do_PUT = _handle
            do_DELETE = _handle
            do_HEAD = _handle
            do_PATCH = _handle
            do_OPTIONS = _handle

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass  # events list / JSONL is the log

        class _HTTPServer(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        if self._ip_version == 6:
            _HTTPServer.address_family = socket.AF_INET6
        try:
            http_server = _HTTPServer((self._bind_host, self._requested_http_port),
                                      _Handler)
        except OSError:
            dns_sock.close()
            raise
        self.http_port = http_server.server_address[1]

        self._dns_sock = dns_sock
        self._http_server = http_server
        self._running = True
        self._dns_thread = threading.Thread(
            target=self._dns_loop, name="sinkhole-dns", daemon=True)
        self._dns_thread.start()
        self._http_thread = threading.Thread(
            target=http_server.serve_forever, kwargs={"poll_interval": 0.1},
            name="sinkhole-http", daemon=True)
        self._http_thread.start()
        return self

    def stop(self) -> None:
        if not self._running:
            return
        self._running = False
        if self._http_server is not None:
            self._http_server.shutdown()
            self._http_server.server_close()
            self._http_server = None
        if self._dns_sock is not None:
            try:
                self._dns_sock.close()
            except OSError:
                pass
            self._dns_sock = None
        for thread in (self._dns_thread, self._http_thread):
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=2.0)
        self._dns_thread = None
        self._http_thread = None

    def __enter__(self) -> "Sinkhole":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()

    # -- DNS loop ----------------------------------------------------------
    def _dns_loop(self) -> None:
        sock = self._dns_sock
        assert sock is not None
        while self._running:
            try:
                packet, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break  # socket closed by stop()
            try:
                query = parse_dns_query(packet)
                if query is None:
                    self._record({
                        "type": "dns_malformed",
                        "client_ip": addr[0],
                        "client_port": addr[1],
                        "size": len(packet),
                    })
                    continue
                # Record before replying so a client that has the answer
                # can rely on the event already being logged.
                self._record({
                    "type": "dns_query",
                    "client_ip": addr[0],
                    "client_port": addr[1],
                    "name": query["name"],
                    "qtype": query["qtype"],
                    "qtype_name": query["qtype_name"],
                })
                response = build_dns_response(query, self.answer_ip)
                if response:
                    self._send_dns_response(sock, response, addr)
            except Exception:
                # A hostile/garbled packet must never kill the responder.
                continue

    def _send_dns_response(self, sock: socket.socket, response: bytes,
                           addr: tuple) -> None:
        try:
            sock.sendto(response, addr)
            return
        except PermissionError:
            pass
        # Some restricted sandboxes deny unconnected UDP sendto() while
        # allowing connected send().  Fall back to a short-lived connected
        # socket co-bound to the DNS port so the reply's source port still
        # matches what the client queried.  Normal hosts never take this
        # path; if the co-bind is refused, the reply is simply dropped.
        family = socket.AF_INET6 if self._ip_version == 6 else socket.AF_INET
        tmp = socket.socket(family, socket.SOCK_DGRAM)
        try:
            tmp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                tmp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            tmp.bind((self._bind_host, self.dns_port))
            tmp.connect(addr[:2])
            tmp.send(response)
        except OSError:
            pass
        finally:
            tmp.close()


def run_sinkhole(duration_s: Optional[float] = None, **kwargs: Any) -> Sinkhole:
    """Run a sinkhole blocking for ``duration_s`` seconds (None = until Ctrl-C).

    Extra keyword arguments are passed to :class:`Sinkhole`.  Returns the
    (stopped) sinkhole so callers can inspect ``.events`` afterwards.
    """
    if duration_s is not None and duration_s < 0:
        raise ValueError(f"duration_s must be >= 0 or None, got {duration_s!r}")
    sinkhole = Sinkhole(**kwargs)
    sinkhole.start()
    print(f"sinkhole DNS  udp://{sinkhole.bind}:{sinkhole.dns_port} "
          f"(A -> {sinkhole.answer_ip})")
    print(f"sinkhole HTTP http://{sinkhole.bind}:{sinkhole.http_port}/")
    try:
        if duration_s is None:
            while True:
                time.sleep(0.5)
        else:
            time.sleep(duration_s)
    except KeyboardInterrupt:
        print("sinkhole stopped (Ctrl-C)")
    finally:
        sinkhole.stop()
    return sinkhole


if __name__ == "__main__":  # pragma: no cover - manual lab use
    run_sinkhole()
