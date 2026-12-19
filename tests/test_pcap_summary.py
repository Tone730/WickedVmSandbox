import struct
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pcap_summary import format_summary_text, summarize_pcap


def _ethernet(payload, ethertype=0x0800, vlan=None):
    frame = b"\xaa" * 6 + b"\xbb" * 6
    if vlan is not None:
        frame += struct.pack(">HH", 0x8100, vlan)
    return frame + struct.pack(">H", ethertype) + payload


def _ipv4(payload, protocol, src=(10, 0, 0, 2), dst=(93, 184, 216, 34)):
    header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload),
                         1, 0, 64, protocol, 0, bytes(src), bytes(dst))
    return header + payload


def _ipv6(payload, next_header, src=b"\x20\x01\x0d\xb8" + b"\x00" * 11 + b"\x02",
          dst=b"\x20\x01\x0d\xb8" + b"\x00" * 11 + b"\x03"):
    header = struct.pack(">IHBB16s16s", 0x60000000, len(payload),
                         next_header, 64, src, dst)
    return header + payload


def _udp(payload, sport=53000, dport=53):
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def _tcp(payload, sport=44444, dport=80):
    header = struct.pack(">HHIIBBHHH", sport, dport, 1, 0, 5 << 4,
                         0x18, 8192, 0, 0)
    return header + payload


def _dns_name_wire(name):
    out = b""
    for label in name.split("."):
        out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


def _dns_query(name="evil.example.com", qtype=1):
    return (struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
            + _dns_name_wire(name) + struct.pack(">HH", qtype, 1))


def _dns_response(name="evil.example.com", answer=(203, 0, 113, 7)):
    return (struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
            + _dns_name_wire(name) + struct.pack(">HH", 1, 1)
            + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4)
            + bytes(answer))


def _tls_client_hello(sni="c2.example.net"):
    name = sni.encode("ascii")
    server_name = struct.pack(">H", 3 + len(name)) + b"\x00" \
        + struct.pack(">H", len(name)) + name
    extension = struct.pack(">HH", 0, len(server_name)) + server_name
    hello_body = (b"\x03\x03" + b"\x11" * 32          # version + random
                  + b"\x00"                            # session id
                  + struct.pack(">H", 2) + b"\x13\x01"  # cipher suites
                  + b"\x01\x00"                        # compression
                  + struct.pack(">H", len(extension)) + extension)
    handshake = b"\x01" + len(hello_body).to_bytes(3, "big") + hello_body
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def _pcap(frames, endian="<", nano=False, linktype=1):
    if endian == "<":
        magic = b"\x4d\x3c\xb2\xa1" if nano else b"\xd4\xc3\xb2\xa1"
    else:
        magic = b"\xa1\xb2\x3c\x4d" if nano else b"\xa1\xb2\xc3\xd4"
    out = magic + struct.pack(endian + "HHIIII", 2, 4, 0, 0, 262144, linktype)
    for index, frame in enumerate(frames):
        out += struct.pack(endian + "IIII", 1700000000 + index, 500,
                           len(frame), len(frame)) + frame
    return out


def _summarize(data):
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as handle:
        handle.write(data)
        path = Path(handle.name)
    try:
        return summarize_pcap(path)
    finally:
        path.unlink(missing_ok=True)


class SummarizePcapTests(unittest.TestCase):
    def test_dns_query_and_response(self):
        frames = [
            _ethernet(_ipv4(_udp(_dns_query()), 17, dst=(8, 8, 8, 8))),
            _ethernet(_ipv4(_udp(_dns_response(), sport=53, dport=53000),
                            17, src=(8, 8, 8, 8), dst=(10, 0, 0, 2))),
        ]
        summary = _summarize(_pcap(frames))
        self.assertEqual(summary["packet_count"], 2)
        self.assertEqual(summary["malformed"], 0)
        self.assertEqual(len(summary["dns_queries"]), 2)
        query = summary["dns_queries"][0]
        self.assertEqual(query["name"], "evil.example.com")
        self.assertEqual(query["qtype_name"], "A")
        self.assertFalse(query["is_response"])
        response = summary["dns_queries"][1]
        self.assertTrue(response["is_response"])
        self.assertEqual(response["answers"][0]["data"], "203.0.113.7")
        self.assertIn("evil.example.com", summary["domains"])
        self.assertIn("8.8.8.8", summary["ips"])

    def test_http_get_on_nonstandard_port(self):
        payload = (b"GET /payload.bin?id=3 HTTP/1.1\r\n"
                   b"Host: download.example.org:8080\r\n"
                   b"User-Agent: test\r\n\r\n")
        frame = _ethernet(_ipv4(_tcp(payload, dport=8080), 6))
        summary = _summarize(_pcap([frame]))
        self.assertEqual(len(summary["http_requests"]), 1)
        request = summary["http_requests"][0]
        self.assertEqual(request["method"], "GET")
        self.assertEqual(request["host"], "download.example.org:8080")
        self.assertEqual(request["uri"], "/payload.bin?id=3")
        self.assertEqual(request["dport"], 8080)
        self.assertIn("download.example.org", summary["domains"])
        self.assertEqual(summary["flows"][0]["proto"], "tcp")
        self.assertEqual(summary["flows"][0]["dport"], 8080)

    def test_tls_client_hello_sni(self):
        frame = _ethernet(_ipv4(_tcp(_tls_client_hello(), dport=443), 6))
        summary = _summarize(_pcap([frame]))
        self.assertEqual(len(summary["tls_sni"]), 1)
        self.assertEqual(summary["tls_sni"][0]["sni"], "c2.example.net")
        self.assertIn("c2.example.net", summary["domains"])

    def test_vlan_ipv6_udp_dns(self):
        frame = _ethernet(_ipv6(_udp(_dns_query("v6.example", 28)), 17),
                          ethertype=0x86DD, vlan=42)
        summary = _summarize(_pcap([frame]))
        self.assertEqual(summary["malformed"], 0)
        self.assertEqual(summary["dns_queries"][0]["qtype_name"], "AAAA")
        self.assertIn("2001:db8::2", summary["ips"])

    def test_big_endian_and_nanosecond_magics(self):
        frame = _ethernet(_ipv4(_udp(_dns_query()), 17))
        for endian, nano in ((">", False), ("<", True), (">", True)):
            summary = _summarize(_pcap([frame], endian=endian, nano=nano))
            self.assertEqual(summary["packet_count"], 1)
            self.assertEqual(len(summary["dns_queries"]), 1)

    def test_truncated_and_malformed_packets_counted_not_raised(self):
        good = _ethernet(_ipv4(_udp(_dns_query()), 17))
        truncated_ip = _ethernet(b"\x45\x00\x00")  # header cut short
        garbage = b"\x00" * 5                      # short ethernet frame
        data = _pcap([good, truncated_ip, garbage])
        # Append a record header promising bytes that never arrive.
        data += struct.pack("<IIII", 1700000100, 0, 500, 500) + b"\x00" * 10
        summary = _summarize(data)
        self.assertEqual(summary["packet_count"], 4)
        self.assertEqual(summary["malformed"], 3)
        self.assertEqual(len(summary["dns_queries"]), 1)

    def test_malformed_dns_payload_counted(self):
        bad_dns = _ethernet(_ipv4(_udp(b"\xff" * 20), 17))
        summary = _summarize(_pcap([bad_dns]))
        self.assertEqual(summary["packet_count"], 1)
        # Header parses but the question name is nonsense: either counted
        # malformed or yields no usable query -- never an exception.
        self.assertTrue(summary["malformed"] >= 1
                        or summary["dns_queries"] == [])

    def test_bad_magic_raises_value_error(self):
        with self.assertRaises(ValueError):
            _summarize(b"this is not a pcap file at all........")
        with self.assertRaises(ValueError):
            _summarize(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40)  # pcapng
        with self.assertRaises(ValueError):
            _summarize(b"\xd4\xc3")  # too short

    def test_empty_capture(self):
        summary = _summarize(_pcap([]))
        self.assertEqual(summary["packet_count"], 0)
        self.assertEqual(summary["flows"], [])
        self.assertIsNone(summary["first_timestamp"])

    def test_format_summary_text(self):
        frames = [
            _ethernet(_ipv4(_udp(_dns_query()), 17)),
            _ethernet(_ipv4(_tcp(b"POST /gate HTTP/1.1\r\nHost: x.example\r\n\r\n"), 6)),
        ]
        text = format_summary_text(_summarize(_pcap(frames)))
        self.assertIn("Packets: 2", text)
        self.assertIn("evil.example.com", text)
        self.assertIn("POST x.example/gate", text)


if __name__ == "__main__":
    unittest.main()
