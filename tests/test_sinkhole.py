import http.client
import json
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sinkhole import Sinkhole, build_dns_response, parse_dns_query, run_sinkhole


def make_query(name="evil.example.com", qtype=1, txid=0x1234, rd=True):
    flags = 0x0100 if rd else 0x0000
    header = struct.pack(">HHHHHH", txid, flags, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(label)]) + label.encode() for label in name.split(".")
    ) + b"\x00"
    return header + qname + struct.pack(">HH", qtype, 1)


def parse_response(packet):
    txid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", packet[:12])
    # skip question
    offset = 12
    while packet[offset] != 0:
        offset += packet[offset] + 1
    offset += 1 + 4
    answers = []
    for _ in range(an):
        ptr, rtype, rclass, ttl, rdlen = struct.unpack(
            ">HHHIH", packet[offset:offset + 12])
        offset += 12
        answers.append((ptr, rtype, rclass, ttl, packet[offset:offset + rdlen]))
        offset += rdlen
    return {"id": txid, "flags": flags, "qd": qd, "an": an, "answers": answers}


class TestDnsHelpers(unittest.TestCase):
    def test_parse_query(self):
        q = parse_dns_query(make_query("a.b.example", qtype=28))
        self.assertEqual(q["id"], 0x1234)
        self.assertEqual(q["name"], "a.b.example")
        self.assertEqual(q["qname"], "a.b.example")
        self.assertEqual(q["qtype"], 28)
        self.assertEqual(q["qtype_name"], "AAAA")
        self.assertEqual(q["qclass"], 1)
        self.assertTrue(q["rd"])

    def test_parse_malformed_returns_none(self):
        for bad in (b"", b"\x00" * 11, b"garbage!!",
                    struct.pack(">HHHHHH", 1, 0, 0, 0, 0, 0),          # no question
                    make_query()[:16],                                   # truncated name
                    make_query()[:-2],                                   # truncated qtype
                    struct.pack(">HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x0c" + b"\x00\x01\x00\x01"):
            self.assertIsNone(parse_dns_query(bad), bad)

    def test_build_response_a(self):
        resp = parse_response(build_dns_response(
            parse_dns_query(make_query()), "127.0.0.1"))
        self.assertEqual(resp["id"], 0x1234)
        self.assertTrue(resp["flags"] & 0x8000)          # QR
        self.assertEqual(resp["flags"] & 0x000F, 0)      # NOERROR
        self.assertEqual(resp["an"], 1)
        _ptr, rtype, rclass, _ttl, rdata = resp["answers"][0]
        self.assertEqual((rtype, rclass), (1, 1))
        self.assertEqual(socket.inet_ntoa(rdata), "127.0.0.1")

    def test_build_response_custom_answer_ip_and_raw_bytes(self):
        resp = parse_response(build_dns_response(make_query(), "192.168.56.1"))
        self.assertEqual(socket.inet_ntoa(resp["answers"][0][4]), "192.168.56.1")

    def test_build_response_aaaa_is_loopback(self):
        resp = parse_response(build_dns_response(
            make_query(qtype=28), "127.0.0.1"))
        self.assertEqual(resp["an"], 1)
        self.assertEqual(resp["answers"][0][1], 28)
        self.assertEqual(socket.inet_ntop(socket.AF_INET6, resp["answers"][0][4]), "::1")

    def test_build_response_other_qtype_empty_noerror(self):
        resp = parse_response(build_dns_response(
            make_query(qtype=15), "127.0.0.1"))  # MX
        self.assertEqual(resp["an"], 0)
        self.assertEqual(resp["flags"] & 0x000F, 0)

    def test_build_response_malformed_raw_is_empty(self):
        self.assertEqual(build_dns_response(b"\x00\x01", "127.0.0.1"), b"")

    def test_build_response_bad_answer_ip(self):
        with self.assertRaises(ValueError):
            build_dns_response(make_query(), "not-an-ip")


class TestBindValidation(unittest.TestCase):
    def test_nonlocal_bind_refused(self):
        for bind in ("8.8.8.8", "0.0.0.0", "::", "203.0.113.5", "example.com"):
            with self.assertRaises(ValueError, msg=bind):
                Sinkhole(bind=bind)

    def test_loopback_and_private_allowed(self):
        Sinkhole(bind="127.0.0.1")
        Sinkhole(bind="localhost")
        Sinkhole(bind="::1")
        Sinkhole(bind="192.168.56.1")   # host-only adapter
        Sinkhole(bind="10.0.0.5")

    def test_allow_nonlocal_explicit(self):
        Sinkhole(bind="8.8.8.8", allow_nonlocal=True)  # construct only, never start

    def test_bad_ports_and_answer_ip(self):
        with self.assertRaises(ValueError):
            Sinkhole(dns_port=70000)
        with self.assertRaises(ValueError):
            Sinkhole(http_port=-1)
        with self.assertRaises(ValueError):
            Sinkhole(answer_ip="999.1.1.1")


class TestSinkholeIntegration(unittest.TestCase):
    def test_dns_http_events_and_log_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "nested" / "sinkhole.jsonl"
            with Sinkhole(bind="127.0.0.1", dns_port=0, http_port=0,
                          log_path=log_path) as sh:
                self.assertGreater(sh.dns_port, 0)
                self.assertGreater(sh.http_port, 0)
                self.assertTrue(sh.running)

                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                    udp.settimeout(3)
                    # Connected UDP (works everywhere, incl. sandboxes that
                    # block unconnected sendto).
                    udp.connect(("127.0.0.1", sh.dns_port))
                    # Malformed packet: tolerated, no crash, no reply needed.
                    udp.send(b"\xff\xffgarbage")
                    # Valid A query still answered afterwards.
                    udp.send(make_query("c2.bad.example"))
                    data = udp.recv(65535)
                resp = parse_response(data)
                self.assertEqual(socket.inet_ntoa(resp["answers"][0][4]),
                                 "127.0.0.1")

                conn = http.client.HTTPConnection("127.0.0.1", sh.http_port,
                                                  timeout=3)
                conn.request("GET", "/payload.exe?x=1",
                             headers={"Host": "c2.bad.example",
                                      "User-Agent": "test-agent"})
                http_resp = conn.getresponse()
                body = http_resp.read()
                conn.close()
                self.assertEqual(http_resp.status, 200)
                self.assertEqual(body, b"WickedVmSandbox sinkhole")

                conn = http.client.HTTPConnection("127.0.0.1", sh.http_port,
                                                  timeout=3)
                conn.request("POST", "/upload", body=b"hello",
                             headers={"Content-Type": "text/plain"})
                self.assertEqual(conn.getresponse().status, 200)
                conn.close()

            self.assertFalse(sh.running)
            types = [e["type"] for e in sh.events]
            self.assertIn("dns_malformed", types)
            self.assertIn("dns_query", types)
            self.assertEqual(types.count("http_request"), 2)

            dns_event = next(e for e in sh.events if e["type"] == "dns_query")
            self.assertEqual(dns_event["name"], "c2.bad.example")
            self.assertEqual(dns_event["qtype_name"], "A")

            http_event = next(e for e in sh.events
                              if e["type"] == "http_request"
                              and e["method"] == "GET")
            self.assertEqual(http_event["host"], "c2.bad.example")
            self.assertEqual(http_event["path"], "/payload.exe?x=1")
            self.assertEqual(http_event["headers"]["user-agent"], "test-agent")

            logged = [json.loads(line)
                      for line in log_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual([e["type"] for e in logged], types)

    def test_start_stop_idempotent_and_restart(self):
        sh = Sinkhole(dns_port=0, http_port=0)
        sh.start()
        sh.start()  # no-op
        self.assertTrue(sh.running)
        sh.stop()
        sh.stop()   # no-op
        self.assertFalse(sh.running)
        with sh:    # restart on fresh ephemeral ports works
            self.assertGreater(sh.dns_port, 0)

    def test_run_sinkhole_short_duration(self):
        sh = run_sinkhole(0.05, dns_port=0, http_port=0)
        self.assertFalse(sh.running)


if __name__ == "__main__":
    unittest.main()
