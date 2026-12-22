import http.client
import json
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from web_panel import MAX_BODY_BYTES, make_server


class PanelFixture(unittest.TestCase):
    callbacks = None  # override in subclasses / setUp

    def setUp(self):
        self.calls = []
        if self.callbacks is None:
            self.callbacks = {
                "status": lambda: {"vm": "lab<1>", "state": "running",
                                   "xss": "<script>alert(1)</script>"},
                "reports": lambda: ["report-a.json", {"name": "<b>r2</b>"}],
                "tools": lambda: [{"name": "tool-a"}],
                "layers": lambda vm: {"vm": vm, "layers": ["host-only"]},
                "check": lambda path: {"path": path, "verdict": "clean"},
                "tripwire": lambda vm, level: self.calls.append((vm, level))
                or {"vm": vm, "level": level, "done": True},
            }
        self.server = make_server("127.0.0.1", 0, self.callbacks)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05},
            daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, resp.getheader("Content-Type"), data

    def get_json(self, path):
        status, ctype, data = self.request("GET", path)
        return status, json.loads(data)

    def post_json(self, path, payload):
        status, ctype, data = self.request(
            "POST", path, body=json.dumps(payload),
            headers={"Content-Type": "application/json"})
        return status, json.loads(data)


class TestPanelPages(PanelFixture):
    def test_index_html_forms_and_escaping(self):
        status, ctype, data = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", ctype)
        page = data.decode("utf-8")
        for marker in ("WickedVmSandbox control panel", 'id="check-form"',
                       'id="layers-form"', 'id="tripwire-form"',
                       'id="tripwire-confirm"', 'id="tripwire-level"',
                       "report-a.json", "fetch("):
            self.assertIn(marker, page)
        # Dynamic values are escaped, never raw markup.
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<b>r2</b>", page)

    def test_api_status_reports_tools_layers(self):
        status, payload = self.get_json("/api/status")
        self.assertEqual(status, 200)
        self.assertEqual(payload["state"], "running")

        status, payload = self.get_json("/api/reports")
        self.assertEqual(status, 200)
        self.assertEqual(payload[0], "report-a.json")

        status, payload = self.get_json("/api/tools")
        self.assertEqual((status, payload), (200, [{"name": "tool-a"}]))

        status, payload = self.get_json("/api/layers?vm=lab1")
        self.assertEqual(status, 200)
        self.assertEqual(payload["vm"], "lab1")

    def test_layers_missing_vm_400(self):
        status, payload = self.get_json("/api/layers")
        self.assertEqual(status, 400)
        self.assertIn("error", payload)

    def test_post_check(self):
        status, payload = self.post_json("/api/check", {"path": "C:/sample.exe"})
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"path": "C:/sample.exe", "verdict": "clean"})

    def test_post_check_missing_path_400(self):
        status, payload = self.post_json("/api/check", {})
        self.assertEqual(status, 400)
        self.assertIn("error", payload)

    def test_unknown_route_404_json_no_listing(self):
        for path in ("/nope", "/api/", "/../etc/passwd", "/static/app.js"):
            status, payload = self.get_json(path)
            self.assertEqual(status, 404, path)
            self.assertIn("error", payload)


class TestTripwireGates(PanelFixture):
    def test_without_confirm_400_and_not_called(self):
        for payload in ({"vm": "lab1", "level": 1},
                        {"vm": "lab1", "level": 2, "confirm": False},
                        {"vm": "lab1", "level": 2, "confirm": "yes"}):
            status, body = self.post_json("/api/tripwire", payload)
            self.assertEqual(status, 400, payload)
            self.assertIn("error", body)
        self.assertEqual(self.calls, [])

    def test_level_1_2_with_confirm_true(self):
        status, payload = self.post_json(
            "/api/tripwire", {"vm": "lab1", "level": 2, "confirm": True})
        self.assertEqual(status, 200)
        self.assertTrue(payload["done"])
        self.assertEqual(self.calls, [("lab1", 2)])

    def test_level_3_requires_destroy_string(self):
        status, _ = self.post_json(
            "/api/tripwire", {"vm": "lab1", "level": 3, "confirm": True})
        self.assertEqual(status, 400)
        self.assertEqual(self.calls, [])

        status, payload = self.post_json(
            "/api/tripwire", {"vm": "lab1", "level": 3, "confirm": "DESTROY"})
        self.assertEqual(status, 200)
        self.assertEqual(self.calls, [("lab1", 3)])

    def test_invalid_level_and_vm_400(self):
        for payload in ({"vm": "lab1", "level": 4, "confirm": True},
                        {"vm": "lab1", "level": 0, "confirm": True},
                        {"level": 1, "confirm": True},
                        {"vm": "", "level": 1, "confirm": True}):
            status, _ = self.post_json("/api/tripwire", payload)
            self.assertEqual(status, 400, payload)
        self.assertEqual(self.calls, [])


class TestBodyLimits(PanelFixture):
    def test_invalid_json_400(self):
        status, _ctype, data = self.request(
            "POST", "/api/check", body=b"{not json",
            headers={"Content-Type": "application/json"})
        self.assertEqual(status, 400)
        self.assertIn("error", json.loads(data))

    def test_non_object_json_400(self):
        status, _ = self.post_json("/api/check", ["path"])
        self.assertEqual(status, 400)

    def test_oversized_body_400(self):
        body = json.dumps({"path": "x" * MAX_BODY_BYTES}).encode()
        self.assertGreater(len(body), MAX_BODY_BYTES)
        status, _ctype, data = self.request(
            "POST", "/api/check", body=body,
            headers={"Content-Type": "application/json"})
        self.assertEqual(status, 400)
        self.assertIn("error", json.loads(data))


class TestMissingCallbacks(PanelFixture):
    callbacks = {}

    def test_missing_callbacks_501(self):
        for path in ("/api/status", "/api/reports", "/api/tools",
                     "/api/layers?vm=lab1"):
            status, payload = self.get_json(path)
            self.assertEqual(status, 501, path)
            self.assertIn("error", payload)
        status, _ = self.post_json("/api/check", {"path": "x"})
        self.assertEqual(status, 501)
        status, _ = self.post_json(
            "/api/tripwire", {"vm": "lab1", "level": 1, "confirm": True})
        self.assertEqual(status, 501)

    def test_index_still_renders_without_callbacks(self):
        status, _ctype, data = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"not configured", data)


class TestHostValidation(unittest.TestCase):
    def test_nonloopback_refused_no_override(self):
        for host in ("0.0.0.0", "::", "192.168.1.10", "8.8.8.8", "example.com"):
            with self.assertRaises(ValueError, msg=host):
                make_server(host, 0, {})

    def test_loopback_allowed(self):
        # IPv6 availability is a property of the host OS/network stack, not
        # of web_panel.py -- a machine with IPv6 disabled (some CI runners,
        # some container sandboxes) will fail bind() with ENOSYS/EAFNOSUPPORT
        # and that is not a bug in make_server. Skip `::1` cleanly in that
        # case, same way socketserver.ThreadingHTTPServer's own tests do
        # (see CPython's Lib/test/test_socketserver.py HAVE_IPV6 guard).
        import socket as _socket
        for host in ("127.0.0.1", "localhost", "::1"):
            if host == "::1":
                try:
                    probe = _socket.socket(_socket.AF_INET6, _socket.SOCK_STREAM)
                except OSError:
                    continue
                try:
                    probe.bind(("::1", 0))
                except OSError:
                    probe.close()
                    continue
                probe.close()
            server = make_server(host, 0, {})
            try:
                self.assertGreater(server.server_address[1], 0)
            finally:
                server.server_close()

    def test_callback_error_is_500_json(self):
        def boom():
            raise RuntimeError("kaboom")
        server = make_server("127.0.0.1", 0, {"status": boom})
        thread = threading.Thread(target=server.serve_forever,
                                  kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection(
                "127.0.0.1", server.server_address[1], timeout=3)
            conn.request("GET", "/api/status")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 500)
            self.assertIn("kaboom", json.loads(resp.read())["error"])
            conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
