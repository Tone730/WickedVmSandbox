"""Regression tests for the module security audit fixes.

Covers evidence, the HTTP clients (cape/vt/malware_bazaar/notify),
clamav_scan, audit, mcp_server, ioc_export, report_summary/dashboard/
report_html malformed-input handling, hardening, network_profiles, and
triage. HTTP is faked at each module's _open_no_redirect seam (the
no-redirect opener), never at urllib.request.urlopen.
"""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import audit
import cape_client
import clamav_scan
import dashboard_html
import evidence
import hardening
import ioc_export
import lab as lab_module
import malware_bazaar
import mcp_server
import network_profiles
import notify
import report_html
import report_summary
import triage
import vt_lookup


class FakeResponse:
    def __init__(self, payload: bytes):
        self._buf = io.BytesIO(payload)

    def read(self, size=-1):
        return self._buf.read(size)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _symlink_or_skip(test, target, link):
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        test.skipTest("symlinks not available")


# ---------------------------------------------------------------- evidence

class EvidenceSecurityTests(unittest.TestCase):
    def test_stage_rejects_path_traversal_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "sample.iso"
            source.write_bytes(b"iso")
            staging = Path(tmp) / "staging"
            for bad in ("../escape.iso", "sub/dir.iso", "..\\escape.iso",
                        "..", ".", "", "/abs.iso"):
                with self.assertRaises(evidence.EvidenceError, msg=bad):
                    evidence.stage_iso_readonly(source, staging, name=bad)
            self.assertFalse((Path(tmp) / "escape.iso").exists())

    def test_stage_refuses_symlink_dest(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "sample.iso"
            source.write_bytes(b"iso")
            staging = Path(tmp) / "staging"
            staging.mkdir()
            victim = Path(tmp) / "victim.txt"
            victim.write_text("keep me")
            _symlink_or_skip(self, victim, staging / "sample.iso")
            with self.assertRaises(evidence.EvidenceError):
                evidence.stage_iso_readonly(source, staging)
            self.assertEqual(victim.read_text(), "keep me")

    def test_stage_refuses_broken_symlink_dest(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "sample.iso"
            source.write_bytes(b"iso")
            staging = Path(tmp) / "staging"
            staging.mkdir()
            _symlink_or_skip(self, Path(tmp) / "nowhere", staging / "sample.iso")
            with self.assertRaises(evidence.EvidenceError):
                evidence.stage_iso_readonly(source, staging)

    def test_max_runs_must_be_positive(self):
        for bad in (0, -1, True, "5"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                evidence.EvidenceConfig(root=Path("/tmp/x"), max_runs=bad)

    def test_same_file_same_second_gets_unique_run_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = evidence.EvidenceStore(
                evidence.EvidenceConfig(root=Path(tmp) / "evidence"))
            sample = Path(tmp) / "s.bin"
            sample.write_bytes(b"same bytes")
            first = store.record_submission(sample)
            second = store.record_submission(sample)
            self.assertNotEqual(first["run_id"], second["run_id"])
            self.assertEqual(len(store.run_ids()), 2)
            for record in (first, second):
                self.assertTrue(
                    (store.config.root / record["run_id"] / "record.json").exists())

    def test_quota_ignores_unrecognized_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            stray = root / "not-a-run"
            stray.mkdir()
            (stray / "big.bin").write_bytes(b"x" * 10000)
            store = evidence.EvidenceStore(evidence.EvidenceConfig(
                root=root, max_runs=1, max_total_bytes=10 ** 9))
            sample = Path(tmp) / "s.bin"
            sample.write_bytes(b"payload")
            record = store.record_submission(sample)
            # Stray dir is neither counted nor pruned, and does not push
            # the real run out.
            self.assertTrue(stray.exists())
            self.assertEqual(store.run_ids(), [record["run_id"]])
            self.assertFalse(record["pruned_by_quota"])
            self.assertLess(store.total_bytes(), 10000)

    def test_record_reports_when_it_was_pruned_by_quota(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = evidence.EvidenceStore(evidence.EvidenceConfig(
                root=Path(tmp) / "evidence", max_runs=100, max_total_bytes=1))
            sample = Path(tmp) / "s.bin"
            sample.write_bytes(b"payload")
            record = store.record_submission(sample)
            self.assertTrue(record["pruned_by_quota"])
            self.assertIn(record["run_id"], record["pruned_run_ids"])
            self.assertEqual(store.run_ids(), [])

    def test_quarantine_collision_sidecar_and_zip_use_actual_dest_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            qroot = Path(tmp) / "quarantine"
            src1 = Path(tmp) / "evil.exe"
            src1.write_bytes(b"first")
            first = evidence.quarantine_file(src1, qroot, zip_tool="/no/such/tool")
            src2 = Path(tmp) / "evil.exe"
            src2.write_bytes(b"second different")
            second = evidence.quarantine_file(src2, qroot, zip_tool="/no/such/tool")
            self.assertNotEqual(first["quarantined_path"], second["quarantined_path"])
            for record in (first, second):
                dest = Path(record["quarantined_path"])
                sidecar = qroot / (dest.name + ".json")
                self.assertTrue(sidecar.exists(), sidecar)
                self.assertEqual(json.loads(sidecar.read_text())["sha256"],
                                 record["sha256"])

    def test_quarantine_refuses_symlink_sidecar(self):
        with tempfile.TemporaryDirectory() as tmp:
            qroot = Path(tmp) / "quarantine"
            qroot.mkdir()
            victim = Path(tmp) / "victim.txt"
            victim.write_text("keep me")
            _symlink_or_skip(self, victim, qroot / "evil.exe.vir.json")
            src = Path(tmp) / "evil.exe"
            src.write_bytes(b"payload")
            record = evidence.quarantine_file(src, qroot, zip_tool="/no/such/tool")
            # It must pick another name rather than write through the link.
            self.assertEqual(victim.read_text(), "keep me")
            self.assertNotEqual(Path(record["quarantined_path"]).name, "evil.exe.vir")


# ------------------------------------------------------------- HTTP clients

class RedirectRefusalTests(unittest.TestCase):
    def test_handlers_refuse_redirects(self):
        for module in (cape_client, vt_lookup, malware_bazaar, notify):
            handler = module._NoRedirectHandler()
            req = urllib.request.Request("https://example.com/")
            result = handler.redirect_request(
                req, io.BytesIO(b""), 302, "Found", {}, "http://evil.example/")
            self.assertIsNone(result, module.__name__)

    def test_open_uses_no_redirect_opener(self):
        captured = {}

        class FakeOpener:
            def open(self, req, timeout=None):
                captured["req"] = req
                return FakeResponse(b"{}")

        def fake_build_opener(*handlers):
            captured["handlers"] = handlers
            return FakeOpener()

        with patch("urllib.request.build_opener", fake_build_opener):
            vt_lookup._open_no_redirect(
                urllib.request.Request("https://example.com/"), 5)
        self.assertTrue(any(
            isinstance(h, vt_lookup._NoRedirectHandler)
            for h in captured["handlers"]))


class CapeSecurityTests(unittest.TestCase):
    def setUp(self):
        self.config = cape_client.CapeConfig(base_url="https://cape.example.com")

    def test_base_url_validation(self):
        for bad in ("https://user:pass@cape.example.com",
                    "https://cape.example.com/?x=1",
                    "https://cape.example.com/#frag",
                    "https://",
                    "cape.example.com",
                    "https://cape.example.com:99999",
                    "https://cape .example.com",
                    None, 42):
            with self.assertRaises(cape_client.CapeError, msg=repr(bad)):
                cape_client._require_https(bad)
        # Error must not leak userinfo.
        try:
            cape_client._require_https("https://user:hunter2@cape.example.com")
        except cape_client.CapeError as exc:
            self.assertNotIn("hunter2", str(exc))

    def test_task_id_validated_at_entry(self):
        for bad in (True, 0, -1, 1.5, "1/../x", "abc", None, [1], {"id": 1}):
            with patch.object(cape_client, "_open_no_redirect") as mock_open:
                with self.assertRaises(cape_client.CapeError, msg=repr(bad)):
                    cape_client.get_status(self.config, bad)
                mock_open.assert_not_called()
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(cape_client.CapeError, msg=repr(bad)):
                    cape_client.get_report(self.config, bad, Path(tmp) / "r.json")

    def test_digit_string_task_id_accepted(self):
        payload = json.dumps({"data": {"task": {"status": "reported"}}}).encode()
        with patch.object(cape_client, "_open_no_redirect",
                          return_value=FakeResponse(payload)):
            result = cape_client.get_status(self.config, "42")
        self.assertEqual(result["task_id"], 42)
        self.assertEqual(result["status"], "reported")

    def test_malformed_response_shapes_do_not_crash(self):
        for payload in (b"[1,2]", b'"str"', b"not json", b"\xff\xfe",
                        json.dumps({"data": [1]}).encode(),
                        json.dumps({"data": {"task": [1]}}).encode(),
                        json.dumps({"data": {"task": {"status": {"x": 1}}}}).encode()):
            with patch.object(cape_client, "_open_no_redirect",
                              return_value=FakeResponse(payload)):
                try:
                    result = cape_client.get_status(self.config, 1)
                    self.assertEqual(result["status"], "unknown")
                except cape_client.CapeError:
                    pass  # typed error is also acceptable

    def test_extract_task_id_type_checks(self):
        self.assertIsNone(cape_client._extract_task_id({"data": {"task_id": True}}))
        self.assertIsNone(cape_client._extract_task_id({"data": {"task_id": -3}}))
        self.assertIsNone(cape_client._extract_task_id({"data": "nope"}))
        self.assertIsNone(cape_client._extract_task_id([1]))
        self.assertEqual(cape_client._extract_task_id({"data": {"task_ids": ["7"]}}), 7)
        self.assertEqual(cape_client._extract_task_id({"data": {"task_ids": [True, 9]}}), 9)

    def test_bounded_response_read(self):
        big = b"x" * 100
        with patch.object(cape_client, "_open_no_redirect",
                          return_value=FakeResponse(big)):
            with self.assertRaises(cape_client.CapeError):
                cape_client._request(self.config, "GET", "/x/", max_bytes=10)

    def test_api_key_with_control_chars_rejected_without_leak(self):
        config = cape_client.CapeConfig(
            base_url="https://cape.example.com", api_key_env="TEST_CAPE_KEY")
        with patch.dict(os.environ, {"TEST_CAPE_KEY": "abc\r\nInjected: 1"}):
            with patch.object(cape_client, "_open_no_redirect") as mock_open:
                with self.assertRaises(cape_client.CapeError) as ctx:
                    cape_client.get_status(config, 1)
                mock_open.assert_not_called()
        self.assertNotIn("Injected", str(ctx.exception))

    def test_multipart_filename_and_field_injection_sanitized(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / 'evil"\r\nContent-Disposition: x.exe'
            try:
                sample.write_bytes(b"payload")
            except OSError:
                self.skipTest("filesystem rejects quote in filename")
            body, _ = cape_client._encode_multipart(
                {'field"\r\nInjected': 'value\r\n--fake'}, "file", sample)
            self.assertNotIn(b'filename="evil"\r\n', body)
            self.assertNotIn(b'name="field"\r\nInjected"', body)
            # Exactly one filename= header line.
            self.assertEqual(body.count(b"filename="), 1)

    def test_get_report_validates_json_and_refuses_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "report.json"
            with patch.object(cape_client, "_open_no_redirect",
                              return_value=FakeResponse(b"not json")):
                with self.assertRaises(cape_client.CapeError):
                    cape_client.get_report(self.config, 1, dest)
            self.assertFalse(dest.exists())
            victim = Path(tmp) / "victim.txt"
            victim.write_text("keep me")
            _symlink_or_skip(self, victim, dest)
            good = json.dumps({"info": {"id": 1}}).encode()
            with patch.object(cape_client, "_open_no_redirect",
                              return_value=FakeResponse(good)):
                with self.assertRaises(cape_client.CapeError):
                    cape_client.get_report(self.config, 1, dest)
            self.assertEqual(victim.read_text(), "keep me")

    def test_get_report_writes_valid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "sub" / "report.json"
            good = json.dumps({"info": {"id": 1}}).encode()
            with patch.object(cape_client, "_open_no_redirect",
                              return_value=FakeResponse(good)):
                result = cape_client.get_report(self.config, 1, dest)
            self.assertEqual(result, dest)
            self.assertEqual(dest.read_bytes(), good)
            self.assertEqual(list(dest.parent.glob("*.tmp")), [])

    def test_submission_options_bool_rejected(self):
        with self.assertRaises(cape_client.CapeError):
            cape_client.SubmissionOptions(priority=True).as_form_fields()
        with self.assertRaises(cape_client.CapeError):
            cape_client.SubmissionOptions(timeout=True).as_form_fields()
        with self.assertRaises(cape_client.CapeError):
            cape_client.SubmissionOptions(package="exe\r\nx").as_form_fields()


class VtSecurityTests(unittest.TestCase):
    def test_hash_validated_before_network(self):
        for bad in ("xyz", "a" * 63, "g" * 64, "../" + "a" * 61, None, 42,
                    "a" * 64 + "/extra"):
            with patch.object(vt_lookup, "_open_no_redirect") as mock_open:
                result = vt_lookup.lookup_hash(bad, "key")
            mock_open.assert_not_called()
            self.assertFalse(result["found"])
            self.assertIn("invalid SHA-256", result["error"])

    def test_api_key_control_chars_and_bad_timeout(self):
        result = vt_lookup.lookup_hash("a" * 64, "key\r\nInjected: 1")
        self.assertIn("control characters", result["error"])
        for bad_timeout in (0, -1, "5", True, float("nan")):
            result = vt_lookup.lookup_hash("a" * 64, "key", timeout_s=bad_timeout)
            self.assertIn("invalid timeout", result["error"])

    def test_malformed_payload_shapes(self):
        for payload in ([1], {"data": [1]}, {"data": {"attributes": "x"}},
                        {"data": {"attributes": {"last_analysis_stats": [1]}}},
                        {"data": {"attributes": {"last_analysis_stats":
                                                  {"malicious": "many"},
                                                  "names": "evil.exe"}}}):
            with patch.object(vt_lookup, "_open_no_redirect",
                              return_value=FakeResponse(json.dumps(payload).encode())):
                result = vt_lookup.lookup_hash("a" * 64, "key")
            self.assertIsInstance(result, dict)
            if result["found"]:
                self.assertEqual(result["malicious"], 0)
                self.assertEqual(result["names"], [])

    def test_bounded_read(self):
        with patch.object(vt_lookup, "_open_no_redirect",
                          return_value=FakeResponse(b"x" * (vt_lookup.MAX_RESPONSE_BYTES + 1))):
            result = vt_lookup.lookup_hash("a" * 64, "key")
        self.assertFalse(result["found"])
        self.assertIn("cap", result["error"])


class MalwareBazaarSecurityTests(unittest.TestCase):
    def test_malformed_payload_shapes(self):
        for payload in ([1], "str",
                        {"query_status": "ok", "data": "nope"},
                        {"query_status": "ok", "data": ["nope"]},
                        {"query_status": "ok", "data": [{"tags": "trojan",
                                                          "signature": {"x": 1}}]},
                        {"query_status": {"x": 1}}):
            with patch.object(malware_bazaar, "_open_no_redirect",
                              return_value=FakeResponse(json.dumps(payload).encode())):
                result = malware_bazaar.lookup_hash("a" * 64, None)
            self.assertIsInstance(result, dict)
            if result["found"]:
                self.assertEqual(result["tags"], [])
                self.assertIsNone(result["signature"])

    def test_auth_key_control_chars_and_bad_inputs(self):
        result = malware_bazaar.lookup_hash("a" * 64, "key\nInjected: 1")
        self.assertIn("control characters", result["error"])
        self.assertFalse(malware_bazaar.lookup_hash(None)["found"])
        self.assertFalse(malware_bazaar.lookup_hash("a" * 64, None, timeout_s=0)["found"])


class NotifySecurityTests(unittest.TestCase):
    def test_send_never_raises(self):
        for url, title, message, timeout in (
                ("http://notify.example.com/topic", "t", "m", 10),
                ("not a url", "t", "m", 10),
                (None, "t", "m", 10),
                ("https://ntfy.sh/topic", None, "m", 10),
                ("https://ntfy.sh/topic", "t", "m", 0),
                ("https://ntfy.sh/topic", "t", "m", "soon"),
                ("https://ntfy.sh/topic", "t", "m", True)):
            result = notify.send(url, title, message, timeout_s=timeout)
            self.assertFalse(result["ok"], (url, title, timeout))
            self.assertIsNotNone(result["error"])

    def test_title_header_sanitized(self):
        captured = {}

        def fake_open(req, timeout):
            captured["req"] = req
            return FakeResponse(b"ok")

        with patch.object(notify, "_open_no_redirect", fake_open):
            result = notify.send("https://ntfy.sh/topic",
                                 "Hi\r\nInjected-Header: evil", "body")
        self.assertTrue(result["ok"])
        self.assertNotIn("\r", captured["req"].headers["Title"])
        self.assertNotIn("\n", captured["req"].headers["Title"])
        self.assertNotIn("Injected-header", captured["req"].headers)


# ------------------------------------------------------------------ clamav

class ClamavSecurityTests(unittest.TestCase):
    def _completed(self, stdout="", stderr="", returncode=0):
        return subprocess.CompletedProcess(
            args=["clamscan"], returncode=returncode, stdout=stdout, stderr=stderr)

    def test_dash_filename_passed_as_absolute_path_with_devnull_stdin(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "-rf"
            sample.write_text("x")
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                with patch("shutil.which", return_value="/usr/bin/clamscan"), \
                        patch("subprocess.run",
                              return_value=self._completed(returncode=0)) as mock_run:
                    result = clamav_scan.scan_file(Path("-rf"))
            finally:
                os.chdir(cwd)
        self.assertFalse(result["infected"])
        args, kwargs = mock_run.call_args
        self.assertTrue(os.path.isabs(args[0][-1]))
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)

    def test_timeout_validated_and_stderr_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "x"
            sample.write_text("x")
            for bad in (0, -5, "60", True, float("inf")):
                with patch("shutil.which", return_value="/usr/bin/clamscan"):
                    result = clamav_scan.scan_file(sample, timeout_s=bad)
                self.assertIn("invalid timeout", result["error"])
            with patch("shutil.which", return_value="/usr/bin/clamscan"), \
                    patch("subprocess.run", return_value=self._completed(
                        stderr="E" * 100000, returncode=2)):
                result = clamav_scan.scan_file(sample)
            self.assertLess(len(result["error"]), 3000)


# ------------------------------------------------------------------- audit

class AuditSecurityTests(unittest.TestCase):
    def test_recursive_scrubbing(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = audit.AuditLog(Path(tmp) / "logs")
            entry = log.log(
                "test",
                config={"api_key": "s1", "nested": [{"password": "s2",
                                                     "ok": "fine"}]},
                headers={"Authorization": "Bearer s3", "Cookie": "s4",
                         "X-Session-Id": "s5"},
                webhook_url="https://hooks.example/s6",
                items=[{"auth_token": "s7"}, "plain"],
            )
            blob = json.dumps(entry) + log.path.read_text()
            for secret in ("s1", "s2", "s3", "s4", "s5", "s6", "s7"):
                self.assertNotIn(secret, blob)
            self.assertEqual(entry["config"]["nested"][0]["ok"], "fine")
            self.assertEqual(entry["items"], [{}, "plain"])

    def test_utc_and_action_unspoofable(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = audit.AuditLog(Path(tmp) / "logs")
            entry = log.log("real", utc="1970-01-01", action="fake")
            self.assertEqual(entry["action"], "real")
            self.assertNotEqual(entry["utc"], "1970-01-01")

    def test_tail_limit_clamped(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = audit.AuditLog(Path(tmp) / "logs")
            for i in range(5):
                log.log("start", name=f"SL-{i}")
            self.assertEqual(log.tail(limit=0), [])
            self.assertEqual(log.tail(limit=-3), [])
            self.assertEqual(len(log.tail(limit=2)), 2)

    def test_non_serializable_and_circular_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = audit.AuditLog(Path(tmp) / "logs")
            circular = {}
            circular["self"] = circular
            entry = log.log("test", path=Path("/tmp/x"), obj=object(),
                            circular=circular, tags={"b", "a"})
            self.assertEqual(entry["path"], str(Path("/tmp/x")))
            self.assertEqual(entry["circular"]["self"], "<cycle>")
            self.assertEqual(len(log.tail()), 1)

    def test_tail_tolerates_invalid_utf8(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = audit.AuditLog(Path(tmp) / "logs")
            log.log("start", name="SL-1")
            with log.path.open("ab") as handle:
                handle.write(b"\xff\xfe not utf8\n")
            log.log("start", name="SL-2")
            records = log.tail(limit=10)
            self.assertEqual([r["name"] for r in records], ["SL-1", "SL-2"])

    def test_symlink_log_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp) / "logs"
            log_dir.mkdir()
            victim = Path(tmp) / "victim.txt"
            victim.write_text("keep me")
            _symlink_or_skip(self, victim, log_dir / "audit.jsonl")
            log = audit.AuditLog(log_dir)
            with self.assertRaises(OSError):
                log.log("start")
            self.assertEqual(victim.read_text(), "keep me")


# --------------------------------------------------------------------- mcp

class McpSecurityTests(unittest.TestCase):
    def setUp(self):
        self.config = lab_module.LabConfig()

    def test_malformed_requests_get_invalid_request(self):
        tools = mcp_server.build_tools(self.config, allow_actions=False)
        for request in ([1, 2], "str", 42, None,
                        {"jsonrpc": "1.0", "id": 1, "method": "initialize"},
                        {"jsonrpc": "2.0", "id": [1], "method": "initialize"},
                        {"jsonrpc": "2.0", "id": 1, "method": 42},
                        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                         "params": ["x"]},
                        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                         "params": {"name": ["x"], "arguments": {}}},
                        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                         "params": {"name": "lab_status", "arguments": "x"}}):
            response = mcp_server._dispatch(tools, request)
            self.assertIn("error", response, repr(request))
            self.assertIn(response["error"]["code"], (-32600, -32602))

    def test_deeply_nested_and_overlong_lines(self):
        nested = '{"a":' * 5000 + "1" + "}" * 5000
        overlong = "x" * (mcp_server.MAX_LINE_LENGTH + 100)
        good = json.dumps({"jsonrpc": "2.0", "id": 9, "method": "tools/list"})
        in_stream = io.StringIO(nested + "\n" + overlong + "\n" + good + "\n")
        out_stream = io.StringIO()
        mcp_server.run_server(self.config, allow_actions=False,
                              in_stream=in_stream, out_stream=out_stream)
        lines = [json.loads(l) for l in out_stream.getvalue().splitlines() if l]
        self.assertEqual(len(lines), 3)
        self.assertIn(lines[0]["error"]["code"], (-32700, -32600))
        self.assertEqual(lines[1]["error"]["code"], -32600)
        self.assertEqual(lines[2]["id"], 9)

    def test_action_tools_refuse_notifications(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "evil.exe"
            sample.write_bytes(b"payload")
            tools = mcp_server.build_tools(
                self.config, allow_actions=True, file_root=Path(tmp))
            with patch.object(lab_module, "ROOT", Path(tmp)):
                response = mcp_server._dispatch(tools, {
                    "jsonrpc": "2.0", "method": "tools/call",
                    "params": {"name": "lab_quarantine_file",
                               "arguments": {"file_path": str(sample)}},
                })
            self.assertIsNone(response)
            self.assertTrue(sample.exists(), "notification must not quarantine")

    def test_path_allowlist_and_symlink_escape(self):
        with tempfile.TemporaryDirectory() as tmp, \
                tempfile.TemporaryDirectory() as outside:
            inside = Path(tmp) / "sample.txt"
            inside.write_bytes(b"hello")
            outside_file = Path(outside) / "secret.txt"
            outside_file.write_bytes(b"secret")
            tools = mcp_server.build_tools(
                self.config, allow_actions=False, file_root=Path(tmp))
            handler = tools["lab_triage_file"].handler
            self.assertNotIn("isError", handler({"file_path": str(inside)}))
            self.assertTrue(handler({"file_path": str(outside_file)}).get("isError"))
            self.assertTrue(handler({"file_path": "../etc/passwd"}).get("isError"))
            link = Path(tmp) / "link.txt"
            _symlink_or_skip(self, outside_file, link)
            self.assertTrue(handler({"file_path": str(link)}).get("isError"))

    def test_strict_bools(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.txt"
            sample.write_bytes(b"hello")
            tools = mcp_server.build_tools(
                self.config, allow_actions=True, file_root=Path(tmp))
            result = tools["lab_triage_file"].handler(
                {"file_path": str(sample), "vt_lookup": "false"})
            self.assertTrue(result.get("isError"))
            result = tools["lab_quarantine_file"].handler(
                {"file_path": str(sample), "keep_original": "false"})
            self.assertTrue(result.get("isError"))
            self.assertTrue(sample.exists())

    def test_quarantine_defaults_to_move_and_audits(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "evil.exe"
            sample.write_bytes(b"payload")
            tools = mcp_server.build_tools(
                self.config, allow_actions=True, file_root=Path(tmp))
            schema = tools["lab_quarantine_file"].schema
            self.assertFalse(
                schema["properties"]["keep_original"]["default"])
            with patch.object(lab_module, "ROOT", Path(tmp)):
                result = tools["lab_quarantine_file"].handler(
                    {"file_path": str(sample)})
            self.assertNotIn("isError", result)
            self.assertFalse(sample.exists(), "default must move, not copy")
            record = json.loads(result["content"][0]["text"])
            self.assertTrue(record["original_removed"])
            audit_file = Path(tmp) / "logs" / "audit.jsonl"
            self.assertTrue(audit_file.exists())
            entries = [json.loads(l) for l in audit_file.read_text().splitlines()]
            self.assertTrue(any(e["action"] == "mcp_quarantine" for e in entries))


# --------------------------------------------------------------------- ioc

class IocSecurityTests(unittest.TestCase):
    def test_info_precedence(self):
        event = ioc_export.to_misp_event({"task_id": 42}, info="custom info")
        self.assertEqual(event["Event"]["info"], "custom info")
        event = ioc_export.to_misp_event({"task_id": None}, info="custom info")
        self.assertEqual(event["Event"]["info"], "custom info")
        event = ioc_export.to_misp_event({})
        self.assertEqual(event["Event"]["info"], "sandbox-lab CAPE task")

    def test_indicator_validation(self):
        self.assertEqual(ioc_export.to_flat_list(
            {"network_hosts": None, "network_domains": None}), [])
        for summary in ({"network_hosts": "203.0.113.5"},
                        {"network_hosts": ["not-an-ip"]},
                        {"network_hosts": ["203.0.113.5\n198.51.100.2"]},
                        {"network_domains": "bad.example"},
                        {"network_domains": ["bad example"]},
                        {"network_domains": ["-bad-.example"]},
                        {"network_domains": [42]},
                        {"network_hosts": [None]}):
            with self.assertRaises(ioc_export.IocExportError, msg=repr(summary)):
                ioc_export.to_flat_list(summary)
        with self.assertRaises(ioc_export.IocExportError):
            ioc_export.to_flat_list(None)

    def test_zero_indicators_no_blank_line_and_symlink_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "iocs.txt"
            ioc_export.export({}, dest, fmt="flat")
            self.assertEqual(dest.read_text(), "")
            victim = Path(tmp) / "victim.txt"
            victim.write_text("keep me")
            link = Path(tmp) / "link.txt"
            _symlink_or_skip(self, victim, link)
            with self.assertRaises(ioc_export.IocExportError):
                ioc_export.export({"network_hosts": ["203.0.113.5"]},
                                  link, fmt="flat")
            self.assertEqual(victim.read_text(), "keep me")


# ------------------------------------------------------- reports/dashboard

class ReportSecurityTests(unittest.TestCase):
    def _summarize(self, tmp, payload_bytes):
        path = Path(tmp) / "report.json"
        path.write_bytes(payload_bytes)
        return report_summary.summarize(path)

    def test_mixed_type_severities_and_unhashable_indicators(self):
        report = {
            "info": {"id": 1},
            "signatures": [
                {"name": "low", "severity": 1},
                {"name": "high", "severity": "5"},
                {"name": "none", "severity": None},
                {"name": "dict", "severity": {"x": 1}},
                "not-a-dict",
                {"name": "mid", "severity": 3.5},
            ],
            "network": {
                "hosts": [{"ip": ["unhashable"]}, {"ip": "203.0.113.5"},
                          {"ip": None}, "junk"],
                "domains": [{"domain": {"x": 1}}, {"domain": "bad.example"}],
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            summary = self._summarize(tmp, json.dumps(report).encode())
        self.assertEqual(summary["signatures"][0]["name"], "high")
        self.assertEqual(summary["network_hosts"], ["203.0.113.5"])
        self.assertEqual(summary["network_domains"], ["bad.example"])
        self.assertEqual(summary["signature_count"], 5)

    def test_non_utf8_report_raises_typed_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(report_summary.ReportSummaryError):
                self._summarize(tmp, b"\xff\xfe{}")

    def test_report_html_malformed_input(self):
        page = report_html.render_html({
            "score": float("nan"),
            "signatures": [None, "junk",
                           {"name": "<b>x</b>", "severity": '3" onclick="evil',
                            "description": None}],
            "network_hosts": None,
            "network_domains": "bad.example",
        })
        self.assertNotIn('onclick="evil', page)
        self.assertIn("&lt;b&gt;", page)
        self.assertIn("bad.example", page)
        self.assertIn("<!DOCTYPE html>", report_html.render_html(None))

    def test_dashboard_malformed_input_and_negative_pct(self):
        page = dashboard_html.render_dashboard({
            "evidence_runs": -50, "evidence_runs_quota": 100,
            "evidence_mb": "lots", "evidence_mb_quota": -1,
            "vms": [None, "junk",
                    {"name": "<script>x</script>", "state": ["running"],
                     "data_channels": "nope", "created_utc": 12345,
                     "isolation_concerns": "concern"}],
            "network_profiles": [None, {"name": "p"}],
            "recent_activity": None,
        })
        self.assertIn("<!DOCTYPE html>", page)
        self.assertNotIn("<script>x</script>", page)
        self.assertIn("0%", page)
        self.assertNotIn("-50%", page)
        self.assertIn("<!DOCTYPE html>", dashboard_html.render_dashboard(None))
        self.assertIn("<!DOCTYPE html>", dashboard_html.render_dashboard(
            {"vms": None, "network_profiles": None}))


# ------------------------------------------------- hardening/network/triage

class HardeningSecurityTests(unittest.TestCase):
    def test_default_paravirt_is_none(self):
        plan, _ = hardening.build_hardening_plan("SL-test")
        self.assertIn(["modifyvm", "SL-test", "--paravirtprovider", "none"], plan)

    def test_vbox_oui_mac_rejected(self):
        for bad in ("080027AABBCC", "08:00:27:aa:bb:cc", "080027aabbcc",
                    "not-a-mac", "AABBCC", "FFFFFFFFFFFF",
                    "01005E000001", 42):
            with self.assertRaises(ValueError, msg=repr(bad)):
                hardening.build_mac_command("SL-test", bad)
        with self.assertRaises(ValueError):
            hardening.validate_mac(None)
        command, mac = hardening.build_mac_command("SL-test", "aa:bb:cc:dd:ee:ff")
        self.assertEqual(mac, "AABBCCDDEEFF")


class NetworkAndTriageTests(unittest.TestCase):
    def test_non_str_profile_raises_unknown_profile(self):
        for bad in (None, 42, ["nat"], {"name": "nat"}, b"nat"):
            with self.assertRaises(network_profiles.UnknownProfileError,
                                   msg=repr(bad)):
                network_profiles.resolve_profile(bad)

    def test_extract_indicators_limit_validated(self):
        data = b"http://example.com/x and 10.0.0.5"
        for bad in (-1, "5", True, 1.5):
            with self.assertRaises(ValueError, msg=repr(bad)):
                triage.extract_indicators(data, limit=bad)
        self.assertEqual(triage.extract_indicators(data, limit=0),
                         {"urls": [], "ips": []})

    def test_run_yara_dash_paths_and_timeout_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules = Path(tmp) / "-rules"
            rules.mkdir()
            sample = Path(tmp) / "-sample"
            sample.write_bytes(b"x")
            completed = subprocess.CompletedProcess(
                args=["yara"], returncode=0, stdout="Rule1 /path\n", stderr="")
            with patch("subprocess.run", return_value=completed) as mock_run:
                result = triage.run_yara("yara", rules, sample)
            self.assertEqual(result["matches"], ["Rule1"])
            args, kwargs = mock_run.call_args
            self.assertTrue(all(os.path.isabs(a) for a in args[0][2:]))
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            result = triage.run_yara("yara", rules, sample, timeout_s=-1)
            self.assertIn("invalid timeout", result["error"])


if __name__ == "__main__":
    unittest.main()
