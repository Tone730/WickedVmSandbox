import json
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cape_client
from cape_client import CapeConfig, CapeError, SubmissionOptions, get_report, get_status, submit_sample, submit_url


class FakeResponse:
    def __init__(self, payload: bytes):
        self._payload = payload
        self._offset = 0

    def read(self, size=-1) -> bytes:
        # Stateful like a real response: bounded readers loop until b"".
        if size is None or size < 0:
            chunk = self._payload[self._offset:]
            self._offset = len(self._payload)
            return chunk
        chunk = self._payload[self._offset:self._offset + size]
        self._offset += len(chunk)
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


class RequireHttpsTests(unittest.TestCase):
    def test_rejects_plain_http_remote_host(self):
        with self.assertRaises(CapeError):
            cape_client._require_https("http://cape.example.com")

    def test_allows_https(self):
        self.assertEqual(cape_client._require_https("https://cape.example.com/"), "https://cape.example.com")

    def test_allows_plain_http_for_localhost(self):
        self.assertEqual(cape_client._require_https("http://127.0.0.1:8000"), "http://127.0.0.1:8000")


class ApiKeyTests(unittest.TestCase):
    def test_reads_from_environment_only(self):
        config = CapeConfig(base_url="https://cape.example.com", api_key_env="SANDBOX_LAB_TEST_KEY")
        with patch.dict(os.environ, {"SANDBOX_LAB_TEST_KEY": "abc123"}):
            self.assertEqual(config.api_key(), "abc123")

    def test_missing_env_var_returns_none(self):
        config = CapeConfig(base_url="https://cape.example.com", api_key_env="SANDBOX_LAB_TEST_KEY_UNSET")
        os.environ.pop("SANDBOX_LAB_TEST_KEY_UNSET", None)
        self.assertIsNone(config.api_key())


class SubmitSampleTests(unittest.TestCase):
    def test_missing_file_raises_without_network_call(self):
        config = CapeConfig(base_url="https://cape.example.com")
        with patch("cape_client._open_no_redirect") as mock_open:
            with self.assertRaises(CapeError):
                submit_sample(config, Path("/no/such/file"))
            mock_open.assert_not_called()

    def test_submits_and_parses_task_id(self):
        config = CapeConfig(base_url="https://cape.example.com")
        payload = json.dumps({"data": {"task_ids": [42]}}).encode()
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.bin"
            sample.write_bytes(b"not actually malware, just test bytes")
            with patch("cape_client._open_no_redirect", return_value=FakeResponse(payload)) as mock_open:
                record = submit_sample(config, sample, note="test")
            self.assertEqual(record["task_id"], 42)
            self.assertEqual(record["original_name"], "sample.bin")
            self.assertEqual(record["note"], "test")
            # The request must have been POSTed with a multipart body containing the file bytes.
            request_obj = mock_open.call_args[0][0]
            self.assertEqual(request_obj.get_method(), "POST")
            self.assertIn(b"not actually malware", request_obj.data)
            self.assertTrue(request_obj.full_url.startswith("https://"))

    def test_missing_task_id_raises(self):
        config = CapeConfig(base_url="https://cape.example.com")
        payload = json.dumps({"data": {}}).encode()
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.bin"
            sample.write_bytes(b"x")
            with patch("cape_client._open_no_redirect", return_value=FakeResponse(payload)):
                with self.assertRaises(CapeError):
                    submit_sample(config, sample)

    def test_http_error_is_wrapped(self):
        config = CapeConfig(base_url="https://cape.example.com")
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.bin"
            sample.write_bytes(b"x")

            def boom(*args, **kwargs):
                raise urllib.error.HTTPError("https://cape.example.com", 500, "boom", {}, None)

            with patch("cape_client._open_no_redirect", side_effect=boom):
                with self.assertRaises(CapeError):
                    submit_sample(config, sample)


class SubmitUrlTests(unittest.TestCase):
    def test_rejects_non_url_string(self):
        config = CapeConfig(base_url="https://cape.example.com")
        with self.assertRaises(CapeError):
            submit_url(config, "not-a-url")

    def test_submits_and_parses_task_id(self):
        config = CapeConfig(base_url="https://cape.example.com")
        payload = json.dumps({"data": {"task_ids": [7]}}).encode()
        with patch("cape_client._open_no_redirect", return_value=FakeResponse(payload)) as mock_open:
            record = submit_url(config, "http://bad.example/payload", note="from a link")
            self.assertEqual(record["task_id"], 7)
            self.assertEqual(record["url"], "http://bad.example/payload")
            self.assertEqual(record["note"], "from a link")
            request_obj = mock_open.call_args[0][0]
            self.assertEqual(request_obj.get_method(), "POST")
            self.assertIn(b"url=", request_obj.data)
            self.assertIn("/apiv2/tasks/create/url/", request_obj.full_url)

    def test_missing_task_id_raises(self):
        config = CapeConfig(base_url="https://cape.example.com")
        payload = json.dumps({"data": {}}).encode()
        with patch("cape_client._open_no_redirect", return_value=FakeResponse(payload)):
            with self.assertRaises(CapeError):
                submit_url(config, "https://bad.example/payload")


class SubmissionOptionsTests(unittest.TestCase):
    def test_empty_by_default(self):
        self.assertEqual(SubmissionOptions().as_form_fields(), {})

    def test_all_fields_pass_through(self):
        opts = SubmissionOptions(package="exe", timeout=120, priority=2,
                                  options="route=internet", machine="win10-1")
        self.assertEqual(opts.as_form_fields(), {
            "package": "exe", "timeout": "120", "priority": "2",
            "options": "route=internet", "machine": "win10-1",
        })

    def test_rejects_non_positive_timeout(self):
        with self.assertRaises(CapeError):
            SubmissionOptions(timeout=0).as_form_fields()
        with self.assertRaises(CapeError):
            SubmissionOptions(timeout=-5).as_form_fields()

    def test_rejects_invalid_priority(self):
        with self.assertRaises(CapeError):
            SubmissionOptions(priority=4).as_form_fields()

    def test_submit_sample_forwards_options(self):
        config = CapeConfig(base_url="https://cape.example.com")
        payload = json.dumps({"data": {"task_ids": [9]}}).encode()
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.bin"
            sample.write_bytes(b"x")
            with patch("cape_client._open_no_redirect", return_value=FakeResponse(payload)) as mock_open:
                record = submit_sample(config, sample, submission=SubmissionOptions(package="exe", priority=3))
            self.assertEqual(record["package"], "exe")
            self.assertEqual(record["priority"], "3")
            request_obj = mock_open.call_args[0][0]
            self.assertIn(b'name="package"', request_obj.data)
            self.assertIn(b"exe", request_obj.data)

    def test_submit_url_forwards_options(self):
        config = CapeConfig(base_url="https://cape.example.com")
        payload = json.dumps({"data": {"task_ids": [11]}}).encode()
        with patch("cape_client._open_no_redirect", return_value=FakeResponse(payload)) as mock_open:
            record = submit_url(config, "http://bad.example/x",
                                 submission=SubmissionOptions(machine="win10-1", timeout=60))
        self.assertEqual(record["machine"], "win10-1")
        self.assertEqual(record["timeout"], "60")
        request_obj = mock_open.call_args[0][0]
        self.assertIn(b"machine=win10-1", request_obj.data)


class GetStatusTests(unittest.TestCase):
    def test_parses_nested_status(self):
        config = CapeConfig(base_url="https://cape.example.com")
        payload = json.dumps({"data": {"task": {"status": "reported"}}}).encode()
        with patch("cape_client._open_no_redirect", return_value=FakeResponse(payload)) as mock_open:
            result = get_status(config, 42)
            self.assertEqual(result["status"], "reported")
            request_obj = mock_open.call_args[0][0]
            self.assertEqual(request_obj.get_method(), "GET")
            self.assertIn("/apiv2/tasks/view/42/", request_obj.full_url)


class GetReportTests(unittest.TestCase):
    def test_writes_only_report_json_to_dest(self):
        config = CapeConfig(base_url="https://cape.example.com")
        report_bytes = json.dumps({"info": {"id": 42}, "signatures": []}).encode()
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "reports" / "cape-42.json"
            with patch("cape_client._open_no_redirect", return_value=FakeResponse(report_bytes)) as mock_open:
                result = get_report(config, 42, dest)
            self.assertEqual(result, dest)
            self.assertEqual(dest.read_bytes(), report_bytes)
            request_obj = mock_open.call_args[0][0]
            self.assertIn("/apiv2/tasks/report/42/json/", request_obj.full_url)
            # Never touches extracted-file/dropped/pcap endpoints.
            self.assertNotIn("extractedfiles", request_obj.full_url)
            self.assertNotIn("dropped", request_obj.full_url)
            self.assertNotIn("pcap", request_obj.full_url)


if __name__ == "__main__":
    unittest.main()
