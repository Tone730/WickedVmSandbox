import unittest
import urllib.error
from unittest.mock import patch
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from notify import NotifyError, send


class FakeResponse:
    def read(self) -> bytes:
        return b"ok"

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


class SendTests(unittest.TestCase):
    def test_rejects_plain_http_remote_url(self):
        with self.assertRaises(NotifyError):
            send("http://notify.example.com/topic", "title", "message")

    def test_allows_https(self):
        with patch("notify.urllib.request.urlopen", return_value=FakeResponse()) as mock_open:
            result = send("https://ntfy.sh/my-topic", "title", "message")
            self.assertTrue(result["ok"])
            self.assertIsNone(result["error"])
            request_obj = mock_open.call_args[0][0]
            self.assertEqual(request_obj.get_method(), "POST")
            self.assertIn(b"title", request_obj.data)
            self.assertIn(b"message", request_obj.data)

    def test_allows_plain_http_for_localhost(self):
        with patch("notify.urllib.request.urlopen", return_value=FakeResponse()):
            result = send("http://127.0.0.1:8080/notify", "title", "message")
            self.assertTrue(result["ok"])

    def test_network_failure_is_reported_not_raised(self):
        def boom(*args, **kwargs):
            raise urllib.error.URLError("connection refused")

        with patch("notify.urllib.request.urlopen", side_effect=boom):
            result = send("https://ntfy.sh/my-topic", "title", "message")
            self.assertFalse(result["ok"])
            self.assertIn("connection refused", result["error"])


if __name__ == "__main__":
    unittest.main()
