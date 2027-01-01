import unittest
import urllib.error
from unittest.mock import patch
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from notify import NotifyError, send


class FakeResponse:
    def read(self, size=-1) -> bytes:
        return b"ok"

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


class SendTests(unittest.TestCase):
    def test_rejects_plain_http_remote_url(self):
        # send() never raises (audit fix): config errors come back as
        # {"ok": False} so a notification failure can't crash the caller
        # after the real work succeeded.
        result = send("http://notify.example.com/topic", "title", "message")
        self.assertFalse(result["ok"])
        self.assertTrue(result["error"])

    def test_allows_https(self):
        with patch("notify._open_no_redirect", return_value=FakeResponse()) as mock_open:
            result = send("https://ntfy.sh/my-topic", "title", "message")
            self.assertTrue(result["ok"])
            self.assertIsNone(result["error"])
            request_obj = mock_open.call_args[0][0]
            self.assertEqual(request_obj.get_method(), "POST")
            self.assertIn(b"title", request_obj.data)
            self.assertIn(b"message", request_obj.data)

    def test_allows_plain_http_for_localhost(self):
        with patch("notify._open_no_redirect", return_value=FakeResponse()):
            result = send("http://127.0.0.1:8080/notify", "title", "message")
            self.assertTrue(result["ok"])

    def test_network_failure_is_reported_not_raised(self):
        def boom(*args, **kwargs):
            raise urllib.error.URLError("connection refused")

        with patch("notify._open_no_redirect", side_effect=boom):
            result = send("https://ntfy.sh/my-topic", "title", "message")
            self.assertFalse(result["ok"])
            self.assertIn("connection refused", result["error"])


class SlackDiscordFormatTests(unittest.TestCase):
    """Slack and Discord webhooks need JSON payloads, not plain text;
    auto-detect picks them up by URL hostname."""

    def _capture_post(self):
        captured = {}

        def fake_open(req, _timeout):
            captured["url"] = req.full_url
            captured["body"] = req.data
            captured["content_type"] = req.headers.get("Content-type")
            return FakeResponse()

        return captured, fake_open

    def test_auto_detects_slack_webhook_as_json(self):
        import json as _json
        from notify import send
        captured, fake_open = self._capture_post()
        with patch("notify._open_no_redirect", side_effect=fake_open):
            result = send("https://hooks.slack.com/services/T/B/x",
                          "Run done", "Verdict: SUSPICIOUS")
        self.assertTrue(result["ok"])
        self.assertEqual(captured["content_type"], "application/json")
        payload = _json.loads(captured["body"])
        self.assertIn("text", payload)
        self.assertIn("Run done", payload["text"])
        self.assertIn("Verdict: SUSPICIOUS", payload["text"])

    def test_auto_detects_discord_webhook_as_json(self):
        import json as _json
        from notify import send
        captured, fake_open = self._capture_post()
        with patch("notify._open_no_redirect", side_effect=fake_open):
            result = send("https://discord.com/api/webhooks/123/abc",
                          "Run done", "Verdict: MALICIOUS")
        self.assertTrue(result["ok"])
        self.assertEqual(captured["content_type"], "application/json")
        payload = _json.loads(captured["body"])
        self.assertIn("content", payload)
        self.assertIn("Run done", payload["content"])

    def test_plain_when_not_slack_or_discord(self):
        from notify import send
        captured, fake_open = self._capture_post()
        with patch("notify._open_no_redirect", side_effect=fake_open):
            result = send("https://ntfy.sh/my-topic", "T", "M")
        self.assertTrue(result["ok"])
        self.assertTrue(captured["content_type"].startswith("text/plain"))

    def test_explicit_target_plain_overrides_detection(self):
        from notify import send
        captured, fake_open = self._capture_post()
        with patch("notify._open_no_redirect", side_effect=fake_open):
            result = send("https://hooks.slack.com/x", "T", "M", target="plain")
        self.assertTrue(result["ok"])
        # forced plain: text/plain content-type even though URL is Slack
        self.assertTrue(captured["content_type"].startswith("text/plain"))

    def test_invalid_target_reports_error(self):
        from notify import send
        result = send("https://ntfy.sh/x", "T", "M", target="telegram")
        self.assertFalse(result["ok"])
        self.assertIn("invalid target", result["error"])

    def test_send_slack_helper(self):
        import json as _json
        from notify import send_slack
        captured, fake_open = self._capture_post()
        with patch("notify._open_no_redirect", side_effect=fake_open):
            # Use a non-slack.com URL to prove send_slack forces format
            result = send_slack("https://proxy.corp.example/slack", "T", "M")
        self.assertTrue(result["ok"])
        payload = _json.loads(captured["body"])
        self.assertIn("text", payload)

    def test_send_discord_helper_truncates_to_2000_chars(self):
        import json as _json
        from notify import send_discord
        captured, fake_open = self._capture_post()
        with patch("notify._open_no_redirect", side_effect=fake_open):
            result = send_discord("https://discord.com/api/webhooks/x",
                                  "T", "x" * 5000)
        self.assertTrue(result["ok"])
        payload = _json.loads(captured["body"])
        self.assertLessEqual(len(payload["content"]), 2000)


if __name__ == "__main__":
    unittest.main()
