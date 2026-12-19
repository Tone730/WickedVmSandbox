#!/usr/bin/env python3
"""Optional, best-effort webhook notifications (roadmap P5).

Works with anything that accepts a plain POST body -- ntfy.sh topics,
generic webhook receivers, etc. No dependency beyond urllib. Off by
default: only fires when a webhook URL is explicitly configured, and a
failed notification never raises -- it's a convenience, not something that
should break a run that otherwise succeeded. That includes a malformed
or non-HTTPS URL: send() reports it as {"ok": False, ...} rather than
raising, so a config mistake degrades to a warning, not a crashed run.
Redirects are refused (the webhook URL often embeds a secret topic/token
that must not be forwarded to another origin or downgraded to http).
"""
from __future__ import annotations

import math
import urllib.error
import urllib.request
from urllib.parse import urlsplit

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
DEFAULT_TIMEOUT_S = 10
MAX_RESPONSE_BYTES = 1024 * 1024
_READ_CHUNK = 64 * 1024


class NotifyError(RuntimeError):
    """Kept for backward compatibility with callers that catch it;
    send() itself no longer raises it (see module docstring)."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect (returning None makes urllib raise the 3xx
    as an HTTPError)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_no_redirect(request, timeout_s):
    opener = urllib.request.build_opener(_NoRedirectHandler())
    return opener.open(request, timeout=timeout_s)


def _read_bounded(response, limit: int = MAX_RESPONSE_BYTES) -> None:
    """Drain up to *limit* bytes and stop. The body is of no interest;
    this only bounds how much a hostile endpoint can make us read. A
    longer body is not an error -- the notification was already accepted."""
    total = 0
    while total <= limit:
        chunk = response.read(min(_READ_CHUNK, limit + 1 - total))
        if not chunk:
            break
        total += len(chunk)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _require_https(url: str) -> None:
    if not isinstance(url, str) or not url or _has_control_chars(url) \
            or any(ch.isspace() for ch in url):
        raise NotifyError("notify_webhook_url must be a non-empty https:// URL string")
    try:
        parts = urlsplit(url)
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError as exc:
        raise NotifyError("notify_webhook_url is not a valid URL") from exc
    if not parts.hostname:
        raise NotifyError("notify_webhook_url must include a hostname")
    if parts.fragment:
        raise NotifyError("notify_webhook_url must not contain a fragment")
    if parts.scheme == "https":
        return
    if parts.scheme == "http" and parts.hostname in _LOCAL_HOSTS:
        return
    raise NotifyError(
        "notify_webhook_url must be https:// (plain http:// is only allowed for "
        "localhost/127.0.0.1)"
    )


def _sanitize_title_header(title: str) -> str:
    """A header-safe version of the title: printable ASCII only, no
    CR/LF (header injection), bounded length. The full title still goes
    in the POST body verbatim."""
    cleaned = "".join(
        ch if 0x20 <= ord(ch) < 0x7F else " " for ch in title
    ).strip()
    cleaned = " ".join(cleaned.split())
    return (cleaned[:200] or "sandbox-lab notification")


def send(webhook_url: str, title: str, message: str, timeout_s: int = DEFAULT_TIMEOUT_S) -> dict:
    """Best-effort notification. Returns {"ok": bool, "error": str|None};
    never raises -- including for an invalid (non-HTTPS, non-local) URL,
    a bad timeout, or non-string title/message."""
    try:
        _require_https(webhook_url)
    except NotifyError as exc:
        return {"ok": False, "error": str(exc)}
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) \
            or not math.isfinite(timeout_s) or timeout_s <= 0:
        return {"ok": False, "error": f"invalid timeout: {timeout_s!r}"}
    if not isinstance(title, str) or not isinstance(message, str):
        return {"ok": False, "error": "title and message must be strings"}
    body = f"{title}\n\n{message}".encode("utf-8", errors="replace")
    try:
        req = urllib.request.Request(
            webhook_url,
            data=body,
            method="POST",
            headers={
                "Content-Type": "text/plain; charset=utf-8",
                "Title": _sanitize_title_header(title),
                "User-Agent": "sandbox-lab-notify/1.0",
            },
        )
        with _open_no_redirect(req, timeout_s) as resp:
            _read_bounded(resp)
        return {"ok": True, "error": None}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "error": f"HTTP {exc.code}"}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:  # never-raises contract, last resort
        return {"ok": False, "error": f"error: {exc}"}
