#!/usr/bin/env python3
"""Optional, best-effort webhook notifications (roadmap P5).

Works with anything that accepts a plain POST body -- ntfy.sh topics,
generic webhook receivers, etc. No dependency beyond urllib. Off by
default: only fires when a webhook URL is explicitly configured, and a
failed notification never raises -- it's a convenience, not something that
should break a run that otherwise succeeded.
"""
from __future__ import annotations

import urllib.error
import urllib.request
from urllib.parse import urlsplit

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
DEFAULT_TIMEOUT_S = 10


class NotifyError(RuntimeError):
    pass


def _require_https(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme == "https":
        return
    if parts.scheme == "http" and parts.hostname in _LOCAL_HOSTS:
        return
    raise NotifyError(
        "notify_webhook_url must be https:// (plain http:// is only allowed for "
        "localhost/127.0.0.1)"
    )


def send(webhook_url: str, title: str, message: str, timeout_s: int = DEFAULT_TIMEOUT_S) -> dict:
    """Best-effort notification. Returns {"ok": bool, "error": str|None};
    never raises except for an invalid (non-HTTPS, non-local) URL, since
    that's a configuration mistake worth surfacing immediately rather than
    silently swallowing."""
    _require_https(webhook_url)
    body = f"{title}\n\n{message}".encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "text/plain; charset=utf-8",
            "Title": title,
            "User-Agent": "sandbox-lab-notify/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            resp.read()
        return {"ok": True, "error": None}
    except (urllib.error.URLError, OSError) as exc:
        return {"ok": False, "error": str(exc)}
