#!/usr/bin/env python3
"""Optional VirusTotal hash-lookup for sandbox-lab's triage pipeline.

Sends ONLY a file's SHA-256 (never the file's bytes) to VirusTotal's public
v3 API and reports whether that hash is already in VT's corpus and, if so,
how many engines flagged it. This is a reputation lookup against a hash
that may already be publicly known -- not a submission. sandbox-lab never
uploads sample bytes anywhere by itself; this module cannot either, since it
has no code path that reads or sends file contents, only a hex digest.

Needs a VirusTotal API key (free tier: https://www.virustotal.com/gui/join-us,
then Account -> API Key). Set "vt_api_key" in config.json, or run
`lab.py setup` which will prompt for one. Everything else in this project
works with no key configured; this is purely additive context to help a
human judge a triage result faster -- never a verdict, and never required.

Endpoint: GET https://www.virustotal.com/api/v3/files/{sha256}
with header `x-apikey: <key>`. 404 means the hash isn't in VT's corpus
(not an error). Redirects are refused so the API key can never be
forwarded to another origin, and responses are size-capped.
"""
from __future__ import annotations

import json
import math
import re
import urllib.error
import urllib.parse
import urllib.request

API_URL = "https://www.virustotal.com/api/v3/files/{}"
DEFAULT_TIMEOUT_S = 15
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
_READ_CHUNK = 64 * 1024
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect (returning None makes urllib raise the 3xx
    as an HTTPError) so the x-apikey header never leaves this origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_no_redirect(request, timeout_s):
    opener = urllib.request.build_opener(_NoRedirectHandler())
    return opener.open(request, timeout=timeout_s)


def _read_bounded(response, limit: int = MAX_RESPONSE_BYTES) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = response.read(min(_READ_CHUNK, limit + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise ValueError(f"response exceeded the {limit}-byte safety cap")
        chunks.append(chunk)
    return b"".join(chunks)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _valid_timeout(timeout_s) -> bool:
    return not isinstance(timeout_s, bool) \
        and isinstance(timeout_s, (int, float)) \
        and math.isfinite(timeout_s) and timeout_s > 0


def _as_count(value) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def lookup_hash(sha256: str, api_key: str | None, timeout_s: int = DEFAULT_TIMEOUT_S) -> dict:
    """Look up a SHA-256 against VirusTotal. Never raises -- every failure
    mode (no key configured, invalid hash/key/timeout, network error, rate
    limit, hash not found, malformed response) comes back as a field in
    the returned dict so callers never need a try/except around this call."""
    if not api_key:
        return {"configured": False, "found": False, "error": "vt_api_key not set in config.json"}
    if not isinstance(api_key, str) or _has_control_chars(api_key) \
            or any(ch.isspace() for ch in api_key):
        return {"configured": True, "found": False,
                "error": "vt_api_key contains control characters; refusing to send it"}
    if not isinstance(sha256, str) or not _SHA256_RE.match(sha256):
        return {"configured": True, "found": False,
                "error": "invalid SHA-256 hash (expected 64 hex characters)"}
    if not _valid_timeout(timeout_s):
        return {"configured": True, "found": False,
                "error": f"invalid timeout: {timeout_s!r}"}
    digest = sha256.lower()
    try:
        request = urllib.request.Request(
            API_URL.format(urllib.parse.quote(digest, safe="")),
            headers={"x-apikey": api_key, "Accept": "application/json"},
        )
    except (ValueError, TypeError) as exc:
        return {"configured": True, "found": False, "error": f"error: {exc}"}
    try:
        with _open_no_redirect(request, timeout_s) as response:
            raw = _read_bounded(response).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"configured": True, "found": False, "error": None}
        if exc.code == 429:
            return {"configured": True, "found": False, "error": "rate-limited (429) -- try again later"}
        if exc.code == 401:
            return {"configured": True, "found": False, "error": "401 Unauthorized -- vt_api_key looks invalid"}
        return {"configured": True, "found": False, "error": f"HTTP {exc.code}"}
    except urllib.error.URLError as exc:
        return {"configured": True, "found": False, "error": f"network error: {exc.reason}"}
    except (TimeoutError, OSError, ValueError) as exc:
        return {"configured": True, "found": False, "error": f"error: {exc}"}

    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, RecursionError) as exc:
        return {"configured": True, "found": False,
                "error": f"unexpected response shape: {exc}"}
    # Type-check every level: a malformed/hostile payload must degrade to
    # an error dict, never crash the caller.
    data = payload.get("data") if isinstance(payload, dict) else None
    attributes = data.get("attributes") if isinstance(data, dict) else None
    stats = attributes.get("last_analysis_stats") if isinstance(attributes, dict) else None
    if not isinstance(stats, dict):
        return {"configured": True, "found": False,
                "error": "unexpected response shape: missing data.attributes.last_analysis_stats"}
    classification = attributes.get("popular_threat_classification")
    threat_label = None
    if isinstance(classification, dict):
        label = classification.get("suggested_threat_label")
        threat_label = label if isinstance(label, str) and label else None
    names = attributes.get("names")
    safe_names = [n for n in names if isinstance(n, str)][:5] \
        if isinstance(names, list) else []
    return {
        "configured": True,
        "found": True,
        "error": None,
        "malicious": _as_count(stats.get("malicious")),
        "suspicious": _as_count(stats.get("suspicious")),
        "undetected": _as_count(stats.get("undetected")),
        "harmless": _as_count(stats.get("harmless")),
        "total_engines": sum(_as_count(v) for v in stats.values()),
        "names": safe_names,
        "threat_label": threat_label,
        "permalink": f"https://www.virustotal.com/gui/file/{digest}",
    }
