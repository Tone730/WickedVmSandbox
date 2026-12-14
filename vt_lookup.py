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

Endpoint confirmed against VirusTotal's public API v3 docs
(https://docs.virustotal.com/reference/file-info):
  GET https://www.virustotal.com/api/v3/files/{sha256}
  header: x-apikey: <key>
404 means the hash isn't in VT's corpus (not an error -- most of your own
test files and brand-new samples will 404, that's expected and fine).
`data.attributes.last_analysis_stats` holds the malicious/suspicious/
undetected/harmless engine counts surfaced below.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request

API_URL = "https://www.virustotal.com/api/v3/files/{}"
DEFAULT_TIMEOUT_S = 15


def lookup_hash(sha256: str, api_key: str | None, timeout_s: int = DEFAULT_TIMEOUT_S) -> dict:
    """Look up a SHA-256 against VirusTotal. Never raises -- every failure
    mode (no key configured, network error, rate limit, hash not found,
    malformed response) comes back as a field in the returned dict so
    callers never need a try/except around this call."""
    if not api_key:
        return {"configured": False, "found": False, "error": "vt_api_key not set in config.json"}

    request = urllib.request.Request(
        API_URL.format(sha256),
        headers={"x-apikey": api_key, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout_s) as response:
            raw = response.read().decode("utf-8", errors="replace")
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
    except (TimeoutError, OSError) as exc:
        return {"configured": True, "found": False, "error": f"error: {exc}"}

    try:
        payload = json.loads(raw)
        attributes = payload["data"]["attributes"]
        stats = attributes["last_analysis_stats"]
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        return {"configured": True, "found": False, "error": f"unexpected response shape: {exc}"}

    return {
        "configured": True,
        "found": True,
        "error": None,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "undetected": stats.get("undetected", 0),
        "harmless": stats.get("harmless", 0),
        "total_engines": sum(v for v in stats.values() if isinstance(v, int)),
        "names": list(attributes.get("names") or [])[:5],
        "permalink": f"https://www.virustotal.com/gui/file/{sha256}",
    }
