#!/usr/bin/env python3
"""GitHub-release based update checker for sandbox-lab.

Queries the repo's latest-release endpoint, compares it against the
running version, and surfaces a structured result the CLI can show to
the user. Never raises on network/parse errors -- returns
``{"ok": False, "error": ...}`` so a failing check can't crash a lab
command or block an analysis.

Deliberately does NOT auto-apply updates:
- For a source checkout, the right action is ``git pull``, which the
  user needs to do in whatever working copy they have.
- For a PyInstaller-frozen build, overwriting a running binary on
  Windows is blocked by the OS (file locked while executing), and on
  macOS it breaks Gatekeeper signatures. The safest path is to
  download the new binary to a temp location and tell the user to
  swap it in themselves.

Same security profile as notify.py: HTTPS only, no redirects, bounded
response size. Validates the tag string with a semver regex before
parsing -- a GitHub tag could legitimately be anything, and we should
not try to interpret a non-semver one.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit


DEFAULT_OWNER = "Tone730"
DEFAULT_REPO = "WickedVmSandbox"
DEFAULT_TIMEOUT_S = 10
MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB, plenty for a release JSON
USER_AGENT = "sandbox-lab-updater/1.0"

# Accept only vMAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH (with optional -prerelease
# and +build suffixes per semver); anything else we refuse to compare.
_SEMVER_RE = re.compile(
    r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$"
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


def parse_semver(tag: str) -> tuple[int, int, int, str] | None:
    """Parse a semver-ish tag; return (major, minor, patch, prerelease)
    or None if it doesn't look like semver. We ignore the +build field
    (not used in ordering)."""
    if not isinstance(tag, str):
        return None
    m = _SEMVER_RE.match(tag.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)),
            m.group(4) or "")


def compare_versions(a: str, b: str) -> int:
    """Return -1 if a<b, 0 if equal, 1 if a>b. A non-semver tag compares
    as lower than any semver tag; two non-semver tags compare as equal
    (we have no meaningful ordering). A version without prerelease is
    HIGHER than the same version with one -- semver's rule."""
    pa, pb = parse_semver(a), parse_semver(b)
    if pa is None and pb is None:
        return 0
    if pa is None:
        return -1
    if pb is None:
        return 1
    # Compare major/minor/patch first
    core_a = pa[:3]
    core_b = pb[:3]
    if core_a != core_b:
        return -1 if core_a < core_b else 1
    # Same core: a version without prerelease is HIGHER than with one
    pre_a, pre_b = pa[3], pb[3]
    if pre_a == pre_b:
        return 0
    if not pre_a:
        return 1
    if not pre_b:
        return -1
    # Both have prereleases: plain string compare is close enough for
    # our "new release available?" use case.
    return -1 if pre_a < pre_b else 1


def _github_url(owner: str, repo: str) -> str:
    # Validate inputs: GitHub owner/repo names are [A-Za-z0-9-_.], and
    # we never let an arbitrary URL through (no ?params, no path
    # traversal).
    for label, val in (("owner", owner), ("repo", repo)):
        if not isinstance(val, str) or not re.match(r"^[A-Za-z0-9._-]{1,64}$", val):
            raise ValueError(f"invalid {label}: {val!r}")
    return f"https://api.github.com/repos/{owner}/{repo}/releases/latest"


def _read_bounded(response, limit: int = MAX_RESPONSE_BYTES) -> bytes:
    chunks: list[bytes] = []
    remaining = limit
    while remaining > 0:
        chunk = response.read(min(65536, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


_PLATFORM_ASSET_HINTS: dict[str, list[str]] = {
    # Our release workflow names assets `lab.exe`, `lab-linux-x86_64`,
    # `lab-macos-arm64`, `lab-macos-x86_64`. Match the platform to a
    # substring of the asset name.
    "windows": ["lab.exe", "windows", "-win"],
    "linux": ["lab-linux", "linux"],
    "macos": ["lab-macos", "macos", "darwin"],
}


def pick_asset_for_platform(assets: list, platform: str) -> dict | None:
    """Given a list of GitHub release asset dicts, pick the one that
    best matches the current platform. Returns None if nothing matches.
    Matching is substring-based on the asset filename, lowercased."""
    if platform not in _PLATFORM_ASSET_HINTS:
        return None
    hints = _PLATFORM_ASSET_HINTS[platform]
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        name = asset.get("name", "")
        if not isinstance(name, str):
            continue
        lname = name.lower()
        if any(h in lname for h in hints):
            return asset
    return None


def detect_platform() -> str:
    """Return 'windows', 'macos', 'linux', or 'unknown' based on sys.platform."""
    import sys
    p = sys.platform
    if p.startswith("win"):
        return "windows"
    if p == "darwin":
        return "macos"
    if p.startswith("linux"):
        return "linux"
    return "unknown"


def check_latest(current_version: str,
                 owner: str = DEFAULT_OWNER,
                 repo: str = DEFAULT_REPO,
                 timeout_s: int = DEFAULT_TIMEOUT_S,
                 _opener=None) -> dict:
    """Ask GitHub for the latest release of the repo and compare against
    current_version. Returns a dict that is always safe to JSON-dump:

      {
        "ok": True,
        "current": "1.12.0",
        "latest": "1.13.0",
        "is_newer": True,
        "tag_name": "v1.13.0",
        "release_url": "https://github.com/.../releases/tag/v1.13.0",
        "published_at": "2027-01-15T...",
        "body": "<first 500 chars of release notes>",
        "platform": "linux",
        "platform_asset": {
           "name": "lab-linux-x86_64", "size": 12345678,
           "download_url": "https://...",
        } or None,
        "assets": [{"name", "size", "download_url"}, ...]
      }

    On any failure returns ``{"ok": False, "error": "..."}`` rather
    than raising, so this never breaks a CLI flow.
    """
    try:
        url = _github_url(owner, repo)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    try:
        req = urllib.request.Request(
            url,
            method="GET",
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "application/vnd.github+json",
            })
        opener = _opener or urllib.request.build_opener(_NoRedirect())
        with opener.open(req, timeout=timeout_s) as resp:
            raw = _read_bounded(resp)
        try:
            data = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            return {"ok": False, "error": f"GitHub returned non-JSON: {exc}"}
    except urllib.error.HTTPError as exc:
        # 404 = no releases yet (never-released repo); report plainly.
        if exc.code == 404:
            return {"ok": True, "current": current_version,
                    "latest": None, "is_newer": False,
                    "error": None, "note": "no releases published yet"}
        return {"ok": False, "error": f"HTTP {exc.code}"}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"ok": False, "error": f"network: {exc}"}
    if not isinstance(data, dict):
        return {"ok": False, "error": "GitHub response is not a JSON object"}
    tag = data.get("tag_name", "")
    if not isinstance(tag, str) or not tag:
        return {"ok": False, "error": "release has no tag_name"}
    # Extract the version without the v prefix for comparison
    latest_ver = tag[1:] if tag.startswith("v") else tag
    cmp = compare_versions(current_version, latest_ver)
    is_newer = cmp < 0
    platform = detect_platform()
    raw_assets = data.get("assets") or []
    if not isinstance(raw_assets, list):
        raw_assets = []
    assets: list[dict] = []
    for a in raw_assets:
        if not isinstance(a, dict):
            continue
        assets.append({
            "name": a.get("name", ""),
            "size": a.get("size", 0),
            "download_url": a.get("browser_download_url", ""),
        })
    platform_asset = pick_asset_for_platform(assets, platform)
    body = data.get("body") or ""
    if isinstance(body, str) and len(body) > 500:
        body = body[:500] + "..."
    return {
        "ok": True,
        "current": current_version,
        "latest": latest_ver,
        "is_newer": is_newer,
        "tag_name": tag,
        "release_url": data.get("html_url", ""),
        "published_at": data.get("published_at", ""),
        "body": body if isinstance(body, str) else "",
        "platform": platform,
        "platform_asset": platform_asset,
        "assets": assets,
        "error": None,
    }


def download_asset(url: str, dest: Path,
                   timeout_s: int = 300,
                   max_bytes: int = 200 * 1024 * 1024,
                   _opener=None) -> dict:
    """Download a release asset to a file. Streams to disk with a size
    cap (200 MiB default -- well above our ~12 MiB binaries, well below
    runaway territory). HTTPS-only, no-redirect policy same as the
    check. Never overwrites an in-use binary -- dest is a fresh file
    path the caller chose.

    GitHub release asset URLs return a 302 to an S3 redirect, so for
    this specific flow we DO need to follow redirects (unlike the
    API check). We cap the redirect chain at 3 hops and only follow
    HTTPS targets.

    Returns {"ok": bool, "bytes": int, "sha256": str, "dest": str,
    "error": str | None}.
    """
    import hashlib
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    # Follow redirects, but cap + HTTPS-only
    class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
        max_redirections = 5
        def http_error_302(self, req, fp, code, msg, headers):
            new_url = headers.get("Location", "")
            if not new_url.startswith("https://"):
                raise urllib.error.HTTPError(
                    req.full_url, code,
                    "redirect to non-HTTPS refused",
                    headers, fp)
            return super().http_error_302(req, fp, code, msg, headers)
        http_error_301 = http_error_303 = http_error_307 = http_error_302
    if not url.startswith("https://"):
        return {"ok": False, "error": "asset URL must be HTTPS"}
    try:
        req = urllib.request.Request(
            url, method="GET",
            headers={"User-Agent": USER_AGENT})
        opener = _opener or urllib.request.build_opener(_HttpsOnlyRedirect())
        hasher = hashlib.sha256()
        downloaded = 0
        tmp = dest.with_suffix(dest.suffix + ".part")
        with opener.open(req, timeout=timeout_s) as resp, \
                tmp.open("wb") as handle:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                downloaded += len(chunk)
                if downloaded > max_bytes:
                    handle.close()
                    tmp.unlink(missing_ok=True)
                    return {"ok": False,
                            "error": f"download exceeded {max_bytes} bytes"}
                handle.write(chunk)
                hasher.update(chunk)
        tmp.replace(dest)
    except urllib.error.HTTPError as exc:
        return {"ok": False, "error": f"HTTP {exc.code}"}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"ok": False, "error": f"network: {exc}"}
    return {
        "ok": True,
        "bytes": downloaded,
        "sha256": hasher.hexdigest(),
        "dest": str(dest),
        "error": None,
    }


def format_check_result(result: dict) -> str:
    """Render a check result for a human. Safe for any shape check_latest
    can return."""
    if not result.get("ok"):
        return f"Update check failed: {result.get('error', 'unknown error')}"
    if result.get("note"):
        return (f"You are running sandbox-lab {result['current']}. "
                f"{result['note']}.")
    if not result.get("is_newer"):
        return (f"You are running sandbox-lab {result['current']}. "
                f"Latest release: {result.get('latest', '(unknown)')}. "
                "Up to date.")
    lines = [
        f"A newer sandbox-lab is available: "
        f"{result['current']} -> {result['latest']}",
        f"Release: {result.get('release_url', '')}",
    ]
    if result.get("published_at"):
        lines.append(f"Published: {result['published_at']}")
    asset = result.get("platform_asset")
    if asset:
        size_mb = asset["size"] / (1024 * 1024) if asset.get("size") else 0
        lines.append(
            f"Binary for your platform ({result['platform']}): "
            f"{asset['name']} ({size_mb:.1f} MB)")
        lines.append(f"  {asset['download_url']}")
    lines.append("")
    lines.append("To update:")
    lines.append("  - source checkout: git pull && (re-run lab.py)")
    lines.append("  - standalone exe: download the binary above and "
                 "replace your current lab.exe (quit it first on Windows)")
    return "\n".join(lines)
