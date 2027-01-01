#!/usr/bin/env python3
"""Thin wrapper around gofile.io's public upload API for sharing
things we know are safe: clean triage reports, repro bundles, OVAs
of base VMs, screenshots. For analyst-to-analyst handoff of
non-malicious artifacts.

**Deliberate safety gates** -- this MUST NOT become a malware
distribution channel:

1. **Evidence directory blocked.** Files under ``evidence/`` are
   quarantined samples by construction (evidence.py's layout). We
   refuse to upload anything from that tree, full stop.

2. **Executable refusal by default.** Any file whose first bytes
   match a PE / ELF / Mach-O magic is refused unless the caller
   passes ``allow_executable=True``. The intent is to make
   accidentally sharing a detonated sample take deliberate effort.

3. **Explicit confirmation flag required.** The CLI wrapper exposes
   ``--yes-upload-to-third-party``; the method here requires
   ``confirm_third_party=True``. No accidental uploads.

4. **Size cap of 250 MB.** Above that, we refuse and tell the user
   to use a different channel. Real malware corpora aren't
   bytes-size-bound to 250 MB, so this is a friction gate not a
   content gate.

5. **HTTPS only.** No redirect follow. Same profile as notify.py
   and updater.py.

gofile.io's public API:
- GET https://api.gofile.io/servers -> pick a server name
- POST https://{server}.gofile.io/contents/uploadfile with a
  multipart body; response JSON has a ``downloadPage`` URL.
"""
from __future__ import annotations

import hashlib
import json
import mimetypes
import re
import urllib.error
import urllib.request
import uuid
from pathlib import Path


DEFAULT_TIMEOUT_S = 120
MAX_SIZE_BYTES = 250 * 1024 * 1024
USER_AGENT = "sandbox-lab-share/1.0"

# Binary magics we refuse by default to avoid accidental sample upload
EXECUTABLE_MAGICS = (
    b"MZ",                  # PE / DOS
    b"\x7fELF",             # ELF
    b"\xca\xfe\xba\xbe",    # Mach-O FAT
    b"\xfe\xed\xfa\xce",    # Mach-O 32 BE
    b"\xce\xfa\xed\xfe",    # Mach-O 32 LE
    b"\xfe\xed\xfa\xcf",    # Mach-O 64 BE
    b"\xcf\xfa\xed\xfe",    # Mach-O 64 LE
)


class ShareError(RuntimeError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


def _looks_executable(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            head = handle.read(8)
    except OSError:
        return False
    return any(head.startswith(m) for m in EXECUTABLE_MAGICS)


def _is_under_evidence_dir(path: Path, root: Path) -> bool:
    try:
        resolved = path.resolve()
        evidence = (root / "evidence").resolve()
    except (OSError, RuntimeError):
        return False
    try:
        resolved.relative_to(evidence)
        return True
    except ValueError:
        return False


def _build_multipart(file_path: Path, field_name: str = "file") -> tuple[bytes, str]:
    """Build a multipart/form-data body from a single file. Returns
    (body_bytes, content_type). For our use case (one file, no other
    fields) we do this by hand to avoid a requests/urllib3 dep."""
    boundary = f"----sandboxlab-{uuid.uuid4().hex}"
    content_type = f"multipart/form-data; boundary={boundary}"
    mime_type = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
    with file_path.open("rb") as handle:
        file_bytes = handle.read()
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field_name}"; filename="{file_path.name}"\r\n'
        f"Content-Type: {mime_type}\r\n\r\n"
    ).encode("utf-8")
    body += file_bytes
    body += f"\r\n--{boundary}--\r\n".encode("utf-8")
    return body, content_type


def preflight_check(path: Path, root: Path,
                    allow_executable: bool = False,
                    confirm_third_party: bool = False) -> dict:
    """Run all the safety checks without uploading. Returns
    ``{"ok": True}`` if safe, or ``{"ok": False, "error": str}``.
    Exposed as a standalone function so the CLI can run --dry-run
    and show what would happen."""
    if not confirm_third_party:
        return {"ok": False,
                "error": "confirm_third_party=False; pass --yes-upload-to-third-party "
                         "on the CLI to acknowledge this uploads to a public service"}
    path = Path(path)
    if not path.is_file():
        return {"ok": False, "error": f"not a file: {path}"}
    try:
        size = path.stat().st_size
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    if size > MAX_SIZE_BYTES:
        return {"ok": False,
                "error": f"file too large ({size} bytes, cap {MAX_SIZE_BYTES}). "
                         "Use a different sharing channel for large artifacts."}
    if _is_under_evidence_dir(path, root):
        return {"ok": False,
                "error": "file is under evidence/ (quarantined samples); "
                         "refuse to upload malware samples to third-party "
                         "file-sharing services."}
    if _looks_executable(path) and not allow_executable:
        return {"ok": False,
                "error": "file looks like an executable (PE/ELF/Mach-O magic). "
                         "Refuse to upload by default. If this is a deliberately "
                         "shareable binary (a release build, a base-VM OVA has "
                         "its own safety path), pass allow_executable=True."}
    return {"ok": True, "size_bytes": size}


def _http_get_json(url: str, timeout_s: int) -> dict:
    if not url.startswith("https://"):
        raise ShareError(f"refuse non-HTTPS URL: {url!r}")
    req = urllib.request.Request(
        url, method="GET", headers={"User-Agent": USER_AGENT})
    opener = urllib.request.build_opener(_NoRedirect())
    with opener.open(req, timeout=timeout_s) as resp:
        raw = resp.read(4 * 1024 * 1024)
    return json.loads(raw.decode("utf-8", errors="replace"))


def _pick_server(timeout_s: int) -> str:
    """Ask gofile which upload server is currently available.
    gofile returns a list; we take the first one."""
    data = _http_get_json("https://api.gofile.io/servers", timeout_s)
    status = data.get("status")
    if status != "ok":
        raise ShareError(f"gofile servers returned status={status!r}")
    servers = data.get("data", {}).get("servers", [])
    if not servers:
        raise ShareError("gofile: no upload servers available")
    name = servers[0].get("name") if isinstance(servers[0], dict) \
        else servers[0]
    if not isinstance(name, str) or not re.match(r"^[A-Za-z0-9-]+$", name):
        raise ShareError(f"gofile: unexpected server name {name!r}")
    return name


def share_file(path: Path, root: Path,
               confirm_third_party: bool = False,
               allow_executable: bool = False,
               timeout_s: int = DEFAULT_TIMEOUT_S,
               _opener=None, _server=None) -> dict:
    """Upload a file to gofile.io after all safety checks pass.
    Returns the download-page URL plus metadata.

    ``_opener`` and ``_server`` are test hooks: pass a fake opener to
    short-circuit the network for unit tests.
    """
    check = preflight_check(path, root,
                            allow_executable=allow_executable,
                            confirm_third_party=confirm_third_party)
    if not check["ok"]:
        return {"ok": False, "error": check["error"]}
    path = Path(path)
    # Hash it so we can report what we uploaded (and let the user
    # verify the receiver got the bytes we sent).
    sha256 = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            sha256.update(chunk)
    try:
        server = _server or _pick_server(timeout_s)
    except (ShareError, urllib.error.URLError, OSError,
            json.JSONDecodeError) as exc:
        return {"ok": False, "error": f"gofile server-pick failed: {exc}"}
    upload_url = f"https://{server}.gofile.io/contents/uploadfile"
    body, content_type = _build_multipart(path)
    try:
        req = urllib.request.Request(
            upload_url, data=body, method="POST",
            headers={
                "User-Agent": USER_AGENT,
                "Content-Type": content_type,
                "Content-Length": str(len(body)),
            })
        opener = _opener or urllib.request.build_opener(_NoRedirect())
        with opener.open(req, timeout=timeout_s) as resp:
            resp_raw = resp.read(1024 * 1024)
        resp_data = json.loads(resp_raw.decode("utf-8", errors="replace"))
    except (urllib.error.URLError, OSError, ValueError,
            json.JSONDecodeError) as exc:
        return {"ok": False, "error": f"upload failed: {exc}"}
    if resp_data.get("status") != "ok":
        return {"ok": False, "error": f"gofile returned status={resp_data.get('status')!r}"}
    data = resp_data.get("data", {})
    return {
        "ok": True,
        "file": str(path),
        "size_bytes": check["size_bytes"],
        "sha256": sha256.hexdigest(),
        "download_page": data.get("downloadPage", ""),
        "direct_link": data.get("directLink", ""),
        "server": server,
    }
