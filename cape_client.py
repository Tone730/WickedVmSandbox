#!/usr/bin/env python3
"""Remote-only CAPEv2 connector (roadmap P2).

sandbox-lab never runs CAPEv2 itself and never will — CAPE belongs on a
separate, dedicated physical Linux host (see SECURITY.md). This module only
talks to that host's REST API over HTTPS:

  * submit a sample for detonation,
  * poll task status,
  * pull back the JSON report.

It deliberately does NOT implement the CAPE endpoints for extracted
binaries, dropped files, or PCAPs. Those return attacker-chosen binary
content pulled from a detonation host onto whatever machine runs this tool;
automating that download is exactly the kind of "copy evidence back because
nothing alerted" shortcut SECURITY.md warns against. If you need those,
fetch them by hand, deliberately, on a machine that's allowed to hold them.

No dependencies beyond the standard library: urllib handles the HTTPS
request, mimetypes/os build a minimal multipart/form-data body.
"""
from __future__ import annotations

import json
import mimetypes
import os
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

from evidence import sha256_file

DEFAULT_API_KEY_ENV = "SANDBOX_LAB_CAPE_API_KEY"
DEFAULT_TIMEOUT_S = 30
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class CapeError(RuntimeError):
    pass


@dataclass(frozen=True)
class CapeConfig:
    base_url: str
    api_key_env: str = DEFAULT_API_KEY_ENV
    timeout_s: int = DEFAULT_TIMEOUT_S
    verify_tls: bool = True

    def api_key(self) -> str | None:
        """Read the API key from the environment only — never from a file
        this tool writes or logs. Returns None if the CAPE instance needs
        no key (some lab deployments run with auth disabled)."""
        value = os.environ.get(self.api_key_env)
        return value or None


def _require_https(base_url: str) -> str:
    parts = urlsplit(base_url)
    if parts.scheme == "https":
        return base_url.rstrip("/")
    if parts.scheme == "http" and parts.hostname in _LOCAL_HOSTS:
        return base_url.rstrip("/")
    raise CapeError(
        "cape_base_url must be https:// (plain http:// is only allowed for "
        "localhost/127.0.0.1); refusing to send a sample or credentials over "
        "an unencrypted remote connection"
    )


def _ssl_context(config: CapeConfig) -> ssl.SSLContext:
    if config.verify_tls:
        return ssl.create_default_context()
    context = ssl._create_unverified_context()  # explicit opt-out only
    return context


def _request(config: CapeConfig, method: str, path: str,
             body: bytes | None = None, content_type: str | None = None) -> dict:
    base = _require_https(config.base_url)
    url = f"{base}{path}"
    headers = {"User-Agent": "sandbox-lab-cape-client/1.0"}
    if content_type:
        headers["Content-Type"] = content_type
    key = config.api_key()
    if key:
        headers["Authorization"] = f"Token {key}"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=config.timeout_s, context=_ssl_context(config)) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise CapeError(f"CAPE API HTTP {exc.code} for {method} {path}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise CapeError(f"Could not reach CAPE API at {base}: {exc.reason}") from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise CapeError(f"CAPE API returned non-JSON response for {method} {path}") from exc


def _encode_multipart(fields: dict[str, str], file_field: str, file_path: Path) -> tuple[bytes, str]:
    boundary = "sandboxlab-" + os.urandom(16).hex()
    content_type = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
    parts: list[bytes] = []
    for name, value in fields.items():
        parts.append(f"--{boundary}\r\n".encode())
        parts.append(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode())
        parts.append(f"{value}\r\n".encode())
    parts.append(f"--{boundary}\r\n".encode())
    parts.append(
        f'Content-Disposition: form-data; name="{file_field}"; filename="{file_path.name}"\r\n'.encode()
    )
    parts.append(f"Content-Type: {content_type}\r\n\r\n".encode())
    parts.append(file_path.read_bytes())
    parts.append(b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


@dataclass(frozen=True)
class SubmissionOptions:
    """CAPE's own submission-time knobs (REST API docs: package, timeout,
    priority, options, machine) -- all optional, all passed straight through
    to CAPE's task-create endpoints as plain form fields. None of this
    increases what this connector can reach: it's the same two endpoints
    (create/file, create/url) this project already calls, just with the
    standard parameters CAPE itself exposes for them, which most other CAPE
    clients (XSOAR, Cuckoo's own API) treat as baseline."""
    package: str | None = None       # analysis package, e.g. "exe", "doc", "ps1"
    timeout: int | None = None       # analysis timeout in seconds
    priority: int | None = None      # 1-3
    options: str | None = None       # package options string, e.g. "route=internet"
    machine: str | None = None       # specific analysis machine label/id

    def as_form_fields(self) -> dict[str, str]:
        fields: dict[str, str] = {}
        if self.package:
            fields["package"] = self.package
        if self.timeout is not None:
            if self.timeout <= 0:
                raise CapeError("timeout must be a positive number of seconds")
            fields["timeout"] = str(self.timeout)
        if self.priority is not None:
            if self.priority not in (1, 2, 3):
                raise CapeError("priority must be 1, 2, or 3")
            fields["priority"] = str(self.priority)
        if self.options:
            fields["options"] = self.options
        if self.machine:
            fields["machine"] = self.machine
        return fields


def submit_sample(
    config: CapeConfig, file_path: Path, note: str = "",
    submission: SubmissionOptions | None = None,
) -> dict[str, Any]:
    """Submit a file for detonation. Returns a local record (never the
    file's bytes) with the CAPE task id, so the caller can poll/report."""
    if not file_path.is_file():
        raise CapeError(f"No such file: {file_path}")
    digest = sha256_file(file_path)
    extra_fields = (submission or SubmissionOptions()).as_form_fields()
    body, content_type = _encode_multipart(extra_fields, "file", file_path)
    response = _request(config, "POST", "/apiv2/tasks/create/file/", body=body, content_type=content_type)
    task_id = _extract_task_id(response)
    if task_id is None:
        raise CapeError(f"CAPE API did not return a task id: {response!r}")
    return {
        "task_id": task_id,
        "submitted_utc": datetime.now(timezone.utc).isoformat(),
        "original_name": file_path.name,
        "sha256": digest,
        "size_bytes": file_path.stat().st_size,
        "note": note,
        "status": "submitted",
        **extra_fields,
    }


def submit_url(
    config: CapeConfig, url: str, note: str = "",
    submission: SubmissionOptions | None = None,
) -> dict[str, Any]:
    """Submit a URL for detonation -- several top sandboxes (ANY.RUN, Joe
    Sandbox, etc.) treat URL analysis as a first-class feature alongside
    file submission; CAPE supports it too, so this connector should."""
    if not url.startswith(("http://", "https://")):
        raise CapeError("url must start with http:// or https://")
    extra_fields = (submission or SubmissionOptions()).as_form_fields()
    body = urlencode({"url": url, **extra_fields}).encode()
    response = _request(config, "POST", "/apiv2/tasks/create/url/",
                         body=body, content_type="application/x-www-form-urlencoded")
    task_id = _extract_task_id(response)
    if task_id is None:
        raise CapeError(f"CAPE API did not return a task id: {response!r}")
    return {
        "task_id": task_id,
        "submitted_utc": datetime.now(timezone.utc).isoformat(),
        "url": url,
        "note": note,
        "status": "submitted",
        **extra_fields,
    }


def _extract_task_id(response: dict) -> int | None:
    # CAPE's REST API nests the id under "data"; tolerate minor shape drift.
    data = response.get("data", response)
    if isinstance(data, dict):
        for key in ("task_id", "task_ids", "id"):
            value = data.get(key)
            if isinstance(value, list) and value:
                return value[0]
            if isinstance(value, int):
                return value
    return None


def get_status(config: CapeConfig, task_id: int) -> dict[str, Any]:
    response = _request(config, "GET", f"/apiv2/tasks/view/{task_id}/")
    data = response.get("data", response)
    status = None
    if isinstance(data, dict):
        task = data.get("task", data)
        status = task.get("status") if isinstance(task, dict) else None
    return {
        "task_id": task_id,
        "checked_utc": datetime.now(timezone.utc).isoformat(),
        "status": status or "unknown",
    }


def get_report(config: CapeConfig, task_id: int, dest_path: Path) -> Path:
    """Fetch only the JSON summary report and save it. Never touches the
    extractedfiles/dropped/pcap endpoints — see module docstring."""
    base = _require_https(config.base_url)
    url = f"{base}/apiv2/tasks/report/{task_id}/json/"
    headers = {"User-Agent": "sandbox-lab-cape-client/1.0"}
    key = config.api_key()
    if key:
        headers["Authorization"] = f"Token {key}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=config.timeout_s, context=_ssl_context(config)) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise CapeError(f"CAPE API HTTP {exc.code} fetching report for task {task_id}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise CapeError(f"Could not reach CAPE API at {base}: {exc.reason}") from exc
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    dest_path.write_bytes(raw)
    return dest_path
