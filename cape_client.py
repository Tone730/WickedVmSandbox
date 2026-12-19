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

Transport hardening: redirects are refused outright (a 3xx from the CAPE
host must never bounce the Authorization header to another origin or
downgrade https->http), response bodies are read with a hard size cap,
and every level of the JSON response is type-checked before use.
"""
from __future__ import annotations

import json
import math
import mimetypes
import os
import re
import ssl
import tempfile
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

# Bounded response reads: a hostile/broken CAPE host must not be able to
# exhaust memory with an unbounded body. Reports can legitimately be
# large, hence the generous report cap.
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_REPORT_BYTES = 64 * 1024 * 1024
_READ_CHUNK = 64 * 1024

_TASK_ID_RE = re.compile(r"^[0-9]+$")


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


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _validated_timeout(timeout_s: Any) -> float:
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) \
            or not math.isfinite(timeout_s) or timeout_s <= 0:
        raise CapeError(f"timeout_s must be a positive number, got {timeout_s!r}")
    return float(timeout_s)


def _validated_api_key(config: CapeConfig) -> str | None:
    key = config.api_key()
    if key is None:
        return None
    if not isinstance(key, str) or _has_control_chars(key) \
            or any(ch.isspace() for ch in key):
        # Never echo the key itself in the error.
        raise CapeError(
            f"API key in ${config.api_key_env} contains control characters; "
            "refusing to send it as a header")
    return key


def _require_https(base_url: str) -> str:
    """Validate the CAPE base URL and return it without a trailing slash.

    Rejects userinfo (credentials must come from the environment, and a
    userinfo-bearing URL would leak them into logs/errors), query strings
    and fragments (meaningless for a base URL, and a sign of a pasted
    wrong URL), and URLs with no hostname. Error messages never include
    the supplied URL, so a rejected userinfo password cannot leak."""
    if not isinstance(base_url, str) or not base_url \
            or _has_control_chars(base_url) \
            or any(ch.isspace() for ch in base_url):
        raise CapeError("cape_base_url must be a non-empty https:// URL string")
    try:
        parts = urlsplit(base_url)
        port = parts.port  # raises ValueError on a malformed port
    except ValueError as exc:
        raise CapeError("cape_base_url is not a valid URL") from exc
    if parts.username is not None or parts.password is not None:
        raise CapeError(
            "cape_base_url must not contain userinfo; the API key comes "
            "from the environment, not the URL")
    if parts.query or parts.fragment:
        raise CapeError("cape_base_url must not contain a query string or fragment")
    if not parts.hostname:
        raise CapeError("cape_base_url must include a hostname")
    if port is not None and not (0 < port < 65536):
        raise CapeError("cape_base_url port is out of range")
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


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect. Returning None makes urllib raise the 3xx
    as an HTTPError instead of following it, so the Authorization header
    can never be forwarded to another origin and https can never be
    silently downgraded to http."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_no_redirect(req: urllib.request.Request, timeout_s: float,
                      context: ssl.SSLContext | None = None):
    handlers: list = [_NoRedirectHandler()]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    return opener.open(req, timeout=timeout_s)


def _read_bounded(resp, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = resp.read(min(_READ_CHUNK, limit + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise CapeError(
                f"CAPE API response exceeded the {limit}-byte safety cap; "
                "refusing to buffer it")
        chunks.append(chunk)
    return b"".join(chunks)


def _http_error_detail(exc: urllib.error.HTTPError) -> str:
    try:
        raw = exc.read(501)
    except Exception:
        return ""
    if not raw:
        return ""
    if isinstance(raw, str):
        return raw[:500]
    return raw.decode("utf-8", errors="replace")[:500]


def _request(config: CapeConfig, method: str, path: str,
             body: bytes | None = None, content_type: str | None = None,
             max_bytes: int = MAX_RESPONSE_BYTES) -> dict:
    base = _require_https(config.base_url)
    timeout = _validated_timeout(config.timeout_s)
    url = f"{base}{path}"
    headers = {"User-Agent": "sandbox-lab-cape-client/1.0"}
    if content_type:
        headers["Content-Type"] = content_type
    key = _validated_api_key(config)
    if key:
        headers["Authorization"] = f"Token {key}"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with _open_no_redirect(req, timeout, _ssl_context(config)) as resp:
            raw = _read_bounded(resp, max_bytes)
    except urllib.error.HTTPError as exc:
        detail = _http_error_detail(exc)
        raise CapeError(f"CAPE API HTTP {exc.code} for {method} {path}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise CapeError(f"Could not reach CAPE API at {base}: {exc.reason}") from exc
    except (TimeoutError, OSError) as exc:
        raise CapeError(f"Could not reach CAPE API at {base}: {exc}") from exc
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise CapeError(f"CAPE API returned non-JSON response for {method} {path}") from exc
    if not isinstance(payload, dict):
        raise CapeError(
            f"CAPE API returned a {type(payload).__name__}, expected a JSON "
            f"object, for {method} {path}")
    return payload


def _sanitize_header_value(value: str) -> str:
    """Strip quotes/CR/LF/control chars so a filename or field name can
    never break out of its Content-Disposition header."""
    return "".join(
        ch for ch in value
        if ch not in '"\r\n' and ord(ch) >= 0x20 and ord(ch) != 0x7F
    )


def _encode_multipart(fields: dict[str, str], file_field: str, file_path: Path) -> tuple[bytes, str]:
    boundary = "sandboxlab-" + os.urandom(16).hex()
    # Basename only, sanitized: the server gets a display name, never a
    # path or a header-injection payload.
    filename = _sanitize_header_value(Path(file_path.name).name) or "sample.bin"
    content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
    parts: list[bytes] = []
    for name, value in fields.items():
        safe_name = _sanitize_header_value(str(name))
        parts.append(f"--{boundary}\r\n".encode())
        parts.append(
            f'Content-Disposition: form-data; name="{safe_name}"\r\n\r\n'
            .encode("utf-8", errors="replace"))
        # Field values are body content, but strip CR/LF/controls anyway
        # so a value can never forge a following part header.
        safe_value = "".join(
            ch for ch in str(value)
            if ch not in "\r\n" and (ord(ch) >= 0x20 or ch == "\t")
            and ord(ch) != 0x7F)
        parts.append(f"{safe_value}\r\n".encode("utf-8", errors="replace"))
    parts.append(f"--{boundary}\r\n".encode())
    parts.append(
        f'Content-Disposition: form-data; name="{_sanitize_header_value(file_field)}"; '
        f'filename="{filename}"\r\n'.encode("utf-8", errors="replace")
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
        for name in ("package", "options", "machine"):
            value = getattr(self, name)
            if value is None or value == "":
                continue
            if not isinstance(value, str) or _has_control_chars(value):
                raise CapeError(f"{name} must be a string without control characters")
            fields[name] = value
        if self.timeout is not None:
            if isinstance(self.timeout, bool) \
                    or not isinstance(self.timeout, int) or self.timeout <= 0:
                raise CapeError("timeout must be a positive number of seconds")
            fields["timeout"] = str(self.timeout)
        if self.priority is not None:
            if isinstance(self.priority, bool) \
                    or not isinstance(self.priority, int) \
                    or self.priority not in (1, 2, 3):
                raise CapeError("priority must be 1, 2, or 3")
            fields["priority"] = str(self.priority)
        return fields


def _coerce_task_id(value: Any) -> int | None:
    """A CAPE task id is a positive int (bool is not an int here) or a
    decimal digit string. Anything else -- floats, '1/../x', negative,
    None, nested objects -- is not a task id."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str) and _TASK_ID_RE.match(value):
        parsed = int(value)
        return parsed if parsed > 0 else None
    return None


def _validate_task_id(task_id: Any) -> int:
    coerced = _coerce_task_id(task_id)
    if coerced is None:
        raise CapeError(
            f"task_id must be a positive integer, got {type(task_id).__name__}")
    return coerced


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
        raise CapeError("CAPE API did not return a task id")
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
    if not isinstance(url, str) or _has_control_chars(url) \
            or any(ch.isspace() for ch in url):
        raise CapeError("url must be an http:// or https:// URL string")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise CapeError("url must start with http:// or https://") from exc
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise CapeError("url must start with http:// or https:// and include a host")
    extra_fields = (submission or SubmissionOptions()).as_form_fields()
    body = urlencode({"url": url, **extra_fields}).encode()
    response = _request(config, "POST", "/apiv2/tasks/create/url/",
                         body=body, content_type="application/x-www-form-urlencoded")
    task_id = _extract_task_id(response)
    if task_id is None:
        raise CapeError("CAPE API did not return a task id")
    return {
        "task_id": task_id,
        "submitted_utc": datetime.now(timezone.utc).isoformat(),
        "url": url,
        "note": note,
        "status": "submitted",
        **extra_fields,
    }


def _extract_task_id(response: dict) -> int | None:
    # CAPE's REST API nests the id under "data"; tolerate minor shape drift,
    # but type-check every level -- a malformed/hostile response must yield
    # None ( -> CapeError upstream), never a crash or a bogus id.
    if not isinstance(response, dict):
        return None
    data = response.get("data", response)
    if not isinstance(data, dict):
        return None
    for key in ("task_id", "task_ids", "id"):
        value = data.get(key)
        if isinstance(value, list):
            for item in value:
                coerced = _coerce_task_id(item)
                if coerced is not None:
                    return coerced
            continue
        coerced = _coerce_task_id(value)
        if coerced is not None:
            return coerced
    return None


def get_status(config: CapeConfig, task_id: int) -> dict[str, Any]:
    task_id = _validate_task_id(task_id)
    response = _request(config, "GET", f"/apiv2/tasks/view/{task_id}/")
    data = response.get("data", response)
    status = None
    if isinstance(data, dict):
        task = data.get("task", data)
        if isinstance(task, dict):
            raw_status = task.get("status")
            status = raw_status if isinstance(raw_status, str) and raw_status else None
    return {
        "task_id": task_id,
        "checked_utc": datetime.now(timezone.utc).isoformat(),
        "status": status or "unknown",
    }


def get_report(config: CapeConfig, task_id: int, dest_path: Path) -> Path:
    """Fetch only the JSON summary report and save it. Never touches the
    extractedfiles/dropped/pcap endpoints — see module docstring.

    The body is size-capped and validated as a JSON object BEFORE anything
    is written; the write itself is temp-file + atomic rename in the
    destination directory, and a symlink at dest_path is refused so a
    planted link can never redirect the report onto another file."""
    task_id = _validate_task_id(task_id)
    dest_path = Path(dest_path)
    if dest_path.is_symlink():
        raise CapeError(f"Refusing to write report through symlink: {dest_path}")
    if dest_path.is_dir():
        raise CapeError(f"Report destination is a directory: {dest_path}")
    base = _require_https(config.base_url)
    timeout = _validated_timeout(config.timeout_s)
    url = f"{base}/apiv2/tasks/report/{task_id}/json/"
    headers = {"User-Agent": "sandbox-lab-cape-client/1.0"}
    key = _validated_api_key(config)
    if key:
        headers["Authorization"] = f"Token {key}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with _open_no_redirect(req, timeout, _ssl_context(config)) as resp:
            raw = _read_bounded(resp, MAX_REPORT_BYTES)
    except urllib.error.HTTPError as exc:
        detail = _http_error_detail(exc)
        raise CapeError(f"CAPE API HTTP {exc.code} fetching report for task {task_id}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise CapeError(f"Could not reach CAPE API at {base}: {exc.reason}") from exc
    except (TimeoutError, OSError) as exc:
        raise CapeError(f"Could not reach CAPE API at {base}: {exc}") from exc
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise CapeError(
            f"CAPE API returned a non-JSON report for task {task_id}; "
            "nothing was written") from exc
    if not isinstance(payload, dict):
        raise CapeError(
            f"CAPE API report for task {task_id} is a "
            f"{type(payload).__name__}, expected a JSON object; nothing was written")
    try:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise CapeError(f"Cannot create report directory {dest_path.parent}: {exc}") from exc
    if dest_path.is_symlink():  # re-check after the network round-trip
        raise CapeError(f"Refusing to write report through symlink: {dest_path}")
    fd, tmp_name = tempfile.mkstemp(
        dir=str(dest_path.parent), prefix=dest_path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
        if dest_path.is_symlink():
            raise CapeError(f"Refusing to write report through symlink: {dest_path}")
        os.replace(tmp_name, dest_path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return dest_path
