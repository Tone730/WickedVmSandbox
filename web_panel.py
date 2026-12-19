"""Localhost-only control panel for WickedVmSandbox.

A tiny stdlib HTTP panel the operator opens on the analysis host to see
status/reports and to trigger check / layers / tripwire actions.  It is
deliberately *not* a network service:

* :func:`make_server` refuses any non-loopback host with ``ValueError``
  and there is intentionally **no override flag** -- not ``0.0.0.0``, not
  a LAN/host-only address, not a hostname other than ``localhost``.  If
  you need it from elsewhere, tunnel to loopback yourself (e.g. SSH
  ``-L``); do not widen this bind.
* No static files and no directory listing: the only routes are ``GET /``
  (one self-contained HTML page) and the JSON API below.  Unknown paths
  are a JSON 404.
* Request bodies are capped at 64 KiB; invalid/oversized JSON is a 400.
* The destructive tripwire action is gated server-side: levels 1-2 need
  ``confirm: true``; level 3 needs ``confirm: "DESTROY"`` exactly.

Callbacks (all optional; a missing one yields ``501 {"error": ...}``)::

    status() -> dict
    reports() -> list
    tools() -> list | dict
    layers(vm: str) -> dict
    check(path: str) -> dict
    tripwire(vm: str, level: int) -> dict

Routes::

    GET  /                       HTML panel
    GET  /api/status             -> status()
    GET  /api/reports            -> reports()
    GET  /api/tools              -> tools()
    GET  /api/layers?vm=NAME     -> layers(NAME)
    POST /api/check              {"path": "..."}            -> check(path)
    POST /api/tripwire           {"vm": "...", "level": 1,
                                  "confirm": true}          -> tripwire(vm, level)

Stdlib only, Python 3.10+, Windows + Linux.
"""

from __future__ import annotations

import html
import ipaddress
import json
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, urlparse

__all__ = ["make_server", "serve", "MAX_BODY_BYTES"]

MAX_BODY_BYTES = 64 * 1024
_CALLBACK_NAMES = ("status", "reports", "layers", "check", "tripwire", "tools")


def _validate_loopback_host(host: str) -> tuple[str, int]:
    """Return (host_to_bind, ip_version) or raise ValueError.

    Loopback only, no exceptions and no override: this panel can trigger
    destructive actions, so it must never be reachable off-host.
    """
    if not isinstance(host, str) or not host.strip():
        raise ValueError(f"host must be a loopback IP string, got {host!r}")
    host = host.strip()
    if host.lower() == "localhost":
        return "127.0.0.1", 4
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(
            f"refusing non-loopback host {host!r}: the control panel binds "
            "loopback only (127.0.0.1 or ::1); hostnames other than "
            "'localhost' are refused. Tunnel to loopback if you need "
            "remote access."
        ) from exc
    if not ip.is_loopback:
        raise ValueError(
            f"refusing non-loopback host {host!r}: the control panel binds "
            "loopback only (127.0.0.1 or ::1) and has no override -- it can "
            "trigger destructive tripwire actions. Tunnel to loopback "
            "(e.g. SSH -L) if you need remote access."
        )
    return host, ip.version


def _validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
        raise ValueError(f"port must be an int in 0..65535, got {port!r}")
    return port


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _render_index(callbacks: dict) -> str:
    """One self-contained HTML page; every dynamic value is escaped."""
    # Status block.
    status_cb = callbacks.get("status")
    if status_cb is None:
        status_html = "<p><em>status callback not configured</em></p>"
    else:
        try:
            status_html = "<pre>" + _esc(
                json.dumps(status_cb(), indent=2, default=str)) + "</pre>"
        except Exception as exc:  # panel must render even if a callback fails
            status_html = "<p>status error: " + _esc(exc) + "</p>"

    # Reports list.
    reports_cb = callbacks.get("reports")
    if reports_cb is None:
        reports_html = "<p><em>reports callback not configured</em></p>"
    else:
        try:
            reports = reports_cb()
            if isinstance(reports, (list, tuple)) and reports:
                items = "".join(
                    "<li>" + _esc(
                        item if isinstance(item, str)
                        else json.dumps(item, default=str)) + "</li>"
                    for item in reports)
                reports_html = "<ul>" + items + "</ul>"
            elif isinstance(reports, (list, tuple)):
                reports_html = "<p><em>no reports yet</em></p>"
            else:
                reports_html = "<pre>" + _esc(
                    json.dumps(reports, indent=2, default=str)) + "</pre>"
        except Exception as exc:
            reports_html = "<p>reports error: " + _esc(exc) + "</p>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>WickedVmSandbox control panel</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem; max-width: 52rem; }}
section {{ border: 1px solid #8884; border-radius: 8px; padding: 1rem; margin: 1rem 0; }}
pre {{ overflow-x: auto; background: #8881; padding: .75rem; border-radius: 6px; }}
label {{ display: block; margin: .5rem 0; }}
input[type=text] {{ width: 100%; box-sizing: border-box; }}
.danger {{ border-color: #c0392b; }}
</style>
</head>
<body>
<h1>WickedVmSandbox control panel</h1>
<p>Localhost only. Actions run through the JSON API on this page.</p>

<section>
<h2>Status</h2>
<div id="status">{status_html}</div>
</section>

<section>
<h2>Reports</h2>
<div id="reports">{reports_html}</div>
</section>

<section>
<h2>Check a path</h2>
<form id="check-form">
<label>Path <input type="text" id="check-path" required></label>
<button type="submit">Check</button>
</form>
</section>

<section>
<h2>Protection layers</h2>
<form id="layers-form">
<label>VM <input type="text" id="layers-vm" required></label>
<button type="submit">Show layers</button>
</form>
</section>

<section class="danger">
<h2>Tripwire</h2>
<form id="tripwire-form">
<label>VM <input type="text" id="tripwire-vm" required></label>
<label>Level
<select id="tripwire-level">
<option value="1">1</option>
<option value="2">2</option>
<option value="3">3 (destructive)</option>
</select>
</label>
<label><input type="checkbox" id="tripwire-confirm"> I confirm this tripwire action</label>
<label>For level 3, type DESTROY <input type="text" id="tripwire-destroy"></label>
<button type="submit">Run tripwire</button>
</form>
</section>

<section>
<h2>Result</h2>
<pre id="result">(nothing yet)</pre>
</section>

<script>
async function show(promise) {{
  const el = document.getElementById('result');
  try {{
    const resp = await promise;
    const text = await resp.text();
    try {{ el.textContent = JSON.stringify(JSON.parse(text), null, 2); }}
    catch (e) {{ el.textContent = text; }}
  }} catch (e) {{ el.textContent = 'request failed: ' + e; }}
}}
function postJson(url, body) {{
  return fetch(url, {{method: 'POST',
    headers: {{'Content-Type': 'application/json'}},
    body: JSON.stringify(body)}});
}}
document.getElementById('check-form').addEventListener('submit', (ev) => {{
  ev.preventDefault();
  show(postJson('/api/check',
    {{path: document.getElementById('check-path').value}}));
}});
document.getElementById('layers-form').addEventListener('submit', (ev) => {{
  ev.preventDefault();
  const vm = document.getElementById('layers-vm').value;
  show(fetch('/api/layers?vm=' + encodeURIComponent(vm)));
}});
document.getElementById('tripwire-form').addEventListener('submit', (ev) => {{
  ev.preventDefault();
  const level = parseInt(document.getElementById('tripwire-level').value, 10);
  let confirm = document.getElementById('tripwire-confirm').checked;
  if (level === 3) {{
    confirm = document.getElementById('tripwire-destroy').value;
  }}
  show(postJson('/api/tripwire', {{
    vm: document.getElementById('tripwire-vm').value,
    level: level, confirm: confirm}}));
}});
</script>
</body>
</html>
"""


def make_server(host: str = "127.0.0.1", port: int = 8765,
                callbacks: Optional[dict] = None) -> ThreadingHTTPServer:
    """Create (but do not start) the localhost-only panel server.

    ``port=0`` picks an ephemeral port (read it back from
    ``server.server_address[1]``).  Raises ``ValueError`` for any
    non-loopback ``host`` -- there is no way to override that.
    """
    bind_host, ip_version = _validate_loopback_host(host)
    port = _validate_port(port)
    if callbacks is None:
        callbacks = {}
    if not isinstance(callbacks, dict):
        raise TypeError(f"callbacks must be a dict, got {type(callbacks).__name__}")
    callbacks = dict(callbacks)
    for name, fn in callbacks.items():
        if name in _CALLBACK_NAMES and fn is not None and not callable(fn):
            raise TypeError(f"callback {name!r} is not callable")

    class _Handler(BaseHTTPRequestHandler):
        server_version = "WickedVmSandboxPanel"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        # -- response helpers ---------------------------------------------
        def _send(self, code: int, body: bytes, content_type: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            if self.command != "HEAD":
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        def _send_json(self, code: int, payload: Any) -> None:
            try:
                body = json.dumps(payload, default=str).encode("utf-8")
            except (TypeError, ValueError) as exc:
                code = 500
                body = json.dumps({"error": f"unserializable result: {exc}"}).encode()
            self._send(code, body, "application/json")

        def _error(self, code: int, message: str) -> None:
            self._send_json(code, {"error": message})

        def _callback(self, name: str) -> Optional[Callable]:
            fn = callbacks.get(name)
            if fn is None:
                self._error(501, f"{name} callback not configured")
                return None
            return fn

        def _call(self, name: str, *args: Any) -> None:
            fn = self._callback(name)
            if fn is None:
                return
            try:
                result = fn(*args)
            except Exception as exc:
                self._error(500, str(exc) or exc.__class__.__name__)
                return
            self._send_json(200, result)

        # -- routing --------------------------------------------------------
        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/":
                body = _render_index(callbacks).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'none'; style-src 'unsafe-inline'; "
                    "script-src 'unsafe-inline'; connect-src 'self'; "
                    "base-uri 'none'; form-action 'self'")
                self.end_headers()
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass
            elif path == "/api/status":
                self._call("status")
            elif path == "/api/reports":
                self._call("reports")
            elif path == "/api/tools":
                self._call("tools")
            elif path == "/api/layers":
                vm = (parse_qs(parsed.query).get("vm") or [""])[0].strip()
                if not vm:
                    self._error(400, "missing required query parameter: vm")
                    return
                self._call("layers", vm)
            else:
                self._error(404, "not found")

        def _read_json_body(self) -> Optional[dict]:
            raw_length = self.headers.get("Content-Length")
            try:
                length = int(raw_length) if raw_length is not None else 0
            except ValueError:
                self._error(400, "invalid Content-Length")
                return None
            if length < 0:
                self._error(400, "invalid Content-Length")
                return None
            if length > MAX_BODY_BYTES:
                self._error(400, f"request body too large (max {MAX_BODY_BYTES} bytes)")
                self.close_connection = True
                return None
            raw = self.rfile.read(length) if length else b""
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                self._error(400, "invalid JSON body")
                return None
            if not isinstance(payload, dict):
                self._error(400, "JSON body must be an object")
                return None
            return payload

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            if path not in ("/api/check", "/api/tripwire"):
                self._error(404, "not found")
                return
            payload = self._read_json_body()
            if payload is None:
                return
            if path == "/api/check":
                target = payload.get("path")
                if not isinstance(target, str) or not target.strip():
                    self._error(400, "missing required field: path")
                    return
                self._call("check", target)
            else:  # /api/tripwire
                vm = payload.get("vm")
                if not isinstance(vm, str) or not vm.strip():
                    self._error(400, "missing required field: vm")
                    return
                level = payload.get("level")
                if isinstance(level, str) and level.strip().isdigit():
                    level = int(level.strip())
                if isinstance(level, bool) or not isinstance(level, int) \
                        or level not in (1, 2, 3):
                    self._error(400, "level must be 1, 2 or 3")
                    return
                confirm = payload.get("confirm")
                if level == 3:
                    if confirm != "DESTROY":
                        self._error(
                            400,
                            'level 3 requires confirm == "DESTROY"')
                        return
                elif confirm is not True:
                    self._error(400, "tripwire requires confirm: true")
                    return
                self._call("tripwire", vm, level)

        def _method_not_allowed(self) -> None:
            self._error(405, "method not allowed")

        do_PUT = _method_not_allowed
        do_DELETE = _method_not_allowed
        do_PATCH = _method_not_allowed
        do_OPTIONS = _method_not_allowed

        def do_HEAD(self) -> None:
            # Same routing as GET; _send suppresses the body for HEAD.
            # The index route writes directly, so answer HEAD plainly.
            if urlparse(self.path).path == "/":
                self._send(200, b"", "text/html; charset=utf-8")
            else:
                self.do_GET()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

    class _Server(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    if ip_version == 6:
        _Server.address_family = socket.AF_INET6
    server = _Server((bind_host, port), _Handler)
    server.callbacks = callbacks  # type: ignore[attr-defined]
    return server


def serve(host: str = "127.0.0.1", port: int = 8765,
          callbacks: Optional[dict] = None) -> None:
    """Blocking helper: print the panel URL and serve until Ctrl-C."""
    server = make_server(host, port, callbacks)
    actual_port = server.server_address[1]
    display_host = f"[{host}]" if ":" in host else host
    print(f"WickedVmSandbox panel: http://{display_host}:{actual_port}/ "
          "(localhost only, Ctrl-C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("panel stopped (Ctrl-C)")
    finally:
        server.server_close()


if __name__ == "__main__":  # pragma: no cover - manual lab use
    serve()
