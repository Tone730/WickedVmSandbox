"""html_report.py — Render a single-file HTML analysis report.

Combines whatever of the following are available for a file:
  - file metadata (size, SHA-256, type guess)
  - triage output (from triage.py)
  - IOC extraction (from iocs.py)
  - strings (from re_tools.extract_strings)
  - entropy map (from re_tools.entropy_map)
  - YARA-lite scan results (from yara_lite.scan_file)

The output is self-contained (inline CSS, no external deps) and can be
opened in any browser, emailed, or shared via gofile (if clean).

No runtime deps.
"""
from __future__ import annotations

import hashlib
import html
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


_CSS = """
* { box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
       margin: 0; padding: 2em; background: #0f1419; color: #c5c6c7; max-width: 1100px; margin: 0 auto; }
h1 { color: #66fcf1; border-bottom: 2px solid #45a29e; padding-bottom: 0.3em; }
h2 { color: #66fcf1; margin-top: 2em; border-bottom: 1px solid #1f2833; padding-bottom: 0.2em; }
h3 { color: #a6a6a6; margin-top: 1.5em; }
code, pre { font-family: "Menlo", "Monaco", Consolas, monospace; font-size: 0.9em; }
code { background: #1f2833; padding: 1px 5px; border-radius: 3px; color: #e0e0e0; }
pre { background: #1f2833; padding: 1em; border-radius: 4px; overflow-x: auto;
      border-left: 3px solid #45a29e; color: #e0e0e0; }
table { border-collapse: collapse; width: 100%; margin: 1em 0; }
th, td { padding: 6px 10px; text-align: left; border-bottom: 1px solid #1f2833; }
th { background: #1f2833; color: #66fcf1; }
tr:hover { background: #162027; }
.kv { display: grid; grid-template-columns: 180px 1fr; gap: 6px 14px; margin: 1em 0; }
.kv dt { color: #a6a6a6; font-weight: normal; }
.kv dd { margin: 0; color: #e0e0e0; }
.verdict { padding: 4px 12px; border-radius: 4px; font-weight: bold; display: inline-block; }
.verdict-clean { background: #1e4620; color: #74c67a; }
.verdict-suspicious { background: #5a4a20; color: #f5c050; }
.verdict-malicious { background: #5a2020; color: #f17070; }
.verdict-packed { background: #403a5a; color: #b49ef3; }
.meta { color: #7a7a7a; font-size: 0.85em; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 10px; font-size: 0.8em;
         background: #1f2833; color: #66fcf1; margin-right: 4px; }
.count { color: #7a7a7a; font-weight: normal; font-size: 0.85em; }
.entropy-bar { display: inline-block; width: 300px; height: 14px; background: #1f2833;
               border-radius: 2px; overflow: hidden; vertical-align: middle; }
.entropy-fill { height: 100%; background: linear-gradient(90deg, #45a29e 0%, #66fcf1 100%); }
.scope-public { color: #f17070; }
.scope-private { color: #74c67a; }
.scope-loopback, .scope-link-local, .scope-multicast, .scope-reserved { color: #7a7a7a; }
.empty { color: #5a5a5a; font-style: italic; }
footer { margin-top: 3em; padding-top: 1em; border-top: 1px solid #1f2833; color: #5a5a5a;
         font-size: 0.85em; text-align: center; }
"""


def _sha256_of(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return "<unreadable>"


def _guess_kind(path: str) -> str:
    """Return a human-readable guess at the file kind based on magic bytes."""
    try:
        with open(path, "rb") as f:
            head = f.read(16)
    except OSError:
        return "unknown"
    if head.startswith(b"MZ"):
        return "Windows PE executable / DLL"
    if head.startswith(b"\x7fELF"):
        return "ELF executable / shared object"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
                    b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "Mach-O binary"
    if head[:4] == b"PK\x03\x04":
        return "ZIP / JAR / Office XML"
    if head[:4] == b"%PDF":
        return "PDF document"
    if head[:8] == b"\x89PNG\r\n\x1a\n":
        return "PNG image"
    if head[:3] == b"\xff\xd8\xff":
        return "JPEG image"
    if head[:2] == b"#!":
        return "script (with shebang)"
    # Probe for mostly-text content
    try:
        with open(path, "rb") as f:
            sample = f.read(8192)
        if sample and all(b == 9 or b == 10 or b == 13 or 32 <= b < 127 for b in sample[:1024]):
            return "text file"
    except OSError:
        pass
    return "unknown / data"


def _esc(s: Any) -> str:
    return html.escape(str(s), quote=True)


def _render_section_header(title: str, count: Optional[int] = None) -> str:
    c = f' <span class="count">({count})</span>' if count is not None else ""
    return f"<h2>{_esc(title)}{c}</h2>"


def _render_metadata(path: str) -> str:
    """Top header card with filename, size, SHA-256, kind."""
    try:
        size = os.path.getsize(path)
    except OSError:
        size = -1
    sha = _sha256_of(path)
    kind = _guess_kind(path)
    name = os.path.basename(path) or path
    size_str = f"{size:,} bytes" if size >= 0 else "unknown"
    return (
        f"<h1>Analysis report: {_esc(name)}</h1>"
        f"<dl class='kv'>"
        f"<dt>Full path</dt><dd><code>{_esc(path)}</code></dd>"
        f"<dt>Size</dt><dd>{_esc(size_str)}</dd>"
        f"<dt>SHA-256</dt><dd><code>{_esc(sha)}</code></dd>"
        f"<dt>Detected kind</dt><dd>{_esc(kind)}</dd>"
        f"<dt>Generated</dt><dd>{_esc(datetime.now(timezone.utc).isoformat(timespec='seconds'))}</dd>"
        f"</dl>"
    )


def _render_triage(triage_data: Optional[Dict[str, Any]]) -> str:
    if not triage_data:
        return ""
    parts = [_render_section_header("Triage")]
    verdict = str(triage_data.get("verdict", "unknown")).lower()
    v_class = "verdict-clean"
    if "malicious" in verdict:
        v_class = "verdict-malicious"
    elif "suspicious" in verdict or "risky" in verdict:
        v_class = "verdict-suspicious"
    elif "packed" in verdict:
        v_class = "verdict-packed"
    parts.append(f"<p>Verdict: <span class='verdict {v_class}'>{_esc(verdict)}</span></p>")
    rows = []
    for key, val in triage_data.items():
        if key == "verdict":
            continue
        if isinstance(val, (list, tuple)):
            val = ", ".join(str(v) for v in val[:20])
        rows.append(f"<tr><th>{_esc(key)}</th><td>{_esc(val)}</td></tr>")
    if rows:
        parts.append("<table>" + "".join(rows) + "</table>")
    return "".join(parts)


def _render_iocs(ioc_data: Optional[Dict[str, Any]]) -> str:
    if not ioc_data:
        return ""
    parts = [_render_section_header("Indicators of compromise")]

    if ioc_data.get("ips"):
        rows = []
        for item in ioc_data["ips"][:100]:
            ip = item.get("ip", "")
            scope = item.get("scope", "")
            rows.append(f"<tr><td><code>{_esc(ip)}</code></td>"
                        f"<td><span class='scope-{_esc(scope)}'>{_esc(scope)}</span></td></tr>")
        parts.append(f"<h3>IPv4 addresses <span class='count'>({len(ioc_data['ips'])})</span></h3>")
        parts.append("<table><tr><th>Address</th><th>Scope</th></tr>" + "".join(rows) + "</table>")

    for (title, key) in (
        ("Domains", "domains"),
        ("URLs", "urls"),
        ("Email addresses", "emails"),
        ("Bitcoin addresses", "bitcoin"),
        ("Ethereum addresses", "ethereum"),
        ("Monero addresses", "monero"),
        ("Registry keys", "registry_keys"),
        ("Windows file paths", "file_paths"),
        ("Mutex/event names", "mutexes"),
    ):
        items = ioc_data.get(key) or []
        if not items:
            continue
        parts.append(f"<h3>{_esc(title)} <span class='count'>({len(items)})</span></h3>")
        shown = items[:100]
        parts.append("<ul>")
        for it in shown:
            parts.append(f"<li><code>{_esc(it)}</code></li>")
        parts.append("</ul>")
        if len(items) > 100:
            parts.append(f"<p class='meta'>... and {len(items) - 100} more</p>")
    return "".join(parts)


def _render_strings(strings_data: Optional[List[str]], title: str = "Strings") -> str:
    if not strings_data:
        return ""
    parts = [_render_section_header(title, count=len(strings_data))]
    shown = strings_data[:200]
    parts.append("<pre>")
    for s in shown:
        parts.append(_esc(s) + "\n")
    parts.append("</pre>")
    if len(strings_data) > 200:
        parts.append(f"<p class='meta'>... and {len(strings_data) - 200} more (run "
                     f"<code>lab.py strings</code> for the full list)</p>")
    return "".join(parts)


def _render_entropy_map(entropy_data: Optional[Dict[str, Any]]) -> str:
    if not entropy_data or not entropy_data.get("blocks"):
        return ""
    parts = [_render_section_header("Entropy map")]
    blocks = entropy_data["blocks"]
    parts.append(f"<p>Block size: <code>{entropy_data.get('block_size', '?')}</code> bytes, "
                 f"{len(blocks)} blocks</p>")
    parts.append("<table><tr><th>Offset</th><th>Entropy</th><th>Rating</th><th>Bar</th></tr>")
    for b in blocks[:100]:
        offset = b.get("offset", 0)
        entropy = b.get("entropy", 0.0)
        rating = b.get("rating", "")
        width = int((entropy / 8.0) * 300)
        parts.append(
            f"<tr><td><code>0x{offset:x}</code></td>"
            f"<td>{entropy:.3f}</td>"
            f"<td><span class='verdict verdict-{_esc(rating) if rating in ('packed',) else 'clean' if rating == 'low' else 'suspicious'}'>{_esc(rating)}</span></td>"
            f"<td><span class='entropy-bar'><span class='entropy-fill' style='width:{width}px'></span></span></td></tr>"
        )
    parts.append("</table>")
    if len(blocks) > 100:
        parts.append(f"<p class='meta'>... and {len(blocks) - 100} more blocks</p>")
    if entropy_data.get("high_ranges"):
        parts.append("<h3>High-entropy regions</h3><ul>")
        for rng in entropy_data["high_ranges"]:
            parts.append(f"<li>offset <code>0x{rng.get('offset', 0):x}</code>, "
                         f"length <code>{rng.get('length', 0)}</code> bytes</li>")
        parts.append("</ul>")
    return "".join(parts)


def _render_yara(yara_results: Optional[List[Dict[str, Any]]]) -> str:
    if not yara_results:
        return ""
    parts = [_render_section_header("YARA-lite matches", count=len(yara_results))]
    for result in yara_results:
        tags = "".join(f"<span class='badge'>{_esc(t)}</span>" for t in result.get("tags", []))
        parts.append(f"<h3>{_esc(result.get('rule', '?'))} {tags}</h3>")
        meta = result.get("meta", {})
        if meta:
            parts.append("<dl class='kv'>")
            for k, v in meta.items():
                parts.append(f"<dt>{_esc(k)}</dt><dd>{_esc(v)}</dd>")
            parts.append("</dl>")
        matches = result.get("string_matches", {})
        if matches:
            parts.append("<table><tr><th>String</th><th>Hits</th><th>First offsets</th></tr>")
            for ident, offsets in matches.items():
                off_str = ", ".join(f"0x{o:x}" for o in offsets[:5])
                if len(offsets) > 5:
                    off_str += f" (+{len(offsets) - 5} more)"
                parts.append(f"<tr><td><code>${_esc(ident)}</code></td>"
                             f"<td>{len(offsets)}</td>"
                             f"<td><code>{_esc(off_str)}</code></td></tr>")
            parts.append("</table>")
    return "".join(parts)


def render_report(
    path: str,
    *,
    triage_data: Optional[Dict[str, Any]] = None,
    ioc_data: Optional[Dict[str, Any]] = None,
    strings_data: Optional[List[str]] = None,
    entropy_data: Optional[Dict[str, Any]] = None,
    yara_results: Optional[List[Dict[str, Any]]] = None,
    title: Optional[str] = None,
) -> str:
    """Build the full HTML report as a single string."""
    parts: List[str] = []
    page_title = title or f"Analysis: {os.path.basename(path) or 'report'}"
    parts.append("<!DOCTYPE html><html lang='en'><head>")
    parts.append(f"<meta charset='utf-8'><title>{_esc(page_title)}</title>")
    parts.append(f"<style>{_CSS}</style></head><body>")
    parts.append(_render_metadata(path))
    parts.append(_render_triage(triage_data))
    parts.append(_render_iocs(ioc_data))
    parts.append(_render_yara(yara_results))
    parts.append(_render_strings(strings_data))
    parts.append(_render_entropy_map(entropy_data))
    parts.append("<footer>Generated by WickedVmSandbox "
                 f"&middot; <code>{_esc(os.path.basename(__file__))}</code></footer>")
    parts.append("</body></html>")
    return "".join(parts)


def save_report(out_path: str, html_text: str) -> None:
    """Write the HTML to `out_path`, creating parents."""
    parent = os.path.dirname(os.path.abspath(out_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html_text)
