#!/usr/bin/env python3
"""Render a `lab.py triage` result as a self-contained HTML page.

Pairs with triage.py's result dict (type, entropy, hashes, PE overview,
indicators, YARA, optional VT / MalwareBazaar / ClamAV scanners) and
optionally a verdict dict from verdict.build_verdict() so the report
leads with the combined verdict + score rather than one scanner at a
time.

Pure rendering over a plain dict -- no filesystem, no network, so it's
cheap to test. Builds on report_style.py for the shared design system
(dark/light theme, pills, cards, typography), so the triage report and
the dashboard look visually consistent.
"""
from __future__ import annotations

import datetime as _dt
from typing import Any

import report_style as _style

# Per-page CSS additions on top of the shared core.
_PAGE_STYLE = """
/* --- Hero: file identity + verdict score ring ---------------------------- */
.hero {
  display: grid; grid-template-columns: 1fr auto; gap: 1.5rem;
  background: var(--surface); border: 1px solid var(--border);
  border-radius: var(--radius); padding: 1.3rem 1.5rem;
  box-shadow: var(--shadow-sm); margin-bottom: 1.5rem;
  align-items: center;
}
.hero-identity h2 {
  font-family: var(--mono); color: var(--text-strong); font-size: 1.05rem;
  margin: 0 0 0.3rem; text-transform: none; letter-spacing: 0;
  word-break: break-all;
}
.hero-identity .sub {
  color: var(--muted); font-size: 0.82rem; font-family: var(--mono);
  margin-bottom: 0.7rem;
}
.hero-identity .tags { display: flex; flex-wrap: wrap; gap: 0.35rem; }
.hero-score {
  display: flex; flex-direction: column; align-items: center; gap: 0.3rem;
  min-width: 140px;
}
.score-ring {
  --size: 110px;
  --thickness: 10px;
  width: var(--size); height: var(--size);
  border-radius: 50%;
  display: inline-flex; align-items: center; justify-content: center;
  position: relative;
  background: conic-gradient(var(--ring-color, var(--accent)) calc(var(--pct, 0) * 1%),
                              var(--surface-2) 0);
}
.score-ring::before {
  content: ""; position: absolute; inset: var(--thickness);
  border-radius: 50%; background: var(--surface);
}
.score-ring .num {
  position: relative; z-index: 1;
  font-family: var(--mono); font-weight: 700;
  font-size: 1.7rem; color: var(--text-strong);
  letter-spacing: -0.02em;
}
.score-ring .num .pct { font-size: 1rem; color: var(--muted); font-weight: 500; }
.score-verdict {
  font-family: var(--mono); font-size: 0.78rem; font-weight: 600;
  text-transform: uppercase; letter-spacing: 0.06em;
}

/* --- Scanner cards grid -------------------------------------------------- */
.scanner-grid {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(250px, 1fr));
  gap: 0.7rem;
}
.scanner-card {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: var(--radius); padding: 0.95rem 1.05rem;
  box-shadow: var(--shadow-sm);
}
.scanner-card .name {
  display: flex; align-items: center; justify-content: space-between;
  font-weight: 600; font-size: 0.9rem; color: var(--text-strong);
  margin-bottom: 0.55rem;
}
.scanner-card .name svg { width: 14px; height: 14px; color: var(--muted-2); flex-shrink: 0; }
.scanner-card .row {
  display: flex; justify-content: space-between; color: var(--muted);
  font-size: 0.78rem; padding: 0.08rem 0; gap: 0.5rem;
}
.scanner-card .row b {
  color: var(--text); font-family: var(--mono); font-weight: 500;
  word-break: break-all; text-align: right;
}

/* --- Entropy + indicator meters ----------------------------------------- */
.meter {
  margin-top: 0.7rem;
}
.meter-label {
  display: flex; justify-content: space-between;
  font-size: 0.74rem; color: var(--muted); font-family: var(--mono);
  margin-bottom: 0.25rem;
}
.meter-label b { color: var(--text); }
.meter-track {
  height: 6px; background: var(--surface-2); border-radius: 3px;
  border: 1px solid var(--border); overflow: hidden;
}
.meter-fill {
  height: 100%;
  background: linear-gradient(90deg, var(--accent), color-mix(in srgb, var(--accent) 60%, #4a7ce0));
  border-radius: 2px;
  transition: width 0.3s ease;
}
.meter-fill.warn { background: linear-gradient(90deg, var(--warn), color-mix(in srgb, var(--warn) 70%, var(--bad))); }
.meter-fill.bad  { background: linear-gradient(90deg, var(--bad), color-mix(in srgb, var(--bad) 70%, #7a1e18)); }
"""


def _ring_kind(score: int) -> str:
    """Pick the ring color token for a 0-100 score."""
    if score >= 100:
        return "var(--bad)"
    if score >= 50:
        return "var(--warn)"
    if score > 0:
        return "var(--accent)"
    return "var(--ok)"


def _verdict_pill_kind(verdict: str) -> str:
    return {
        "malicious":   "bad",
        "suspicious":  "warn",
        "no_findings": "ok",
        "unknown":     "muted",
    }.get(verdict, "muted")


def _fmt_bytes(n: Any) -> str:
    try:
        n = int(n)
    except (TypeError, ValueError):
        return "?"
    units = ["B", "KB", "MB", "GB", "TB"]
    i = 0
    val = float(n)
    while val >= 1024 and i < len(units) - 1:
        val /= 1024
        i += 1
    if i == 0:
        return f"{n:,} B"
    return f"{val:,.2f} {units[i]} ({n:,} bytes)"


def _render_hero(result: dict, verdict: dict | None) -> str:
    identity_name = result.get("file_name") or "<unnamed>"
    size = _fmt_bytes(result.get("size_bytes"))
    sha256 = result.get("sha256") or "?"
    sniffed = result.get("sniffed_type") or "unknown"

    # Score comes from the verdict if present; otherwise derive a tiny
    # "inferred" score from the raw signals we do have so the UI isn't
    # bare on a stand-alone `triage` run without `check`-style wiring.
    score = 0
    verdict_label = "unknown"
    if isinstance(verdict, dict):
        score = int(verdict.get("score") or 0)
        verdict_label = str(verdict.get("verdict") or "unknown")
    else:
        if result.get("high_entropy"):
            score += 10
        yara = result.get("yara") or {}
        if yara.get("matches"):
            score += 20 + 5 * min(5, len(yara["matches"]))
        clam = result.get("clamav") or {}
        if clam.get("infected"):
            score += 100
        vt = result.get("virustotal") or {}
        if isinstance(vt.get("malicious"), int) and vt["malicious"] > 0:
            score += min(60, vt["malicious"] * 3)
        mb = result.get("malware_bazaar") or {}
        if mb.get("found"):
            score += 50
        if score >= 100:
            verdict_label = "malicious"
        elif score >= 25:
            verdict_label = "suspicious"
        elif any(k in result for k in ("clamav", "virustotal", "malware_bazaar")):
            verdict_label = "no_findings"
        else:
            verdict_label = "unknown"

    # Display cap: a ring maxes out at 100%, but the underlying score
    # can be higher -- show the raw number, clamp the ring.
    ring_pct = max(0, min(100, score))
    ring_color = _ring_kind(score)

    pills = []
    pills.append(_style.pill(sniffed, "accent"))
    if result.get("high_entropy"):
        pills.append(_style.pill(f"entropy {result.get('entropy', '?')}", "warn"))
    if result.get("truncated"):
        pills.append(_style.pill("scan truncated", "muted"))
    clam = result.get("clamav") or {}
    if clam.get("infected"):
        pills.append(_style.pill(f"ClamAV: {clam.get('signature') or 'INFECTED'}", "bad"))
    vt = result.get("virustotal") or {}
    if vt.get("found") and isinstance(vt.get("malicious"), int):
        kind = "bad" if vt["malicious"] >= 10 else ("warn" if vt["malicious"] > 0 else "ok")
        pills.append(_style.pill(f"VT: {vt['malicious']}/{vt.get('total_engines', '?')}", kind))
    mb = result.get("malware_bazaar") or {}
    if mb.get("found"):
        pills.append(_style.pill(f"MB: {mb.get('signature') or 'known sample'}", "bad"))

    tags_html = "".join(pills)

    return f"""
    <div class="hero">
      <div class="hero-identity">
        <h2>{_style.esc(identity_name)}</h2>
        <div class="sub">{_style.esc(size)} &middot; <span title="SHA-256">{_style.esc(sha256)}</span></div>
        <div class="tags">{tags_html}</div>
      </div>
      <div class="hero-score">
        <div class="score-ring" style="--pct: {ring_pct}; --ring-color: {ring_color};">
          <div class="num">{score}<span class="pct">/100</span></div>
        </div>
        <div class="score-verdict">{_style.pill(verdict_label, _verdict_pill_kind(verdict_label))}</div>
      </div>
    </div>"""


# A literal "unknown" placeholder styled like .empty but without the box
# chrome -- used inline inside key/value lists. Extracted here so it can
# be interpolated into an f-string without Python 3.10's backslash-inside-
# f-string-braces restriction (PEP 701 relaxed that in 3.12, but we still
# target 3.10 on CI).
_EMPTY_INLINE = ('<span class="empty" style="padding:0;background:none;'
                 'border:none;text-align:left">unknown</span>')


def _render_identity_panel(result: dict) -> str:
    hashes = result.get("hashes") or {}
    rows = [
        ("Name", result.get("file_name")),
        ("Size", _fmt_bytes(result.get("size_bytes"))),
        ("Sniffed type", result.get("sniffed_type")),
        ("MD5", hashes.get("md5")),
        ("SHA-1", hashes.get("sha1")),
        ("SHA-256", result.get("sha256") or hashes.get("sha256")),
    ]
    dl = "".join(
        f"<dt>{_style.esc(label)}</dt><dd>{_style.esc(value) if value else _EMPTY_INLINE}</dd>"
        for label, value in rows
    )
    return f'<div class="panel"><dl class="kv">{dl}</dl></div>'


def _render_entropy_meter(result: dict) -> str:
    entropy = result.get("entropy")
    if not isinstance(entropy, (int, float)):
        return ""
    pct = max(0, min(100, int(entropy / 8.0 * 100)))
    kind = "bad" if entropy >= 7.5 else ("warn" if entropy >= 7.2 else "")
    return f"""
    <div class="meter">
      <div class="meter-label"><span>Shannon entropy</span><span><b>{entropy}</b> / 8.0</span></div>
      <div class="meter-track"><div class="meter-fill {kind}" style="width:{pct}%"></div></div>
    </div>"""


def _render_pe_sections(result: dict) -> str:
    pe = result.get("pe") or {}
    sections = pe.get("sections") or []
    if not sections:
        return ""
    rows = "".join(
        f"<tr><td>{_style.esc(s.get('name'))}</td>"
        f"<td>{_fmt_bytes(s.get('virtual_size'))}</td>"
        f"<td>{_fmt_bytes(s.get('raw_size'))}</td>"
        f"<td>{_style.esc(round(s.get('entropy', 0), 3))}</td></tr>"
        for s in sections if isinstance(s, dict)
    )
    return f"""
    <h3>PE sections <span style="color:var(--muted);font-weight:400">({'64-bit' if pe.get('is_64bit') else '32-bit'})</span></h3>
    <table class="sl">
      <thead><tr><th>Name</th><th>Virtual size</th><th>Raw size</th><th>Entropy</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>"""


def _render_pe_imports(result: dict) -> str:
    pe = result.get("pe") or {}
    imports = pe.get("imported_dlls") or []
    if not imports:
        return ""
    rows = "".join(f"<li><code>{_style.esc(d)}</code></li>" for d in imports)
    return f"""
    <h3>Imported DLLs <span style="color:var(--muted);font-weight:400">({len(imports)})</span></h3>
    <div class="panel"><ul style="margin:0;padding-left:1.2rem">{rows}</ul></div>"""


def _render_indicators(result: dict) -> str:
    inds = result.get("indicators") or {}
    urls = inds.get("urls") or []
    ips = inds.get("ips") or []
    if not urls and not ips:
        return ""
    url_items = "".join(f"<li><code>{_style.esc(u)}</code></li>" for u in urls[:50])
    ip_items = "".join(f"<li><code>{_style.esc(i)}</code></li>" for i in ips[:50])
    url_html = f"<h3>URLs ({len(urls)})</h3><div class=\"panel\"><ul style=\"margin:0;padding-left:1.2rem\">{url_items}</ul></div>" if urls else ""
    ip_html = f"<h3>IPs ({len(ips)})</h3><div class=\"panel\"><ul style=\"margin:0;padding-left:1.2rem\">{ip_items}</ul></div>" if ips else ""
    return url_html + ip_html


def _render_yara(result: dict) -> str:
    yara = result.get("yara") or {}
    if not isinstance(yara, dict):
        return ""
    if not yara.get("available"):
        reason = yara.get("reason") or yara.get("error") or "not run"
        return f'<div class="empty">YARA not run: {_style.esc(reason)}</div>'
    matches = yara.get("matches") or []
    if not matches:
        return '<div class="empty">YARA ran; no rules matched.</div>'
    rows = "".join(f"<tr><td>{_style.esc(m)}</td></tr>" for m in matches)
    return f"""
    <table class="sl">
      <thead><tr><th>Rule name</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>"""


def _render_scanner_cards(result: dict) -> str:
    """Three uniform cards for the optional scanners if any were run."""
    cards = []

    clam = result.get("clamav")
    if isinstance(clam, dict):
        if not clam.get("available"):
            body = f'<div class="row"><span>status</span><b>{_style.esc(clam.get("error", "not available"))}</b></div>'
        else:
            infected = clam.get("infected")
            status_pill = _style.pill("INFECTED", "bad") if infected else (
                _style.pill("CLEAN", "ok") if infected is False else _style.pill("ERROR", "warn"))
            body = (
                f'<div class="row"><span>status</span><b>{status_pill}</b></div>'
                f'<div class="row"><span>signature</span><b>{_style.esc(clam.get("signature") or "-")}</b></div>'
                f'<div class="row"><span>binary</span><b>{_style.esc(clam.get("binary") or "clamscan")}</b></div>'
            )
        cards.append(f'<div class="scanner-card"><div class="name">ClamAV {_style.icon("shield")}</div>{body}</div>')

    vt = result.get("virustotal")
    if isinstance(vt, dict):
        if not vt.get("configured", True) and not vt.get("found"):
            body = '<div class="row"><span>status</span><b>vt_api_key not configured</b></div>'
        elif vt.get("found"):
            malicious = vt.get("malicious", 0)
            total = vt.get("total_engines", 0)
            kind = "bad" if malicious >= 10 else ("warn" if malicious > 0 else "ok")
            body = (
                f'<div class="row"><span>engines flagged</span><b>{_style.pill(f"{malicious} / {total}", kind)}</b></div>'
                f'<div class="row"><span>suspicious</span><b>{_style.esc(vt.get("suspicious", 0))}</b></div>'
                f'<div class="row"><span>undetected</span><b>{_style.esc(vt.get("undetected", 0))}</b></div>'
            )
            if vt.get("permalink"):
                body += f'<div class="row"><span>view</span><b><a href="{_style.esc(vt["permalink"])}" style="color:var(--accent)">virustotal.com</a></b></div>'
        else:
            body = f'<div class="row"><span>status</span><b>{_style.esc(vt.get("error") or "hash not in VT corpus")}</b></div>'
        cards.append(f'<div class="scanner-card"><div class="name">VirusTotal {_style.icon("scan")}</div>{body}</div>')

    mb = result.get("malware_bazaar")
    if isinstance(mb, dict):
        if mb.get("found"):
            body = (
                f'<div class="row"><span>status</span><b>{_style.pill("known sample", "bad")}</b></div>'
                f'<div class="row"><span>signature</span><b>{_style.esc(mb.get("signature") or "-")}</b></div>'
                f'<div class="row"><span>first seen</span><b>{_style.esc(mb.get("first_seen") or "-")}</b></div>'
                f'<div class="row"><span>last seen</span><b>{_style.esc(mb.get("last_seen") or "-")}</b></div>'
            )
            if mb.get("permalink"):
                body += f'<div class="row"><span>view</span><b><a href="{_style.esc(mb["permalink"])}" style="color:var(--accent)">abuse.ch</a></b></div>'
        else:
            body = f'<div class="row"><span>status</span><b>{_style.esc(mb.get("error") or "hash not in MB corpus")}</b></div>'
        cards.append(f'<div class="scanner-card"><div class="name">MalwareBazaar {_style.icon("scan")}</div>{body}</div>')

    if not cards:
        return '<div class="empty">No external scanners run. Try <code>--vt-lookup --mb-lookup --clamav</code> (or <code>--all-scanners</code>).</div>'
    return f'<div class="scanner-grid">{"".join(cards)}</div>'


def render_triage(result: dict, verdict: dict | None = None,
                   generated_utc: str | None = None) -> str:
    """Render a triage result as a complete self-contained HTML document.

    `result` is the dict returned by triage.triage_file() (optionally with
    sha256, clamav, virustotal, malware_bazaar keys added by cmd_triage).
    `verdict` is optionally the dict returned by verdict.build_verdict();
    when present, its combined verdict + score replace the hero-tile's
    tiny inferred score.
    `generated_utc` overrides the "now" timestamp in the header subtitle
    (handy for deterministic tests)."""
    if not isinstance(result, dict):
        result = {}
    stamp = generated_utc or _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")

    body = (
        _style.header_html("sandbox-lab triage", stamp, show_theme_toggle=True)
        + _render_hero(result, verdict)
        + f'<section><h2>{_style.icon("file")} File identity</h2>{_render_identity_panel(result)}{_render_entropy_meter(result)}</section>'
        + f'<section><h2>{_style.icon("scan")} Scanners</h2>{_render_scanner_cards(result)}</section>'
        + f'<section><h2>{_style.icon("flag")} YARA matches</h2>{_render_yara(result)}</section>'
    )
    pe_sections = _render_pe_sections(result)
    if pe_sections:
        body += f'<section><h2>{_style.icon("bug")} PE structure</h2>{pe_sections}{_render_pe_imports(result)}</section>'
    ind = _render_indicators(result)
    if ind:
        body += f'<section><h2>{_style.icon("network")} Indicators</h2>{ind}</section>'

    return _style.full_page(
        title=f"triage: {result.get('file_name') or 'unnamed'}",
        body_html=body,
        extra_css=_PAGE_STYLE,
        footer_note="Static triage only. The sample was never executed. "
                     "See SECURITY.md for exactly what leaves the machine.",
    )
