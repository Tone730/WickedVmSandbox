#!/usr/bin/env python3
"""Render sandbox-lab's status as a single self-contained HTML page.

Pure rendering function (`render_dashboard`) over a plain dict so it's
testable without VirtualBox, a filesystem, or any of lab.py's other
machinery -- `lab.py`'s `gather_dashboard_data()` is what actually collects
that dict from the live lab. No external CSS/JS/fonts: this has to open
correctly from a double-clicked file with no network access, same as
report_html.py's existing CAPE-summary page.

Design intent: still a technical status panel, not a marketing page --
information-dense, color used to carry state (risk level, VM state,
flagged/clean), and motion used only where it maps to real state (a running
VM's pulse indicator). Supports both dark and light themes via the
viewer's `prefers-color-scheme` setting, with a manual override they can
toggle in the header (saved in localStorage so the preference sticks per
viewer, per browser -- it's a tiny best-effort convenience, never
load-bearing). SVG icons are inlined; nothing is fetched from the network.
"""
from __future__ import annotations

import html
import math
from typing import Any

# --- Design tokens -----------------------------------------------------------
# CSS custom properties, split per theme. Layout and typography are shared;
# only colors flip. Both palettes are chosen to meet WCAG AA contrast against
# their own surfaces for body text and the pill colors.
_STYLE = """
:root {
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, "Helvetica Neue", sans-serif;
  --radius: 10px;
  --radius-sm: 6px;
  --shadow-sm: 0 1px 2px rgba(0,0,0,0.04), 0 1px 1px rgba(0,0,0,0.03);
  --shadow-md: 0 4px 16px rgba(0,0,0,0.08), 0 2px 4px rgba(0,0,0,0.04);
}
/* Dark theme (default, and when system prefers dark) */
:root, [data-theme="dark"] {
  --bg: #0a0d11;
  --bg-grad: radial-gradient(1200px 500px at 15% -10%, rgba(95,212,196,0.06), transparent 60%),
             radial-gradient(900px 400px at 110% 10%, rgba(100,140,220,0.05), transparent 65%),
             #0a0d11;
  --surface: #12161b;
  --surface-2: #181c22;
  --surface-hover: #1c2127;
  --border: #242a31;
  --border-strong: #2d343c;
  --text: #e6e9ed;
  --text-strong: #f3f5f7;
  --muted: #8b9199;
  --muted-2: #6a7078;
  --accent: #5fd4c4;
  --accent-soft: rgba(95,212,196,0.12);
  --ok: #4fbf6b;
  --ok-soft: rgba(79,191,107,0.14);
  --warn: #d9a441;
  --warn-soft: rgba(217,164,65,0.14);
  --bad: #e2574c;
  --bad-soft: rgba(226,87,76,0.14);
}
/* Light theme (when explicitly selected OR when system prefers light and
   no explicit override is set). The [data-theme="light"] selector wins
   over the media query thanks to higher specificity, so a user toggle
   always beats the system default. */
@media (prefers-color-scheme: light) {
  :root:not([data-theme="dark"]) {
    --bg: #f7f8fa;
    --bg-grad: radial-gradient(900px 400px at 15% -5%, rgba(95,170,160,0.08), transparent 60%),
               radial-gradient(900px 400px at 110% 10%, rgba(100,140,220,0.07), transparent 65%),
               #f7f8fa;
    --surface: #ffffff;
    --surface-2: #f1f3f6;
    --surface-hover: #eef1f5;
    --border: #e4e7eb;
    --border-strong: #d4d8dd;
    --text: #1c2026;
    --text-strong: #0a0d11;
    --muted: #5b6168;
    --muted-2: #7a8089;
    --accent: #0f9e8c;
    --accent-soft: rgba(15,158,140,0.10);
    --ok: #2e8b48;
    --ok-soft: rgba(46,139,72,0.10);
    --warn: #a77418;
    --warn-soft: rgba(167,116,24,0.10);
    --bad: #c03a2f;
    --bad-soft: rgba(192,58,47,0.10);
  }
}
[data-theme="light"] {
  --bg: #f7f8fa;
  --bg-grad: radial-gradient(900px 400px at 15% -5%, rgba(95,170,160,0.08), transparent 60%),
             radial-gradient(900px 400px at 110% 10%, rgba(100,140,220,0.07), transparent 65%),
             #f7f8fa;
  --surface: #ffffff;
  --surface-2: #f1f3f6;
  --surface-hover: #eef1f5;
  --border: #e4e7eb;
  --border-strong: #d4d8dd;
  --text: #1c2026;
  --text-strong: #0a0d11;
  --muted: #5b6168;
  --muted-2: #7a8089;
  --accent: #0f9e8c;
  --accent-soft: rgba(15,158,140,0.10);
  --ok: #2e8b48;
  --ok-soft: rgba(46,139,72,0.10);
  --warn: #a77418;
  --warn-soft: rgba(167,116,24,0.10);
  --bad: #c03a2f;
  --bad-soft: rgba(192,58,47,0.10);
}
* { box-sizing: border-box; }
html, body { height: 100%; }
body {
  margin: 0;
  background: var(--bg-grad);
  color: var(--text);
  font-family: var(--sans);
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
  padding: 2rem 1.5rem 4rem;
}
.wrap { max-width: 1120px; margin: 0 auto; }

/* --- Header ---------------------------------------------------------------- */
header {
  display: flex; align-items: center; justify-content: space-between;
  padding: 1rem 1.25rem; margin-bottom: 1.5rem;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  box-shadow: var(--shadow-sm);
  gap: 1rem; flex-wrap: wrap;
}
.brand { display: flex; align-items: center; gap: 0.7rem; min-width: 0; }
.brand .logo {
  width: 32px; height: 32px; border-radius: 8px;
  background: linear-gradient(135deg, var(--accent) 0%, color-mix(in srgb, var(--accent) 60%, #4a7ce0) 100%);
  display: inline-flex; align-items: center; justify-content: center;
  color: #0a0d11; font-weight: 700; font-family: var(--mono);
  box-shadow: 0 0 0 1px color-mix(in srgb, var(--accent) 40%, transparent), 0 6px 18px color-mix(in srgb, var(--accent) 25%, transparent);
  flex-shrink: 0;
}
.brand h1 {
  font-size: 1rem; font-weight: 600; margin: 0; color: var(--text-strong);
  letter-spacing: -0.005em;
}
.brand .subtitle {
  font-family: var(--mono); color: var(--muted); font-size: 0.72rem;
  margin-top: 0.1rem; letter-spacing: 0.02em;
}
.header-actions { display: flex; align-items: center; gap: 0.5rem; }
.header-actions .meta {
  color: var(--muted); font-family: var(--mono); font-size: 0.72rem;
}
.icon-btn {
  display: inline-flex; align-items: center; justify-content: center;
  width: 32px; height: 32px; border-radius: 7px; cursor: pointer;
  background: var(--surface-2); color: var(--muted); border: 1px solid var(--border);
  transition: background 0.12s ease, color 0.12s ease, border-color 0.12s ease;
}
.icon-btn:hover { background: var(--surface-hover); color: var(--text-strong); border-color: var(--border-strong); }
.icon-btn svg { width: 16px; height: 16px; }

/* --- KPI tiles ------------------------------------------------------------- */
.kpis {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 0.6rem; margin-bottom: 1.5rem;
}
.kpi {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: var(--radius); padding: 0.9rem 1.05rem;
  box-shadow: var(--shadow-sm);
  display: flex; flex-direction: column; gap: 0.25rem;
  position: relative; overflow: hidden;
}
.kpi .label {
  color: var(--muted); font-size: 0.68rem; text-transform: uppercase;
  letter-spacing: 0.08em; font-weight: 600;
}
.kpi .value {
  color: var(--text-strong); font-family: var(--mono); font-weight: 600;
  font-size: 1.6rem; letter-spacing: -0.015em; margin: 0.1rem 0;
}
.kpi .sub { color: var(--muted-2); font-size: 0.72rem; font-family: var(--mono); }
.kpi.accent::before {
  content: ""; position: absolute; top: 0; left: 0; right: 0; height: 2px;
  background: var(--accent);
}
.kpi.ok::before    { content: ""; position: absolute; top: 0; left: 0; right: 0; height: 2px; background: var(--ok); }
.kpi.warn::before  { content: ""; position: absolute; top: 0; left: 0; right: 0; height: 2px; background: var(--warn); }
.kpi.bad::before   { content: ""; position: absolute; top: 0; left: 0; right: 0; height: 2px; background: var(--bad); }

/* --- Sections -------------------------------------------------------------- */
section { margin-bottom: 1.75rem; }
h2 {
  font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.08em;
  color: var(--muted); font-weight: 600; margin: 0 0 0.7rem;
  display: flex; align-items: center; gap: 0.5rem;
}
h2 .count {
  font-family: var(--mono); color: var(--muted-2); font-weight: 500;
  font-size: 0.7rem; letter-spacing: 0;
}
h2 svg { width: 12px; height: 12px; color: var(--muted-2); }

/* --- Cards ----------------------------------------------------------------- */
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 0.7rem; }
.card {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: var(--radius); padding: 0.95rem 1.05rem;
  box-shadow: var(--shadow-sm);
  transition: transform 0.14s ease, border-color 0.14s ease, box-shadow 0.14s ease;
}
.card:hover {
  transform: translateY(-1px);
  border-color: var(--border-strong);
  box-shadow: var(--shadow-md);
}
.card .name {
  font-family: var(--mono); font-weight: 600; font-size: 0.93rem;
  color: var(--text-strong);
  margin-bottom: 0.55rem;
  display: flex; justify-content: space-between; align-items: center; gap: 0.5rem;
  word-break: break-all;
}
.card .row {
  display: flex; justify-content: space-between; color: var(--muted);
  font-size: 0.78rem; padding: 0.1rem 0; gap: 0.5rem;
}
.card .row b {
  color: var(--text); font-weight: 500; font-family: var(--mono);
  word-break: break-all; text-align: right;
}
.card .concerns {
  margin-top: 0.55rem; padding-top: 0.55rem;
  border-top: 1px dashed var(--border);
  display: flex; flex-direction: column; gap: 0.2rem;
}
.card .concerns .concern {
  font-size: 0.72rem; color: var(--warn);
  display: flex; align-items: center; gap: 0.4rem;
}
.card .concerns .concern::before {
  content: ""; width: 4px; height: 4px; border-radius: 50%;
  background: var(--warn); flex-shrink: 0;
}

/* --- Pills ----------------------------------------------------------------- */
.pill {
  display: inline-flex; align-items: center; gap: 0.3rem;
  padding: 0.14rem 0.5rem; border-radius: 3px;
  font-size: 0.7rem; font-family: var(--mono); font-weight: 600;
  letter-spacing: 0.02em; white-space: nowrap;
}
.pill-ok    { background: var(--ok-soft);    color: var(--ok); }
.pill-warn  { background: var(--warn-soft);  color: var(--warn); }
.pill-bad   { background: var(--bad-soft);   color: var(--bad); }
.pill-muted { background: var(--surface-2);  color: var(--muted); border: 1px solid var(--border); }
.pill-accent{ background: var(--accent-soft); color: var(--accent); }

/* Animated dot: used for a running VM, so motion maps to real state --
   not decoration. prefers-reduced-motion viewers get the solid dot only. */
.dot { display: inline-block; width: 6px; height: 6px; border-radius: 50%; background: currentColor; flex-shrink: 0; }
.pill-ok .dot {
  background: var(--ok);
  box-shadow: 0 0 0 0 color-mix(in srgb, var(--ok) 60%, transparent);
  animation: pulse 2s ease-in-out infinite;
}
@keyframes pulse {
  0%, 100% { box-shadow: 0 0 0 0 color-mix(in srgb, var(--ok) 60%, transparent); }
  50%      { box-shadow: 0 0 0 5px color-mix(in srgb, var(--ok) 0%, transparent); }
}
@media (prefers-reduced-motion: reduce) {
  .pill-ok .dot { animation: none; }
}

/* --- Table ---------------------------------------------------------------- */
table {
  width: 100%; border-collapse: separate; border-spacing: 0;
  font-size: 0.82rem; background: var(--surface);
  border: 1px solid var(--border); border-radius: var(--radius); overflow: hidden;
  box-shadow: var(--shadow-sm);
}
th, td { text-align: left; padding: 0.55rem 0.85rem; }
th {
  color: var(--muted); font-weight: 600; font-size: 0.68rem;
  text-transform: uppercase; letter-spacing: 0.06em;
  background: var(--surface-2); border-bottom: 1px solid var(--border);
}
td { font-family: var(--mono); border-bottom: 1px solid var(--border); color: var(--text); }
tr:last-child td { border-bottom: none; }
tr:hover td { background: var(--surface-hover); }
td.prose { font-family: var(--sans); color: var(--muted); }

/* --- Overview key-value --------------------------------------------------- */
.panel {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: var(--radius); padding: 1.05rem 1.2rem;
  box-shadow: var(--shadow-sm);
}
.kv { display: grid; grid-template-columns: max-content 1fr; gap: 0.5rem 1.3rem; font-size: 0.85rem; }
.kv dt { color: var(--muted); }
.kv dd { margin: 0; font-family: var(--mono); color: var(--text); }
.kv dd .pill { vertical-align: middle; }

/* --- Progress bar --------------------------------------------------------- */
.bar-group { margin-top: 1rem; }
.bar-label {
  display: flex; justify-content: space-between;
  font-size: 0.78rem; color: var(--muted); margin-bottom: 0.3rem;
  font-family: var(--mono);
}
.bar-label .pct { color: var(--text); font-weight: 600; }
.bar-track {
  background: var(--surface-2); border-radius: 3px; height: 6px;
  overflow: hidden; border: 1px solid var(--border);
}
.bar-fill {
  background: linear-gradient(90deg, var(--accent) 0%, color-mix(in srgb, var(--accent) 70%, #4a7ce0) 100%);
  height: 100%; border-radius: 2px; transition: width 0.3s ease;
}
.bar-fill.warn { background: linear-gradient(90deg, var(--warn), color-mix(in srgb, var(--warn) 70%, var(--bad))); }
.bar-fill.bad  { background: linear-gradient(90deg, var(--bad), color-mix(in srgb, var(--bad) 70%, #7a1e18)); }

/* --- Activity sparkline --------------------------------------------------- */
.sparkline {
  color: var(--accent); margin-bottom: 0.9rem; padding-bottom: 0.75rem;
  border-bottom: 1px dashed var(--border);
}
.sparkline-label {
  display: flex; justify-content: space-between; align-items: baseline;
  font-family: var(--mono); font-size: 0.74rem; color: var(--muted);
  margin-bottom: 0.3rem;
}
.sparkline-label b { color: var(--text); font-weight: 600; }
.sparkline-label .dim { color: var(--muted-2); }
.sparkline rect {
  transition: opacity 0.14s ease;
}
.sparkline:hover rect { opacity: 0.6; }
.sparkline rect:hover { opacity: 1; }

/* --- Timeline ------------------------------------------------------------- */
.timeline {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: var(--radius); padding: 0.95rem 1.2rem;
  box-shadow: var(--shadow-sm);
}
.timeline ol { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 0.5rem; position: relative; }
.timeline ol::before {
  content: ""; position: absolute; left: 4px; top: 6px; bottom: 6px;
  width: 1px; background: var(--border);
}
.timeline li {
  position: relative; padding-left: 1.1rem;
  font-size: 0.82rem; color: var(--text);
}
.timeline li::before {
  content: ""; position: absolute; left: 1px; top: 7px;
  width: 7px; height: 7px; border-radius: 50%;
  background: var(--surface); border: 1.5px solid var(--muted-2);
}
.timeline li .ts {
  color: var(--muted); font-family: var(--mono); font-size: 0.72rem;
  margin-right: 0.6rem;
}
.timeline li .action { font-family: var(--mono); color: var(--text-strong); }

/* --- Empty states --------------------------------------------------------- */
.empty {
  color: var(--muted); font-style: italic; font-size: 0.85rem;
  padding: 1.2rem; background: var(--surface); border: 1px dashed var(--border);
  border-radius: var(--radius); text-align: center;
}
.empty code { font-family: var(--mono); color: var(--accent); font-style: normal; }

/* --- Footer --------------------------------------------------------------- */
footer {
  color: var(--muted); font-size: 0.74rem; margin-top: 2.5rem;
  padding-top: 1.1rem; border-top: 1px solid var(--border);
  display: flex; justify-content: space-between; align-items: center;
  gap: 1rem; flex-wrap: wrap;
}
footer code { font-family: var(--mono); color: var(--text); background: var(--surface-2); padding: 0.1rem 0.35rem; border-radius: 3px; border: 1px solid var(--border); }
footer kbd {
  font-family: var(--mono); font-size: 0.72rem;
  background: var(--surface-2); border: 1px solid var(--border);
  border-bottom-width: 2px;
  color: var(--text); padding: 0.1rem 0.4rem; border-radius: 4px;
}

/* --- Responsive ---------------------------------------------------------- */
@media (max-width: 640px) {
  body { padding: 1rem 0.75rem 3rem; }
  .kpi .value { font-size: 1.35rem; }
}
"""

# The theme script runs inline before paint so a user who picked light
# mode on a last visit does not flash dark for a frame; no network fetches,
# a try/catch so a browser without localStorage falls back to the default.
# `r` reloads (same as refresh button); `t` toggles theme.
_SCRIPT = """
(function () {
  try {
    var saved = localStorage.getItem('sandbox-lab-theme');
    if (saved === 'light' || saved === 'dark') {
      document.documentElement.setAttribute('data-theme', saved);
    }
  } catch (e) {}
  function setTheme(t) {
    document.documentElement.setAttribute('data-theme', t);
    try { localStorage.setItem('sandbox-lab-theme', t); } catch (e) {}
  }
  document.addEventListener('DOMContentLoaded', function () {
    var btn = document.getElementById('theme-toggle');
    if (btn) btn.addEventListener('click', function () {
      var cur = document.documentElement.getAttribute('data-theme') ||
                (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
      setTheme(cur === 'light' ? 'dark' : 'light');
    });
    document.addEventListener('keydown', function (e) {
      if (e.target && (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA')) return;
      if (e.key === 'r' || e.key === 'R') { e.preventDefault(); location.reload(); }
      else if (e.key === 't' || e.key === 'T') {
        var cur = document.documentElement.getAttribute('data-theme') ||
                  (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
        setTheme(cur === 'light' ? 'dark' : 'light');
      }
    });
  });
})();
"""

# --- Inline SVG icons --------------------------------------------------------
# Deliberately a tiny set: lab/VM, network, shield, clock, refresh, theme.
# Each is a single path with currentColor so it picks up the surrounding
# text color automatically.
_ICONS = {
    "server": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="8" rx="2"/><rect x="2" y="13" width="20" height="8" rx="2"/><circle cx="6" cy="7" r="0.5" fill="currentColor"/><circle cx="6" cy="17" r="0.5" fill="currentColor"/></svg>',
    "network": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18"/></svg>',
    "shield": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2l9 4v6c0 5-4 9-9 10-5-1-9-5-9-10V6l9-4z"/></svg>',
    "clock": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
    "refresh": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/></svg>',
    "theme": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>',
    "activity": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12h4l3-9 4 18 3-9h4"/></svg>',
    "overview": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>',
}


def _e(value: Any) -> str:
    return html.escape(str(value)) if value is not None else ""


def _as_list(value: Any) -> list:
    """None -> []; a bare string is one item, not an iterable of
    characters; other non-list/tuple values -> []."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return list(value)
    return []


def _as_dict_list(value: Any) -> list[dict[str, Any]]:
    return [item for item in _as_list(value) if isinstance(item, dict)]


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _num(value: Any, default: float = 0.0) -> float:
    """Best-effort finite number: bools, non-numeric strings, NaN and
    infinities all degrade to the default instead of crashing format
    specs or producing a nonsense percentage."""
    if isinstance(value, bool):
        return default
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return number if math.isfinite(number) else default


def _pct(used: Any, quota: Any) -> int:
    """Percentage of quota used, always clamped to 0-100 (negative or
    over-quota inputs included)."""
    quota_num = _num(quota)
    if quota_num <= 0:
        return 0
    return max(0, min(100, int(100 * _num(used) / quota_num)))


def _icon(name: str) -> str:
    return _ICONS.get(name, "")


def _pill(text: str, kind: str, with_dot: bool = False) -> str:
    dot = '<span class="dot"></span>' if with_dot else ""
    return f'<span class="pill pill-{kind}">{dot}{_e(text)}</span>'


def _vm_state_pill(state: Any) -> str:
    state_str = state if isinstance(state, str) else str(state)
    kind = {
        "running": "ok", "paused": "warn", "stuck": "bad",
        "poweroff": "muted", "saved": "muted", "aborted": "bad",
    }.get(state_str, "muted")
    return _pill(state_str, kind, with_dot=(state_str == "running"))


def _risk_pill(risk: Any) -> str:
    risk_str = risk if isinstance(risk, str) else ("" if risk is None else str(risk))
    kind = {"none": "muted", "low": "ok", "high": "bad"}.get(risk_str, "muted")
    return _pill(risk_str, kind)


def _bar_class(pct: int) -> str:
    pct = max(0, min(100, pct))
    if pct >= 90:
        return "bad"
    if pct >= 75:
        return "warn"
    return ""


def _render_kpis(data: dict[str, Any]) -> str:
    vms = _as_dict_list(data.get("vms"))
    running = sum(1 for vm in vms if vm.get("state") == "running")
    flagged = sum(1 for vm in vms if vm.get("isolation_concerns"))
    runs_quota = _num(data.get("evidence_runs_quota"))
    mb_quota = _num(data.get("evidence_mb_quota"))
    runs_pct = _pct(data.get("evidence_runs", 0), runs_quota)
    mb = _num(data.get("evidence_mb"))
    flagged_kind = "bad" if flagged else "ok"
    running_kind = "ok" if running else "accent"
    evidence_kind = "bad" if runs_pct >= 90 else "warn" if runs_pct >= 75 else "accent"
    return f"""
    <div class="kpis">
      <div class="kpi accent">
        <span class="label">Lab VMs</span>
        <span class="value">{len(vms)}</span>
        <span class="sub">{running} running &middot; {flagged} flagged</span>
      </div>
      <div class="kpi {running_kind}">
        <span class="label">Running</span>
        <span class="value">{running}</span>
        <span class="sub">{"active now" if running else "nothing active"}</span>
      </div>
      <div class="kpi {flagged_kind}">
        <span class="label">Isolation flags</span>
        <span class="value">{flagged}</span>
        <span class="sub">{"all VMs clean" if not flagged else "see cards below"}</span>
      </div>
      <div class="kpi {evidence_kind}">
        <span class="label">Evidence used</span>
        <span class="value">{runs_pct}%</span>
        <span class="sub">{mb:.1f} / {mb_quota:.0f} MB &middot; {_e(data.get("evidence_runs", 0))} / {runs_quota:.0f} runs</span>
      </div>
    </div>"""


def _render_vm_cards(vms: list[dict[str, Any]]) -> str:
    vms = _as_dict_list(vms)
    if not vms:
        return '<div class="empty">No lab VMs yet &mdash; run <code>lab.py create &lt;name&gt;</code> to make one.</div>'
    cards = []
    for vm in _as_dict_list(vms):
        state = vm.get("state", "unknown")
        channels = _as_dict(vm.get("data_channels"))
        clip = "on" if channels.get("clipboard") else "off"
        dnd = "on" if channels.get("drag_and_drop") else "off"
        shared = "on" if channels.get("shared_folders") else "off"
        usb = "on" if channels.get("usb") else "off"
        concerns_html = ""
        concerns = _as_list(vm.get("isolation_concerns"))
        if concerns:
            lines = "".join(f'<span class="concern">{_e(c)}</span>' for c in concerns)
            concerns_html = f'<div class="concerns">{lines}</div>'
        cards.append(f"""
        <div class="card">
          <div class="name"><span>{_e(vm.get('name'))}</span> {_vm_state_pill(state)}</div>
          <div class="row"><span>base image</span><b>{_e(vm.get('base_vm', '?'))}</b></div>
          <div class="row"><span>purpose</span><b>{_e(vm.get('purpose', 'analysis'))}</b></div>
          <div class="row"><span>network</span><b>{_e(vm.get('network_profile') or vm.get('network', '?'))}</b></div>
          <div class="row"><span>clipboard / dnd</span><b>{clip} / {dnd}</b></div>
          <div class="row"><span>shared / usb</span><b>{shared} / {usb}</b></div>
          <div class="row"><span>created</span><b>{_e(str(vm.get('created_utc') or '?')[:19])}</b></div>
          {concerns_html}
        </div>""")
    return f'<div class="grid">{"".join(cards)}</div>'


def _render_network_profiles(profiles: list[dict[str, Any]]) -> str:
    rows = "".join(
        f"<tr><td>{_e(p.get('name'))}</td><td>{_risk_pill(p.get('risk'))}</td>"
        f"<td>{_pill('capture required', 'warn') if p.get('requires_capture') else ''}</td>"
        f"<td class=\"prose\">{_e(p.get('description', ''))}</td></tr>"
        for p in _as_dict_list(profiles)
    ) or '<tr><td colspan="4" class="empty" style="border:none">none configured</td></tr>'
    return f"""<table>
      <thead><tr><th>Profile</th><th>Risk</th><th></th><th>Notes</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>"""


def _activity_last_24h_hist(entries: list[dict[str, Any]]) -> list[int]:
    """Bucket audit entries into 24 one-hour bins ending at the latest
    entry's UTC hour (or "now" if we can't parse one). Returns oldest->
    newest counts so the sparkline reads left-to-right as time forward.
    Non-parseable timestamps are counted as "unknown" and dropped from
    the histogram -- they still appear in the timeline list below it, so
    they aren't invisible."""
    import datetime as _dt
    hour_counts: dict[int, int] = {i: 0 for i in range(24)}
    now = _dt.datetime.now(_dt.timezone.utc)
    cutoff = now - _dt.timedelta(hours=24)
    for entry in entries:
        ts = entry.get("utc") if isinstance(entry, dict) else None
        if not isinstance(ts, str):
            continue
        try:
            parsed = _dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except (ValueError, TypeError):
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=_dt.timezone.utc)
        delta_h = int((now - parsed).total_seconds() // 3600)
        if 0 <= delta_h < 24:
            hour_counts[23 - delta_h] += 1
    return [hour_counts[i] for i in range(24)]


def _render_activity_sparkline(entries: list[dict[str, Any]]) -> str:
    """A tiny SVG bar-histogram of activity volume over the last 24 hours.
    Zero-dependency (no Chart.js etc.), scales to the container width,
    and gracefully degrades to nothing when the whole 24h is quiet."""
    entries = _as_dict_list(entries)
    counts = _activity_last_24h_hist(entries)
    total = sum(counts)
    if total == 0:
        return ""  # a flat zero row would just be noise
    peak = max(counts) or 1
    # SVG viewBox is virtual coordinates; width/height style scales it.
    # 24 bars + gaps across viewBox width 240 -> each bar gets 10 units.
    bar_width = 8
    gap = 2
    chart_h = 36
    bars = []
    for i, n in enumerate(counts):
        if n == 0:
            continue
        h = max(2, round(n * chart_h / peak))
        x = i * (bar_width + gap)
        y = chart_h - h
        bars.append(
            f'<rect x="{x}" y="{y}" width="{bar_width}" height="{h}" '
            f'rx="1.5" fill="currentColor"><title>{n} event(s), '
            f'{23 - i}h ago</title></rect>'
        )
    return (
        f'<div class="sparkline" aria-label="activity volume, last 24 hours">'
        f'<div class="sparkline-label">'
        f'<span>Last 24h: <b>{total}</b> event(s), peak <b>{peak}</b>/h</span>'
        f'<span class="dim">\u2190 24h ago &middot; now \u2192</span>'
        f'</div>'
        f'<svg viewBox="0 0 {24 * (bar_width + gap)} {chart_h}" '
        f'preserveAspectRatio="none" style="width:100%;height:{chart_h}px">'
        f'{"".join(bars)}</svg></div>'
    )


def _render_timeline(entries: list[dict[str, Any]]) -> str:
    entries = _as_dict_list(entries)
    if not entries:
        return '<div class="empty">No activity recorded yet.</div>'
    spark = _render_activity_sparkline(entries)
    items = "".join(
        f'<li><span class="ts">{_e(entry.get("utc", "?"))}</span>'
        f'<span class="action">{_e(entry.get("action", "?"))}</span></li>'
        for entry in entries
    )
    return f'<div class="timeline">{spark}<ol>{items}</ol></div>'


def render_dashboard(data: dict[str, Any]) -> str:
    """`data` shape (all keys optional -- missing ones render as empty/dim):
    {
      "generated_utc": "...", "vboxmanage_found": bool, "vboxmanage_path": str|None,
      "default_network": "...", "default_network_risk": "...",
      "cape_host": str|None, "notify_configured": bool, "inetsim_host": str|None,
      "yara_found": bool, "yara_path": str|None,
      "clamav_found": bool, "clamav_path": str|None,
      "vt_configured": bool,
      "evidence_runs": int, "evidence_runs_quota": int,
      "evidence_mb": float, "evidence_mb_quota": float,
      "vms": [ {name, state, base_vm, purpose, network_profile, network,
                data_channels, created_utc, isolation_concerns}, ... ],
      "network_profiles": [ {name, risk, requires_capture, description}, ... ],
      "recent_activity": [ {utc, action}, ... ],
    }
    """
    if not isinstance(data, dict):
        data = {}
    vbox = _pill("found", "ok") if data.get("vboxmanage_found") else _pill("not found", "bad")
    vbox_detail = _e(data.get("vboxmanage_path")) if data.get("vboxmanage_found") else "see <code>lab.py doctor</code>"

    def _scanner_pill(found: bool) -> str:
        return _pill("installed", "ok") if found else _pill("not installed", "muted")

    yara_p = _scanner_pill(data.get("yara_found", False))
    clam_p = _scanner_pill(data.get("clamav_found", False))
    vt_p = _pill("configured", "ok") if data.get("vt_configured") else _pill("not configured", "muted")

    evidence_runs = _num(data.get("evidence_runs"))
    evidence_quota = _num(data.get("evidence_runs_quota"))
    runs_pct = _pct(evidence_runs, evidence_quota)
    evidence_mb = _num(data.get("evidence_mb"))
    evidence_mb_quota = _num(data.get("evidence_mb_quota"))
    mb_pct = _pct(evidence_mb, evidence_mb_quota)

    overview = f"""
    <div class="panel">
      <dl class="kv">
        <dt>VBoxManage</dt><dd>{vbox} <span style="color:var(--muted);font-family:var(--mono)">{vbox_detail}</span></dd>
        <dt>Default network</dt><dd>{_e(data.get('default_network', '?'))} {_risk_pill(data.get('default_network_risk', ''))}</dd>
        <dt>CAPE host</dt><dd>{_e(data.get('cape_host')) or '<span class="empty" style="padding:0;background:none;border:none;text-align:left">not configured</span>'}</dd>
        <dt>INetSim host</dt><dd>{_e(data.get('inetsim_host')) or '<span class="empty" style="padding:0;background:none;border:none;text-align:left">not configured</span>'}</dd>
        <dt>Notifications</dt><dd>{_pill('configured', 'ok') if data.get('notify_configured') else _pill('not configured', 'muted')}</dd>
        <dt>Scanners</dt><dd>YARA {yara_p} &nbsp; ClamAV {clam_p} &nbsp; VirusTotal {vt_p}</dd>
      </dl>
      <div class="bar-group">
        <div class="bar-label">
          <span>Evidence runs</span>
          <span><span class="pct">{runs_pct}%</span> &nbsp; {evidence_runs:.0f} / {evidence_quota:.0f}</span>
        </div>
        <div class="bar-track"><div class="bar-fill {_bar_class(runs_pct)}" style="width:{runs_pct}%"></div></div>
      </div>
      <div class="bar-group">
        <div class="bar-label">
          <span>Evidence storage</span>
          <span><span class="pct">{mb_pct}%</span> &nbsp; {evidence_mb:.1f} / {evidence_mb_quota:.0f} MB</span>
        </div>
        <div class="bar-track"><div class="bar-fill {_bar_class(mb_pct)}" style="width:{mb_pct}%"></div></div>
      </div>
    </div>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>sandbox-lab status</title>
<style>{_STYLE}</style>
<script>{_SCRIPT}</script>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <span class="logo" aria-hidden="true">S</span>
      <div>
        <h1>sandbox-lab</h1>
        <div class="subtitle">{_e(data.get('generated_utc', '?'))}</div>
      </div>
    </div>
    <div class="header-actions">
      <span class="meta">press <kbd style="font-family:var(--mono);background:var(--surface-2);border:1px solid var(--border);padding:0 .35rem;border-radius:4px">r</kbd> to refresh &nbsp; <kbd style="font-family:var(--mono);background:var(--surface-2);border:1px solid var(--border);padding:0 .35rem;border-radius:4px">t</kbd> theme</span>
      <button class="icon-btn" id="theme-toggle" title="Toggle light / dark theme" aria-label="Toggle theme">{_icon("theme")}</button>
      <button class="icon-btn" onclick="location.reload()" title="Reload dashboard" aria-label="Reload">{_icon("refresh")}</button>
    </div>
  </header>

  {_render_kpis(data)}

  <section>
    <h2>{_icon("overview")} Overview</h2>
    {overview}
  </section>

  <section>
    <h2>{_icon("server")} Lab VMs <span class="count">({len(_as_dict_list(data.get('vms')))})</span></h2>
    {_render_vm_cards(data.get('vms'))}
  </section>

  <section>
    <h2>{_icon("network")} Network profiles</h2>
    {_render_network_profiles(data.get('network_profiles'))}
  </section>

  <section>
    <h2>{_icon("activity")} Recent activity</h2>
    {_render_timeline(data.get('recent_activity'))}
  </section>

  <footer>
    <span>Generated by <code>lab.py dashboard</code> from local VM manifests and the audit log &mdash; nothing here was sent anywhere.</span>
    <span>Re-run <code>lab.py dashboard</code> to refresh.</span>
  </footer>
</div>
</body>
</html>
"""
