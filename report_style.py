#!/usr/bin/env python3
"""Shared CSS + small-component library for sandbox-lab's HTML reports.

The dashboard (`dashboard_html.py`), the triage report (`triage_html.py`)
and the verdict bundle (`verdict.render_html`) all draw the same kinds of
things -- VM-ish cards, risk pills, status dots, two-column key/value
lists, dark/light themes -- so they share one stylesheet and one set of
small HTML helpers here. This keeps the three pages visually in sync
without any of them importing another one's internals.

Everything is self-contained: no external fonts, no CDNs, no JS beyond a
tiny inline theme toggle. Light + dark themes follow the viewer's
`prefers-color-scheme` setting by default, with an explicit toggle
persisted per-browser in localStorage.
"""
from __future__ import annotations

import html
from typing import Any

# --- Design tokens ---------------------------------------------------------
# Keep in sync with dashboard_html._STYLE. These are the shared pieces
# any report page consumes via get_style(); page-specific CSS can be
# appended per-page (dashboard adds KPI tiles, triage adds its own
# score ring, etc.).

_CORE_STYLE = """
:root {
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, "Helvetica Neue", sans-serif;
  --radius: 10px;
  --radius-sm: 6px;
  --shadow-sm: 0 1px 2px rgba(0,0,0,0.04), 0 1px 1px rgba(0,0,0,0.03);
  --shadow-md: 0 4px 16px rgba(0,0,0,0.08), 0 2px 4px rgba(0,0,0,0.04);
}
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
  --crit: #b24cd9;
  --crit-soft: rgba(178,76,217,0.14);
}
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
    --crit: #7a1e92;
    --crit-soft: rgba(122,30,146,0.10);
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
  --crit: #7a1e92;
  --crit-soft: rgba(122,30,146,0.10);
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
header.app-header {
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
  box-shadow: 0 0 0 1px color-mix(in srgb, var(--accent) 40%, transparent),
              0 6px 18px color-mix(in srgb, var(--accent) 25%, transparent);
  flex-shrink: 0;
}
.brand h1 { font-size: 1rem; font-weight: 600; margin: 0; color: var(--text-strong); letter-spacing: -0.005em; }
.brand .subtitle { font-family: var(--mono); color: var(--muted); font-size: 0.72rem; margin-top: 0.1rem; }
.header-actions { display: flex; align-items: center; gap: 0.5rem; }
.icon-btn {
  display: inline-flex; align-items: center; justify-content: center;
  width: 32px; height: 32px; border-radius: 7px; cursor: pointer;
  background: var(--surface-2); color: var(--muted); border: 1px solid var(--border);
  transition: background 0.12s ease, color 0.12s ease, border-color 0.12s ease;
}
.icon-btn:hover { background: var(--surface-hover); color: var(--text-strong); border-color: var(--border-strong); }
.icon-btn svg { width: 16px; height: 16px; }

/* --- Sections -------------------------------------------------------------- */
section { margin-bottom: 1.75rem; }
h2 {
  font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.08em;
  color: var(--muted); font-weight: 600; margin: 0 0 0.7rem;
  display: flex; align-items: center; gap: 0.5rem;
}
h2 .count { font-family: var(--mono); color: var(--muted-2); font-weight: 500; font-size: 0.7rem; letter-spacing: 0; }
h2 svg { width: 12px; height: 12px; color: var(--muted-2); }
h3 { font-size: 0.9rem; font-weight: 600; margin: 1.2rem 0 0.5rem; color: var(--text-strong); }

.panel {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: var(--radius); padding: 1.05rem 1.2rem;
  box-shadow: var(--shadow-sm);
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
.pill-crit  { background: var(--crit-soft);  color: var(--crit); }
.pill-muted { background: var(--surface-2);  color: var(--muted); border: 1px solid var(--border); }
.pill-accent{ background: var(--accent-soft); color: var(--accent); }
.dot { display: inline-block; width: 6px; height: 6px; border-radius: 50%; background: currentColor; flex-shrink: 0; }

/* --- KV list --------------------------------------------------------------- */
.kv { display: grid; grid-template-columns: max-content 1fr; gap: 0.5rem 1.3rem; font-size: 0.85rem; }
.kv dt { color: var(--muted); }
.kv dd { margin: 0; font-family: var(--mono); color: var(--text); word-break: break-all; }
.kv dd .pill { vertical-align: middle; }

/* --- Table ---------------------------------------------------------------- */
table.sl {
  width: 100%; border-collapse: separate; border-spacing: 0;
  font-size: 0.82rem; background: var(--surface);
  border: 1px solid var(--border); border-radius: var(--radius); overflow: hidden;
  box-shadow: var(--shadow-sm);
}
table.sl th, table.sl td { text-align: left; padding: 0.55rem 0.85rem; }
table.sl th {
  color: var(--muted); font-weight: 600; font-size: 0.68rem;
  text-transform: uppercase; letter-spacing: 0.06em;
  background: var(--surface-2); border-bottom: 1px solid var(--border);
}
table.sl td { font-family: var(--mono); border-bottom: 1px solid var(--border); color: var(--text); word-break: break-all; }
table.sl tr:last-child td { border-bottom: none; }
table.sl tr:hover td { background: var(--surface-hover); }
table.sl td.prose { font-family: var(--sans); color: var(--muted); }

/* Row severity tints -- used in the triage YARA table & verdict findings. */
table.sl td.sev-critical, table.sl td.sev-high { color: var(--bad); font-weight: 600; }
table.sl td.sev-medium { color: var(--warn); }
table.sl td.sev-low, table.sl td.sev-info { color: var(--muted); }

/* --- Empty states --------------------------------------------------------- */
.empty {
  color: var(--muted); font-style: italic; font-size: 0.85rem;
  padding: 1.2rem; background: var(--surface); border: 1px dashed var(--border);
  border-radius: var(--radius); text-align: center;
}
.empty code { font-family: var(--mono); color: var(--accent); font-style: normal; }

/* --- Footer --------------------------------------------------------------- */
footer.app-footer {
  color: var(--muted); font-size: 0.74rem; margin-top: 2.5rem;
  padding-top: 1.1rem; border-top: 1px solid var(--border);
  display: flex; justify-content: space-between; align-items: center;
  gap: 1rem; flex-wrap: wrap;
}
footer.app-footer code {
  font-family: var(--mono); color: var(--text); background: var(--surface-2);
  padding: 0.1rem 0.35rem; border-radius: 3px; border: 1px solid var(--border);
}
footer.app-footer kbd {
  font-family: var(--mono); font-size: 0.72rem;
  background: var(--surface-2); border: 1px solid var(--border);
  border-bottom-width: 2px;
  color: var(--text); padding: 0.1rem 0.4rem; border-radius: 4px;
}

@media (max-width: 640px) { body { padding: 1rem 0.75rem 3rem; } }
"""

_THEME_SCRIPT = """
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
      if (e.key === 't' || e.key === 'T') {
        var cur = document.documentElement.getAttribute('data-theme') ||
                  (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
        setTheme(cur === 'light' ? 'dark' : 'light');
      }
    });
  });
})();
"""

ICONS = {
    "server":   '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="8" rx="2"/><rect x="2" y="13" width="20" height="8" rx="2"/><circle cx="6" cy="7" r="0.5" fill="currentColor"/><circle cx="6" cy="17" r="0.5" fill="currentColor"/></svg>',
    "network":  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18"/></svg>',
    "shield":   '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2l9 4v6c0 5-4 9-9 10-5-1-9-5-9-10V6l9-4z"/></svg>',
    "clock":    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
    "refresh":  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/></svg>',
    "theme":    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>',
    "activity": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12h4l3-9 4 18 3-9h4"/></svg>',
    "overview": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>',
    "file":     '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>',
    "scan":     '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/></svg>',
    "flag":     '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 2v20"/><path d="M4 4h14l-3 4 3 4H4"/></svg>',
    "bug":      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="7" y="8" width="10" height="12" rx="5"/><path d="M9 4l1 2M15 4l-1 2M2 12h4M18 12h4M4 20l3-3M20 20l-3-3M4 6l3 2M20 6l-3 2"/></svg>',
}


def get_style() -> str:
    """Return the shared CSS for inlining into a page's `<style>` block."""
    return _CORE_STYLE


def get_theme_script() -> str:
    """Return the tiny inline JS that handles the theme toggle + `t` key."""
    return _THEME_SCRIPT


def esc(value: Any) -> str:
    """HTML-escape any value safely, including None -> ''."""
    return html.escape("" if value is None else str(value), quote=True)


def icon(name: str) -> str:
    """Return the inline SVG for a named icon, or empty string if unknown."""
    return ICONS.get(name, "")


def pill(text: Any, kind: str = "muted", with_dot: bool = False) -> str:
    """Render a small colored chip. `kind` is one of ok, warn, bad, crit,
    accent, muted. Unknown kinds fall back to muted."""
    valid = {"ok", "warn", "bad", "crit", "accent", "muted"}
    kind = kind if kind in valid else "muted"
    dot = '<span class="dot"></span>' if with_dot else ""
    return f'<span class="pill pill-{kind}">{dot}{esc(text)}</span>'


def header_html(title: str, subtitle: str = "", show_theme_toggle: bool = True) -> str:
    """Render the standard app header: branded tile + title + subtitle +
    (optional) theme-toggle button."""
    actions = ""
    if show_theme_toggle:
        actions = (
            f'<div class="header-actions">'
            f'<button class="icon-btn" id="theme-toggle" title="Toggle light / dark theme" aria-label="Toggle theme">{icon("theme")}</button>'
            f'</div>'
        )
    return (
        '<header class="app-header">'
        '<div class="brand">'
        '<span class="logo" aria-hidden="true">S</span>'
        '<div>'
        f'<h1>{esc(title)}</h1>'
        f'<div class="subtitle">{esc(subtitle)}</div>'
        '</div>'
        '</div>'
        f'{actions}'
        '</header>'
    )


def footer_html(note: str = "") -> str:
    """Render the standard app footer with optional attribution line."""
    return (
        '<footer class="app-footer">'
        f'<span>{esc(note)}</span>'
        '<span>Rendered by <code>sandbox-lab</code>.</span>'
        '</footer>'
    )


def full_page(title: str, body_html: str, extra_css: str = "",
              footer_note: str = "") -> str:
    """Wrap a body fragment in a complete HTML5 document with the shared
    stylesheet, theme script, and a standard header/footer. `extra_css`
    is appended after the shared style so the caller can add per-page
    rules without re-declaring the shared ones."""
    return (
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f'<title>{esc(title)}</title>\n'
        f'<style>{_CORE_STYLE}{extra_css}</style>\n'
        f'<script>{_THEME_SCRIPT}</script>\n'
        '</head>\n<body>\n<div class="wrap">\n'
        f'{body_html}\n'
        f'{footer_html(footer_note)}'
        '</div>\n</body>\n</html>\n'
    )
