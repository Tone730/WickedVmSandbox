#!/usr/bin/env python3
"""Render sandbox-lab's status as a single self-contained HTML page.

Pure rendering function (`render_dashboard`) over a plain dict so it's
testable without VirtualBox, a filesystem, or any of lab.py's other
machinery -- `lab.py`'s `gather_dashboard_data()` is what actually collects
that dict from the live lab. No external CSS/JS/fonts: this has to open
correctly from a double-clicked file with no network access, same as
report_html.py's existing CAPE-summary page.

Design intent: a technical status panel, not a marketing page -- dark,
quiet, information-dense, color used only to carry state (risk level, VM
state, found/missing), not for decoration. No gradients, no emoji icons,
no drop shadows stacked on rounded cards. If it looks like it could be a
screenshot from a terminal-adjacent ops tool, it's right.
"""
from __future__ import annotations

import html
from typing import Any

_STYLE = """
:root {
  --bg: #0b0d10;
  --surface: #14171b;
  --surface-2: #1b1f24;
  --border: #262b31;
  --text: #e4e7eb;
  --muted: #8b9199;
  --accent: #5fd4c4;
  --ok: #4fbf6b;
  --warn: #d9a441;
  --bad: #e2574c;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
}
* { box-sizing: border-box; }
body {
  margin: 0; padding: 2.5rem 2rem 4rem;
  background: var(--bg); color: var(--text);
  font-family: var(--sans); font-size: 14px; line-height: 1.5;
}
.wrap { max-width: 1040px; margin: 0 auto; }
header { display: flex; align-items: baseline; justify-content: space-between;
         border-bottom: 1px solid var(--border); padding-bottom: 1.1rem; margin-bottom: 1.8rem; }
header h1 { font-size: 1.05rem; font-weight: 600; margin: 0; letter-spacing: 0.01em; }
header h1 span { color: var(--accent); }
header .meta { color: var(--muted); font-family: var(--mono); font-size: 0.78rem; text-align: right; }
section { margin-bottom: 2.2rem; }
h2 { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.08em;
     color: var(--muted); font-weight: 600; margin: 0 0 0.8rem; }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(230px, 1fr)); gap: 0.7rem; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 6px; padding: 0.85rem 1rem; }
.card .name { font-family: var(--mono); font-weight: 600; font-size: 0.92rem; margin-bottom: 0.45rem;
              display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; }
.card .row { display: flex; justify-content: space-between; color: var(--muted); font-size: 0.8rem; padding: 0.1rem 0; }
.card .row b { color: var(--text); font-weight: 500; font-family: var(--mono); }
.pill { display: inline-block; padding: 0.1rem 0.5rem; border-radius: 3px; font-size: 0.7rem;
        font-family: var(--mono); font-weight: 600; letter-spacing: 0.02em; white-space: nowrap; }
.pill-ok    { background: rgba(79, 191, 107, 0.14); color: var(--ok); }
.pill-warn  { background: rgba(217, 164, 65, 0.14); color: var(--warn); }
.pill-bad   { background: rgba(226, 87, 76, 0.14); color: var(--bad); }
.pill-muted { background: rgba(139, 145, 153, 0.14); color: var(--muted); }
table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
th, td { text-align: left; padding: 0.5rem 0.7rem; border-bottom: 1px solid var(--border); }
th { color: var(--muted); font-weight: 600; font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.05em; }
td { font-family: var(--mono); }
td.prose { font-family: var(--sans); color: var(--muted); }
.kv { display: grid; grid-template-columns: max-content 1fr; gap: 0.35rem 1.2rem; font-size: 0.85rem; }
.kv dt { color: var(--muted); }
.kv dd { margin: 0; font-family: var(--mono); }
.timeline { border-left: 2px solid var(--border); padding-left: 1rem; display: flex; flex-direction: column; gap: 0.55rem; }
.timeline .entry { font-size: 0.82rem; }
.timeline .ts { color: var(--muted); font-family: var(--mono); font-size: 0.75rem; margin-right: 0.6rem; }
.empty { color: var(--muted); font-style: italic; font-size: 0.85rem; }
.bar-track { background: var(--surface-2); border-radius: 3px; height: 6px; overflow: hidden; margin-top: 0.3rem; }
.bar-fill { background: var(--accent); height: 100%; }
footer { color: var(--muted); font-size: 0.75rem; margin-top: 2.5rem; border-top: 1px solid var(--border); padding-top: 1rem; }
"""


def _e(value: Any) -> str:
    return html.escape(str(value)) if value is not None else ""


def _pill(text: str, kind: str) -> str:
    return f'<span class="pill pill-{kind}">{_e(text)}</span>'


def _vm_state_pill(state: str) -> str:
    kind = {
        "running": "ok", "paused": "warn", "stuck": "bad",
        "poweroff": "muted", "saved": "muted", "aborted": "bad",
    }.get(state, "muted")
    return _pill(state, kind)


def _risk_pill(risk: str) -> str:
    kind = {"none": "muted", "low": "ok", "high": "bad"}.get(risk, "muted")
    return _pill(risk, kind)


def _render_vm_cards(vms: list[dict[str, Any]]) -> str:
    if not vms:
        return '<p class="empty">No lab VMs yet -- `lab.py create` to make one.</p>'
    cards = []
    for vm in vms:
        state = vm.get("state", "unknown")
        channels = vm.get("data_channels") or {}
        clip = "on" if channels.get("clipboard") else "off"
        cards.append(f"""
        <div class="card">
          <div class="name">{_e(vm.get('name'))} {_vm_state_pill(state)}</div>
          <div class="row"><span>base image</span><b>{_e(vm.get('base_vm', '?'))}</b></div>
          <div class="row"><span>purpose</span><b>{_e(vm.get('purpose', 'analysis'))}</b></div>
          <div class="row"><span>network</span><b>{_e(vm.get('network_profile') or vm.get('network', '?'))}</b></div>
          <div class="row"><span>clipboard/dnd</span><b>{clip}</b></div>
          <div class="row"><span>created</span><b>{_e((vm.get('created_utc') or '?')[:19])}</b></div>
        </div>""")
    return f'<div class="grid">{"".join(cards)}</div>'


def _render_network_profiles(profiles: list[dict[str, Any]]) -> str:
    rows = "".join(
        f"<tr><td>{_e(p['name'])}</td><td>{_risk_pill(p['risk'])}</td>"
        f"<td>{_pill('capture required', 'warn') if p.get('requires_capture') else ''}</td>"
        f"<td class=\"prose\">{_e(p.get('description', ''))}</td></tr>"
        for p in profiles
    ) or '<tr><td colspan="4" class="empty">none</td></tr>'
    return f"""<table>
      <thead><tr><th>Profile</th><th>Risk</th><th></th><th>Notes</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>"""


def _render_timeline(entries: list[dict[str, Any]]) -> str:
    if not entries:
        return '<p class="empty">No activity recorded yet.</p>'
    items = "".join(
        f'<div class="entry"><span class="ts">{_e(entry.get("utc", "?"))}</span>{_e(entry.get("action", "?"))}</div>'
        for entry in entries
    )
    return f'<div class="timeline">{items}</div>'


def render_dashboard(data: dict[str, Any]) -> str:
    """`data` shape (all keys optional -- missing ones render as empty/dim):
    {
      "generated_utc": "...", "vboxmanage_found": bool, "vboxmanage_path": str|None,
      "default_network": "...", "default_network_risk": "...",
      "cape_host": str|None, "notify_configured": bool, "inetsim_host": str|None,
      "yara_found": bool, "yara_path": str|None,
      "evidence_runs": int, "evidence_runs_quota": int,
      "evidence_mb": float, "evidence_mb_quota": float,
      "vms": [ {name, state, base_vm, purpose, network_profile, network,
                data_channels, created_utc}, ... ],
      "network_profiles": [ {name, risk, requires_capture, description}, ... ],
      "recent_activity": [ {utc, action}, ... ],
    }
    """
    vbox = _pill("found", "ok") if data.get("vboxmanage_found") else _pill("not found", "bad")
    vbox_detail = _e(data.get("vboxmanage_path")) if data.get("vboxmanage_found") else "see <code>lab.py doctor</code>"
    yara = _pill("found", "ok") if data.get("yara_found") else _pill("not found", "warn")

    evidence_runs = data.get("evidence_runs", 0)
    evidence_quota = data.get("evidence_runs_quota", 0) or 1
    evidence_pct = min(100, int(100 * evidence_runs / evidence_quota)) if evidence_quota else 0
    evidence_mb = data.get("evidence_mb", 0.0)
    evidence_mb_quota = data.get("evidence_mb_quota", 0.0)

    overview = f"""
    <dl class="kv">
      <dt>VBoxManage</dt><dd>{vbox} {vbox_detail}</dd>
      <dt>Default network</dt><dd>{_e(data.get('default_network', '?'))} {_risk_pill(data.get('default_network_risk', ''))}</dd>
      <dt>CAPE host</dt><dd>{_e(data.get('cape_host')) or '<span class="empty">not configured</span>'}</dd>
      <dt>INetSim host</dt><dd>{_e(data.get('inetsim_host')) or '<span class="empty">not configured</span>'}</dd>
      <dt>Notifications</dt><dd>{_pill('configured', 'ok') if data.get('notify_configured') else '<span class="empty">not configured</span>'}</dd>
      <dt>YARA CLI</dt><dd>{yara}</dd>
    </dl>
    <div style="margin-top:1rem">
      <div class="row" style="display:flex;justify-content:space-between;font-size:0.8rem;color:var(--muted)">
        <span>Evidence store</span><span>{evidence_runs}/{evidence_quota} runs &middot; {evidence_mb:.1f}/{evidence_mb_quota:.0f} MB</span>
      </div>
      <div class="bar-track"><div class="bar-fill" style="width:{evidence_pct}%"></div></div>
    </div>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>sandbox-lab status</title>
<style>{_STYLE}</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>sandbox<span>-</span>lab</h1>
    <div class="meta">generated {_e(data.get('generated_utc', '?'))}</div>
  </header>

  <section>
    <h2>Overview</h2>
    {overview}
  </section>

  <section>
    <h2>Lab VMs ({len(data.get('vms', []))})</h2>
    {_render_vm_cards(data.get('vms', []))}
  </section>

  <section>
    <h2>Network profiles</h2>
    {_render_network_profiles(data.get('network_profiles', []))}
  </section>

  <section>
    <h2>Recent activity</h2>
    {_render_timeline(data.get('recent_activity', []))}
  </section>

  <footer>
    Generated by <code>lab.py dashboard</code> from local VM manifests and the audit log --
    nothing here was sent anywhere. Re-run the command any time to refresh.
  </footer>
</div>
</body>
</html>
"""
