#!/usr/bin/env python3
"""Minimal, dependency-free MCP (Model Context Protocol) stdio server for
sandbox-lab -- lets an MCP client (Claude Desktop, Claude Code, or any other
MCP-speaking agent) read this lab's status, list VMs, and run read-only
triage, without that agent ever touching a shell directly.

SECURITY BOUNDARY -- read this before wiring an agent up to it
-----------------------------------------------------------------
This server deliberately never exposes create / start / stop / restore /
snapshot / destroy / transfer-in / cape-submit as tools, with or without
--allow-actions. An MCP client is, from this server's point of view, an
untrusted caller that might be driven by a prompt-injected document or a
runaway agent loop -- the same caution this project applies to a malware
sample itself. Handing that caller the power to spin up, destroy, or push
files into a VM would undo a good chunk of what the rest of this project is
for.

By default every tool here is read-only: it reports on existing state
(manifests, VBoxManage queries, static file triage) and changes nothing.
--allow-actions adds exactly two tools, both deliberately one-directional:
  - lab_panic   -- a kill switch. It can only ever *stop* VMs, never start,
                   create, or destroy one.
  - lab_quarantine_file -- moves a file into a read-only quarantine folder.
                   It can only ever take a file further from a VM, never
                   closer to one.
Anything that creates, destroys, or starts a VM, or moves a file into one,
stays CLI-only -- a human runs `lab.py create` / `transfer-in` / `cape-submit`
themselves. This is a narrower surface than the CLI by design, not an
oversight. See docs/MCP.md for the full tool list and setup instructions.

Protocol notes
---------------
Model Context Protocol (base shape, protocol version 2024-11-05):
newline-delimited JSON-RPC 2.0 over stdio -- one JSON object per line, no
Content-Length framing (unlike LSP). This implements just enough of the
spec for a client to call `initialize`, `tools/list`, and `tools/call`; it
has no resources, prompts, or sampling support.

stdout is reserved ENTIRELY for JSON-RPC responses once the server loop
starts -- anything a tool handler prints by accident would corrupt the
stream for every message after it. Every tools/call is therefore run with
stdout redirected into a buffer; if a handler printed instead of returning
structured content (it shouldn't, but this is a safety net, not a promise),
that text is folded into the response instead of leaking onto the real
stdout.
"""
from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path
from typing import Any, Callable

import evidence
import lab as lab_module
import network_profiles
import triage
import vt_lookup

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "sandbox-lab"
SERVER_VERSION = "1.0.0"

ToolHandler = Callable[[dict], dict]


class Tool:
    def __init__(self, name: str, description: str, schema: dict, handler: ToolHandler):
        self.name = name
        self.description = description
        self.schema = schema
        self.handler = handler


def _text_result(payload: Any) -> dict:
    text = payload if isinstance(payload, str) else json.dumps(payload, indent=2, default=str)
    return {"content": [{"type": "text", "text": text}]}


def _error_result(message: str) -> dict:
    return {"content": [{"type": "text", "text": message}], "isError": True}


def build_tools(config: "lab_module.LabConfig", allow_actions: bool) -> dict[str, Tool]:
    """Build the tool table. Split out from run_server so tests can inspect
    exactly what's exposed (and, crucially, what ISN'T) under each mode
    without spinning up a stdio loop."""

    def lab_status(_args: dict) -> dict:
        try:
            data = lab_module.gather_dashboard_data(config, probe_live_state=True)
        except Exception as exc:  # VBoxManage missing, etc. -- report, don't crash the server
            return _error_result(f"Could not gather live status: {exc}")
        return _text_result(data)

    def lab_list_vms(_args: dict) -> dict:
        try:
            vbox = lab_module.VBox(lab_module.resolve_vbox(config, dry_run=False), dry_run=False)
            lab = lab_module.Lab(config, vbox)
            names = [n for n in lab.vm_names() if n.startswith(config.vm_prefix)]
        except Exception as exc:
            return _error_result(f"Could not list VMs: {exc}")
        return _text_result({"vms": names})

    def lab_verify_isolation(_args: dict) -> dict:
        # Reads runs/*.json manifests only -- never touches VirtualBox, so a
        # dry_run placeholder VBox (never invoked) is all Lab() needs here.
        lab = lab_module.Lab(config, lab_module.VBox("VBoxManage", dry_run=True))
        return _text_result(lab.isolation_report())

    def lab_doctor(_args: dict) -> dict:
        buffer = io.StringIO()
        try:
            with contextlib.redirect_stdout(buffer):
                vbox = lab_module.VBox(lab_module.resolve_vbox(config, dry_run=False), dry_run=False)
                lab_module.doctor(config, vbox)
        except Exception as exc:
            return _error_result(buffer.getvalue() + f"\nERROR: {exc}")
        return _text_result(buffer.getvalue())

    def lab_network_profiles(_args: dict) -> dict:
        return _text_result({
            name: {
                "risk": profile.risk,
                "description": profile.description,
                "requires_capture": profile.requires_capture,
            }
            for name, profile in network_profiles.PROFILES.items()
        })

    def lab_audit_tail(args: dict) -> dict:
        limit = max(1, min(int(args.get("limit", 20)), 200))
        entries = lab_module.audit_log().tail(limit)
        return _text_result({"entries": entries})

    def lab_triage_file(args: dict) -> dict:
        path_str = args.get("file_path")
        if not path_str:
            return _error_result("file_path is required")
        file_path = Path(path_str)
        try:
            result = triage.triage_file(file_path, None)
            digest = evidence.sha256_file(file_path)
        except (triage.TriageError, FileNotFoundError, OSError) as exc:
            return _error_result(str(exc))
        result["sha256"] = digest
        if args.get("vt_lookup"):
            result["virustotal"] = vt_lookup.lookup_hash(digest, config.vt_api_key)
        return _text_result(result)

    tools: dict[str, Tool] = {
        "lab_status": Tool(
            "lab_status",
            "One-screen live status of the lab: registered VMs, config, and isolation posture. "
            "Read-only; requires VirtualBox/VBoxManage to be installed.",
            {"type": "object", "properties": {}},
            lab_status,
        ),
        "lab_list_vms": Tool(
            "lab_list_vms",
            "List this lab's VM names (those matching the configured vm_prefix). Read-only.",
            {"type": "object", "properties": {}},
            lab_list_vms,
        ),
        "lab_verify_isolation": Tool(
            "lab_verify_isolation",
            "Report each VM's recorded data-channel (clipboard/drag-and-drop/shared-folders/USB) "
            "and network-risk posture, flagging anything looser than the locked-down default. "
            "Reads only the manifest written at VM creation time -- never touches VirtualBox.",
            {"type": "object", "properties": {}},
            lab_verify_isolation,
        ),
        "lab_doctor": Tool(
            "lab_doctor",
            "Run the same checks as `lab.py doctor`: Python/VBoxManage versions, whether the "
            "default base VM is present, and an isolation-posture summary. Read-only.",
            {"type": "object", "properties": {}},
            lab_doctor,
        ),
        "lab_network_profiles": Tool(
            "lab_network_profiles",
            "List available network egress profiles (air-gapped/isolated-intnet/simulated-internet/"
            "monitored-nat) and their risk level. Read-only, no VirtualBox needed.",
            {"type": "object", "properties": {}},
            lab_network_profiles,
        ),
        "lab_audit_tail": Tool(
            "lab_audit_tail",
            "Show the most recent audit-log entries (what ran, when -- never secrets; the audit "
            "log itself scrubs anything that looks like a key/token/password). Read-only.",
            {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "description": "max entries, 1-200", "default": 20},
                },
            },
            lab_audit_tail,
        ),
        "lab_triage_file": Tool(
            "lab_triage_file",
            "Read-only static triage of a file already on this machine's disk: sniffed file type, "
            "Shannon entropy, embedded URL/IP indicators, MD5/SHA1/SHA256 hashes, and (for PE "
            "files) a section/import-table overview. Never executes, unpacks, or runs the file. "
            "Set vt_lookup=true to also check its SHA-256 against VirusTotal -- sends only the "
            "hash, never the file -- if vt_api_key is configured.",
            {
                "type": "object",
                "properties": {
                    "file_path": {"type": "string", "description": "Absolute path to the file to triage"},
                    "vt_lookup": {
                        "type": "boolean",
                        "description": "Also check the hash against VirusTotal (needs vt_api_key configured)",
                        "default": False,
                    },
                },
                "required": ["file_path"],
            },
            lab_triage_file,
        ),
    }

    if allow_actions:
        def lab_panic(_args: dict) -> dict:
            try:
                vbox = lab_module.VBox(lab_module.resolve_vbox(config, dry_run=False), dry_run=False)
                lab = lab_module.Lab(config, vbox)
                results = lab.panic()
            except Exception as exc:
                return _error_result(f"panic failed: {exc}")
            return _text_result({"results": results})

        def lab_quarantine_file(args: dict) -> dict:
            path_str = args.get("file_path")
            if not path_str:
                return _error_result("file_path is required")
            try:
                record = evidence.quarantine_file(
                    Path(path_str), lab_module.ROOT / "quarantine",
                    keep_original=bool(args.get("keep_original", True)),
                )
            except evidence.EvidenceError as exc:
                return _error_result(str(exc))
            return _text_result(record)

        tools["lab_panic"] = Tool(
            "lab_panic",
            "Kill switch: force-poweroff every lab VM immediately, no confirmation. "
            "Can only ever STOP VMs -- never starts, creates, or destroys one.",
            {"type": "object", "properties": {}},
            lab_panic,
        )
        tools["lab_quarantine_file"] = Tool(
            "lab_quarantine_file",
            "Pull a suspicious file out of circulation: copy (or move) it into a read-only "
            "quarantine folder, optionally as a password-protected zip. Can only ever move a "
            "file AWAY from circulation -- never into a VM.",
            {
                "type": "object",
                "properties": {
                    "file_path": {"type": "string"},
                    "keep_original": {"type": "boolean", "default": True,
                                       "description": "keep the original file in place (default) or remove it"},
                },
                "required": ["file_path"],
            },
            lab_quarantine_file,
        )

    return tools


def _dispatch(tools: dict[str, Tool], request: dict) -> dict | None:
    method = request.get("method")
    has_id = "id" in request
    req_id = request.get("id")

    if method == "initialize":
        result = {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        }
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    if method in ("notifications/initialized", "initialized"):
        return None  # notification; MCP/JSON-RPC: no response

    if method == "tools/list":
        result = {
            "tools": [
                {"name": tool.name, "description": tool.description, "inputSchema": tool.schema}
                for tool in tools.values()
            ]
        }
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    if method == "tools/call":
        params = request.get("params") or {}
        name = params.get("name")
        arguments = params.get("arguments") or {}
        tool = tools.get(name)
        if tool is None:
            if not has_id:
                return None
            return {"jsonrpc": "2.0", "id": req_id,
                    "error": {"code": -32602, "message": f"Unknown tool: {name!r}"}}
        buffer = io.StringIO()
        try:
            with contextlib.redirect_stdout(buffer):
                result = tool.handler(arguments)
        except Exception as exc:  # a bad call must never kill the server
            result = _error_result(f"Tool {name!r} raised an unexpected error: {exc}")
        stray = buffer.getvalue()
        if stray and not result.get("isError"):
            # Defensive net described in the module docstring: a handler
            # should never print directly, but if one ever does, fold it
            # into the structured reply instead of corrupting the stdout
            # stream that every other JSON-RPC message also travels on.
            result.setdefault("content", []).insert(0, {"type": "text", "text": stray})
        if not has_id:
            return None
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    if method == "shutdown":
        return {"jsonrpc": "2.0", "id": req_id, "result": None} if has_id else None

    if method == "exit":
        return None

    if not has_id:
        return None  # unrecognized notification -- ignore, per spec
    return {"jsonrpc": "2.0", "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method!r}"}}


def run_server(config: "lab_module.LabConfig", allow_actions: bool = False,
               in_stream=None, out_stream=None) -> int:
    """Blocking stdio loop. in_stream/out_stream are overridable for tests;
    default to sys.stdin/sys.stdout for real use."""
    in_stream = in_stream if in_stream is not None else sys.stdin
    out_stream = out_stream if out_stream is not None else sys.stdout
    tools = build_tools(config, allow_actions)
    print(
        f"sandbox-lab MCP server ready on stdio "
        f"({'read-only + panic/quarantine' if allow_actions else 'read-only'} tools: "
        f"{', '.join(sorted(tools))})",
        file=sys.stderr,
    )
    for line in in_stream:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError as exc:
            out_stream.write(json.dumps({
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }) + "\n")
            out_stream.flush()
            continue
        response = _dispatch(tools, request)
        if response is not None:
            out_stream.write(json.dumps(response) + "\n")
            out_stream.flush()
    return 0
