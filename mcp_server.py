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

File-path allowlist
-------------------
lab_triage_file and lab_quarantine_file only touch files under an
allowlist root: by default the lab root (lab_module.ROOT, the repo
directory -- the same tree quarantine/ and logs/ live in). The operator
can point it elsewhere with the file_root argument to
build_tools()/run_server(), or the SANDBOX_LAB_MCP_FILE_ROOT environment
variable (os.pathsep-separated for several roots) in the server process's
environment -- which the MCP client does not control. Paths are resolved
(symlinks included) before the check, so a symlink inside the root that
points outside it is refused, as is any path outside the root. Relative
paths are resolved against the (first) allowlist root, not the cwd.

Action tools refuse JSON-RPC notifications (requests with no id): a
fire-and-forget message must never trigger a state-changing action whose
result nobody will see. Boolean arguments are strict -- the string
"false" is an error, never truthy. lab_quarantine_file moves the file by
default (keep_original defaults to False, matching docs/MCP.md) and
writes an audit-log entry.

Protocol notes
---------------
Model Context Protocol (base shape, protocol version 2024-11-05):
newline-delimited JSON-RPC 2.0 over stdio -- one JSON object per line, no
Content-Length framing (unlike LSP). This implements just enough of the
spec for a client to call `initialize`, `tools/list`, and `tools/call`; it
has no resources, prompts, or sampling support. Malformed requests get a
JSON-RPC -32600 (Invalid Request) / -32700 (Parse error) response, never
a crash; input lines are length-capped.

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
import os
import sys
from pathlib import Path
from typing import Any, Callable, Iterable

import evidence
import lab as lab_module
import network_profiles
import triage
import vt_lookup

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "sandbox-lab"
SERVER_VERSION = "1.0.0"

# One JSON-RPC message per line; anything longer is refused (and the rest
# of the line drained) instead of being buffered without bound.
MAX_LINE_LENGTH = 1024 * 1024

FILE_ROOT_ENV = "SANDBOX_LAB_MCP_FILE_ROOT"

ToolHandler = Callable[[dict], dict]


class Tool:
    def __init__(self, name: str, description: str, schema: dict,
                 handler: ToolHandler, is_action: bool = False):
        self.name = name
        self.description = description
        self.schema = schema
        self.handler = handler
        # Action tools change state; they refuse JSON-RPC notifications.
        self.is_action = is_action


def _text_result(payload: Any) -> dict:
    text = payload if isinstance(payload, str) else json.dumps(payload, indent=2, default=str)
    return {"content": [{"type": "text", "text": text}]}


def _error_result(message: str) -> dict:
    return {"content": [{"type": "text", "text": message}], "isError": True}


def _resolve_file_roots(file_root: "Path | str | Iterable[Path | str] | None") -> list[Path]:
    """Normalize the allowlist-root configuration to resolved Paths.

    None -> $SANDBOX_LAB_MCP_FILE_ROOT if set, else the lab root."""
    if file_root is None:
        env_value = os.environ.get(FILE_ROOT_ENV, "").strip()
        if env_value:
            file_root = [p for p in env_value.split(os.pathsep) if p.strip()]
        else:
            file_root = [lab_module.ROOT]
    elif isinstance(file_root, (str, Path)):
        file_root = [file_root]
    roots = [Path(p).resolve() for p in file_root]
    return roots or [Path(lab_module.ROOT).resolve()]


def _allowed_file_path(path_str: Any, roots: list[Path]) -> Path | None:
    """Resolve a client-supplied path and return it only if it stays
    inside an allowlist root after symlink resolution; else None."""
    if not isinstance(path_str, str) or not path_str or "\x00" in path_str:
        return None
    candidate = Path(path_str)
    if not candidate.is_absolute():
        candidate = roots[0] / candidate
    try:
        resolved = candidate.resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    for root in roots:
        if resolved == root or root in resolved.parents:
            return resolved
    return None


def _strict_bool(args: dict, name: str, default: bool) -> bool | None:
    """The argument's bool value, or None if it was supplied as anything
    other than a JSON boolean (e.g. the string "false", which is truthy
    in Python and must never enable an option)."""
    if name not in args or args[name] is None:
        return default
    value = args[name]
    return value if isinstance(value, bool) else None


def build_tools(config: "lab_module.LabConfig", allow_actions: bool,
                file_root: "Path | str | Iterable[Path | str] | None" = None) -> dict[str, Tool]:
    """Build the tool table. Split out from run_server so tests can inspect
    exactly what's exposed (and, crucially, what ISN'T) under each mode
    without spinning up a stdio loop. file_root is the path allowlist for
    lab_triage_file/lab_quarantine_file (see module docstring)."""
    roots = _resolve_file_roots(file_root)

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
        raw_limit = args.get("limit", 20)
        if isinstance(raw_limit, bool) or not isinstance(raw_limit, int):
            return _error_result("limit must be an integer")
        limit = max(1, min(raw_limit, 200))
        entries = lab_module.audit_log().tail(limit)
        return _text_result({"entries": entries})

    def lab_triage_file(args: dict) -> dict:
        path_str = args.get("file_path")
        if not path_str:
            return _error_result("file_path is required")
        do_vt = _strict_bool(args, "vt_lookup", False)
        if do_vt is None:
            return _error_result("vt_lookup must be a boolean")
        file_path = _allowed_file_path(path_str, roots)
        if file_path is None:
            return _error_result(
                "file_path is outside the MCP file allowlist root(s): "
                + ", ".join(str(r) for r in roots))
        try:
            result = triage.triage_file(file_path, None)
            digest = evidence.sha256_file(file_path)
        except (triage.TriageError, FileNotFoundError, OSError) as exc:
            return _error_result(str(exc))
        result["sha256"] = digest
        if do_vt:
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
            "Read-only static triage of a file under the MCP file allowlist root: sniffed file type, "
            "Shannon entropy, embedded URL/IP indicators, MD5/SHA1/SHA256 hashes, and (for PE "
            "files) a section/import-table overview. Never executes, unpacks, or runs the file. "
            "Set vt_lookup=true to also check its SHA-256 against VirusTotal -- sends only the "
            "hash, never the file -- if vt_api_key is configured.",
            {
                "type": "object",
                "properties": {
                    "file_path": {"type": "string",
                                  "description": "Path to the file to triage, under the allowlist root"},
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
            keep_original = _strict_bool(args, "keep_original", False)
            if keep_original is None:
                return _error_result("keep_original must be a boolean")
            file_path = _allowed_file_path(path_str, roots)
            if file_path is None:
                return _error_result(
                    "file_path is outside the MCP file allowlist root(s): "
                    + ", ".join(str(r) for r in roots))
            try:
                record = evidence.quarantine_file(
                    file_path, lab_module.ROOT / "quarantine",
                    keep_original=keep_original,
                )
            except (evidence.EvidenceError, OSError) as exc:
                return _error_result(str(exc))
            # Quarantine is a state-changing action by an untrusted
            # caller; it must leave the same audit trail as the CLI path.
            try:
                lab_module.audit_log().log(
                    "mcp_quarantine",
                    original_name=record.get("original_name"),
                    sha256=record.get("sha256"),
                    quarantined_path=record.get("quarantined_path"),
                    original_removed=record.get("original_removed"),
                    zipped=record.get("zip_path") is not None,
                )
            except Exception as exc:  # file is already quarantined; surface, don't misreport
                record = {**record, "audit_error": str(exc)}
            return _text_result(record)

        tools["lab_panic"] = Tool(
            "lab_panic",
            "Kill switch: force-poweroff every lab VM immediately, no confirmation. "
            "Can only ever STOP VMs -- never starts, creates, or destroys one.",
            {"type": "object", "properties": {}},
            lab_panic,
            is_action=True,
        )
        tools["lab_quarantine_file"] = Tool(
            "lab_quarantine_file",
            "Pull a suspicious file (under the MCP file allowlist root) out of circulation: "
            "move it into a read-only quarantine folder, optionally as a password-protected "
            "zip. Can only ever move a file AWAY from circulation -- never into a VM.",
            {
                "type": "object",
                "properties": {
                    "file_path": {"type": "string"},
                    "keep_original": {"type": "boolean", "default": False,
                                       "description": "keep the original file in place, or move it (default)"},
                },
                "required": ["file_path"],
            },
            lab_quarantine_file,
            is_action=True,
        )

    return tools


def _invalid_request(message: str, req_id: Any = None) -> dict:
    return {"jsonrpc": "2.0", "id": req_id,
            "error": {"code": -32600, "message": f"Invalid Request: {message}"}}


def _dispatch(tools: dict[str, Tool], request: Any) -> dict | None:
    # Malformed requests get a -32600 response, never a crash -- the
    # client is untrusted and may send anything.
    if not isinstance(request, dict):
        return _invalid_request("request must be a JSON object")
    if "jsonrpc" in request and request["jsonrpc"] != "2.0":
        return _invalid_request("jsonrpc must be \"2.0\"")
    has_id = "id" in request
    req_id = request.get("id")
    if has_id and req_id is not None and (
            isinstance(req_id, bool) or not isinstance(req_id, (str, int))):
        return _invalid_request("id must be a string, number, or null")
    method = request.get("method")
    if not isinstance(method, str):
        return _invalid_request("method must be a string",
                                req_id if has_id else None)
    params = request.get("params")
    if params is not None and not isinstance(params, dict):
        return _invalid_request("params must be an object",
                                req_id if has_id else None)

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
        params = params or {}
        name = params.get("name")
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(name, str):
            if not has_id:
                return None
            return {"jsonrpc": "2.0", "id": req_id,
                    "error": {"code": -32602,
                              "message": "Invalid params: tool name must be a string"}}
        if not isinstance(arguments, dict):
            if not has_id:
                return None
            return {"jsonrpc": "2.0", "id": req_id,
                    "error": {"code": -32602,
                              "message": "Invalid params: arguments must be an object"}}
        tool = tools.get(name)
        if tool is None:
            if not has_id:
                return None
            return {"jsonrpc": "2.0", "id": req_id,
                    "error": {"code": -32602, "message": f"Unknown tool: {name!r}"}}
        if not has_id and tool.is_action:
            # Refuse fire-and-forget action calls: no id means no result
            # will ever be seen, so the action must not happen at all.
            print(f"refusing action tool {name!r} sent as a notification",
                  file=sys.stderr)
            return None
        buffer = io.StringIO()
        try:
            with contextlib.redirect_stdout(buffer):
                result = tool.handler(arguments)
        except Exception as exc:  # a bad call must never kill the server
            result = _error_result(f"Tool {name!r} raised an unexpected error: {exc}")
        if not isinstance(result, dict):
            result = _error_result(f"Tool {name!r} returned a malformed result")
        stray = buffer.getvalue()
        if stray and not result.get("isError"):
            # Defensive net described in the module docstring: a handler
            # should never print directly, but if one ever does, fold it
            # into the structured reply instead of corrupting the stdout
            # stream that every other JSON-RPC message also travels on.
            content = result.get("content")
            if not isinstance(content, list):
                content = result["content"] = []
            content.insert(0, {"type": "text", "text": stray})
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


def _read_line_capped(in_stream) -> str | None:
    """Read one line, or None at EOF. Lines over MAX_LINE_LENGTH are
    drained to their newline and returned as an over-length sentinel the
    caller rejects, so a hostile client can't make the server buffer an
    unbounded line."""
    line = in_stream.readline(MAX_LINE_LENGTH + 2)
    if line == "":
        return None
    if len(line) > MAX_LINE_LENGTH + 1 and not line.endswith("\n"):
        # Drain the remainder of this line in bounded chunks.
        while True:
            chunk = in_stream.readline(MAX_LINE_LENGTH + 2)
            if chunk == "" or chunk.endswith("\n"):
                break
        return line  # over-length; caller rejects on length
    return line


def run_server(config: "lab_module.LabConfig", allow_actions: bool = False,
               in_stream=None, out_stream=None,
               file_root: "Path | str | Iterable[Path | str] | None" = None) -> int:
    """Blocking stdio loop. in_stream/out_stream are overridable for tests;
    default to sys.stdin/sys.stdout for real use. file_root is the path
    allowlist for the file tools (see module docstring)."""
    in_stream = in_stream if in_stream is not None else sys.stdin
    out_stream = out_stream if out_stream is not None else sys.stdout
    tools = build_tools(config, allow_actions, file_root=file_root)
    print(
        f"sandbox-lab MCP server ready on stdio "
        f"({'read-only + panic/quarantine' if allow_actions else 'read-only'} tools: "
        f"{', '.join(sorted(tools))})",
        file=sys.stderr,
    )
    while True:
        raw_line = _read_line_capped(in_stream)
        if raw_line is None:
            break
        line = raw_line.strip()
        if not line:
            continue
        if len(line) > MAX_LINE_LENGTH:
            response = _invalid_request(
                f"request line exceeds {MAX_LINE_LENGTH} characters")
            out_stream.write(json.dumps(response) + "\n")
            out_stream.flush()
            continue
        try:
            request = json.loads(line)
        except (json.JSONDecodeError, RecursionError) as exc:
            out_stream.write(json.dumps({
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }) + "\n")
            out_stream.flush()
            continue
        try:
            response = _dispatch(tools, request)
        except RecursionError:
            response = _invalid_request("request is nested too deeply")
        if response is not None:
            out_stream.write(json.dumps(response, default=str) + "\n")
            out_stream.flush()
    return 0
