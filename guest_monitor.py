#!/usr/bin/env python3
"""Noriben-style in-guest monitor: script generation + log parsing.

The host side of WickedVmSandbox can watch a VM from outside, but it
cannot see *inside* the guest: which processes the sample spawned, what
persistence it planted, which files it dropped. This module closes that
gap the simple, defensive way:

1. ``powershell_monitor_script()`` / ``bash_monitor_script()`` return a
   small monitor script the user copies INTO the guest and runs there.
   The monitor snapshots the guest (processes, Run/RunOnce registry
   keys, services, scheduled tasks, startup folders, watched-folder
   files, TCP connections), polls for new processes every 2 seconds
   for a fixed duration, snapshots again, diffs, and writes one JSON
   log. It is read-only except for that log file (plus, on Linux, its
   own temp directory). It never runs the sample -- the user launches
   the sample themselves, inside the guest, while the monitor polls.
2. ``parse_monitor_log()`` turns that JSON log (dict, str, or bytes)
   back into a normalized result on the host: processes, a nested
   process tree, dropped files, persistence/registry/service/task
   changes, network connections, findings, and a summary. The log is
   attacker-influenced data (it describes a detonation), so parsing is
   tolerant of missing/malformed fields and never raises.
3. ``monitor_instructions(guest_os)`` gives the exact user steps,
   including how to get the log back out of the guest.

Stdlib only, Python 3.10+, host side works on Windows and Linux.
"""
from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

_MAX_PROCESSES = 5000
_MAX_ITEMS = 5000
_MAX_FINDINGS = 200
_MAX_TEXT = 2000

_EXECUTABLE_EXTS = (".exe", ".dll", ".scr", ".com", ".msi", ".ps1", ".bat",
                    ".cmd", ".vbs", ".js", ".jse", ".wsf", ".hta", ".jar",
                    ".sh", ".elf", ".so", ".dylib")
_LOLBINS = ("powershell", "pwsh", "cmd.exe", "wscript", "cscript", "mshta",
            "rundll32", "regsvr32", "certutil", "bitsadmin", "curl",
            "wget", "nc.exe", "ncat")
_SUSPICIOUS_ARGS = ("-enc", "-encodedcommand", "downloadstring",
                    "downloadfile", "invoke-expression", "iex ",
                    "frombase64string", "net.webclient", "http://",
                    "https://", "-windowstyle hidden", "-w hidden",
                    "bypass", "start-process", "/dev/tcp")


# --------------------------------------------------------------------------
# Monitor scripts (run INSIDE the guest, by the user)
# --------------------------------------------------------------------------

def powershell_monitor_script() -> str:
    """PowerShell monitor for a Windows guest.

    Save as ``wicked-monitor.ps1`` inside the guest and run it there
    before launching the sample. Read-only except for its JSON log;
    it never executes the sample.
    """
    return r'''<#
.SYNOPSIS
    WickedVmSandbox guest monitor (Noriben-style, read-only).

.DESCRIPTION
    Run this INSIDE the Windows guest VM, then launch the sample
    yourself (also inside the guest) while the monitor polls.
    The monitor snapshots the guest before and after -- processes,
    Run/RunOnce registry keys, services, scheduled tasks, startup
    folders, watched-folder files, TCP connections -- polls for new
    processes every 2 seconds, diffs the snapshots, and writes one
    JSON log. It is read-only except for that log file. It never
    runs, opens, or touches the sample.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\wicked-monitor.ps1
    powershell -ExecutionPolicy Bypass -File .\wicked-monitor.ps1 -DurationSeconds 180 -OutFile "$env:USERPROFILE\Desktop\wicked-monitor-log.json"

    (-ExecutionPolicy Bypass applies to this one invocation only.)
    Pressing Ctrl+C stops polling early and still writes the log.
#>
param(
    [int]$DurationSeconds = 120,
    [string]$OutFile = "$env:USERPROFILE\Desktop\wicked-monitor-log.json"
)

$ErrorActionPreference = 'Continue'
if ($DurationSeconds -lt 0) { $DurationSeconds = 0 }

function Get-MonitorProcesses {
    try {
        Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object {
            [ordered]@{
                pid           = [int]$_.ProcessId
                ppid          = [int]$_.ParentProcessId
                name          = [string]$_.Name
                path          = [string]$_.ExecutablePath
                cmdline       = [string]$_.CommandLine
                creation_date = [string]$_.CreationDate
            }
        }
    } catch { }
}

function Get-MonitorRegistryRunKeys {
    $keys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    foreach ($key in $keys) {
        if (Test-Path -LiteralPath $key) {
            try {
                $props = Get-ItemProperty -LiteralPath $key -ErrorAction Stop
                foreach ($prop in $props.PSObject.Properties) {
                    if ($prop.Name -notlike 'PS*') {
                        [ordered]@{
                            key   = $key
                            name  = [string]$prop.Name
                            value = [string]$prop.Value
                        }
                    }
                }
            } catch { }
        }
    }
}

function Get-MonitorServices {
    try {
        Get-CimInstance Win32_Service -ErrorAction Stop | ForEach-Object {
            [ordered]@{
                name         = [string]$_.Name
                display_name = [string]$_.DisplayName
                state        = [string]$_.State
                start_mode   = [string]$_.StartMode
                path_name    = [string]$_.PathName
            }
        }
    } catch { }
}

function Get-MonitorScheduledTasks {
    try {
        Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
            $actions = @($_.Actions | ForEach-Object {
                ([string]$_.Execute + ' ' + [string]$_.Arguments).Trim()
            })
            [ordered]@{
                name      = [string]$_.TaskName
                task_path = [string]$_.TaskPath
                state     = [string]$_.State
                actions   = ($actions -join '; ')
            }
        }
    } catch { }
}

function Get-MonitorStartupFolders {
    $folders = @(
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
    )
    foreach ($folder in $folders) {
        if (Test-Path -LiteralPath $folder) {
            Get-ChildItem -LiteralPath $folder -File -ErrorAction SilentlyContinue |
                ForEach-Object {
                    [ordered]@{
                        path            = [string]$_.FullName
                        size            = [long]$_.Length
                        last_write_time = $_.LastWriteTimeUtc.ToString('o')
                    }
                }
        }
    }
}

function Get-MonitorWatchedFiles {
    # Places droppers commonly write. Listing only -- files are never
    # opened or executed. Depth- and count-capped to stay fast.
    $folders = @(
        $env:TEMP,
        "$env:LOCALAPPDATA\Temp",
        "$env:USERPROFILE\Desktop",
        "$env:USERPROFILE\Downloads",
        $env:APPDATA,
        $env:LOCALAPPDATA
    ) | Select-Object -Unique
    foreach ($folder in $folders) {
        if ($folder -and (Test-Path -LiteralPath $folder)) {
            Get-ChildItem -LiteralPath $folder -File -Recurse -Depth 2 `
                    -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -ne $OutFile } |
                Select-Object -First 2000 |
                ForEach-Object {
                    [ordered]@{
                        path            = [string]$_.FullName
                        size            = [long]$_.Length
                        last_write_time = $_.LastWriteTimeUtc.ToString('o')
                    }
                }
        }
    }
}

function Get-MonitorTcpConnections {
    try {
        Get-NetTCPConnection -ErrorAction Stop |
            Where-Object { $_.State -notin @('TimeWait', 'CloseWait', 'Bound') } |
            ForEach-Object {
                [ordered]@{
                    local_address  = [string]$_.LocalAddress
                    local_port     = [int]$_.LocalPort
                    remote_address = [string]$_.RemoteAddress
                    remote_port    = [int]$_.RemotePort
                    state          = [string]$_.State
                    pid            = [int]$_.OwningProcess
                }
            }
    } catch {
        # Fallback for guests without the NetTCPIP module.
        try {
            netstat -ano | Select-Object -Skip 4 | ForEach-Object {
                if ($_.Trim()) { [ordered]@{ raw = $_.Trim() } }
            }
        } catch { }
    }
}

function Get-MonitorSnapshot {
    [ordered]@{
        timestamp_utc     = (Get-Date).ToUniversalTime().ToString('o')
        processes         = @(Get-MonitorProcesses)
        registry_run_keys = @(Get-MonitorRegistryRunKeys)
        services          = @(Get-MonitorServices)
        scheduled_tasks   = @(Get-MonitorScheduledTasks)
        startup_folders   = @(Get-MonitorStartupFolders)
        files             = @(Get-MonitorWatchedFiles)
        tcp_connections   = @(Get-MonitorTcpConnections)
    }
}

function ConvertTo-MonitorKey {
    param($Item)
    if ($null -eq $Item) { return '' }
    return ($Item | ConvertTo-Json -Depth 6 -Compress)
}

function Get-AddedItems {
    # Items present in $After but not in $Before (by full JSON value).
    param($Before, $After)
    $beforeKeys = @{}
    foreach ($item in @($Before)) { $beforeKeys[(ConvertTo-MonitorKey $item)] = $true }
    foreach ($item in @($After)) {
        if (-not $beforeKeys.ContainsKey((ConvertTo-MonitorKey $item))) { $item }
    }
}

Write-Host "WickedVmSandbox guest monitor: taking 'before' snapshot..."
$startedAt = (Get-Date).ToUniversalTime()
$before = Get-MonitorSnapshot

$seenProcesses = @{}
foreach ($proc in @($before.processes)) {
    $seenProcesses["$($proc.pid)|$($proc.creation_date)"] = $true
}
$seenConnections = @{}
foreach ($conn in @($before.tcp_connections)) {
    $seenConnections[(ConvertTo-MonitorKey $conn)] = $true
}
$observedProcesses = @()
$observedConnections = @()

Write-Host "Polling every 2s for $DurationSeconds second(s). Launch the sample NOW, inside this guest only."
try {
    $deadline = (Get-Date).AddSeconds($DurationSeconds)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 2
        foreach ($proc in @(Get-MonitorProcesses)) {
            $key = "$($proc.pid)|$($proc.creation_date)"
            if (-not $seenProcesses.ContainsKey($key)) {
                $seenProcesses[$key] = $true
                $observedProcesses += $proc
                Write-Host "  new process: $($proc.name) (pid $($proc.pid), parent $($proc.ppid))"
            }
        }
        foreach ($conn in @(Get-MonitorTcpConnections)) {
            $key = ConvertTo-MonitorKey $conn
            if (-not $seenConnections.ContainsKey($key)) {
                $seenConnections[$key] = $true
                $observedConnections += $conn
            }
        }
    }
} finally {
    # Runs on normal completion and on Ctrl+C alike.
    Write-Host "Taking 'after' snapshot and diffing..."
    $after = Get-MonitorSnapshot

    $registryChanges = @(Get-AddedItems $before.registry_run_keys $after.registry_run_keys)
    $serviceChanges  = @(Get-AddedItems $before.services $after.services)
    $taskChanges     = @(Get-AddedItems $before.scheduled_tasks $after.scheduled_tasks)
    $startupChanges  = @(Get-AddedItems $before.startup_folders $after.startup_folders)
    $droppedFiles    = @(Get-AddedItems $before.files $after.files)
    $newConnections  = @(Get-AddedItems $before.tcp_connections $after.tcp_connections)

    $persistence = @()
    foreach ($item in $registryChanges) {
        $persistence += [ordered]@{ type = 'registry_run_key'; key = $item.key; name = $item.name; value = $item.value }
    }
    foreach ($item in $taskChanges) {
        $persistence += [ordered]@{ type = 'scheduled_task'; name = $item.name; task_path = $item.task_path; actions = $item.actions }
    }
    foreach ($item in $startupChanges) {
        $persistence += [ordered]@{ type = 'startup_folder'; path = $item.path }
    }
    foreach ($item in $serviceChanges) {
        if ($item.start_mode -eq 'Auto') {
            $persistence += [ordered]@{ type = 'service'; name = $item.name; path_name = $item.path_name }
        }
    }

    $log = [ordered]@{
        schema               = 'wicked-guest-monitor/1'
        guest_os             = 'windows'
        started_at_utc       = $startedAt.ToString('o')
        ended_at_utc         = (Get-Date).ToUniversalTime().ToString('o')
        duration_seconds     = $DurationSeconds
        before               = $before
        after                = $after
        observed_processes   = @($observedProcesses)
        observed_connections = @($observedConnections)
        changes              = [ordered]@{
            dropped_files       = @($droppedFiles)
            persistence_changes = @($persistence)
            registry_changes    = @($registryChanges)
            network_connections = @($newConnections + $observedConnections |
                Sort-Object remote_address, remote_port, pid -Unique)
            services_changes    = @($serviceChanges)
            tasks_changes       = @($taskChanges)
        }
    }

    $parent = Split-Path -Parent $OutFile
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $log | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutFile -Encoding UTF8
    Write-Host "Monitor log written to $OutFile"
    Write-Host "Copy ONLY that JSON log out of the guest -- never the sample or dropped files."
}
'''


def bash_monitor_script() -> str:
    """Bash monitor for a Linux guest.

    Save as ``wicked-monitor.sh`` inside the guest and run it there
    before launching the sample. Read-only except for its JSON log
    and its own temp directory; it never executes the sample. JSON
    assembly uses python3 when present, with a plain-text fallback.
    """
    return r'''#!/usr/bin/env bash
# WickedVmSandbox guest monitor (Noriben-style, read-only).
#
# Run this INSIDE the Linux guest VM, then launch the sample yourself
# (also inside the guest) while the monitor polls. It snapshots the
# guest before and after -- processes (ps), TCP/UDP sockets
# (ss/netstat), crontab + cron dirs, systemd services, autostart
# dirs, watched-folder files -- polls for new processes every 2
# seconds, diffs, and writes one JSON log. Read-only except for that
# log and its own temp directory. It never runs the sample.
#
# Usage:
#   chmod +x wicked-monitor.sh
#   ./wicked-monitor.sh --duration 120 --out "$HOME/wicked-monitor-log.json"
#
# JSON assembly uses python3 if present; without python3 the log is
# written as plain text sections instead (noted in the file).
set -u

DURATION=120
OUT_FILE="$HOME/wicked-monitor-log.json"
while [ $# -gt 0 ]; do
    case "$1" in
        --duration) DURATION="${2:-120}"; shift 2 ;;
        --out)      OUT_FILE="${2:-$OUT_FILE}"; shift 2 ;;
        -h|--help)
            echo "Usage: $0 [--duration SECONDS] [--out PATH]"
            exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
case "$DURATION" in ''|*[!0-9]*) DURATION=120 ;; esac

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

collect_snapshot() {
    prefix="$1"
    ps -eo pid=,ppid=,comm=,args= > "$TMP_DIR/${prefix}_processes.txt" 2>/dev/null \
        || ps aux > "$TMP_DIR/${prefix}_processes.txt" 2>/dev/null || true
    { ss -tunap 2>/dev/null || netstat -tunap 2>/dev/null || ss -tun 2>/dev/null || true; } \
        > "$TMP_DIR/${prefix}_connections.txt"
    { crontab -l 2>/dev/null; ls -la /etc/cron.d /etc/cron.daily /etc/cron.hourly 2>/dev/null; } \
        > "$TMP_DIR/${prefix}_cron.txt"
    { systemctl --user list-unit-files --no-pager 2>/dev/null;
      systemctl list-unit-files --no-pager 2>/dev/null; } \
        > "$TMP_DIR/${prefix}_services.txt"
    { ls -la "$HOME/.config/autostart" /etc/xdg/autostart 2>/dev/null; } \
        > "$TMP_DIR/${prefix}_autostart.txt"
    # Watched places droppers commonly write; listing only, capped.
    find "$HOME/Downloads" "$HOME/Desktop" "$HOME/.config/autostart" /tmp \
            -maxdepth 2 -type f 2>/dev/null \
        | grep -vxF "$OUT_FILE" | head -n 2000 \
        > "$TMP_DIR/${prefix}_files.txt" || true
}

echo "WickedVmSandbox guest monitor: taking 'before' snapshot..."
STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date)"
collect_snapshot before

declare -A SEEN_PIDS=()
while read -r pid _rest; do
    [ -n "${pid:-}" ] && SEEN_PIDS["$pid"]=1
done < "$TMP_DIR/before_processes.txt"
: > "$TMP_DIR/observed_processes.txt"

echo "Polling every 2s for ${DURATION}s. Launch the sample NOW, inside this guest only."
ELAPSED=0
while [ "$ELAPSED" -lt "$DURATION" ]; do
    sleep 2
    ELAPSED=$((ELAPSED + 2))
    while read -r pid ppid comm args; do
        # Skip the monitor's own ps child ($$ is this script).
        if [ -n "${pid:-}" ] && [ "$ppid" != "$$" ] && [ -z "${SEEN_PIDS[$pid]:-}" ]; then
            SEEN_PIDS["$pid"]=1
            printf '%s %s %s %s\n' "$pid" "$ppid" "$comm" "$args" \
                >> "$TMP_DIR/observed_processes.txt"
            echo "  new process: $comm (pid $pid, parent $ppid)"
        fi
    done < <(ps -eo pid=,ppid=,comm=,args= 2>/dev/null)
done

echo "Taking 'after' snapshot and diffing..."
collect_snapshot after
ENDED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date)"

if command -v python3 >/dev/null 2>&1; then
    python3 - "$TMP_DIR" "$OUT_FILE" "$DURATION" "$STARTED_AT" "$ENDED_AT" <<'PYEOF'
import json
import re
import sys
from pathlib import Path

tmp = Path(sys.argv[1])
out_file, duration, started, ended = sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]


def lines(name):
    try:
        return [ln.rstrip("\n") for ln in
                (tmp / name).read_text(errors="ignore").splitlines() if ln.strip()]
    except OSError:
        return []


def added(before_name, after_name):
    before = set(lines(before_name))
    return [ln for ln in lines(after_name) if ln not in before]


def parse_processes(rows):
    procs = []
    for row in rows:
        m = re.match(r"\s*(\d+)\s+(\d+)\s+(\S+)\s*(.*)$", row)
        if not m:
            continue
        pid, ppid, comm, args = int(m.group(1)), int(m.group(2)), m.group(3), m.group(4)
        path = args.split()[0] if args.startswith("/") else ""
        procs.append({"pid": pid, "ppid": ppid, "name": comm,
                      "path": path, "cmdline": args or comm})
    return procs


dropped = [{"path": p} for p in added("before_files.txt", "after_files.txt")]
cron_changes = [{"type": "cron", "detail": ln}
                for ln in added("before_cron.txt", "after_cron.txt")]
service_changes = [{"type": "service", "detail": ln}
                   for ln in added("before_services.txt", "after_services.txt")]
autostart_changes = [{"type": "autostart", "detail": ln}
                     for ln in added("before_autostart.txt", "after_autostart.txt")]
connections = [{"raw": ln}
               for ln in added("before_connections.txt", "after_connections.txt")]

log = {
    "schema": "wicked-guest-monitor/1",
    "guest_os": "linux",
    "started_at_utc": started,
    "ended_at_utc": ended,
    "duration_seconds": duration,
    "before": {"processes": parse_processes(lines("before_processes.txt"))},
    "after": {"processes": parse_processes(lines("after_processes.txt"))},
    "observed_processes": parse_processes(lines("observed_processes.txt")),
    "changes": {
        "dropped_files": dropped,
        "persistence_changes": cron_changes + autostart_changes + service_changes,
        "registry_changes": [],
        "network_connections": connections,
        "services_changes": service_changes,
        "tasks_changes": cron_changes,
    },
}
Path(out_file).write_text(json.dumps(log, indent=2) + "\n")
print(f"Monitor log written to {out_file}")
PYEOF
else
    # Text fallback: no python3 in the guest to assemble JSON.
    {
        echo "# WickedVmSandbox guest monitor (text fallback: python3 not found in guest)"
        echo "# started: $STARTED_AT  ended: $ENDED_AT  duration: ${DURATION}s"
        for section in observed_processes before_processes after_processes \
                       before_connections after_connections \
                       before_cron after_cron before_services after_services \
                       before_autostart after_autostart before_files after_files; do
            echo
            echo "== $section =="
            cat "$TMP_DIR/${section}.txt" 2>/dev/null
        done
    } > "$OUT_FILE"
    echo "Monitor log (plain text; python3 not found) written to $OUT_FILE"
fi
echo "Copy ONLY that log out of the guest -- never the sample or dropped files."
'''


# --------------------------------------------------------------------------
# Log parsing (host side; log is attacker-influenced, never raises)
# --------------------------------------------------------------------------

def _text(value: Any, limit: int = _MAX_TEXT) -> str:
    if value is None:
        return ""
    return str(value)[:limit]


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def _as_list(value: Any) -> list:
    if isinstance(value, (list, tuple)):
        return list(value)[:_MAX_ITEMS]
    return []


def _first(item: dict, *keys: str) -> Any:
    for key in keys:
        if item.get(key) not in (None, ""):
            return item[key]
    return None


def _normalize_process(item: Any) -> dict | None:
    if isinstance(item, str):
        # "pid ppid name cmdline..." (ps-style line)
        match = re.match(r"\s*(\d+)\s+(\d+)\s+(\S+)\s*(.*)$", item)
        if not match:
            return {"pid": None, "ppid": None, "name": _text(item, 200),
                    "path": "", "cmdline": _text(item)}
        return {"pid": int(match.group(1)), "ppid": int(match.group(2)),
                "name": _text(match.group(3), 200), "path": "",
                "cmdline": _text(match.group(4) or match.group(3))}
    if not isinstance(item, dict):
        return None
    return {
        "pid": _as_int(_first(item, "pid", "ProcessId", "process_id", "PID")),
        "ppid": _as_int(_first(item, "ppid", "ParentProcessId",
                               "parent_pid", "parent_process_id", "PPID")),
        "name": _text(_first(item, "name", "Name", "comm", "process_name"), 200),
        "path": _text(_first(item, "path", "ExecutablePath", "exe",
                             "executable_path")),
        "cmdline": _text(_first(item, "cmdline", "CommandLine", "args",
                                "command_line", "command")),
    }


def _normalize_processes(items: list) -> list[dict]:
    processes: list[dict] = []
    seen: set[tuple] = set()
    for item in items:
        proc = _normalize_process(item)
        if proc is None:
            continue
        key = (proc["pid"], proc["ppid"], proc["name"], proc["cmdline"])
        if key in seen:
            continue
        seen.add(key)
        processes.append(proc)
        if len(processes) >= _MAX_PROCESSES:
            break
    return processes


def _build_process_tree(processes: list[dict]) -> list[dict]:
    """Nest processes under their parents; orphans (missing parent,
    self-parent, cycles) become roots. Each node carries depth."""
    nodes = [dict(proc, depth=0, children=[]) for proc in processes]
    by_pid: dict[int, dict] = {}
    for node in nodes:
        if node["pid"] is not None and node["pid"] not in by_pid:
            by_pid[node["pid"]] = node

    def has_cycle(node: dict) -> bool:
        seen: set[int] = set()
        current = node
        while current is not None:
            pid = current["pid"]
            if pid is not None:
                if pid in seen:
                    return True
                seen.add(pid)
            ppid = current["ppid"]
            if ppid is None or ppid == pid:
                return False
            current = by_pid.get(ppid)
        return False

    roots: list[dict] = []
    for node in nodes:
        parent = by_pid.get(node["ppid"]) if node["ppid"] is not None else None
        if parent is None or parent is node or has_cycle(node):
            roots.append(node)
        else:
            parent["children"].append(node)

    # Assign depths iteratively (a hostile log could nest very deep).
    stack = [(root, 0) for root in roots]
    visited: set[int] = set()
    while stack:
        node, depth = stack.pop()
        if id(node) in visited:
            continue
        visited.add(id(node))
        node["depth"] = depth
        for child in node["children"]:
            stack.append((child, depth + 1))
    # Anything unreachable (cycle members not promoted above) is a root.
    for node in nodes:
        if id(node) not in visited:
            roots.append(node)
    return roots


def _normalize_items(items: list, kind: str) -> list[dict]:
    """Normalize dropped-file / persistence / registry / service /
    task / connection entries to bounded dicts."""
    normalized: list[dict] = []
    for item in items[:_MAX_ITEMS]:
        if isinstance(item, str):
            if kind == "dropped_files":
                normalized.append({"path": _text(item)})
            elif kind == "network_connections":
                normalized.append({"raw": _text(item)})
            else:
                normalized.append({"detail": _text(item)})
            continue
        if not isinstance(item, dict):
            continue
        entry: dict[str, Any] = {}
        for key, value in list(item.items())[:20]:
            if isinstance(value, (str, int, float, bool)) or value is None:
                entry[_text(key, 64)] = _text(value) if isinstance(value, str) else value
        if kind == "network_connections":
            entry = {
                "local_address": _text(_first(item, "local_address",
                                              "LocalAddress", "local_ip")),
                "local_port": _as_int(_first(item, "local_port", "LocalPort")),
                "remote_address": _text(_first(item, "remote_address",
                                               "RemoteAddress", "remote_ip",
                                               "dst", "destination")),
                "remote_port": _as_int(_first(item, "remote_port", "RemotePort")),
                "state": _text(_first(item, "state", "State"), 64),
                "pid": _as_int(_first(item, "pid", "OwningProcess",
                                      "owning_process")),
                "raw": _text(item.get("raw")),
            }
            entry = {k: v for k, v in entry.items() if v not in ("", None)}
        elif kind == "dropped_files" and "path" not in entry:
            entry["path"] = _text(_first(item, "path", "FullName",
                                         "full_name", "name", "file"))
        if entry:
            normalized.append(entry)
    return normalized


def _item_key(item: Any) -> str:
    try:
        return json.dumps(item, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return repr(item)


def _diff_added(before: list, after: list) -> list:
    before_keys = {_item_key(item) for item in before}
    return [item for item in after if _item_key(item) not in before_keys]


def _merge_dedup(*lists: list[dict]) -> list[dict]:
    merged: list[dict] = []
    seen: set[str] = set()
    for items in lists:
        for item in items:
            key = _item_key(item)
            if key not in seen:
                seen.add(key)
                merged.append(item)
    return merged[:_MAX_ITEMS]


def _empty_result(summary: str, findings: list[dict]) -> dict:
    return {
        "processes": [], "process_tree": [], "dropped_files": [],
        "persistence_changes": [], "registry_changes": [],
        "network_connections": [], "services_changes": [],
        "tasks_changes": [], "summary": summary, "findings": findings,
    }


def _is_external_ip(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (address.is_private or address.is_loopback
                or address.is_link_local or address.is_multicast
                or address.is_reserved or address.is_unspecified)


def parse_monitor_log(data: dict | str | bytes) -> dict:
    """Parse a guest-monitor JSON log into a normalized result.

    Accepts the log as a dict, JSON string, or JSON bytes. Tolerates
    missing/malformed fields and never raises. Returns processes,
    process_tree (nested, orphans as roots, depth on each node),
    dropped_files, persistence_changes, registry_changes,
    network_connections, services_changes, tasks_changes, summary,
    and findings [{title, severity, detail}].
    """
    try:
        return _parse_monitor_log(data)
    except Exception as exc:  # last-resort guard: parsing must not raise
        return _empty_result(
            f"Monitor log could not be parsed ({exc}).",
            [{"title": "Unparseable monitor log", "severity": "medium",
              "detail": _text(exc, 500)}])


def _parse_monitor_log(data: dict | str | bytes) -> dict:
    if isinstance(data, (bytes, bytearray)):
        data = bytes(data).decode("utf-8", "ignore")
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except ValueError as exc:
            return _empty_result(
                "Monitor log is not valid JSON; nothing could be parsed.",
                [{"title": "Unparseable monitor log", "severity": "medium",
                  "detail": _text(exc, 500)}])
    if not isinstance(data, dict):
        return _empty_result(
            "Monitor log is not a JSON object; nothing could be parsed.",
            [{"title": "Unparseable monitor log", "severity": "medium",
              "detail": f"expected object, got {type(data).__name__}"}])

    before = data.get("before") if isinstance(data.get("before"), dict) else {}
    after = data.get("after") if isinstance(data.get("after"), dict) else {}
    changes = data.get("changes") if isinstance(data.get("changes"), dict) else {}

    # Processes: observed during polling, plus anything new in the
    # after-snapshot, plus any top-level list the log carries.
    raw_processes: list = []
    for key in ("observed_processes", "new_processes", "processes"):
        raw_processes += _as_list(data.get(key))
    raw_processes += _diff_added(_as_list(before.get("processes")),
                                 _as_list(after.get("processes")))
    processes = _normalize_processes(raw_processes)
    process_tree = _build_process_tree(processes)

    def collect(kind: str, change_keys: tuple[str, ...],
                snapshot_keys: tuple[str, ...]) -> list[dict]:
        items: list = []
        for key in change_keys:
            items += _as_list(changes.get(key))
            items += _as_list(data.get(key))
        if not items:
            for key in snapshot_keys:
                items += _diff_added(_as_list(before.get(key)),
                                     _as_list(after.get(key)))
        return _normalize_items(items, kind)

    dropped_files = collect("dropped_files", ("dropped_files", "new_files"),
                            ("files", "watched_files"))
    registry_changes = collect("registry_changes", ("registry_changes",),
                               ("registry_run_keys", "registry"))
    services_changes = collect("services_changes", ("services_changes",),
                               ("services",))
    tasks_changes = collect("tasks_changes", ("tasks_changes",),
                            ("scheduled_tasks", "tasks", "cron"))
    network_connections = _merge_dedup(
        collect("network_connections", ("network_connections",),
                ("tcp_connections", "connections")),
        _normalize_items(_as_list(data.get("observed_connections")),
                         "network_connections"))

    persistence_changes = collect("persistence_changes",
                                  ("persistence_changes",), ())
    if not persistence_changes:
        # Derive persistence from its parts: Run keys, tasks, startup
        # folders, autostart entries, auto-start services.
        derived: list[dict] = []
        for item in registry_changes:
            derived.append(dict(item, type=item.get("type") or "registry_run_key"))
        for item in tasks_changes:
            derived.append(dict(item, type=item.get("type") or "scheduled_task"))
        for item in _normalize_items(
                _diff_added(_as_list(before.get("startup_folders")),
                            _as_list(after.get("startup_folders"))),
                "persistence_changes"):
            derived.append(dict(item, type="startup_folder"))
        for item in services_changes:
            if str(item.get("start_mode", "")).lower() == "auto":
                derived.append(dict(item, type="service"))
        persistence_changes = _merge_dedup(derived)

    findings: list[dict] = []

    def add(title: str, severity: str, detail: str) -> None:
        if len(findings) < _MAX_FINDINGS:
            findings.append({"title": title, "severity": severity,
                             "detail": _text(detail, 1000)})

    for proc in processes:
        label = proc["name"] or proc["path"] or f"pid {proc['pid']}"
        haystack = f"{proc['name']} {proc['path']} {proc['cmdline']}".lower()
        suspicious = [arg for arg in _SUSPICIOUS_ARGS if arg in haystack]
        lolbin = any(tool in haystack for tool in _LOLBINS)
        if suspicious and lolbin:
            add("Suspicious command line observed", "high",
                f"{label}: {proc['cmdline'] or proc['path']}")
        elif lolbin:
            add("Dual-use tool executed in guest", "medium",
                f"{label}: {proc['cmdline'] or proc['path']}")
        else:
            add("New process observed in guest", "low",
                f"{label} (pid {proc['pid']}, parent {proc['ppid']})"
                + (f": {proc['cmdline']}" if proc["cmdline"] else ""))

    for item in dropped_files:
        path = str(item.get("path") or item.get("detail") or "")
        if path.lower().endswith(_EXECUTABLE_EXTS):
            add("Executable/script file dropped in guest", "high", path)
        elif path:
            add("File dropped in guest", "medium", path)

    for item in persistence_changes:
        detail = (item.get("value") or item.get("actions")
                  or item.get("path") or item.get("detail")
                  or item.get("name") or "")
        add("Persistence change in guest", "high",
            f"{item.get('type', 'persistence')}: {detail}")
    # Registry changes not already counted as persistence.
    if registry_changes and not persistence_changes:
        for item in registry_changes:
            add("Registry change in guest", "medium",
                f"{item.get('key', '')} {item.get('name', '')}="
                f"{item.get('value', '')}".strip())
    for item in services_changes:
        if str(item.get("start_mode", "")).lower() != "auto":
            add("Service change in guest", "medium",
                str(item.get("name") or item.get("detail") or ""))
    for item in network_connections:
        remote = str(item.get("remote_address") or "")
        if remote and _is_external_ip(remote):
            add("Outbound connection to external IP", "medium",
                f"{remote}:{item.get('remote_port', '')} "
                f"(pid {item.get('pid', '?')})")
        elif remote or item.get("raw"):
            add("Network connection observed in guest", "low",
                remote or str(item.get("raw", ""))[:200])

    summary = (
        f"{len(processes)} new process(es), {len(dropped_files)} dropped "
        f"file(s), {len(persistence_changes)} persistence change(s), "
        f"{len(registry_changes)} registry change(s), "
        f"{len(services_changes)} service change(s), "
        f"{len(tasks_changes)} task change(s), "
        f"{len(network_connections)} network connection(s) observed "
        f"in guest.")
    if not (processes or dropped_files or persistence_changes
            or network_connections):
        summary += (" No guest activity was recorded -- the sample may "
                    "not have run, may have slept past the window, or "
                    "may have detected the environment.")

    return {
        "processes": processes,
        "process_tree": process_tree,
        "dropped_files": dropped_files,
        "persistence_changes": persistence_changes,
        "registry_changes": registry_changes,
        "network_connections": network_connections,
        "services_changes": services_changes,
        "tasks_changes": tasks_changes,
        "summary": summary,
        "findings": findings,
    }


# --------------------------------------------------------------------------
# User instructions
# --------------------------------------------------------------------------

def monitor_instructions(guest_os: str) -> str:
    """Exact steps for running the guest monitor and retrieving its log."""
    normalized = str(guest_os or "").strip().lower()
    if normalized in ("windows", "win", "win32", "win64"):
        return (
            "Windows guest monitor -- exact steps:\n"
            "1. Revert the VM to your clean snapshot. Keep the guest "
            "network disconnected or host-only; never bridged.\n"
            "2. Copy wicked-monitor.ps1 (from "
            "guest_monitor.powershell_monitor_script()) into the guest "
            "-- shared folder, ISO, or guestcontrol copyto. Do not put "
            "the sample on the host desktop to do this.\n"
            "3. In the guest, open PowerShell in the folder with the "
            "script and run:\n"
            "   powershell -ExecutionPolicy Bypass -File "
            ".\\wicked-monitor.ps1 -DurationSeconds 120 -OutFile "
            "\"$env:USERPROFILE\\Desktop\\wicked-monitor-log.json\"\n"
            "4. While it polls (120 seconds), launch the sample "
            "yourself, inside the guest only. The monitor never runs "
            "the sample for you.\n"
            "5. Wait for 'Monitor log written to ...'. The log is "
            "Desktop\\wicked-monitor-log.json in the guest.\n"
            "6. Get ONLY that JSON log out of the guest:\n"
            "   - With VirtualBox Guest Additions running in the "
            "guest, from the host:\n"
            "     VBoxManage guestcontrol \"<VM name>\" copyfrom "
            "--username <guest-user> --password <guest-password> "
            "\"C:\\Users\\<guest-user>\\Desktop\\wicked-monitor-log.json\" "
            "\"<host-folder>\\wicked-monitor-log.json\"\n"
            "   - Without Guest Additions, copy the log to a shared "
            "folder, or copy it manually. WARNING: manual copy is the "
            "risky path -- copy only the .json log, treat it as "
            "untrusted text, and never copy the sample or any dropped "
            "file back to the host. Do not open dropped files.\n"
            "7. On the host, parse it with "
            "guest_monitor.parse_monitor_log(...), then revert the VM "
            "to the clean snapshot before the next run.\n")
    if normalized in ("linux", "ubuntu", "debian", "fedora", "arch"):
        return (
            "Linux guest monitor -- exact steps:\n"
            "1. Revert the VM to your clean snapshot. Keep the guest "
            "network disconnected or host-only; never bridged.\n"
            "2. Copy wicked-monitor.sh (from "
            "guest_monitor.bash_monitor_script()) into the guest -- "
            "shared folder, ISO, or guestcontrol copyto.\n"
            "3. In the guest, open a terminal in the folder with the "
            "script and run:\n"
            "   chmod +x wicked-monitor.sh\n"
            "   ./wicked-monitor.sh --duration 120 --out "
            "\"$HOME/wicked-monitor-log.json\"\n"
            "4. While it polls (120 seconds), launch the sample "
            "yourself, inside the guest only. The monitor never runs "
            "the sample for you.\n"
            "5. Wait for 'Monitor log written to ...'. The log is "
            "~/wicked-monitor-log.json in the guest (plain text "
            "instead of JSON if the guest has no python3).\n"
            "6. Get ONLY that log out of the guest:\n"
            "   - With VirtualBox Guest Additions running in the "
            "guest, from the host:\n"
            "     VBoxManage guestcontrol \"<VM name>\" copyfrom "
            "--username <guest-user> --password <guest-password> "
            "\"/home/<guest-user>/wicked-monitor-log.json\" "
            "\"<host-folder>/wicked-monitor-log.json\"\n"
            "   - Without Guest Additions, copy the log to a shared "
            "folder, or copy it manually. WARNING: manual copy is the "
            "risky path -- copy only the log, treat it as untrusted "
            "text, and never copy the sample or any dropped file back "
            "to the host. Do not open or run dropped files.\n"
            "7. On the host, parse it with "
            "guest_monitor.parse_monitor_log(...), then revert the VM "
            "to the clean snapshot before the next run.\n")
    return (
        f"Unsupported guest_os {guest_os!r}: use 'windows' for "
        "powershell_monitor_script() or 'linux' for "
        "bash_monitor_script(). Either way: run the monitor inside "
        "the guest, launch the sample yourself inside the guest while "
        "it polls, copy only the JSON log out (guestcontrol copyfrom "
        "if Guest Additions is installed, else a shared folder; "
        "manual copy of anything else is unsafe), parse it on the "
        "host with parse_monitor_log(), and revert the snapshot.\n")
