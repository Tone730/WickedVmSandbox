# PowerShell convenience wrapper for lab.py (roadmap P1).
# This only forwards to `python lab.py ...` with the same arguments -
# it adds no logic of its own, so lab.py stays the single source of truth
# for every safety check.
#
# Usage examples:
# NOTE: $Rest is forwarded as-is to lab.py's argparse, so use its actual
# flag spelling (double-dash, lowercase) -- not PowerShell-style -Name/-Gui.
#   .\lab.ps1 doctor
#   .\lab.ps1 canary
#   .\lab.ps1 create --name demo
#   .\lab.ps1 base-images
#   .\lab.ps1 create --name demo --os win11 --purpose testing
#   .\lab.ps1 vrde SL-demo on --port 3389
#   .\lab.ps1 vrde SL-demo off
#   .\lab.ps1 memdump SL-demo
#   .\lab.ps1 network-profiles                     # includes simulated-internet now
#   .\lab.ps1 inetsim start --host 10.60.0.2
#   .\lab.ps1 inetsim status
#   .\lab.ps1 start SL-demo --gui
#   .\lab.ps1 hash .\suspicious.exe --note "downloaded from X"
#   .\lab.ps1 stage-iso .\suspicious.exe
#   .\lab.ps1 cape-submit .\suspicious.exe --note "from X link"
#   .\lab.ps1 cape-submit .\suspicious.exe --package exe --timeout 180 --priority 3 --machine win10-1
#   .\lab.ps1 cape-submit-url http://bad.example/payload.exe --note "phishing link"
#   .\lab.ps1 cape-summary 42 --html --export-iocs --notify
#   .\lab.ps1 triage .\suspicious.exe --yara-rules C:\yara-rules
#   .\lab.ps1 network-profiles
#   .\lab.ps1 capture-start SL-demo --dest captures\SL-demo.pcap
#   .\lab.ps1 harden SL-demo
#   .\lab.ps1 benchmark SL-demo --json
#   .\lab.ps1 gc --days 30 --yes
#   .\lab.ps1 quarantine .\suspicious.exe              # .vir rename + read-only + password-zip ("infected")
#   .\lab.ps1 panic                                    # kill switch: force-poweroff every lab VM, no prompt
#   .\lab.ps1 transfer-in .\sample.exe SL-demo --notify # consent-gated, one-way host->VM file transfer
#   .\lab.ps1 watch SL-demo --auto-panic --interval 10  # crash/hang tripwire (powers off if VM goes "stuck")
#   .\lab.ps1 status
#   .\lab.ps1 dashboard --open          # renders a browser-viewable HTML status page
#   .\lab.ps1 menu
#   .\lab.ps1 audit --limit 20
#   .\lab.ps1 Raw --no-color status     # disable ANSI colors (also respects NO_COLOR env var)
#   .\lab.ps1 Raw list                 # pass any lab.py subcommand through verbatim
#   .\lab.ps1 check .\suspicious.exe   # malicious-findings verdict report, no VM
#   .\lab.ps1 run .\suspicious.exe     # test it in a clean VM + evidence bundle
#   .\lab.ps1 pcap-summary .\captures\SL-demo.pcap
#   .\lab.ps1 layers SL-demo           # grade protection layers
#   .\lab.ps1 tripwire SL-demo --level 2
#   .\lab.ps1 pc create --name daily --os win11   # normal-PC mode
#   .\lab.ps1 pc start PC-daily
#   .\lab.ps1 guide / tools / history / tune / panel / sinkhole
#   .\lab.ps1 --help                   # lab.py help (also --version)

param(
    [Parameter(Position = 0, Mandatory = $true)]
    [string]$Command,

    [Parameter(Position = 1, ValueFromRemainingArguments = $true)]
    [string[]]$Rest = @()
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Lab = Join-Path $ScriptDir "lab.py"

function Invoke-Lab {
    param([string[]]$LabArgs)
    # Preserve lab.py's exact exit code (e.g. 2 from doctor/benchmark/panic):
    # Write-Error under $ErrorActionPreference="Stop" would terminate the
    # script with code 1 before `exit $LASTEXITCODE` could run.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        python $Lab @LabArgs
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    if ($code -ne 0) {
        [Console]::Error.WriteLine("lab.py exited with code $code")
        exit $code
    }
    exit 0
}

switch ($Command) {
    "doctor"          { Invoke-Lab (@("doctor") + $Rest) }
    "list"            { Invoke-Lab (@("list") + $Rest) }
    "canary"          { Invoke-Lab (@("canary") + $Rest) }
    "evidence-status" { Invoke-Lab (@("evidence-status") + $Rest) }
    "create"          { Invoke-Lab (@("create") + $Rest) }
    "base-images"     { Invoke-Lab (@("base-images") + $Rest) }
    "start"           { Invoke-Lab (@("start") + $Rest) }
    "stop"            { Invoke-Lab (@("stop") + $Rest) }
    "snapshot"        { Invoke-Lab (@("snapshot") + $Rest) }
    "restore"         { Invoke-Lab (@("restore") + $Rest) }
    "destroy"         { Invoke-Lab (@("destroy") + $Rest) }
    "report"          { Invoke-Lab (@("report") + $Rest) }
    "hash"            { Invoke-Lab (@("hash") + $Rest) }
    "quarantine"      { Invoke-Lab (@("quarantine") + $Rest) }
    "stage-iso"       { Invoke-Lab (@("stage-iso") + $Rest) }
    "attach-iso"      { Invoke-Lab (@("attach-iso") + $Rest) }
    "transfer-in"     { Invoke-Lab (@("transfer-in") + $Rest) }
    "cape-submit"     { Invoke-Lab (@("cape-submit") + $Rest) }
    "cape-submit-url" { Invoke-Lab (@("cape-submit-url") + $Rest) }
    "cape-status"     { Invoke-Lab (@("cape-status") + $Rest) }
    "cape-report"     { Invoke-Lab (@("cape-report") + $Rest) }
    "cape-list"       { Invoke-Lab (@("cape-list") + $Rest) }
    "cape-summary"    { Invoke-Lab (@("cape-summary") + $Rest) }
    "triage"          { Invoke-Lab (@("triage") + $Rest) }
    "network-profiles" { Invoke-Lab (@("network-profiles") + $Rest) }
    "capture-start"   { Invoke-Lab (@("capture-start") + $Rest) }
    "capture-stop"    { Invoke-Lab (@("capture-stop") + $Rest) }
    "harden"          { Invoke-Lab (@("harden") + $Rest) }
    "vrde"            { Invoke-Lab (@("vrde") + $Rest) }
    "memdump"         { Invoke-Lab (@("memdump") + $Rest) }
    "inetsim"         { Invoke-Lab (@("inetsim") + $Rest) }
    "benchmark"       { Invoke-Lab (@("benchmark") + $Rest) }
    "gc"              { Invoke-Lab (@("gc") + $Rest) }
    "panic"           { Invoke-Lab (@("panic") + $Rest) }
    "watch"           { Invoke-Lab (@("watch") + $Rest) }
    "verify-isolation" { Invoke-Lab (@("verify-isolation") + $Rest) }
    "setup"           { Invoke-Lab (@("setup") + $Rest) }
    "mcp-server"      { Invoke-Lab (@("mcp-server") + $Rest) }
    "status"          { Invoke-Lab (@("status") + $Rest) }
    "dashboard"       { Invoke-Lab (@("dashboard") + $Rest) }
    "menu"            { Invoke-Lab (@("menu") + $Rest) }
    "audit"           { Invoke-Lab (@("audit") + $Rest) }
    "run"             { Invoke-Lab (@("run") + $Rest) }
    "check"           { Invoke-Lab (@("check") + $Rest) }
    "pcap-summary"    { Invoke-Lab (@("pcap-summary") + $Rest) }
    "layers"          { Invoke-Lab (@("layers") + $Rest) }
    "tripwire"        { Invoke-Lab (@("tripwire") + $Rest) }
    "tools"           { Invoke-Lab (@("tools") + $Rest) }
    "guide"           { Invoke-Lab (@("guide") + $Rest) }
    "history"         { Invoke-Lab (@("history") + $Rest) }
    "memscan"         { Invoke-Lab (@("memscan") + $Rest) }
    "sinkhole"        { Invoke-Lab (@("sinkhole") + $Rest) }
    "panel"           { Invoke-Lab (@("panel") + $Rest) }
    "tune"            { Invoke-Lab (@("tune") + $Rest) }
    "pc"              { Invoke-Lab (@("pc") + $Rest) }
    "--help"          { Invoke-Lab (@("--help") + $Rest) }
    "-h"              { Invoke-Lab (@("--help") + $Rest) }
    "--version"       { Invoke-Lab (@("--version") + $Rest) }
    "raw"             { Invoke-Lab $Rest }
    default {
        Write-Host "Unknown command: $Command"
        Write-Host "Known: doctor, list, canary, evidence-status, create, base-images, start, stop, snapshot, restore, destroy, report, hash, quarantine, stage-iso, attach-iso, transfer-in, cape-submit, cape-submit-url, cape-status, cape-report, cape-list, cape-summary, triage, network-profiles, capture-start, capture-stop, harden, vrde, memdump, inetsim, benchmark, gc, panic, watch, verify-isolation, setup, mcp-server, status, dashboard, menu, audit, run, check, pcap-summary, layers, tripwire, tools, guide, history, memscan, sinkhole, panel, tune, pc, --help, --version, raw"
        exit 1
    }
}
