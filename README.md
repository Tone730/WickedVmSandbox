# WickedVmSandbox


A small, dependency-free controller for disposable VirtualBox VMs, plus a research-backed path to a dedicated CAPEv2 + KVM malware-analysis host.

> **Read [SECURITY.md](SECURITY.md) before running a sample.** The local controller is for ordinary application testing, not a guarantee that hostile software cannot escape. Known/high-risk malware belongs on separate physical analysis hardware.

**New here?** Run `python3 lab.py setup`, then see [docs/QUICKSTART.md](docs/QUICKSTART.md) for a ten-minute walkthrough, or `lab.py menu` for an interactive, categorized tour of every command. Want to drive this from Claude Desktop or Claude Code instead of the terminal? See [docs/MCP.md](docs/MCP.md).

## What works now

- Fast linked clones from a clean base-VM snapshot.
- Offline internal networking by default; explicit NAT or no-network modes.
- Clipboard, file-transfer clipboard, drag-and-drop, USB, and audio disabled.
- Inherited host shared folders removed.
- Headless start, stop, checkpoint, restore, report, and guarded destroy.
- **(new)** `panic` — a break-glass kill switch: force-poweroff every lab
  VM that's running/paused/stuck, no confirmation prompt, VMs stay
  registered (not destroyed) so you can still inspect them afterward.
- **(new)** `quarantine` — pulls a suspicious file out of circulation
  using the standard malware-handling conventions (`.vir` rename, moved
  to a dedicated folder, read-only, optional password-protected zip) so
  it can't be double-clicked or auto-scanned open in transit.
- CPU/RAM limits and command dry runs.
- JSON run manifests with no background services.
- Unit tests for isolation and lifecycle safety rules.
- **(P1)** SHA-256 hashing of a submitted file without ever executing or
  copying its bytes (`hash`); the file itself never touches the evidence
  store, only its hash and metadata do.
- **(P1)** Per-run evidence records under a size and count quota, with
  automatic pruning of the oldest runs (`evidence-status`).
- **(P1)** Read-only one-way ISO/file staging (`stage-iso`) plus
  attaching a staged file to a VM's optical drive (`attach-iso`) — the
  host never reads anything back out of the guest through this path.
- **(new)** `transfer-in` — the one deliberate host-to-VM file path,
  wrapping `stage-iso`+`attach-iso` with a mandatory confirmation (file,
  size, SHA-256, destination VM; `--yes` for scripted use) and an
  optional webhook notification. Still one-way: there is no path for a
  guest to send data back to the host, by design.
- **(new)** `watch --auto-panic` — polls a single VM and powers it off
  automatically if VirtualBox reports it `stuck` (a crash/hang tripwire;
  see SECURITY.md for exactly what this does and doesn't catch).
- **(new)** `verify-isolation` — reports what each VM's manifest actually
  recorded for clipboard/drag-and-drop/shared-folders/USB and network
  risk, flagging anything that isn't locked down by default. Reads only
  the manifest `create()` already writes, nothing re-queried from
  VBoxManage. `doctor` now shows a one-line summary of this too.
- **(new)** `setup` — guided, idempotent first-run wizard: checks for
  VBoxManage, creates `config.json` from the example if missing, optionally
  stores a VirusTotal API key, and creates every runtime directory this
  project uses. Safe to re-run any time; never overwrites an existing config.
- **(new)** `triage --vt-lookup` / `--mb-lookup` / `--clamav` — three
  opt-in extra scanners / reputation sources layered on top of the
  existing static triage: VirusTotal (hash lookup, needs `vt_api_key`),
  abuse.ch MalwareBazaar (hash lookup, free and key-less — optional
  `mb_auth_key` for higher rate limits), and local ClamAV via the
  `clamscan` CLI (free, offline). All three send only the file's hash
  or scan it locally — never upload it. Any combination works together,
  and each degrades gracefully on failure rather than breaking the whole
  triage. See SECURITY.md for exactly what leaves the machine and when.
- **(new)** `mcp-server` — runs this lab as a Model Context Protocol stdio
  server so Claude Desktop, Claude Code, or another MCP client can read
  status, list VMs, check isolation posture, and run static triage
  directly. Deliberately exposes no tool that can create, destroy, start
  a VM, or move a file into one, with or without `--allow-actions` — see
  [docs/MCP.md](docs/MCP.md) for the full tool list and the reasoning.
- **(P1)** A harmless canary (`canary`) that proves the hashing/evidence
  pipeline works end to end without ever downloading or running anything
  resembling real malware to "test" it.
- **(P1)** A PowerShell wrapper (`lab.ps1`) for everyday use on Windows.
- **(P2)** A remote-only connector to a dedicated CAPEv2 host (`cape-submit`,
  `cape-status`, `cape-report`, `cape-list`) — submits a sample, polls task
  status, and pulls back only the JSON report. It deliberately never calls
  CAPE's extracted-file/dropped-file/PCAP endpoints, so it can't be used to
  casually drag attacker-chosen binaries back onto this host. HTTPS is
  required except for `localhost`/`127.0.0.1`, and the API key (if any) is
  read from an environment variable, never stored in `config.json`.
- **(new)** An append-only audit log (`audit`) recording every VM lifecycle
  action, evidence intake, and CAPE call with a timestamp — fields that look
  like secrets (keys, tokens, passwords) are scrubbed before anything is
  written to disk.
- **(P3)** Named, risk-labelled network profiles (`network-profiles`) —
  `air-gapped`, `isolated-intnet` (default), `monitored-nat`. Picking the
  internet-connected one requires `--i-understand-the-risk`, not a single
  easy-to-type flag.
- **(P3)** Built-in packet capture (`capture-start` / `capture-stop`) using
  VirtualBox's own NIC trace feature — bounded, after-the-fact pcap you open
  in Wireshark, with no FakeNet-NG/Suricata install required to get basic
  visibility into what a guest sent on the wire.
- **(new)** Read-only static triage (`triage`) — file-type sniffing, Shannon
  entropy (flags likely packed/encrypted samples), URL/IP extraction, and an
  optional YARA scan via the `yara` CLI if installed. Never executes, unpacks,
  or parses the file as its claimed format.
- **(P5, partial)** CAPE report summarization (`cape-summary`) — condenses an
  already-fetched report into score, triggered signatures, and network
  indicators (hosts/domains as plain strings) — never the raw report or any
  dropped-file content.
- **(P5)** Optional static HTML summary (`cape-summary --html`), a
  MISP-compatible IOC export (`cape-summary --export-iocs`), and a
  best-effort webhook notification (`cape-summary --notify`, e.g. to
  ntfy.sh) when a `notify_webhook_url` is configured — a failed
  notification warns, it never crashes the command.
- **(new)** URL submission to CAPE (`cape-submit-url`) — most sandboxes
  people compare this against (ANY.RUN, Joe Sandbox, Cuckoo/CAPE itself)
  treat "detonate a URL" as a first-class feature alongside file
  submission, so this connector does too.
- **(new)** `cape-submit`/`cape-submit-url` now take CAPE's own submission
  options (`--package`, `--timeout`, `--priority`, `--options`, `--machine`)
  — CAPE's REST API has long supported these; this connector only exposed
  the bare minimum before, which meant the sample's own format guess, a
  default timeout, and whatever machine happened to be free were your only
  options for every run.
- **(new)** VirtualBox anti-fingerprinting hardening (`harden`) — spoofs
  the BIOS/DMI strings, disk model, MAC OUI, and paravirt-provider leaf
  that malware commonly checks for before deciding to show its real
  behavior (MITRE ATT&CK T1497.001). `--paravirt none` additionally hides
  the CPUID hypervisor-present bit and hypervisor vendor leaf (a
  VirtualBox-developer-confirmed fix for the most-checked VM detection).
  Host-side only, no Guest Additions changes, and explicitly **not** a
  safety boundary — `harden`/`doctor` print the known gaps this doesn't
  close (ACPI table IDs, CPU feature spoofing, user-activity checks,
  Guest Additions' own artifacts) rather than implying it's complete.
- **(new)** Richer static triage (`triage`) — MD5/SHA1/SHA256 (ready to
  paste into VirusTotal/MalwareBazaar) alongside the existing entropy and
  URL/IP extraction, plus a dependency-free PE overview (section table
  with per-section entropy, imported DLL names) for `.exe`/`.dll`
  samples, so one aggregate entropy number isn't the only signal before
  deciding something's worth a detonation.
- **(new)** A one-screen dashboard (`status`) and an interactive,
  categorized menu (`menu`) so you don't have to memorize ~30 subcommands
  and their flags to use this day to day — both now color-coded (respects
  `NO_COLOR` and a `--no-color` flag, degrades to plain text automatically
  when piped or redirected).
- **(new)** `lab.py dashboard [--out PATH] [--open]` — the same status
  picture as `status`, rendered as a self-contained HTML page you can
  open in a browser, screenshot, or send to someone who doesn't have a
  terminal. Dark/light theme (follows your system preference, with a
  manual toggle), KPI tiles at the top (VMs / running / isolation
  flags / evidence used), per-VM cards with isolation concerns inline,
  a live-dot pulse on running VMs, and keyboard shortcuts (`r` reload,
  `t` toggle theme). No external fonts, scripts, or CDNs — one HTML
  file, works offline. Degrades gracefully without VirtualBox (VM state
  just shows "unknown"); the manifest/network/audit data still renders.
- **(P6, partial)** A `benchmark` command that times snapshot/restore/
  start/stop/report against a real VM and can fail a run against
  `perf_budgets` in `config.json` — honestly scoped as command-dispatch
  latency, not guest-OS-ready detection (see its own section below).
- **(new)** The audit log (`audit`) now rotates at 10 MB instead of
  growing forever — one prior generation kept, nothing silently deleted
  without a trace, and no code change needed to benefit from it.
- **(new)** `gc` lists (and, with `--yes`, destroys) lab VMs past a
  configurable retention window (`stale_vm_days`, default 14) — linked
  clones are easy to forget about and don't free disk space on their own.
  Listing needs no VirtualBox install at all; only the destroy path does.
- **(P4, documentation only)** [`docs/TELEMETRY.md`](docs/TELEMETRY.md)
  lays out real options (osquery, Sysmon-for-Linux+auditd, DRAKVUF,
  Tetragon/Tracee) for endpoint telemetry on the *separate* CAPEv2 host —
  explicitly not code this Windows controller can ship, since that
  tooling has to run on the Linux analysis host itself.
- **(new)** Multi-OS base images (`base-images`, `create --os win11`) — name
  as many base VMs as you keep (Windows 11, Windows 10, Ubuntu, whatever)
  in `config.json` and pick one by name instead of remembering exact
  VBoxManage VM names.
- **(new)** `create --purpose {analysis,testing}` — `analysis` (default)
  keeps clipboard/drag-and-drop locked down, the right call for anything
  you don't already trust; `testing` opts into bidirectional
  clipboard + drag-and-drop for sitting down and actually using an
  ordinary app. Audio/USB stay off either way.
- **(new)** `vrde` toggles VirtualBox's built-in RDP server on a stopped
  VM — a real, full remote desktop into a Windows *or* Linux guest, usable
  from any RDP client, whether the VM is running headless or on another
  machine entirely. Binds `127.0.0.1` unless you explicitly widen it.
- **(new)** `memdump <name> [--out path]` — dumps a *running* VM's RAM with
  VirtualBox's own `debugvm ... dumpvmcore` to a standard ELF64 core file,
  for offline analysis with Volatility 3 (or Volatility 2's `imagecopy`).
  Every mainstream sandbox treats a memory snapshot as a core artifact —
  it catches injected/unpacked code and in-memory C2 config that never
  touches disk — and VirtualBox has supported this for years; this tool
  just hadn't wired it up. Doesn't run Volatility itself — that needs the
  right OS profile/symbols and belongs in your own forensics workflow.
- **(new)** `simulated-internet` network profile, plus a real, shipped
  setup path — the classic "fake internet" malware-lab pattern. See
  [`docs/SIMULATED_INTERNET.md`](docs/SIMULATED_INTERNET.md) for the full
  walkthrough: create an INetSim VM and a victim VM on
  `--network simulated-internet` (same internal network under the hood as
  `isolated-intnet`, just named for the intent), run the included
  [`scripts/setup-inetsim.sh`](scripts/setup-inetsim.sh) inside the
  INetSim VM to install and configure it (binds every service to that
  VM's IP and answers all DNS with it — verified end-to-end: the script's
  generated config parses and brings INetSim's DNS listener up), then
  point the victim's DNS at it. FakeNet-NG (single-VM alternative) is
  also covered, using its own shipped config rather than a hand-rolled
  one this project can't fully verify the field names for.
- **(new)** `lab.py inetsim {start,stop,status}` — optional remote control
  of the INetSim VM over SSH (`systemctl <action> inetsim` under the
  hood), once you've set up key-based auth to it and pointed
  `inetsim_host` in `config.json`. Thin on purpose — no key management, no
  retries, fails fast with a clear error if SSH isn't already
  non-interactive (`BatchMode=yes`) rather than hanging on a password
  prompt.

## Where this sits relative to CAPEv2, Cuckoo, and DRAKVUF

Quick research pass before this round of changes, since "does ours have
everything we need" deserves an actual comparison, not a guess:

- **CAPEv2** remains the right pragmatic backend for payload
  extraction/config decoding — this is why `cape_client.py` targets it
  rather than reimplementing detonation here. Cuckoo itself hasn't been
  updated since 2022; CAPEv2 and DRAKVUF are the two still actively
  maintained as of 2026.
- **DRAKVUF** does agentless, hypervisor-level introspection (syscall
  traces, memory access patterns) instead of an in-guest agent — a
  materially different and harder-to-detect approach than CAPE's agent
  model. Out of scope to replicate here, but worth knowing about if
  detectability of the CAPE agent itself ever becomes the limiting factor.
- **URL analysis** and **IOC extraction** show up as baseline features
  across nearly every tool in this space (ANY.RUN, Joe Sandbox, Cuckoo,
  CAPE) — both gaps are now closed (`cape-submit-url`, `cape-summary
  --export-iocs`).
- **VM-detection resistance** is a named, well-documented weak point of
  naive VirtualBox-based sandboxes specifically (Pafish and al-khaser
  exist to test exactly this) — addressed by `harden`, including the
  CPUID hypervisor-present bit via `--paravirt none` (confirmed against
  the VirtualBox developer mailing list, not guessed at). It's real,
  published research that a sufficiently determined sample (ACPI table
  inspection, user-activity-pattern checks) can still defeat; this
  narrows the gap, it doesn't close it, and `harden`/`doctor` say exactly
  which checks are still open.
- Deliberately still out of scope: this tool orchestrates a Windows
  VirtualBox controller and talks to a CAPE host — it does not reimplement
  CAPE's unpacking/config-extraction engine, DRAKVUF's hypervisor
  introspection, or AssemblyLine's large-scale file-analysis pipeline
  (osquery/Tetragon/Tracee endpoint telemetry, from roadmap P4, is the
  remaining honestly-unbuilt piece, for the same reason: that tooling
  belongs on the Linux CAPE host, not in this Windows controller script).

## Requirements for the local profile

- Python 3.10+ (standard library only).
- VirtualBox and `VBoxManage` available on PATH, or configured explicitly.
- A manually installed base VM named `UbuntuBase` (or your chosen name) with a powered-off snapshot named `clean`.

This Windows host currently has Python and Docker, but **VirtualBox/Vagrant/Packer are not installed**. You do not need Vagrant, Packer, Docker, WSL, Loki, or Grafana for the controller.

## Prepare a base VM once (any OS: Windows 11, Windows 10, or Linux)

This tool is not Linux-only or Windows-only — it clones whatever base VM you
point it at, so you can keep a Windows 11, a Windows 10, and an Ubuntu base
side by side and pick one per run. The steps are the same shape for every
OS; what differs is per-OS setup, called out below.

1. Install VirtualBox from [virtualbox.org](https://www.virtualbox.org/) on
   the host.
2. Install the OS in a new VM (Windows 11, Windows 10, Ubuntu, Kali —
   whatever you need to test against), with only the tools you need.
   - **Windows 10/11**: install **Guest Additions** (Devices menu →
     "Insert Guest Additions CD image" in the VirtualBox window, then run
     the installer inside the guest) — without it, bidirectional
     clipboard/drag-and-drop (`create --purpose testing`, below) and
     dynamic display resizing won't work even when enabled. Turn off
     Windows Update's automatic restarts and sign in with a local account,
     not a Microsoft account, to keep the base snapshot reusable and free
     of anything tied to your identity.
   - **Linux**: install the `virtualbox-guest-additions-iso`/
     `open-vm-tools`-equivalent guest package from your distro's repos
     (usually simpler than Windows's CD-image install) for the same
     clipboard/resize support.
3. Do not add personal accounts, credentials, host shares, USB devices, or sensitive files.
4. Apply updates, shut down, and create a VirtualBox snapshot named `clean`.
5. Copy the example configuration and run the doctor command:

```powershell
cd C:\Users\Wick\sandbox-lab
Copy-Item config.example.json config.json
python lab.py doctor
```

If VirtualBox is installed elsewhere, set `vboxmanage` in `config.json` to the full executable path.

6. (Optional, but worth it once you have more than one base image) Name
   each base VM in `config.json`'s `base_images` so you can say `--os win11`
   instead of remembering exact VBoxManage VM names:

```json
{
  "base_images": {
    "win11": { "base_vm": "Win11Base", "base_snapshot": "clean" },
    "win10": { "base_vm": "Win10Base", "base_snapshot": "clean" },
    "ubuntu": { "base_vm": "UbuntuBase", "base_snapshot": "clean" }
  }
}
```

```powershell
python lab.py base-images                       # see what's configured
python lab.py create --name demo --os win11      # clone the Windows 11 base
python lab.py create --name demo --os ubuntu     # clone the Ubuntu base
```

### Actually sitting down and using it

```powershell
# Convenient for ordinary app testing: bidirectional clipboard + drag-and-drop.
# Opt-in -- default (--purpose analysis) keeps both locked down, the right
# call for anything you don't already trust.
python lab.py create --name demo --os win11 --purpose testing
python lab.py start SL-demo --gui   # opens the VirtualBox window showing its desktop

# Or drive it headless and connect over RDP from anywhere (works for a
# Windows OR a Linux guest desktop -- VirtualBox's RDP support doesn't care
# which OS is inside):
python lab.py stop SL-demo --hard
python lab.py vrde SL-demo on                 # binds 127.0.0.1:3389 by default
python lab.py start SL-demo                   # headless
# then, from this machine: mstsc.exe /v:127.0.0.1:3389
python lab.py vrde SL-demo off --port 3389    # when you're done; must be stopped first
```

`vrde` binds to `127.0.0.1` unless you pass `--address` explicitly — reaching
it from another machine means opting into that on purpose (VirtualBox's own
default has no RDP password, so widening the bind address without setting
one is a real exposure, not just a convenience toggle).

## New here? Start with these two

```powershell
# One-screen view of what's configured and what's happened recently
python lab.py status

# Interactive, categorized menu -- browse every command without
# memorizing flags; press 98 to toggle dry-run mode on/off
python lab.py menu

# Same status picture as a browser page you can open or share
python lab.py dashboard --open
```

Both `status` and `menu` color-code their output on a real terminal (risk
levels, VM states, found/not-found). Set `NO_COLOR=1` or pass `--no-color`
to turn that off; piped or redirected output falls back to plain text
automatically.

`python lab.py --help` also now groups commands by category in its footer
if you'd rather stay on the command line.

## Everyday commands

```powershell
# Inspect without changing anything
python lab.py doctor
python lab.py list

# See the exact hypervisor commands without executing them
python lab.py --dry-run create --name demo --base-vm UbuntuBase --snapshot clean

# Create a disposable linked clone with the default isolated network
python lab.py create --name demo

# Start it with a visible console; omit --gui for lower-overhead headless mode
python lab.py start SL-demo --gui

# Save and restore checkpoints
python lab.py snapshot SL-demo --snapshot before-test
python lab.py stop SL-demo --hard
python lab.py restore SL-demo --snapshot before-test

# Export machine metadata, not guest binaries
python lab.py report SL-demo

# Remove only this disposable VM and its differencing disk
python lab.py destroy SL-demo --yes

# Break-glass: force-poweroff every lab VM right now, no confirmation,
# no questions asked -- VMs stay registered (not destroyed), just stopped
python lab.py panic

# Hash a submitted file (no execution, no copy of its bytes)
python lab.py hash C:\Downloads\something-sketchy.exe --note "from X link"

# Pull a suspicious file out of circulation: renamed to .vir (no app
# association, can't be double-clicked), moved into quarantine\, made
# read-only, and -- if zip or 7z is on PATH -- also wrapped in a
# password-protected zip (password "infected", the de-facto convention
# for moving samples through scanners/mail/cloud storage without them
# detonating in transit)
python lab.py quarantine C:\Downloads\something-sketchy.exe --note "from X link"

# Stage it read-only, then attach it to a running VM as a CD drive
python lab.py stage-iso C:\Downloads\something-sketchy.exe
python lab.py attach-iso SL-demo staging\something-sketchy.exe

# Check the evidence store's size/run count against its quota
python lab.py evidence-status

# Prove the hashing/evidence pipeline itself works (no real sample involved)
python lab.py canary

# Review what the tool has done recently
python lab.py audit --limit 20
```

### Dedicated CAPEv2 host (P2)

Set `cape_base_url` in `config.json` to a CAPEv2 instance running on a
**separate, dedicated physical host** (never this machine — see
"High-risk analysis profile" below), and set an API key as an environment
variable rather than in the config file:

```powershell
$env:SANDBOX_LAB_CAPE_API_KEY = "your-cape-api-token"

python lab.py cape-submit C:\Downloads\something-sketchy.exe --note "from X link"
python lab.py cape-submit-url http://bad.example/payload.exe --note "from a phishing link"
python lab.py cape-status 42
python lab.py cape-report 42
python lab.py cape-list

# CAPE's own submission-time options are supported on both commands: force a
# specific analysis package, give slow samples more time, route traffic out
# to the real internet via CAPE's own NAT-like routing (separate from this
# tool's --i-understand-the-risk network profiles -- that one is your VM's
# NIC, this one is the CAPE host's own routing config), or pin a specific
# analysis machine
python lab.py cape-submit C:\Downloads\something-sketchy.exe `
    --package exe --timeout 180 --priority 3 --options "route=internet,human=1" --machine win10-1
```

`cape-report` only ever fetches the JSON summary report. It will not fetch
extracted binaries, dropped files, or PCAPs — pull those by hand, on a
machine that's allowed to hold them, if you genuinely need them.

```powershell
# Condense an already-fetched report into score/signatures/IOCs
python lab.py cape-summary 42

# Also write a static HTML page, a MISP-compatible IOC export, and
# send a webhook notification (if notify_webhook_url is set in config.json)
python lab.py cape-summary 42 --html --export-iocs --notify
```

To enable notifications, set a webhook URL in `config.json` -- for example
an [ntfy.sh](https://ntfy.sh) topic:

```json
{ "notify_webhook_url": "https://ntfy.sh/your-private-topic-name" }
```

HTTPS is required (plain HTTP is only allowed for `localhost`/`127.0.0.1`).
A failed notification prints a warning and does not fail the command.

### Network profiles and capture (P3)

```powershell
# See every profile, its risk level, and whether it requires active capture
python lab.py network-profiles

# Ordinary testing (default) -- internal network only, no internet
python lab.py create --name demo --network isolated-intnet

# Fully air-gapped -- no virtual NIC at all
python lab.py create --name demo --network air-gapped

# Deliberately watch real C2 traffic -- requires explicit acknowledgment
python lab.py create --name demo --network monitored-nat --i-understand-the-risk

# Start/stop a bounded packet capture using VirtualBox's own NIC trace
python lab.py capture-start SL-demo --dest captures\SL-demo.pcap
python lab.py capture-stop SL-demo
```

Open the resulting `.pcap` in Wireshark/tshark once capture has stopped.
This is not live inspection or a firewall — it only gives you an
after-the-fact record of what a guest sent, which is why `monitored-nat`
is flagged high-risk regardless of whether capture is running.

### Hardening a VM against fingerprinting

```powershell
# VM must be stopped first -- setextradata/modifyvm need it powered off
python lab.py stop SL-demo --hard
python lab.py harden SL-demo
```

Spoofs the BIOS/DMI vendor strings, disk model number, and MAC address OUI
that malware commonly checks for (MITRE ATT&CK T1497.001) before deciding
whether to show its real behavior. Add `--paravirt none` to also hide the
CPUID hypervisor-present bit and hypervisor vendor leaf -- a VirtualBox
developer confirmed this is the supported fix for that specific, widely-used
check, at the cost of a paravirt timesync optimization:

```powershell
python lab.py harden SL-demo --paravirt none
```

This is a **visibility improvement, not a containment boundary** — a sample
that checks harder (timing attacks, core/RAM counts, user-activity patterns)
can still tell, and the command prints the specific gaps it doesn't close
every time it runs. Self-test with [Pafish](https://github.com/a0rtega/pafish)
or [al-khaser](https://github.com/LordNoteworthy/al-khaser) run inside the
guest before trusting it, and keep following every rule in SECURITY.md
regardless of whether `harden` ran. Don't install Guest Additions on a VM
meant to run real samples -- they're one of the largest sources of
detectable artifacts once present.

### Consent-gated file transfer, and a crash/hang tripwire

```powershell
# Confirms file/size/hash/destination before doing anything; --yes skips the prompt
python lab.py transfer-in C:\Downloads\sample.exe SL-demo --notify

# Poll a VM; with --auto-panic, powers it off if VirtualBox reports it "stuck"
python lab.py watch SL-demo --auto-panic --interval 10
```

`transfer-in` is still one-way (host to VM only, read-only once attached) --
it's a safer front end on `stage-iso`+`attach-iso`, not a new channel.
`watch --auto-panic` is a crash/hang tripwire, not a malware or
exfiltration detector -- see SECURITY.md for what "stuck" does and doesn't
mean.

### Cleaning up forgotten VMs

```powershell
# List-only, no VirtualBox install required for this -- just reads manifests
python lab.py gc

# Override the retention window (default: stale_vm_days in config.json, 14)
python lab.py gc --days 30

# Actually destroy what's listed
python lab.py gc --days 30 --yes
```

Linked clones are cheap to create and easy to forget about, and they don't
free themselves. `gc` lists lab VMs whose `create`-time manifest is older
than the retention window; nothing is destroyed unless you pass `--yes`.

### Performance gate (P6, partial)

```powershell
python lab.py benchmark SL-demo
python lab.py benchmark SL-demo --json   # full JSON, also written to runs\benchmark-*.json
```

Times `snapshot`/`restore`/`start`/`stop`/`report` against an existing VM.
**This measures VBoxManage command-dispatch latency, not guest-OS
boot-complete time** — this tool has no guest-side agent to detect when
Windows has actually finished booting, so `start_dispatch` is "how long
`VBoxManage startvm` took to hand back control," not "how long until the
guest was usable." Said plainly rather than quietly implying more than it
measures. Set `perf_budgets` in `config.json` (seconds per operation, e.g.
`{"perf_budgets": {"snapshot_take": 5.0}}`) and the command exits non-zero
with an `OVER BUDGET` list if any measured step exceeds its budget, so it
can gate a change the way the roadmap asks.

### Static triage before detonation

```powershell
python lab.py triage C:\Downloads\something-sketchy.exe
python lab.py triage C:\Downloads\something-sketchy.exe --yara-rules C:\yara-rules
```

Reports a sniffed file type (from magic bytes only), Shannon entropy (high
entropy often means packed or encrypted), and any URLs/IPs found in the
raw bytes. If the `yara` CLI is on PATH and `--yara-rules` points at a
rules directory, it also runs a YARA scan. None of this executes, unpacks,
or interprets the file as its claimed format — it's a cheap filter for
whether a sample is worth a detonation, not a verdict.

On Windows you can use the equivalent `lab.ps1` wrapper instead, e.g.
`.\lab.ps1 create -Name demo` or `.\lab.ps1 canary`.

A supplied short name gets the `SL-` prefix automatically. For an offline VM with no virtual NIC at all, add `--network none` during creation. Use `--network nat` only after reviewing the egress risks in `SECURITY.md`.

## High-risk analysis profile

Use [CAPEv2](https://github.com/kevoreilly/CAPEv2) on a dedicated Ubuntu 24.04 + KVM analysis host, following its official documentation. CAPE already supplies dynamic API monitoring, PCAP, screenshots, memory/process dumps, YARA/Suricata classification, automated unpacking, and configuration extraction. DRAKVUF Sandbox is an optional agentless alternative on compatible Intel VT-x/EPT hardware.

The local controller will not download a miner, execute malware, or claim that a failed alert proves a VM is clean.

## Research and next increments

- [Open-source project comparison and adopted features](docs/RESEARCH.md)
- [Prioritized roadmap and performance gates](docs/ROADMAP.md)

## Run tests

```powershell
python -m unittest discover -s tests -v
python lab.py --dry-run create --name plan-check --base-vm UbuntuBase --snapshot clean
```

The tests do not require VirtualBox and do not start any VM.
