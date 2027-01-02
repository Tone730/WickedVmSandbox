# Changelog

## 1.20.0 — 2027-01-01

**Fuzzy-hash sample correlation + pure-Python PE parser.**

More analysis capability, no C deps.

**Fuzzy-hash (ssdeep-style, pure Python):**

- `lab.py fuzzy-hash <file> [--compare <file2>] [--json]` — compute
  a context-triggered piecewise hash (ctph) and optionally compare
  two files. Near-duplicate variants of the same sample score high
  (e.g. 70-100); unrelated files score low.
  Uses a small rolling-hash window + FNV-1a for piece hashing, with
  the standard ssdeep base64 alphabet and double-block-size pairing
  so near-miss file sizes still correlate.

- `lab.py cluster-samples <directory> [--min-score N] [--recursive]` —
  walks a directory and greedily groups files by fuzzy-hash
  similarity. A campaign with 20 near-duplicate samples collapses
  into one cluster; the one outlier is its own cluster. Useful for
  picking a representative sample from an evidence bucket.

  New module `fuzzy_hash.py`. Cap 256 MiB per file.

**Pure-Python PE / DLL parser:**

- `lab.py pe-info <file> [--json]` — parse a Windows PE (both PE32
  and PE32+/64-bit) and show:
  - machine type (x86, x64, ARM64...)
  - timestamp (from the COFF header)
  - subsystem (GUI / console / EFI / native...)
  - image base + entry point
  - sections (name, VA, raw size, raw offset)
  - imports (DLL name + each imported function, ordinals or names)
  - exports (name, ordinal)
  - **imphash** (same formula as pefile: MD5 of sorted
    `dll.functionname`) for imphash-based family clustering
  - **suspicious-API count** — flags APIs commonly used for injection
    (`WriteProcessMemory`, `CreateRemoteThread`), persistence
    (`CreateService`, registry Run keys), anti-analysis
    (`IsDebuggerPresent`), and so on

  New module `pe_parser.py`. RVAs resolved via the section table.
  Never executes the file; malformed PEs return `ok: False` with a
  reason.

**Tests:** +30 new (13 fuzzy + 12 PE + 5 argparse). **Total 1237
passing** (up from 1207).

Shell completions (bash/zsh/PowerShell) updated. Subcommand count
117 → 120. Version 1.19.0 → 1.20.0.

## 1.19.0 — 2027-01-01

**IOC extraction + YARA-lite + HTML analysis reports.**

Three more pure-Python RE/analysis tools, continuing the
"add reverse engineering tools" request. All no-deps, never
execute what they analyze.

**IOC (indicator of compromise) extractor:**

- `lab.py iocs <file> [--json] [--limit N]` — pull network and
  host indicators out of a binary. Walks both raw bytes AND
  real UTF-16LE strings (detected by interleaved 0x00 bytes,
  not blindly) and surfaces:
  - IPv4 addresses, classified as public/private/loopback/
    link-local/multicast/reserved
  - Domain names (TLD-validated against a common set, so
    `foo.notatld` doesn't survive)
  - URLs (http, https, ftp, file, ws, wss)
  - Email addresses
  - Bitcoin (legacy P2PKH/P2SH + bech32), Ethereum, Monero
  - Windows registry keys (HKLM/HKCU/HKCR/...)
  - Windows file paths (C:\..., %APPDATA%\..., by extension)
  - Mutex / event names (Global\... , Local\...)

  New module `iocs.py`. Cap 64 MiB, never raises.

**YARA-lite (pure-Python YARA-subset evaluator):**

- `lab.py yara-scan <file> --rules <file.yar> [--json]` — scan
  a binary against a YARA-format rules file. Supports:
  - `rule Name : tag1 tag2 { ... }` with tags
  - `meta:` section
  - `strings:` with text (`"..."` + `nocase`), hex patterns
    (`{ 48 65 ?? 6C 6F }` with `??` wildcard), regexes
    (`/pat/i`)
  - `condition:` with `$ident`, `and`, `or`, `not`, parens,
    `any of them`, `all of them`, `N of ($s*)`, wildcards

  Enough for the 80% of rules that are just "match these
  strings with this logic". Real YARA-python has no uplift
  here; this gives analysts a rules-based triage step
  without the install.

  New module `yara_lite.py`. Never raises from `scan_file`;
  parse errors are reported via `load_rules` raising
  ValueError with the reason.

**Single-file HTML analysis report:**

- `lab.py analysis-report <file> [-o <out.html>]
  [--yara-rules <file>] [--no-iocs] [--no-strings]
  [--no-entropy]` — combines IOC extraction, strings,
  entropy map, YARA scan, file metadata (size, SHA-256,
  kind detection from magic bytes) into ONE self-contained
  HTML page with inline CSS. Opens in any browser, emails
  cleanly, shares via `lab.py share` if you're confident
  it's clean.

  Dark-theme UI, verdict badges, entropy bars, escapes HTML
  in every user-controlled string (filename included).

  New module `html_report.py`.

**Tests:** +49 new this round (18 IOC + 18 YARA + 13 HTML
report + 4 argparse). **Total 1207 passing** (up from 1148).

Shell completions (bash/zsh/PowerShell) updated. Subcommand
count 114 → 117. Version 1.18.0 → 1.19.0.

Name collision note: `report` was already taken by the VM
info command, so the new CLI subcommand is `analysis-report`.

## 1.18.0 — 2027-01-01

**Built-in RE/analysis tools + safe-sharing + guest package installs.**
Responds to "add reverse engineering and analysis tools, a way to
share stuff we know is safe, and a way to install things in the VM"
with concrete pure-Python additions + a gated upload wrapper.

**Reverse-engineering / analysis (pure Python, no deps):**

- `lab.py strings <file> [--min-length N] [--encoding ascii|utf-16le|both]
  [--max N] [--json]` — extract printable strings like the Unix
  `strings` tool. ASCII + UTF-16LE (Windows wide strings) + dedup.
  64 MiB read cap.
- `lab.py hexdump <file> [--offset O] [--length N] [--width 8|16|32]` —
  hex+ASCII dump of a byte range. 16 MiB-per-call cap, validated
  offset + length.
- `lab.py entropy-map <file> [--block-size N]` — per-block Shannon
  entropy of a file, with ASCII bar chart and high-entropy-range
  summary. Finds packed/encrypted regions in a PE/ELF/Mach-O at a
  glance.

New module `re_tools.py`. These complement the richer
triage/detection pipeline; nothing here replaces those for a verdict.

**Safe file sharing via gofile.io:**

- `lab.py share <file> [--yes-upload-to-third-party] [--allow-executable]
  [--json]` — upload a CLEAN file (triage report, OVA of a base VM,
  screenshot sequence) to gofile.io for analyst-to-analyst sharing.

**Four safety gates** to prevent this becoming a malware-distribution
channel:
  1. `--yes-upload-to-third-party` is required (no accidental uploads)
  2. Files under `evidence/` (the quarantine store) are categorically
     refused — that's malware samples, never upload
  3. Files whose first bytes match PE/ELF/Mach-O magic are refused by
     default; `--allow-executable` overrides (for clean release builds)
  4. 250 MiB size cap (friction for accidental big uploads)

Without `--yes-upload-to-third-party`, `share` runs a preflight only
and shows what would happen — safe to curiosity-check.

New module `share_upload.py`. HTTPS-only, no-redirect policy same as
`notify.py` and `updater.py`.

**Guest package install:**

- `lab.py guest-install <vm> <package> [--manager auto|apt|winget|choco|brew]
  [--guest-os win|linux|macos]` — install a package INSIDE a running
  VM via its native package manager. `auto` (default) detects the OS
  from `guest-info` and picks the right tool. Sample uses:
  ```
  lab.py guest-install SL-test1 firefox       # auto-detects winget on Windows
  lab.py guest-install SL-test1 wireshark     # winget / apt / brew as appropriate
  lab.py guest-install SL-base build-essential --manager apt
  ```

Package names restricted to `[A-Za-z0-9._+/-]{1,128}` so they can't
shell-inject through the guest-exec argv path.

**AI integration is already in the repo:**

`lab.py mcp-server` has been available for a while — it speaks the
Model Context Protocol on stdio. Point Claude Desktop, Claude Code,
or any MCP-aware client at it and the AI can drive the entire lab
(list VMs, check files, run detonations, read triage reports, etc.)
See `docs/MCP.md`. `--allow-actions` lets the AI take destructive
actions too; default is read-only.

**Tests:** +39 new (22 re-tools + 12 share_upload safety gates +
5 argparse). Total **1148 tests passing** (up from 1109).

Shell completions (bash/zsh/PowerShell) updated. Subcommand count
109 → 114. Version 1.17.0 → 1.18.0.

## 1.17.0 — 2027-01-01

**Completeness-sweep release.** Fixes a real bug discovered by
auditing the full VM lifecycle end-to-end, and adds one more
convenience command that closes the most-common post-detonation loop.

**Bug fix: config-only commands now accept base VMs:**

Until 1.16.0, 11 config-only commands (`win11-preset`, `firmware`,
`chipset`, `tpm`, `secure-boot`, `boot-order`, `snapshot`,
`list-snapshots`, `snapshot-tree`, `disk-compact`, `vm-extra`) refused
to operate on VMs without the `SL-` prefix. That broke the
`build-base` → `win11-preset Win11Base` → `snapshot Win11Base clean`
workflow users needed to finish making a Windows 11 base VM through
lab.py. Users had to fall back to raw `VBoxManage` to complete the
base-VM setup, which the project exists to avoid.

New `Lab.require_lab_or_base_vm(name)` helper:
- allows any SL-* lab VM (same as `require_lab_vm`)
- allows any name listed in `config.base_vm` / `config.base_images`
- still refuses PC-* VMs (user's personal machines stay protected)
- still refuses shell-injection attempts
- helpful error message for unknown names, telling the user what
  to add to `config.json` to whitelist a base

Destructive commands (`destroy`, `panic`, `gc`) keep the stricter
`require_lab_vm` — only CONFIG ops got the relaxation.

**New `vm-reset <vm>` command:**

One command instead of three for the most common post-detonation
loop:
```
lab.py vm-reset SL-test1
```
Equivalent to:
```
lab.py stop SL-test1        # if running
lab.py restore SL-test1 clean
lab.py start SL-test1 --gui
```

ACPI-shutdown-with-fallback if the VM is running (`--hard` to skip
straight to force-poweroff); `--snapshot NAME` to target a different
snapshot; `--headless` for no GUI window. Snapshot defaults to
`config.base_snapshot` (usually `clean`).

**Audit results (what's now confirmed working end-to-end):**

Full expected user workflow, dry-run audited:
1. `build-base --iso Win11.iso --os-type Windows11_64 --name Win11Base` ✓
2. `win11-preset Win11Base` ✓ (was blocked before 1.17.0)
3. `snapshot Win11Base clean` ✓ (was blocked before 1.17.0)
4. `create SL-test1 --os win11` ✓
5. `check sample.exe` ✓ (no VM)
6. `run sample.exe --name SL-test1` ✓ (full detonation)
7. `vm-reset SL-test1 --snapshot clean` ✓ (new)
8. `repro SL-test1 --out case.zip` ✓

**Tests:** +14 new (9 for require_lab_or_base_vm across multiple
entry points + 5 for vm-reset). Total **1109 tests passing** (up
from 1095).

Shell completions (bash/zsh/PowerShell) updated. Subcommand count
108 → 109. Version 1.16.0 → 1.17.0.

## 1.16.0 — 2027-01-01

**Readiness check + polish to make the lab genuinely ready-to-use.**

**New `preflight` command:**

- `lab.py preflight [--fix]` — comprehensive readiness check. One
  command answers "is this lab ready to detonate a sample?" across:
  - config.json present
  - VBoxManage resolvable
  - Base VM registered with VirtualBox
  - Base snapshot (`clean` by default) present on the base VM
  - All standard directories writable (runs/, reports/, evidence/,
    staging/, captures/, logs/)
  - Disk space headroom (≥10 GB green, 2-10 GB warn, <2 GB fail)
  - Optional scanners (ClamAV, YARA) present
  - VirusTotal API key configured
  - Latest GitHub release vs. running version

  Exit code: 0 green, 2 on any FAIL. Structured output: FAIL /
  WARN / OK per check, with a summary line.

  `--fix` creates the directories that are safe to create (never
  auto-creates a base VM or writes config.json — those are user
  decisions).

  This is distinct from `doctor` (which is a quick health check)
  and `setup` (which walks you through first-time config): preflight
  is the "is every link in the chain green right now?" pass.

**README update:**

- Ready-to-use callout at the top pointing at `preflight` + `update`
- Subcommand count synced to the real parser total (108)

**Tests:** +3 new (argparse + two preflight scenarios). Total
**1095 tests passing** (up from 1092).

Shell completions (bash/zsh/PowerShell) updated. Version 1.15.0 →
1.16.0.

## 1.15.0 — 2027-01-01

**What's in the VM** vs. **what runs in sandbox-lab**: the VM is a
full Windows / Linux computer and you install Chrome, Firefox, Steam
games, Office, whatever you want inside it. sandbox-lab manages the
VM; it doesn't replace what the OS inside can run. What was
genuinely missing was a way to **automate inside-guest actions from
the host CLI** -- that's this release.

**Guest command-control** (requires Guest Additions in the guest):

- `lab.py guest-exec <vm> <program> [args...] [--username U]
  [--password P] [--no-wait] [--timeout-ms N] [--workdir PATH]` —
  run a program inside a VM via `VBoxManage guestcontrol run`.
  Launches installers, starts a browser so a URL opens, kicks off
  inside-guest tools. argv is a list (no shell interpolation, no
  injection path from user input). `--no-wait` for fire-and-forget.
- `lab.py guest-copy-to <vm> <host-file> <guest-path>` — copy a file
  INTO a running VM (guestcontrol copyto).
- `lab.py guest-copy-from <vm> <guest-path> <host-file>` — copy a
  file FROM a running VM back to host (guestcontrol copyfrom).

**Isolation warning documented inline**: for an `analysis`-purpose
VM holding a suspicious sample, prefer `attach-iso` + `transfer-in`
(file-only, no exec channel). For `testing`-purpose or base-VM
building, guest-exec is fine and a big convenience.

**Interactive shell / REPL:**

- `lab.py shell` — interactive REPL. Saves typing
  `python3 lab.py` / `.\\lab.exe` every single invocation when
  doing a lot of back-to-back lab operations. Features:
  - `help` / `help <command>` — overview + per-command flag help
  - `<command> [args...]` — any lab.py subcommand (shlex-quoted)
  - `!<cmd>` — host shell escape
  - `exit` / `quit` / Ctrl-D — leave
  - Shlex-split input so quoting works
  - Config-path carries through from whatever launched `shell`

Deliberately minimal: no completion, no colours, no fancy prompt.
It's a speed-up for interactive work, not a shell replacement.

**Batch detonation:**

- `lab.py bulk-run <files...> [--folder DIR] --out DIR [run-flags...]` —
  sequential batch detonation (the `run` equivalent of the existing
  batch `check --folder`). Each sample gets its own fresh VM, its
  own bundle directory, and the full evidence layout. A
  `bulk-summary.json` at the end rolls up results. Capped at 50
  samples per invocation (a full detonation is expensive).
  Sequential, not parallel — `run` needs exclusive capture +
  tripwire state per host.

**Tests:** +16 new (11 guest-exec/copy + 5 argparse). Total **1092
tests passing** (up from 1076).

Shell completions (bash/zsh/PowerShell) updated. Subcommand count
103 → 108. Version 1.14.0 → 1.15.0.

## 1.14.0 — 2027-01-01

Three new capabilities guided by "what's still missing that real
analysts want": aggregate audit stats, actual binary download in the
updater, and screenshot diff for timelapse analysis.

**Audit-log aggregation:**

- `lab.py audit-stats [--action X] [--name Y] [--since T] [--until T]
  [--top N] [--json]` — aggregate stats from the audit log: total
  records, top-N actions, top-N VMs, time distribution by hour,
  first/last timestamp, throughput rate/hour. Same filter set as
  `audit-search` / `audit-export`. Useful for "what has this lab
  been doing this week?" post-hoc analysis.

**Updater completes the download loop:**

- `lab.py update --download [--download-to PATH]` — fetches the
  platform-matching binary to disk. Defaults to
  `runs/updates/<asset-name>`. Deliberately does NOT try to
  overwrite the running exe (Windows blocks that; breaks macOS
  Gatekeeper signatures); tells the user where it is and what to do
  next. Streams with a 200 MiB size cap, SHA-256 fingerprints the
  downloaded bytes, reports on completion.
- Follows HTTPS-only redirects (GitHub asset URLs 302 to S3).
  Non-HTTPS redirect targets are refused.

**Screenshot diff:**

- `lab.py screenshot-diff <a.png> <b.png> [--json]` — single-pair
  pixel diff.
- `lab.py screenshot-diff <a.png> <b.png> <c.png> ... [--json]` —
  sequence mode: diffs each consecutive pair and identifies the
  step with the biggest change ("when did the ransom note
  appear?"). Prints an ASCII bar chart of change-per-step.
- Pure-stdlib PNG parser + zlib decompress (no Pillow dependency).
  Reports percentage difference with a 4-level rating
  (minor/moderate/major/full-screen). Dimension-mismatched PNGs
  report cleanly rather than trying to compare. 32 MiB size cap.

New module `png_diff.py`. Also added `updater.download_asset()`
for the download flow.

**Tests:** +25 new (8 audit-stats + 4 updater download + 13 PNG
diff). Total **1076 tests passing** (up from 1051). New test file
`tests/test_png_diff.py`.

Shell completions (bash/zsh/PowerShell) updated. Subcommand count
100 → 103. Version 1.13.0 → 1.14.0.

## 1.13.0 — 2027-01-01

**In-app auto-update checker** — queries GitHub for the latest
release and tells the user what's newer, straight from the CLI.
Plus a **Volatility wrapper** that closes the memdump-analysis loop
(we produce memdumps with `memdump`; now there's a one-liner to run
Volatility over them).

**Auto-update checker:**

- `lab.py update [--json] [--owner OWNER] [--repo REPO] [--timeout N]` —
  queries the GitHub releases API, compares against `__version__`, and
  surfaces either "up to date", "newer available with download URL for
  your platform", or "no releases published yet". Exit codes: `0`
  up-to-date, `1` check failed, `10` newer available (scriptable).
- **`lab.py doctor` now opportunistically runs the check too** (3s
  timeout, best-effort) and shows a one-line hint at the end of its
  output. Never blocks on network failure.

New module `updater.py` with:
- `check_latest(current_version, owner, repo)` — pure-Python GitHub
  release check. HTTPS-only, no redirect follow, 2 MiB bounded
  response, never raises.
- `parse_semver(tag)` / `compare_versions(a, b)` — proper semver
  handling including v-prefix, prereleases (1.2.3-rc.1 < 1.2.3), and
  graceful handling of non-semver tags.
- `pick_asset_for_platform(assets, platform)` — picks the right binary
  from the release's asset list based on the running OS. Matches the
  naming convention the release workflow uses (`lab.exe`,
  `lab-linux-x86_64`, `lab-macos-arm64`).
- `format_check_result(result)` — renders a human-readable string
  safe for any shape `check_latest` returns.

What it intentionally does NOT do: auto-download and replace the
running binary. Overwriting a running exe is blocked by Windows
anyway and breaks Gatekeeper signatures on macOS. Shows the download
URL and tells the user to swap it in themselves -- safer.

**Volatility wrapper:**

- `lab.py volatility <memdump> [--plugin X ...] [--vol PATH]
  [--out-dir DIR] [--timeout N]` — runs Volatility 3 plugins over a
  memdump `lab.py memdump` produced. Closes the
  capture-to-analysis loop that previously required the user to
  remember the Volatility incantations themselves. Default plugin
  set: `windows.info`, `windows.pslist`, `windows.netstat`,
  `windows.malfind`. Never raises on a missing Volatility install --
  reports cleanly with an install hint.

Volatility isn't bundled (huge dep tree); we detect and shell out.
Validates plugin names so there's no shell-injection risk from
`--plugin`.

**Tests:** +34 new (30 updater + 4 argparse). Total **1051 tests
passing** (up from 1017). New test file `tests/test_updater.py`.

Shell completions (bash/zsh/PowerShell) updated. Subcommand count
98 → 100 (milestone). Version 1.12.0 → 1.13.0.

## 1.12.0 — 2027-01-01

**Docs sweep** to catch USER_GUIDE up with the 28 new commands added
across 1.4.0 → 1.11.0 (before this, none were documented there),
plus three more capabilities that fill real gaps.

**Audit log gets real querying:**

- `lab.py audit-search [--action X] [--name Y] [--since T] [--until T]
  [--limit N] [--json]` — filter the audit log by action, by VM name,
  and by UTC time range. All filters are conjunctive. Reads both the
  current log AND the rotated `.1` tier so the visible history is
  fully covered. Results newest-first.
- `lab.py audit-export --out FILE --fmt jsonl|csv [filters...]` —
  dump (filtered) records to JSONL or CSV for archival / handoff /
  analysis in a spreadsheet. Format auto-inferred from filename.
  CSV columns are the union of every field any matched record holds,
  with `utc` and `action` always first.

Previously `audit` only did tail (show recent N); these add the
retrospective querying and export that any forensics workflow wants.

**IOC extraction from pcaps:**

- `lab.py ioc-extract <pcap> --out FILE --fmt misp|stix|suricata|flat
  [--info TEXT]` — run a pcap through `pcap-summary` and export the
  extracted IOCs (domains, IPs, hosts) in the requested format.
  Covers:
    - `misp` — MISP event JSON for direct import
    - `stix` — STIX 2.1 bundle
    - `suricata` — Suricata detection rules
    - `flat` — plain host/domain list

Pure-Python dispatch (pcap_summary + ioc_export modules that already
shipped); no VBoxManage involved, so a remote analyst can run it
against a pcap they received in a `repro` bundle without the
hypervisor installed.

**docs/USER_GUIDE.md — expanded surface section:**

New section documenting every command added since 1.4.0, grouped by
job it does:
- Building a base VM unattended (`build-base`, `list-ostypes`,
  `win11-preset`, `firmware`, `chipset`, `tpm`, `secure-boot`,
  `boot-order`)
- Evidence capture (`screenshot`, `screenshot-timelapse`,
  `record-start`/`stop`, `memdump`, `disk-peek`, `guest-info`,
  `metrics`)
- Network isolation choices (`nat-network`, `dhcp-server`,
  `hostonly`, `throttle`, `disk-throttle`)
- Snapshot command family (`list-snapshots`, `snapshot-tree`,
  `snapshot-delete`, `snapshot-rename`)
- Cloning and case handoff (`clone-full`, `export`, `verify-ova`,
  `import`, `repro`)
- Audit log (`audit-search`, `audit-export`)
- IOC extraction (`pcap-summary`, `ioc-extract`)
- VM configuration (`vm-priority`, `cpu-profile`, `attach-empty-dvd`,
  `vm-extra`, `vm-group`, `disk-compact`)
- Comparative and workflow (`compare-runs`, `profile`, `host-info`)
- Webhook notifications (Slack/Discord auto-format note)

**Tests:** +15 new (11 audit-search/export + 4 argparse for the three
new commands). Total **1017 tests passing** (up from 1002).

Shell completions (bash/zsh/PowerShell) updated. Subcommand count
95 → 98. Version 1.11.0 → 1.12.0.

## 1.11.0 — 2027-01-01

Five more capabilities, guided by what real malware-analysis sandboxes
(CAPEv2, Cuckoo) expose but sandbox-lab didn't. Headline: **screenshot
capture** — a huge gap vs. any real analysis sandbox, where visual
evidence of the detonation (ransom note, fake installer, dialog
sequence) is a core artifact.

**Visual evidence:**

- `lab.py screenshot <vm> [--out PATH] [--display N]` — take a PNG
  screenshot of a running VM's framebuffer via `VBoxManage controlvm
  <vm> screenshotpng`. Huge missing capability vs. other analysis
  tools.
- `lab.py screenshot-timelapse <vm> [--interval N] [--count M]
  [--out-dir DIR]` — take a series of screenshots at a fixed interval
  (default: 12 shots × 5s = 60s visual record). Names are stable-
  ordered (`<vm>-0000.png`, `<vm>-0001.png`, ...) so external tools
  can turn them into an MP4 or compare frame-to-frame.

**Resource reclaim:**

- `lab.py disk-compact <vm> [--controller X --port N --device M]` —
  reclaim unused space from a sparse VDI via `VBoxManage modifymedium
  --compact`. VM must be stopped; for best results zero-fill the
  guest's free space first (`sdelete -z` on Windows, `zerofree` on
  ext4) because VirtualBox only reclaims sparse-zero regions.

**Organization:**

- `lab.py vm-group set/clear/list <vm> [--group PATH ...]` — assign
  VMs to logical groups via `modifyvm --groups`. Groups show in the
  VirtualBox Manager tree view. Useful once a flat VM list gets
  painful — organize by case (`/cases/inc-42`), by analyst
  (`/analyst/jane`), by campaign, by time period.

**Comparative analysis:**

- `lab.py compare-runs <run-a> <run-b> [--json]` — diff two run
  manifests (`runs/<name>.json`). Reports equal/changed/only-in-one
  fields. Useful for before/after comparisons after a config change,
  or for confirming a re-detonation used the same platform as the
  original.

**Also:**

- Relaxed `screenshot`'s pre-check: don't duplicate what VBoxManage's
  own error reports, and keep the method safe for `cmd_run`'s
  best-effort flow. The method shadowed an existing one with a
  different signature; now they're unified.

**Tests:** +28 new (21 functional + 7 argparse). Total **1002 tests
passing** (up from 974).

Shell completions (bash/zsh/PowerShell) updated. Subcommand count
90 → 95. Version 1.10.0 → 1.11.0.

## 1.10.0 — 2027-01-01

Two new novel capabilities rather than more VBoxManage wrappers:
**script-language static triage** (PowerShell / JS / VBS / Python /
Bash / Batch / HTA) so scripts get first-class structured analysis
alongside PE / ELF / Mach-O, and **named argument profiles** for
repeated `create` / `run` / `check` invocations.

**Script-language static triage:**

`triage` now adds a `script` field for samples whose extension or
shebang identifies them as a script, in the same shape as the
existing `pe` / `elf` / `macho` fields. Parses:

- Language (from extension + shebang)
- Line counts (total, non-blank, comment)
- Longest line (one-line-scripts that unpack their real payload are
  a strong obfuscation signal)
- Named obfuscation patterns — 30 of them covering the common loader
  techniques per language: PowerShell `FromBase64String` /
  `Invoke-Expression` / `-EncodedCommand` / `DownloadString`; JS
  `eval` / `unescape` / `atob` / `fromCharCode` / `ActiveXObject`;
  VBS `CreateObject` / `WScript.Shell`; Python `exec` / `eval` /
  `base64.b64decode` / `marshal.loads`; Bash `base64 -d` / `eval $`
  / `curl | sh`; Batch `powershell -enc` / `mshta` / `rundll32`
- Standalone base64-looking blobs of 128+ chars (count + max length)
- Character-set estimate (ascii / mostly_ascii / non_ascii)
- Cumulative `obfuscation_score`

Never raises on malformed input. The same safety model as the other
triage parsers: reads bytes, never interprets.

**Named argument profiles:**

- `lab.py profile save <name> [--description TEXT] --args "..."` —
  save a shlex-quoted bundle of arguments under a name
- `lab.py profile use <name> [--args "..."]` — replay the saved args
  through the normal parser; any extra `--args` are appended after
  the saved ones so last-wins semantics override them
- `lab.py profile list` — show every saved profile with description +
  argument list
- `lab.py profile show <name>` — show one profile's full contents
- `lab.py profile delete <name>` — remove (idempotent; missing name
  returns 2 not a crash)

Stored as `profiles.json` under the lab's ROOT. Atomic writes (temp
file + rename) so a crash mid-save never leaves a half-written JSON.
Profile names are restricted to the same character set as VM names
(1-64 chars of `[A-Za-z0-9_-]`, starting with letter/digit) so a
name can never get interpreted as a shell flag.

Solves the "I run this same 40-character `create` every time"
problem: save it once, use `lab.py profile use ransomware-basic`
from then on.

**Tests:** +35 new (15 script triage + 20 profile store). New file
`tests/test_profiles.py`. Total **974 tests passing** (up from 939).

Shell completions (bash/zsh/PowerShell) updated. Subcommand count
89 → 90. Version 1.9.0 → 1.10.0.

## 1.9.0 — 2027-01-01

Headline addition: **`repro` bundles** — one command produces a
single-file case handoff with every artifact a sandbox-lab run
generated. Plus four more capability-fillers that complete common
workflows.

**Case handoff (the big missing piece):**

- `lab.py repro <vm> [--out PATH] [--no-sample] [--no-ova]` — build a
  zip with manifest, triage reports, pcap captures, memory dumps,
  session recordings, disk-peek output, OVA export (if present), and
  optionally the original sample. Plus a `REPRO.md` inside that
  walks the receiving analyst through reproducing the case on their
  own machine. Previously you had to collect files from `runs/`,
  `reports/`, `captures/` etc. by hand and anything you forgot was
  invisible to the person you sent it to; now there's one command.
  Pure-Python; routed around the VBoxManage check so a remote
  analyst can run it on a host without VirtualBox installed.

**OVA round-trip:**

- `lab.py import <path> [--name NEW] [--dry-run-import]` — import an
  OVA/OVF via `VBoxManage import`. Complements `export` for case
  round-trips. Warns (but doesn't refuse) if the imported VM name
  isn't `vm_prefix`-prefixed — sandbox-lab safety checks will
  subsequently refuse to act on it. `--dry-run-import` passes
  VBoxManage's own `--dry-run` for a preview without touching state.

**Windows 11 one-shot:**

- `lab.py win11-preset <vm>` — apply the full Windows 11 platform
  stack (EFI firmware + ICH9 chipset + TPM 2.0 + Secure Boot with
  auto-enrolled Microsoft UEFI keys) in one command instead of
  four. Miss any one and the Win11 installer refuses at the
  "This PC can't run Windows 11" screen; this makes it harder to
  get partially right.

**Full clone (alongside the existing linked clones):**

- `lab.py clone-full <source> <dest> [--snapshot SNAP] [--no-register]` —
  `VBoxManage clonevm` WITHOUT `--options Link`. Full clones have
  their own disk copies rather than sharing the parent — longer to
  build and more disk, but fully independent of the source (which
  can be deleted without affecting the clone). For "fork this state
  and keep it forever" scenarios: evidence retention, moving a VM to
  another host.

**Host-only networking:**

- `lab.py hostonly create/remove/list [--ip IP --netmask MASK]` —
  host-only interfaces via `VBoxManage hostonlyif`. These sit
  between intnet (guest-to-guest only) and NAT (guest-to-internet):
  guests can talk to each other AND to the host, but NOT to the
  internet. Useful for instrumenting a sample's traffic from a
  host-resident tool (Wireshark, Burp) without risking egress.

**Also fixed**: `verify-ova` was previously gated on VBoxManage
being installed (it's pure Python and doesn't need it). Same routing
fix that `repro` uses.

**Tests:** +29 new. Total **939 tests passing** (up from 910).

Shell completions (bash/zsh/PowerShell) updated. Subcommand count
83 → 89. Version 1.8.0 → 1.9.0.

## 1.8.0 — 2027-01-01

Completes the **Windows 11 platform stack** (TPM + Secure Boot, on
top of the firmware + chipset wrappers from 1.7.0), adds depth to
**isolated networking** (NAT Network + DHCP server), and fills two
more usability gaps.

**Windows 11 platform stack (these three together are what Win11
installs refuse to proceed without):**

- `lab.py tpm <vm> <none|1.2|2.0|host|swtpm>` — configure virtual
  TPM via `modifyvm --tpm-type`. **Windows 11 needs 2.0.** Without
  it the installer refuses at the first screen with
  "This PC can't run Windows 11".
- `lab.py secure-boot <vm> <on|off>` — toggle UEFI Secure Boot via
  `modifyvm --secure-boot`. Auto-enrolls the Microsoft UEFI keys on
  first enable so the Windows 11 installer's boot loader actually
  validates (without enrollment, enabling Secure Boot breaks every
  boot path).

Combined with `firmware efi` + `chipset ich9` from 1.7.0, these make
sandbox-lab capable of building a Windows 11 base VM end-to-end, not
just Windows 10 / older Windows.

**Isolated-network depth:**

- `lab.py nat-network create/remove/start/stop/list` — VirtualBox NAT
  Networks via `VBoxManage natnetwork`. These sit between per-VM NAT
  (fully isolated from other VMs) and intnet (fully isolated from
  everything): multiple VMs share one virtual router, can talk to
  each other AND reach the internet through a single controllable
  egress. Useful for multi-VM analysis scenarios where samples need
  to talk to each other (a C2 + implant pair) but you still want a
  controllable egress edge.
- `lab.py dhcp-server add/remove <network>` — attach a DHCP server to
  an internal network via `VBoxManage dhcpserver`. Without this, guests
  on the default isolated intnet never get a DHCP lease and either
  pick a link-local address or nothing — fine for "no network"
  analysis, but painful when you want a realistic-looking network
  where guests have stable IPs (which many malware families expect
  before they'll even start their payload). Auto-derives a sensible
  lease range from the server IP if not given.

**Usability:**

- `lab.py snapshot-tree <vm>` — render a VM's snapshot graph as an
  ASCII tree with a `*` marker on the current snapshot. Complements
  `list-snapshots` for when you want a human-readable view instead
  of JSON.
- `lab.py attach-empty-dvd <vm>` — attach an empty virtual DVD drive
  via `storageattach --medium emptydrive`. Useful for clearing a
  previously-attached sample ISO without removing the drive entirely
  (`--medium none` detaches the whole drive, which Windows guests
  sometimes notice as missing hardware on next boot).

**Tests:** +30 new (23 functional + 7 argparse wiring). Total
**910 tests passing** (up from 880).

Shell completions (bash/zsh/PowerShell) updated. Subcommand count
77 → 83. Version 1.7.0 → 1.8.0.

## 1.7.0 — 2027-01-01

Fills in **VM configuration depth** — things that control what a
virtual machine IS rather than what it does. These are all first-class
VirtualBox features that many other hypervisors (VMware, Hyper-V,
libvirt) expose prominently but that sandbox-lab hadn't wrapped.

**Firmware and chipset (critical for modern Windows guests):**

- `lab.py firmware <vm> <bios|efi|efi32|efi64>` — set VM firmware via
  `modifyvm --firmware`. **Required for Windows 11 guests**: Windows
  11's hardware-requirement check refuses to install without UEFI.
- `lab.py chipset <vm> <piix3|ich9>` — set virtual motherboard chipset
  via `modifyvm --chipset`. `ich9` is needed for modern OS that expect
  MSI interrupts and PCIe.

Both refuse to act on a running VM (boot-time settings).

**Boot control:**

- `lab.py boot-order <vm> <dev1> [dev2] [dev3] [dev4]` — set boot
  device priority via `modifyvm --boot1..4`. Devices: `none`,
  `floppy`, `dvd`, `disk`, `net`. Useful for PXE-boot analysis, for
  forcing DVD boot to reinstall an OS on a base VM, or for testing
  UEFI network-boot recovery. Unused slots auto-padded with `none`.

**Resource controls:**

- `lab.py vm-priority <vm> <default|flat|low|normal|high>` — set the
  host-side scheduling priority of the VM process via `modifyvm
  --vmproc-priority`. Use `low` for background analysis VMs so they
  don't steal CPU from the host, `high` for benchmarks that need
  consistent timing.
- `lab.py disk-throttle <vm> --mbps <N>` / `disk-throttle-clear
  <vm>` — cap disk I/O via `bandwidthctl --type disk`. Complements
  the existing `throttle`/`throttle-clear` for network. Useful for
  repro of timing-sensitive malware behaviour and for testing how
  samples behave when disk writes slow down (which some ransomware
  families use to detect sandbox/recovery-tool environments).

**Snapshot command family gaps filled:**

- `lab.py snapshot-delete <vm> <snap>` — delete a snapshot via
  `snapshot delete`. Refuses the exact name `clean` as a guard
  against nuking the base snapshot a linked-clone tree depends on
  (destroying that would invalidate every linked clone).
- `lab.py snapshot-rename <vm> <old> <new> [--description TEXT]` —
  rename a snapshot via `snapshot edit --name`.

**Custom VM metadata:**

- `lab.py vm-extra set/get/unset/list <vm> [key] [value]` — custom
  key/value metadata on a VM via `setextradata`/`getextradata`.
  Useful for attaching analysis metadata (case ID, analyst, source
  URL) that survives snapshots, unlike guestproperty which only lives
  for the running session. `sandbox-lab/...` namespace convention
  avoids clashing with VirtualBox's own extradata keys.

**Tests:** +37 new (26 functional + 11 argparse wiring). Total
**880 tests passing** (up from 843).

Shell completions (bash/zsh/PowerShell) updated. Subcommand count
68 → 77. Version 1.6.0 → 1.7.0.

## 1.6.0 — 2027-01-01

Cross-platform static triage, webhook formatting for the two major
team-chat tools, and two companion commands for the VirtualBox
wrappers that landed in 1.4.0 and 1.5.0.

**Static triage goes beyond PE:**

- `triage` now parses **ELF** samples (32/64-bit, both endian) via a
  new dependency-free `parse_elf_overview`. Reads the ELF header,
  section table with per-section entropy, and DT_NEEDED entries from
  `.dynamic`/`.dynstr` so you get the imported-shared-library list
  for Linux malware the same way PE samples already got imported
  DLLs.
- `triage` now parses **Mach-O** samples (thin 32/64-bit both endian,
  and FAT universal binaries) via `parse_macho_overview`. Walks
  `LC_SEGMENT`/`LC_SEGMENT_64` for segments-with-entropy, the three
  LC_LOAD_DYLIB variants for the imported-dylib list, `LC_MAIN` for
  entry point. For FAT binaries parses the first slice and notes the
  total slice count.
- `sniff_file_type`: adds the two little-endian Mach-O magics
  (`ce fa ed fe`, `cf fa ed fe`) that were missing. Previously any LE
  Mach-O fell through as `unknown` and didn't get parser dispatch.

**Webhooks learn Slack and Discord:**

- `notify.send()` auto-detects Slack (`hooks.slack.com`) and Discord
  webhook URLs by hostname and formats the payload accordingly —
  Slack wants `{"text": "*title*\nmessage"}` JSON, Discord wants
  `{"content": "**title**\nmessage"}` JSON (truncated to 2000 chars).
  Everything else stays text/plain. Previously these two just failed
  silently.
- New `target` kwarg (auto/plain/slack/discord) and explicit
  `send_slack` / `send_discord` helpers for when the webhook URL is
  behind an internal proxy that doesn't match the vendor host.

**New companion commands:**

- `lab.py verify-ova <path>` — verify an OVA produced by `export`
  against its SHA-256 manifest. Pure Python (tarfile + hashlib);
  doesn't need VBoxManage. Reports mismatches, missing files, and
  extra files not listed in the manifest. Accepts both SHA256 and
  legacy SHA1 manifest entries. Returns exit code 2 on failure for
  scriptable use.
- `lab.py list-ostypes` — enumerate every VirtualBox OS type string
  accepted by `build-base --os-type`, parsed from
  `VBoxManage list ostypes --machinereadable`. Saves a user from
  having to grep for the right identifier.

**Tests:** +32 new (20 ELF/Macho/webhooks from the earlier merge + 12
verify-ova/list-ostypes this round). Total **843 tests passing** (up
from 811).

Shell completions (bash/zsh/PowerShell) updated. Subcommand count
66 → 68. Version 1.5.0 → 1.6.0.

## 1.5.0 — 2027-01-01

Six more `VBoxManage` capabilities wrapped, covering dead-disk
forensics, network throttling, guest state inspection, CPU cloaking,
structured snapshot enumeration and host diagnostics.

**New subcommands:**

- `lab.py disk-peek <vm> --offset <o> --length <n>` — dead-disk
  forensics via `VBoxManage mediumio --read-bytes`. Reads bytes
  straight out of a stopped VM's VDI without booting the guest OS
  — the hypervisor walks the disk format itself, so no live-FS
  locking and no chance of malware noticing. Bounded to 16 MiB
  per call (forensics reads are usually small — sector, page or
  header — and a larger range is a bug smell). Auto-locates the
  VM's primary disk via `showvminfo --machinereadable` or takes
  `--disk` explicitly.
- `lab.py throttle <vm> --down <kbps> --up <kbps>` /
  `throttle-clear <vm>` — cap VM NIC bandwidth via
  `VBoxManage bandwidthctl`. Tests how malware behaves on slow
  or flaky links (retry logic, timeouts, partial downloads).
  VirtualBox bandwidth groups cap total throughput through the
  group, not per-direction — we take the smaller of the two and
  note it.
- `lab.py guest-info <vm>` — read everything VirtualBox Guest
  Additions has published for a VM (IP, OS/kernel, Additions
  version, login state, screen resolution) via `VBoxManage
  guestproperty enumerate`, WITHOUT entering the guest or running
  anything in it. Respects the isolation model; values are
  guest-reported claims, not ground truth (malware can lie to its
  host).
- `lab.py cpu-profile <vm> <profile>` — set the CPU model the VM
  reports to the guest via `VBoxManage modifyvm --cpu-profile`.
  "host" passes through the real host CPU, or name a retail SKU
  like "Intel Core i7-6700K". Useful for testing how malware
  responds to CPUID signatures — some families refuse to run or
  change behavior when they see a hypervisor-flavored CPU name
  rather than a real retail SKU.
- `lab.py list-snapshots <vm>` — structured snapshot enumeration
  via `VBoxManage snapshot list --machinereadable`, parsed into
  `{name, uuid, description, current}` records. The human-format
  snapshot tree is miserable to parse; the machine-readable form
  gives us clean fields.
- `lab.py host-info` — one-shot diagnostic dump combining `list
  hostinfo, hostonlyifs, bridgedifs, dhcpservers, natnets, intnets`.
  Useful for troubleshooting "why can my VM see the internet when
  it should be on an isolated intnet" style problems (usual answer:
  stale DHCP server bound to the intnet name).

**Tests:** +34 new tests (happy paths, refusal paths, parser edge
cases, argparse wiring). Total **811 tests passing** (up from 777).

**Shell completions** (bash/zsh/PowerShell) updated. Subcommand count
60 → 66. Version 1.4.0 → 1.5.0.

## 1.4.0 — 2027-01-01

Picks up four more `VBoxManage` capabilities we hadn't wrapped yet,
headlined by unattended base-VM install. The big win: what used to be
a ~45-minute manual Windows install through the VirtualBox GUI is now
one command that runs end-to-end with the guest installer driving
itself.

**New subcommands:**

- `lab.py build-base --iso Win11.iso --os-type Windows11_64 --name Win11Base` —
  unattended install of a reusable base VM from an install ISO, driving
  `VBoxManage unattended install`. Wraps the full createvm →
  modifyvm → createmedium → storagectl → storageattach → unattended
  install sequence. Refuses to overwrite an existing VM. Supports
  Windows 10/11 and Ubuntu/Debian/RHEL-family ISOs (anything VirtualBox
  unattended itself supports). Eliminates the one remaining manual
  GUI step in the setup walkthrough.
- `lab.py record-start <vm>` / `record-stop <vm>` — VirtualBox session
  recording: captures the VM's framebuffer to a `.webm` so you have a
  replayable video of the analysis session (what dialogs appeared,
  what a ransom note looked like, etc). `--video-kbps`, `--max-mb`,
  `--max-seconds` for rate/size limits. Works live on a running VM
  (controlvm) and persists across restarts (modifyvm).
- `lab.py export <vm> --out case.ova` — OVA export of an analysed VM
  for archival or handoff to a remote analyst. Uses OVF 2.0, writes a
  SHA-256 manifest by default, and excludes attached DVDs (the
  sample ISO would otherwise be baked into every shareable archive).
  Refuses a running VM — a running export is crash-consistent and
  usually boots corrupted on the far side.
- `lab.py metrics setup <vm>` / `metrics query <vm>` — host-side CPU,
  guest RAM, disk and network telemetry straight out of the hypervisor
  via `VBoxManage metrics`. No guest instrumentation. Default period
  5s, retains ~100 min of samples. Useful anywhere a run manifest or
  dashboard wants a timeline of what the VM was doing.

27 new tests covering all four wrappers (happy path, refusal paths,
flag plumbing, argparse registration). Total 777 tests passing.

## 1.3.0 — 2026-12-25

First tagged release with prebuilt standalone binaries attached
(Windows / Linux / macOS, via the GitHub Actions release pipeline).
Combined polish pass across four tracks (merged in #7, #5, #6, #8).

**Install:**
- **Prebuilt exe** (no Python needed) — download `lab.exe` /
  `lab-linux-x86_64` / `lab-macos-arm64` from the release attachments
  on this page; `./lab setup`; done. Full walkthrough in
  [INSTALL.md](INSTALL.md).
- **From source** — `git clone` + `python3 lab.py setup`.

### Standalone exe + automated release pipeline

Ships a true no-Python-install-needed binary of sandbox-lab, plus a
GitHub Actions workflow that auto-builds + attaches it (and matching
Linux/macOS binaries) to every tagged release.

- `lab.spec` — PyInstaller spec that bundles Python + every project
  module + the read-only assets (docs/, yara_rules/, config.example.json,
  lab.ps1, README.md, SECURITY.md, CHANGELOG.md, LICENSE) into a single
  executable. UPX is explicitly disabled because this is a malware-triage
  tool and shipping a packed binary ourselves would be user-hostile.
- `scripts/build-exe.ps1` (Windows) and `scripts/build-exe.sh` (Linux/
  macOS) — one-command local builds. Both install PyInstaller to the
  user site if missing, clean `dist/` and `build/`, run PyInstaller,
  and smoke-test the result with `--version` before claiming success.
- `.github/workflows/release.yml` — on every `v*.*.*` tag push, builds
  Windows + Linux + macOS binaries in parallel on GitHub-hosted
  runners, smoke-tests each with `--version` / `status --no-color` /
  `--dry-run create`, and attaches them to a GitHub Release alongside
  a `sandbox-lab-source.zip` for folks who'd rather run from source.
  `git tag v1.3.0 && git push --tags` is the whole release process.
- `lab.py`: split `ROOT` (writable runtime state -- runs/, logs/,
  reports/, config.json) from `BUNDLE_ROOT` (read-only bundled assets).
  In a source checkout they're the same directory; in a frozen
  PyInstaller build, `ROOT` is set from a new
  `WICKEDVMSANDBOX_WORKDIR` env var (else the directory next to the
  exe), while `BUNDLE_ROOT` is `sys._MEIPASS` -- fixes the classic
  "my config.json disappeared" bug where a frozen build would write
  state into PyInstaller's cleaned-up-on-exit temp dir.
- `cmd_setup` now reads the example config from `BUNDLE_ROOT` first,
  then falls back to `ROOT` for dev trees -- so a fresh exe on an empty
  folder still gets a sensible `config.json`.
- `INSTALL.md` — three install paths (prebuilt exe / source / build
  your own), with upgrade and uninstall notes. Honest about the
  trade-offs of each.
- `.gitignore`: added `build/` and `dist/` so nobody accidentally
  commits a 13 MB binary.

End-to-end smoke verified locally on Linux: 13 MB standalone exe,
`--version`, `status`, `--dry-run create`, `setup`, `triage` all work
exactly like the source version. 11 new unit tests in
`test_frozen_build.py` cover every combination of `sys.frozen` /
`WICKEDVMSANDBOX_WORKDIR` / `sys._MEIPASS` plus a sanity check on
`lab.spec`.

**Release howto (for maintainers):** bump `__version__` in `lab.py` and
the top-of-CHANGELOG header, commit, `git tag v1.3.0 && git push --tags`.
The release workflow handles the rest.

### Shared HTML design system + triage HTML + verdict surfacing

Big UI pass. One design language across every HTML report sandbox-lab
produces; a verdict score surfaced on the `triage` command itself; new
`--html` and `--all-scanners` shortcuts.

- `report_style.py` — shared CSS, inline SVG icons, pill/header/footer
  helpers, and a `full_page()` wrapper that every report HTML page now
  uses. Dark+light theme that follows the viewer's `prefers-color-scheme`
  with a manual toggle persisted per-browser. One stylesheet now covers
  the dashboard, the triage report, and the verdict bundle.
- `triage_html.py` + `triage --html` — a self-contained themed HTML
  report for `lab.py triage`: hero with file identity + a conic-gradient
  score ring + verdict pill; file-identity panel with hashes; three
  scanner cards (ClamAV / VirusTotal / MalwareBazaar) with vendor links;
  YARA matches, PE sections + imports tables, URL/IP indicators.
- `triage --all-scanners` — shortcut that turns on `--vt-lookup`,
  `--mb-lookup`, and `--clamav` in one flag. Same shortcut added to
  `check` (overrides `--no-clamav` / `--no-vt-lookup` and implies
  `--mb-lookup`).
- `triage --quiet` / `-q` — prints only the verdict summary and the
  saved-report path, suppressing the full JSON dump. For scripts.
- Triage CLI now leads with a colored verdict/score summary before the
  JSON. Reuses `verdict.build_verdict` under the hood, so `triage` and
  `check` agree on severity — one scoring engine, surfaced consistently.
  A verdict-build failure degrades gracefully: the JSON still writes,
  exit stays 0, just no top summary line.
- `verdict.render_html` (what `check`/`run` write to a report bundle)
  rewritten to use `report_style`. Same content, now with the shared
  theme: conic-gradient score ring, color-coded verdict pill, scanner
  status pills, themed findings/layers/scanners/network tables. All 19
  existing verdict tests still pass unchanged.

### Visual polish & usability

- `yara_rules/` — a bundled starter YARA ruleset (packer section names,
  common PowerShell/mshta/regsvr32 launch patterns, classic VBA
  auto-execute red flags). `triage` and `check` now auto-discover it
  when `--yara-rules` isn't given, so a fresh clone with `yara`
  installed already does something useful. Explicit `--yara-rules PATH`
  still wins. 21 rules across 3 files, none of which contain payloads.
- Dashboard: new 24-hour activity-volume sparkline above the timeline —
  zero-dependency inline SVG, scales to the container width, renders
  nothing when the window is quiet (so an empty lab doesn't get a flat
  zero bar). Hover a bar for its hour-ago count. All existing dashboard
  tests pass unchanged.
- `scripts/sandbox-lab.bash-completion`, `scripts/sandbox-lab.zsh-completion`,
  `scripts/sandbox-lab.ps1-completion` — static tab-completion for every
  subcommand and the most-used flags. A test in the suite flags drift
  if a subcommand is added/removed without the completions getting
  updated.
- Fixed: `test_loopback_allowed` in `test_web_panel.py` now skips the
  `::1` subtest when the host OS/network stack has no IPv6 (some
  container sandboxes, some CI runners) instead of crashing with
  `[Errno 97] Address family not supported by protocol`. Same approach
  CPython's own `test_socketserver.py` takes.

### Community-health files

- `CONTRIBUTING.md` — project ground rules (stdlib-only runtime,
  no auto-execute, no auto-exfil), dev setup, how to run the test
  suite (`python3 -I -m unittest discover -s tests`), a full
  "adding a subcommand" checklist, and the Python-3.10 gotchas
  (no backslashes in f-string expressions, etc) that CI enforces.
- `requirements-dev.txt` — optional dev deps (`pyinstaller`,
  `yara-python`), with explicit notes that the runtime code
  imports neither.
- `.github/ISSUE_TEMPLATE/{bug_report,feature_request,config}.yml` —
  structured bug and feature forms, blank issues disabled, security
  reports routed to SECURITY.md.
- `.github/PULL_REQUEST_TEMPLATE.md` — summary / what / why / test
  plan / checklist.
- `SECURITY.md`: added a "Reporting a vulnerability in sandbox-lab
  itself" section with the private disclosure process (GitHub private
  advisory + email), in-scope / out-of-scope lists, and a 7-day
  ack + 60-day fix expectation.
- `README.md`: 5 status badges (CI, Python version floor, platforms,
  MIT license, "0 runtime deps") at the top of the page.
- Menu: `memscan` was listed as a subcommand but missing from the
  interactive `menu` -- added under "Network, capture & hardening"
  next to `memdump`.

Test suite: **665 → 718 passing** across the combined polish passes
(+53 asserts from the triage-HTML / design-system / wiring work above).

## 1.2.0 — 2026-12-19

Layered detection + protection, tripwire containment, normal-PC mode.
55 subcommands total.

- Detection: built-in rules engine (identity, PE structure, static
  API/string combos, scripts incl. one-level PowerShell -enc decode,
  container listing, PDF/Office indicators, anti-VM/anti-debug
  *detection*), per-layer verdict scoring with confidence, MITRE
  ATT&CK mapping, family tags (VT/MB/ClamAV), offline URL analysis
  with defanging, hash reputation cache, custom rules via config,
  batch check, report history, payload carving (`--carve`), guest
  monitor scripts on the sample ISO + log parser, IOC exports
  (blocklist/Suricata/STIX) and Sigma/YARA generation in every bundle,
  screenshot + event timelines in run reports.
- Protection: `lab.py layers` grades 21 isolation layers live;
  `run` refuses to boot on FAIL and blocks known-malicious samples
  (both overridable only with --i-understand-the-risk). Tripwire
  L1 warn / L2 contain (disconnect+pause) / L3 self-destruct
  (destroy disposable lab VM, evidence preserved, manifest
  double-check), automatic in run/watch, manual via `lab.py tripwire`.
- Normal-PC mode: `lab.py pc create|start|stop|panic-stop|snapshot|
  restore|status|layers` — persistent full-clone daily driver, NAT,
  audio, auto-snapshot, clipboard/drag-drop/shared-folder/USB/3D
  opt-in with warnings, PC- prefix interlocked so lab
  panic/gc/tripwire/run can never touch it.
- Extras: mini fake-internet sinkhole, localhost web panel, memscan,
  tuning presets + host sizing in doctor/tune, autorun artifact
  scanner, Qubes-style trust labels (red/yellow/green) in
  status/menu/dashboard, template hash verification + running-template
  warning, attack-surface layers (3D/mic/webcam/legacy/passthrough/
  Guest Additions), MacroRaptor-style macro heuristic, olevba/YARA-X
  detection in tools, beginner docs/USER_GUIDE.md, PROTECTION_LAYERS.md,
  FEATURE_COMPARISON.md, BEST_VM.md, `lab.py guide`/`tools`.

## 1.1.0 — 2026-12-19

Test-a-file flow, a real sample ISO, and a deep audit's worth of fixes.
45 subcommands total.

- New `lab.py check <file>`: malicious-findings verdict report with no
  VM and no execution — static triage + scanners, written as a
  `report.json`/`report.html`/`report.md` bundle under `reports/`
  (`--out` to choose). Verdicts are `malicious` / `suspicious` /
  `no_findings` / `unknown`, never "safe". ClamAV runs locally by
  default (`--no-clamav`), the VirusTotal hash lookup runs by default
  when `vt_api_key` is configured (`--no-vt-lookup`), MalwareBazaar is
  opt-in (`--mb-lookup`), `--yara-rules` adds YARA. Only the SHA-256
  ever leaves the machine.
- New `lab.py run <file>`: the whole sandbox session in one command —
  `check` first, clone a clean VM (`--name`/`--os`/`--network`),
  harden, attach the sample on a read-only ISO as the guest DVD, start
  with a GUI by default (`--headless`), packet capture (`--no-capture`),
  you copy the sample from the DVD to the guest desktop and test it
  (never auto-executed, never on the host), Enter/`--timeout` (default
  300s) ends it, then screenshot, stop, capture summary, restore the
  clean snapshot if the clone has one else stop+keep
  (`--keep-vm`/`--destroy` override), and an evidence bundle with the
  verdict report. Failures still write a partial report.
- New `lab.py pcap-summary <file.pcap> [--json]`: flows, DNS, HTTP,
  TLS SNI, and unique IPs/domains from a classic pcap (not pcapng; no
  TCP reassembly), no Wireshark needed.
- `stage-iso`/`transfer-in` now build a **real ISO9660/Joliet `.iso`**
  in `staging/` — the sample keeps its original filename inside, plus
  a `README.TXT` manifest with its SHA-256. Previously they copied the
  raw file, which VirtualBox rejects as a DVD medium, so attaching a
  staged sample could not actually work.
- `--dry-run` now mutates nothing for every command: no files written,
  nothing submitted, no VM changed.
- `benchmark` requires a powered-off VM or `--yes`, and warns that it
  power-cycles/restores, destroying the live session.
- `harden` defaults to `--paravirt none` (hides the CPUID
  hypervisor-present bit); `--paravirt minimal` opts out.
- Menu lists `check`/`run`/`pcap-summary` first under "Test a file"
  (it still omits `mcp-server` and `menu` itself).
- Config/`vm_prefix` validation: malformed config values and unsafe VM
  prefixes are rejected with clear errors instead of being trusted.
- Security fixes from the audit: credential leak via HTTP redirects
  (auth headers no longer follow a redirect to another host), path
  traversal in file/evidence handling, MCP hardening (file-path
  allowlist root — `SANDBOX_LAB_MCP_FILE_ROOT`, default the lab root —
  for triage/quarantine, quarantine moves by default and writes an
  audit entry, malformed JSON-RPC returns errors instead of crashing,
  action tools refuse notifications), audit-log secret scrubbing
  strengthened, and ClamAV argument injection (a crafted filename can
  no longer be parsed as `clamscan` flags).
- `lab.ps1` gained `check`/`run`/`pcap-summary`/`--help` and preserves
  `lab.py`'s exact exit code.
- Docs corrections: README/QUICKSTART now lead with `check`/`run`;
  fixed the broken `.\lab.ps1 create -Name demo` example, sequential
  examples that reused a VM name or toggled VRDE on a running VM,
  stale host-specific text, subcommand counts (45), the claim that
  packet capture is bounded (it isn't — the pcap grows until
  `capture-stop`), and the menu covering "every command".
  SIMULATED_INTERNET.md now states honestly that the host cannot SSH
  to the INetSim VM's internal-network address (needs a second
  host-only NIC — never bridged — or guestcontrol/console, plus
  passwordless sudo for the `systemctl` commands), and that
  snapshotting a victim clone doesn't make future creates inherit its
  DNS (configure DNS in the base image).

## 1.0.0 — unreleased

Finishing pass on top of the P0–P18 feature work (see `docs/ROADMAP.md`):

- Fixed the documented/menu CLI shapes that argparse used to reject:
  `lab.py create <name>` (positional name, `--name` still works),
  menu-driven `snapshot`/`restore <vm> <snapshot>`, and the global flags
  (`--dry-run`, `--no-color`, `--config`) after the subcommand, e.g.
  `lab.py status --no-color`. Conflicting positional + flag values are
  rejected instead of silently picking one.
- `lab.py --version`.
- CI workflow prepared (`.github/workflows/tests.yml`: full unit suite
  on Ubuntu + Windows, Python 3.10/3.12/3.13) -- to be added via the
  GitHub web editor, since the Muse GitHub App cannot create workflow
  files.
- `.gitignore` now covers every runtime directory the tool writes
  (`captures/`, `quarantine/`, `reports/`, generated `dashboard.html`,
  `*.pcap`/`*.vir`/`*.iso`), so a sample, capture, or report can't be
  committed by accident.
- `lab.ps1` forwards extra arguments for every command instead of
  silently dropping them on the no-argument ones.
- QUICKSTART's first-run commands now match the real CLI and the
  `SL-` prefix `create` adds.

## Before 1.0.0

- P18: dashboard redesign, MalwareBazaar + ClamAV triage scanners,
  terminal banner.
- P17: guided `setup` wizard, optional VirusTotal hash lookup, MCP server.
- P0–P16: VirtualBox linked-clone controller, network isolation profiles,
  anti-fingerprinting hardening, evidence intake/quarantine, static
  triage, CAPEv2 connector, audit log, panic kill switch, INetSim
  simulated-internet profile, HTML dashboard. Detail in
  `docs/ROADMAP.md`.
