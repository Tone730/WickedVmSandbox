# WickedVmSandbox — User Guide (beginner friendly)

This guide assumes nothing. Follow the steps in order the first time.
Every step says what you should see. Commands are given for **Windows
PowerShell** and **Linux** — use your column.

## The two modes (read this first)

| | Sandbox mode | PC mode |
|---|---|---|
| VM names | start with `SL-` | start with `PC-` |
| What it's for | Testing suspicious apps/loaders | Your everyday computer |
| Lifetime | Disposable — destroyed/restored after tests | Persistent — your files stay |
| Tripwire/panic | Yes, protects you | **Never** applies |
| Network default | Isolated (no internet) | NAT (normal internet) |
| Clipboard/shared folders | Off | Off unless you opt in |

**Never test a suspicious file in PC mode.** The tool enforces the
separation: lab commands refuse `PC-` VMs and PC commands refuse
`SL-` VMs.

---

## 1. Install what you need (once)

### Step 1.1 — Install Python 3.10 or newer
- Windows: download from python.org, tick **"Add python.exe to PATH"**.
- Linux: `sudo apt install python3` (Debian/Ubuntu) or your distro's package.

Check it worked:
```powershell
python --version
```
```bash
python3 --version
```
You should see `Python 3.10` or higher.

### Step 1.2 — Install VirtualBox 7.x
Download from virtualbox.org and install with defaults. The Extension
Pack is optional (it's under a different, PUEL license — needed only
for USB 3.0 passthrough and VRDE encryption; everything in this guide
works without it).

### Step 1.3 — Turn on virtualization in BIOS/UEFI
If VirtualBox later refuses 64-bit guests, restart into BIOS/UEFI and
enable **VT-x** (Intel) or **AMD-V / SVM** (AMD).

### Step 1.4 — Get this project and run setup
```powershell
cd C:\path\to\WickedVmSandbox
python lab.py setup
```
```bash
cd ~/path/to/WickedVmSandbox
python3 lab.py setup
```
You should see it create `config.json` and optionally ask for a
VirusTotal API key (free; press Enter to skip — everything still works).

### Step 1.5 — Doctor check
```powershell
python lab.py doctor
python lab.py tools
```
`doctor` checks VirtualBox is found. `tools` lists which scanners are
ready and how to install missing ones (ClamAV is the big free one).

---

## 2. Make a base VM (once per operating system)

The sandbox clones a clean base VM for every test, so the base must be
clean and snapshotted.

1. Open VirtualBox → **New**. Name it e.g. `Win11Base` (Windows) or
   `UbuntuBase` (Linux).
2. Windows 11: enable **EFI**, TPM 2.0 if offered, 4 CPUs, 8192 MB RAM,
   60+ GB disk. Linux: 2–4 CPUs, 4096–8192 MB, 40+ GB.
   (`lab.py tune` can apply presets later; `docs/BEST_VM.md` explains.)
3. Install the OS normally. Install updates. **Do not** put personal
   files or log into personal accounts in the base VM.
4. Optional but recommended: install Guest Additions
   (Devices → Insert Guest Additions CD image) for full resolution.
5. Shut the VM down completely.
6. Select it → **Snapshots** → Take → name it exactly **`clean`**.

You should see a snapshot named `clean`. Every test clones from it.

Tell the tool about extra base images in `config.json`:
```json
"base_images": {
  "win11":  { "base_vm": "Win11Base",  "base_snapshot": "clean" },
  "ubuntu": { "base_vm": "UbuntuBase", "base_snapshot": "clean" }
}
```

---

## 3. Check a suspicious file (no VM, never executed)

```powershell
python lab.py check C:\Downloads\sketchy.exe
```
```bash
python3 lab.py check ~/Downloads/sketchy.exe
```
You should see a verdict — `MALICIOUS`, `SUSPICIOUS`, `NO_FINDINGS`, or
`UNKNOWN` (never "safe": unknown means no scanner could judge it) —
plus where the report bundle was written under `reports\`.

Useful options:
- `--mb-lookup` also checks MalwareBazaar (hash only).
- `--carve` extracts embedded/decoded payloads to quarantine staging
  and re-checks them (never executes anything).
- Batch: `python lab.py check file1.exe file2.dll` or
  `python lab.py check --folder C:\Downloads\suspects`
- `python lab.py history` lists past reports; `--verdict malicious`
  filters.

Open `report.html` in the bundle for the readable version: findings by
layer, MITRE ATT&CK techniques, family tags, anti-VM checks detected
in the sample, and IOC exports (`blocklist.txt`, `suricata.rules`,
`stix.json`, `sigma.yml`, `yara.yar`).

## 4. Test a file inside a disposable VM

```powershell
python lab.py run C:\Downloads\sketchy.exe --os win11
```
```bash
python3 lab.py run ~/Downloads/sketchy.exe --os ubuntu --guest-os linux
```
What happens, step by step:
1. It checks the file first (like `check`). A **malicious** verdict
   blocks the boot unless you add `--i-understand-the-risk`.
2. It clones a clean lab VM, hardens it, and attaches the sample on a
   read-only DVD image (plus optional guest-monitor scripts).
3. It grades every **protection layer** and refuses to boot on a FAIL
   (fix hints printed) unless you override.
4. The VM starts with packet capture. **You** copy the sample from the
   guest DVD drive to the guest desktop and run/test it there. It is
   never auto-executed and never runs on your host.
5. Optional: run the guest monitor first
   (`.\wicked-monitor.ps1` on Windows, `bash wicked-monitor.sh` on
   Linux) for a process/file/registry/network log.
6. Press **Enter** when done (or wait for `--timeout`, default 300s).
7. It screenshots, stops capture, powers off, restores the clean
   snapshot (or `--keep-vm` / `--destroy`), and writes the evidence
   bundle with the final verdict including network findings.

While you test, the **tripwire** polls the capture and VM state:
- **L1 warn** — logged (e.g. timeout).
- **L2 contain** — NICs disconnected + VM paused (e.g. too many
  domains, DGA-like DNS).
- **L3 self-destruct** — VM destroyed, evidence preserved (e.g.
  traffic escaping an isolated profile).

Manual tripwire any time:
```powershell
python lab.py tripwire SL-run-20261219-120000 --level 2
python lab.py tripwire SL-run-20261219-120000 --level 3 --yes
python lab.py panic
```
`panic` powers off **all** lab VMs immediately. It never touches PC VMs.

## 5. Quarantine a file

```powershell
python lab.py quarantine C:\Downloads\sketchy.exe
```
Moves it to `quarantine\` renamed `.vir`, read-only, so it can't be
double-clicked by accident. `--keep` copies instead of moving.

## 6. Normal PC mode (your everyday VM)

```powershell
python lab.py pc create --name daily --os win11
python lab.py pc start PC-daily
```
Defaults: full GUI desktop, NAT internet (the guest can reach the
internet; the internet and your LAN cannot reach in), audio on,
4 CPUs / 8192 MB, clipboard + drag-drop + shared folders **off**,
auto-snapshot `pc-clean-start` before first boot.

Opt-ins (each prints a warning):
- `--clipboard` bidirectional clipboard (guest software can read what
  you copy — don't copy passwords while untrusted software runs).
- `--drag-drop` drag files between host and guest.
- `--shared-folder D:\VMExchange` share one dedicated folder
  (`--shared-readonly` for read-only). Never share your whole home.
- `--usb` USB controllers (attach devices per-device in the GUI;
  webcam/printer: Devices → USB → pick the device).
- `--accel-3d` 3D acceleration (can glitch on some GPUs).
- `--network bridged --bridge-adapter "<adapter>"` puts the VM on your
  real LAN like a physical PC — other devices can reach it. NAT is
  safer; bridged is explicit opt-in only.

Daily commands:
```powershell
python lab.py pc snapshot PC-daily     # before risky installs
python lab.py pc restore PC-daily pre-install-20261219-120000
python lab.py pc status PC-daily       # state + what's exposed to host
python lab.py pc layers PC-daily       # host-exposure summary
python lab.py pc stop PC-daily         # clean ACPI shutdown
python lab.py pc panic-stop PC-daily   # emergency power-off, never destroys
```
Install Guest Additions inside the guest for full resolution and
(optional) clipboard/drag-drop.

**What can reach your main device in PC mode?** With defaults: nothing
inbound — NAT blocks LAN/host-initiated connections, no shared folders,
no clipboard. The guest can still use the internet like any PC, so
normal PC hygiene applies (updates, Defender, backups via snapshots).

## 7. More tools

- `python lab.py layers SL-<vm>` — grade every isolation layer.
- `python lab.py pcap-summary captures\file.pcap` — DNS/HTTP/TLS/IOCs.
- `python lab.py sinkhole` — mini fake internet (DNS+HTTP logging,
  localhost by default) for simulated-internet runs.
- `python lab.py panel` — localhost web control panel
  (http://127.0.0.1:8765, never exposed publicly).
- `python lab.py memdump SL-<vm>` then `python lab.py memscan <dump>`.
- `python lab.py tune SL-<vm> --profile stealth-lab` (or
  `performance` / `balanced` / `pc`). See `docs/BEST_VM.md`.
- `python lab.py guide` prints the quick start. `python lab.py menu`
  is the interactive menu.

## 8. Troubleshooting

| Error / symptom | Exact fix |
|---|---|
| `VirtualBox is not installed or VBoxManage is not on PATH` | Install VirtualBox 7.x, then `python lab.py setup`. Or set `"vboxmanage"` in `config.json` to the full path. |
| `Base VM 'Win11Base' does not exist` | Create the base VM in VirtualBox with that exact name, or fix `base_vm`/`base_images` in `config.json`. |
| Clone fails / snapshot not found | Snapshot the base VM and name it `clean` (section 2, step 6). |
| `Pre-flight verdict is MALICIOUS ... blocks booting` | Working as designed. Only add `--i-understand-the-risk` to deliberately detonate it in the disposable VM. |
| `Protection layer FAIL(s) ... refusing to boot` | Read the fix hint printed above the error; usually clipboard/shared folder/NAT mismatch. `python lab.py layers SL-<vm>` shows all layers. |
| VM is very slow / green turtle icon (Windows) | Hyper-V/WSL2/Memory Integrity is sharing virtualization. See `docs/BEST_VM.md`. |
| 64-bit guest refused | Enable VT-x/AMD-V in BIOS/UEFI. |
| Sample not visible in guest | Open the guest DVD drive; copy the file to the desktop first (the disc is read-only). |
| `Tripwire L3 refused: no manifest matches` | The VM wasn't created by this tool, so it can't be proven disposable. Use `lab.py panic` to power off, destroy manually in VirtualBox if sure. |
| PC command refuses a VM (or lab command refuses PC VM) | Mode separation working. Use `pc` commands for `PC-` VMs, lab commands for `SL-` VMs. |
| ClamAV missing in `tools` | Windows: clamav.net installer. Linux: `apt install clamav`. macOS: `brew install clamav`. Then `freshclam` once. |
| Report says UNKNOWN | No scanner could judge it (no ClamAV, hash unknown to VT). Install ClamAV and/or set `vt_api_key`; treat the file as hostile meanwhile. |

## 9. Safety rules that never change

1. Samples only ever run inside disposable `SL-` VMs — never on the
   host, never in PC mode.
2. Only the SHA-256 hash ever leaves your machine for lookups.
3. Evidence is preserved even when the tripwire destroys a VM.
4. When in doubt: `python lab.py panic` stops every lab VM now.


## Compartments (Qubes-style trust labels)

Every VM has a trust color, shown in `status`, the menu, and the
dashboard:

- **RED — untrusted lab** (`SL-...`): disposable clones. Samples live
  and die here. Assume anything inside is hostile.
- **YELLOW — template/base**: your clean master image. Never browse
  the web in it, never test a sample in it. You only clone it. The
  tool records a hash of the template's config/snapshots and warns if
  it changes or if you boot it with a network.
- **GREEN — trusted PC** (`PC-...`): your everyday computer. Never
  test samples here.
- **Host = dom0-like**: your real machine. Never run a sample on it,
  not even "just to see". `check` never executes; `run` only executes
  inside RED.

## While a sample runs: act like a user

Some samples wait for mouse movement, a document being opened, or a
few minutes passing before doing anything (interaction checks). During
`run`: move the mouse, open the sample's document if it has one, click
through installers the way a normal user would, and give it the full
timeout. The screenshot timeline in the report bundle helps you spot
fake alerts and ransom notes afterwards.

## Community detection content (optional, free)

- **Neo23x0 signature-base** — large YARA rule set; clone it and pass
  the folder with `--yara-rules`.
- **SigmaHQ** — Sigma rules for log detection; the bundle's generated
  Sigma rule follows the same format.
- **ET Open (Emerging Threats)** — Suricata rules; compare with the
  bundle's generated `suricata.rules`.
- **YARA-X (`yr`)** — modern YARA successor; `lab.py tools` reports it
  alongside classic `yara`. **oletools (`olevba`)** — deeper macro
  analysis; `pip install oletools`.
- Check each project's license before redistributing rules.
