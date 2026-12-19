# Protection layers, detection layers, and the tripwire

Defense in depth: no single layer is trusted. Each layer is checked
before boot (`lab.py layers`, and automatically in `lab.py run`),
graded pass/warn/fail with a fix hint, and a FAIL blocks the run
unless you explicitly pass `--i-understand-the-risk`.

## Isolation layers (checked live via showvminfo)

| Layer | What it stops | Fail means |
|---|---|---|
| Lab prefix | Destroying/panicking the wrong VM | Name doesn't start with `vm_prefix` (PC VMs always refused) |
| Network profile | Real egress / LAN exposure | NIC mode ≠ requested profile; bridged/host-only always fail |
| Shared folders | Guest reading/writing host files | Any host folder mapped into the guest |
| Clipboard | Host↔guest text/file leakage | Clipboard not disabled |
| Drag-and-drop | Host↔guest file leakage | DnD not disabled |
| VRDE (RDP) | Remote access to the guest desktop | On and bound beyond localhost |
| USB | Device passthrough surprises | USB controllers on (warn) |
| Audio | Mic/speaker channel | Audio on (warn) |
| Snapshot | No clean rollback point | No snapshot exists (warn) |
| Sample disc | Sample modifying its delivery medium | ISO missing/writable |
| Capture | Blind detonation (no network evidence) | Capture not armed (fail on monitored-NAT) |
| Evidence writable | Losing the report | Bundle dir not writable |
| Host resources | Host starvation / disk-full mid-run | <2GB free disk (fail), low RAM |
| Secrets in audit | API keys leaking into logs | A configured secret appears in the audit log |
| Manifest match | Acting on a VM this tool didn't create | Manifest name ≠ VM name |

Grade: A (clean) → F (≥2 fails). Unknowns (couldn't query) don't
lower the grade but are counted and shown.

## Detection layers (static, never executes the sample)

1. **Identity** — extension vs magic mismatch, double extensions,
   LNK/OLE/macro documents.
2. **PE structure** — packed/RWX sections, tiny imports, overlay,
   TLS callbacks, unsigned, timestamp anomalies, entry-point tricks.
3. **Static rules** — dangerous API combos (injection, hollowing,
   keylogging), credential access, persistence, defense impairment,
   shadow-copy deletion, download cradles, ransomware strings,
   embedded PEs, PDF JavaScript/OpenAction/embedded files, Office
   auto-macros. Extensible via `detection_rules` in config.json.
4. **Scripts** — PowerShell `-enc` (decoded one level as inert text),
   IEX/downloadstring, LOLBins (certutil/bitsadmin/mshta/rundll32),
   obfuscation.
5. **Container** — zip listing only (never extraction): nested
   archives, executables inside, double extensions, traversal names,
   encrypted entries, zip-bomb ratio.
6. **Evasion detection** — reports that the sample *checks* for
   VM/sandbox/debugger (technique names + MITRE T1497). Detection
   only; this tool does not help samples evade.
7. **Scanners** — ClamAV (local bytes), VirusTotal + MalwareBazaar
   (hash only), YARA (optional). Hash results cached 30 days.
8. **Network** — pcap summary: DNS, HTTP, TLS SNI, flows, IOCs;
   bare-IP HTTP and DGA-like names flagged.
9. **Guest monitor** (optional, user-started in guest) — process
   tree, dropped files, persistence/registry/service/task diffs.
10. **Carving** (optional `--carve`) — embedded/decoded payloads to
    quarantine staging, re-checked, never executed.

Verdict score is capped per layer so one noisy layer can't fake a
"malicious" — that verdict stays reserved for scanner/reputation
detections. Every finding is mapped to MITRE ATT&CK where applicable.
False positives are real (legit installers pack, legit software checks
its environment); findings carry false-positive notes.

## Tripwire containment

| Level | Name | Action | Evidence |
|---|---|---|---|
| L1 | warn | Log + report | untouched |
| L2 | contain | Disconnect all NICs live, pause VM | preserved, VM inspectable |
| L3 | self-destruct | Screenshot attempt, power off, destroy VM, delete staged ISO | bundle + capture preserved; original sample never touched |

L3 requires lab prefix **and** an exact manifest match. PC VMs are
refused at every level, always.

Default triggers (config `tripwire`, see config.example.json):
malicious pre-flight verdict blocks boot; egress on an isolated
profile → L3; >50 domains or >50 external IPs → L2; ≥5 DGA-like DNS
names → L2; capture growth >100 MB/min → L2; VM stuck/aborted → L2;
timeout → L1. Polling is interval-based (default 5s) on a snapshot
copy of the growing capture — honest limit: it is not live
inspection, a burst is acted on at the next poll.

Manual: `lab.py tripwire SL-<vm> --level 2|3 [--yes]`.
Watch: `lab.py watch SL-<vm> --tripwire-on egress|dga|stuck|any
--capture-file <pcap> --network-profile isolated-intnet`.

## Residual risk (honest)

- A determined sample can still detect VirtualBox. Detection of its
  checks is reported; invisibility is not promised.
- Hypervisor escapes are rare but exist; known/high-risk malware
  belongs on separate physical hardware (see SECURITY.md) or CAPEv2.
- Static detection misses novel/packed samples; `unknown` means
  unknown, never safe.
- NAT/monitored profiles give real egress by design — capture +
  tripwire mitigate, they don't make it safe.


## Attack-surface minimization

`layers` also grades 3D acceleration (host graphics-driver risk),
microphone input, webcam, serial/parallel/floppy, CD host passthrough,
and Guest Additions presence (convenience vs bigger host-guest
interface + VM tell). Lab tuning presets turn these off; PC mode may
enable them with warnings. Keep VirtualBox updated — hypervisor
escapes are patched in point releases. Paranoid option:
`--l1d-flush-on-vm-entry on` (side-channel mitigation, small perf
cost); host hyperthreading/SMT widens side channels.

## Compartments

RED untrusted lab clones / YELLOW clean template (never browses,
hash-verified before cloning) / GREEN trusted PC / host as dom0-like
control plane that never runs samples. See USER_GUIDE.md.
