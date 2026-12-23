# Security model

## Important limitation

No VM makes execution of hostile software completely safe. Hypervisor escapes, kernel exploits, network attacks, misconfiguration, and analyst mistakes remain possible. **Snapshots and detection alerts are recovery/observability features, not isolation boundaries.**

## Two separate profiles

1. **Local VirtualBox controller (`lab.py`)** — for ordinary, lower-risk application testing only. It is not a replacement for a dedicated malware-analysis system.
2. **High-risk analysis** — use a separate physical Linux host, preferably on an isolated lab VLAN, with CAPEv2 + KVM. Do not run this workload on a personal workstation containing accounts, browser sessions, source code, SSH agents, password managers, or shared drives.

## Default protections in the local controller

- Networking is an internal VirtualBox network (`intnet`) with no internet route. NAT requires an explicit `--network nat`; `none` is also supported.
- Linked clones are created only from a named clean snapshot.
- Clipboard, clipboard file transfer, drag-and-drop, audio, and USB are disabled.
- Any inherited machine shared folders are removed after cloning.
- Teardown is restricted to names with the lab prefix and requires `--yes`.
- Commands use argument arrays, never `shell=True`.
- Resource limits prevent accidental oversized VMs.
- No background agent, SIEM, web server, or Docker stack is required.

## Required operating rules

- Never sign in to real accounts or reuse real credentials inside an analysis VM.
- Keep the host and hypervisor patched. Use a separate unprivileged host user for lab work.
- Do not enable writable host shares, host-to-guest clipboard, USB passthrough, or bidirectional drag-and-drop.
- Do not expose guest services to the LAN or internet. NAT can permit scanning, spam, C2 traffic, and attacks on other systems.
- Prefer offline execution with INetSim/FakeNet-NG on an isolated segment. Any live egress needs a dedicated firewall, explicit allow rules, and monitoring.
- Treat samples, memory dumps, PCAPs, screenshots, logs, and extracted reports as potentially hostile. Do not open them in everyday desktop applications.
- Do not copy files back to the host merely because an alert did not fire. Lack of detection is not proof of safety.
- Keep evidence on the analysis host or a dedicated evidence store. Export the minimum required, preferably hashes and text reports rather than binaries.
- Use a harmless canary to test the controller and alerts. Do not download a miner to validate monitoring.

## High-risk reference profile

The current CAPEv2 documentation recommends KVM and Ubuntu 24.04 LTS, with Windows 10 or Windows 11 23H2 targets. CAPE also states that only its rooter should run as root. Follow the official installation and configuration documentation rather than blindly executing third-party setup scripts.

## "Nested VM" / "self-destruct" — what's actually true

These come up a lot, so stated plainly:

- **Nesting a VM inside a VM does not add a security boundary.** Both layers ultimately share the same physical CPU, the same host kernel, and the same VirtualBox/hypervisor code. A VM-escape exploit that breaks out of the inner VM lands in the outer VM, which is running on the *same host* as everything else — it has not reached a second, independent machine. The one thing that actually adds a boundary is a **separate physical host** (see "Two separate profiles" above), because that's the only point where the shared kernel/hypervisor assumption breaks. Nesting is useful for other reasons (testing a hypervisor, running CI), just not this one — don't rely on it for containment.
- **"Self-destruct" exists here as `lab.py panic`** (an immediate, no-confirmation poweroff of every lab VM) and **`lab.py watch --auto-panic`** (an automatic poweroff when VirtualBox reports a VM as `stuck`). Both are real and both work, but neither is a guarantee: they react to a VM that has already crashed or hung, or to a human/script noticing something and running `panic`. Nothing here detects an in-progress host compromise or a VM-escape exploit *while it's happening* — by the time a hypervisor-level exploit has worked, the attacker is potentially already running code at the host's privilege level, where a guest-side kill switch has no purchase. If that risk matters for what you're analyzing, that's exactly the case the separate-physical-host profile exists for.
- **The actual "no data leaks to the host" control already in place** is structural, not reactive: `create()` disables clipboard, clipboard file transfer, drag-and-drop, audio, and USB, and removes inherited shared folders — there is no VM-to-host data channel at all, by design, for an ordinary lab VM. `lab.py transfer-in` is the one deliberate exception, and it only goes host-to-VM (one-way), requires an explicit confirmation (or `--yes`), and can fire a webhook notification. There is still no path for a guest to push data back to the host.

## Hardening: what's covered and what isn't

`lab.py harden` spoofs the VirtualBox fingerprints malware checks for most often (MITRE ATT&CK T1497.001): the MAC OUI, BIOS/DMI strings, disk model name, and — by default (`--paravirt none`; `--paravirt minimal` opts out) — the CPUID hypervisor-present bit and hypervisor vendor leaf (the officially-confirmed VirtualBox fix for that specific, heavily-used check). Running `lab.py harden <name>` (or `doctor`) prints the current list of known gaps this does **not** close — ACPI table OEM IDs, CPU feature/model spoofing, user-activity-pattern checks, and Guest Additions' own artifacts — rather than letting "hardened" imply more than it does. Treat a hardened VM the same as an unhardened one from a containment standpoint; hardening buys *visibility into real malware behavior* (a sample that would otherwise sandbox-evade and sit idle), not safety.

## VirusTotal lookups: what actually leaves your machine

`triage --vt-lookup` (and the MCP `lab_triage_file` tool's `vt_lookup` option) send **only a file's SHA-256 hash** to VirusTotal's public API — never the file's bytes. This is a reputation check against a hash that may already be in VT's corpus, not a submission; `vt_lookup.py` has no code path that reads or transmits file contents, only a 64-character hex digest it already computed locally. A 404 response (hash not in VT's corpus) is the expected, common case for your own test files and anything novel — it is reported as `"found": false`, not as an error. The key itself is stored in `config.json` only, is excluded from every audit-log entry by `audit.py`'s existing key/token/secret scrubbing, and is never printed back to the terminal once saved. When it runs: `triage --vt-lookup` and an MCP `vt_lookup: true` call are opt-in, but **`check` and `run` do the VT hash lookup by default whenever `vt_api_key` is configured** — pass `--no-vt-lookup` to skip it. With no key configured, nothing calls out to VirusTotal at all.

MalwareBazaar (`--mb-lookup` on `triage`/`check`/`run`, always opt-in) behaves the same way against abuse.ch (`malware_bazaar.py`): a POST of only `query=get_info` and the SHA-256 hash, never the file itself, over HTTPS to `mb-api.abuse.ch`. The optional `mb_auth_key` in `config.json` is only used to raise the rate limit (the lookup works without a key at the shared public limit); it follows the same scrubbing rules as `vt_api_key`.

ClamAV (`triage --clamav`; on by default in `check`/`run` when `clamscan` is installed, `--no-clamav` to skip; `clamav_scan.py`) is entirely local — it runs the `clamscan` CLI (free open-source antivirus; `apt install clamav` / `brew install clamav`) against the file on disk. Nothing leaves the machine at all. The scanner is capped at a 60-second wall-clock timeout so a hung scan can't block the command, and every failure mode (binary missing, timeout, OS error, exit-code 2 scanner error) returns a structured `{"available": …, "error": …}` dict rather than raising.

## MCP server: a deliberately narrower surface than the CLI

`lab.py mcp-server` (see [docs/MCP.md](docs/MCP.md)) exposes a small, read-mostly subset of this project's functionality to MCP clients (Claude Desktop, Claude Code, or any other MCP-speaking agent). An MCP client is treated as an untrusted caller — the same caution this project applies to a malware sample — because it may be driven by a prompt-injected document or a runaway agent loop rather than a human typing a command. `create` / `start` / `stop` / `restore` / `snapshot` / `destroy` / `transfer-in` / `cape-submit` are **never** exposed as MCP tools, with or without `--allow-actions`; that flag adds only `lab_panic` (which can exclusively *stop* VMs, never start or create one) and `lab_quarantine_file` (which can exclusively move a file *away* from circulation, never into a VM). Anything that creates, destroys, starts a VM, or moves a file into one remains CLI-only, run by a human directly.

The MCP file tools are additionally path-restricted: `lab_triage_file`
and `lab_quarantine_file` only touch files under an allowlist root
(default: the lab/repo root; the operator can move it with the
`SANDBOX_LAB_MCP_FILE_ROOT` environment variable in the server
process's environment — see docs/MCP.md), with symlinks resolved
before the check. `lab_quarantine_file` moves the file by default
(`keep_original=false`) and writes an audit-log entry. Malformed
JSON-RPC returns an error instead of crashing the server, and the
action tools refuse JSON-RPC notifications (no `id`), so a
fire-and-forget message can't trigger a state change unseen.

## `check` / `run` verdicts

`lab.py check` never executes the file and needs no VM; `lab.py run`
never executes it on the host and never auto-executes it in the guest
(the human copies it from the read-only sample DVD and runs it inside
the disposable VM). Their verdicts are `malicious` / `suspicious` /
`no_findings` / `unknown` — never "safe". `no_findings` means nothing
examined flagged the file; per the rules above, that is not proof of
safety and not a reason to copy the file back into everyday use.

## Reporting a vulnerability in sandbox-lab itself

**Please do not open a public GitHub issue for vulnerability reports.**
Use one of these private channels instead:

- **GitHub private advisory** (preferred): on the repo page, go to
  Security → "Report a vulnerability." Only the maintainer sees it;
  the report is private until fixed and disclosed.
- **Email**: the address on the maintainer's GitHub profile.

Please include:

1. The affected version (`lab.py --version` or the filename of the exe
   you downloaded).
2. A minimal reproduction — ideally with `--dry-run` if applicable, so
   the maintainer can see what the code would do without running it.
3. The impact as you understand it (local information disclosure,
   privilege escalation, guest-to-host crossing, etc.).
4. A proposed fix if you have one — not required.

### What counts as a vulnerability here

In scope:

- Any path by which a sample inside a disposable lab VM could reach
  the host or the host's network beyond what SECURITY.md documents.
- Any path by which a user's config secrets (`vt_api_key`,
  `mb_auth_key`, `notify_webhook_url`, CAPE API key) could leak into
  the audit log, a report bundle, console output, or a network
  request to anywhere other than the configured endpoint.
- Any path by which `lab.py`'s destructive commands (`destroy`,
  `panic`, `tripwire`, `gc`) could be triggered against a VM outside
  the configured prefix, or against a `PC-` VM from lab mode.
- Any MCP-server action tool that can be invoked to do something
  destructive without `--allow-actions` having been passed.

Out of scope:

- "I ran malware in the sandbox and it did malware things in the
  guest." That's the sandbox working as intended — the guest is
  disposable.
- Bugs in VirtualBox itself. Report those to Oracle.
- Weaknesses in the `check` verdict's score thresholds
  (`"no_findings"` not being proof of safety is documented behavior,
  not a bug).

### Expectations

- Confirmation of receipt within 7 days.
- A fix (or a decision not to fix with reasoning) within 60 days
  for in-scope issues of medium severity or higher.
- Credit in the CHANGELOG under your preferred name/handle, unless
  you'd rather stay anonymous.
