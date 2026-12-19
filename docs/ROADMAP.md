# Roadmap

## P0 — current increment

- Dependency-free CLI and safe command construction.
- Linked clones from clean snapshots.
- Internal-network default, explicit NAT/none modes.
- Clipboard, drag-and-drop, audio, USB, and shared-folder restrictions.
- Resource limits, dry-run support, run manifests, reports, and unit tests.

## P1 — safe evidence intake and harmless smoke test (done)

- [x] Hash submitted files (SHA-256) without executing them on the host
      (`evidence.py:sha256_file`, `lab.py hash`).
- [x] Per-run evidence directories with quotas and retention limits
      (`evidence.EvidenceStore`, `lab.py evidence-status`).
- [x] Read-only ISO staging as a one-way transfer mechanism, plus
      attaching the staged file to a VM's optical drive
      (`lab.py stage-iso`, `lab.py attach-iso`); no host shares used.
- [x] Harmless, self-contained canary that verifies the hashing/evidence
      pipeline end to end (`lab.py canary`) — no real sample involved.
- [x] PowerShell wrapper for common Windows commands (`lab.ps1`).
- Test coverage: 11 new unit tests in `tests/test_evidence.py`
  (hashing correctness, quota pruning by count and by size, read-only
  staging, overwrite refusal, canary pass/fail) — 19/19 total passing.

## P2 — dedicated CAPEv2 connector (done)

- [x] Remote-only submission to a CAPE instance on a separate analysis host
      (`cape_client.submit_sample`, `lab.py cape-submit`).
- [x] Store task IDs, status, hashes, and report paths locally
      (`cape_tasks/<id>.json`, `lab.py cape-status`, `lab.py cape-list`).
- [x] Never download extracted binaries, dropped files, or PCAPs — only the
      JSON summary report (`cape_client.get_report`, `lab.py cape-report`).
- [x] HTTPS required (plain HTTP allowed only for localhost/127.0.0.1),
      bounded timeouts, and the API key read from an environment variable
      rather than stored in config.json or ever written to the audit log.
- [x] Append-only audit log of lifecycle, evidence, and CAPE actions, with
      secret-looking fields scrubbed before anything is written
      (`audit.py`, `lab.py audit`).
- Test coverage: 15 new unit tests in `tests/test_cape_client.py` and
  `tests/test_audit.py` (HTTPS/host enforcement, API-key handling, request
  shape via mocked `urlopen`, report-endpoint scoping, secret scrubbing,
  log tailing) — 34/34 total passing.
- Not yet done: this only talks to a CAPE host you already run; it does not
  set one up for you (see "High-risk analysis profile" in README.md).

## P3 — isolated sensor/router profile (core done)

- [x] Explicit, named, risk-labelled network profiles instead of a single
      unsafe internet switch (`network_profiles.py`, `lab.py
      network-profiles`): `air-gapped`, `isolated-intnet` (default, no host
      LAN route), `monitored-nat` (real internet, flagged high-risk).
- [x] `monitored-nat` requires an explicit `--i-understand-the-risk` flag on
      `create` — picking real internet access can't happen by accident.
- [x] PCAP capture via VirtualBox's own NIC trace feature
      (`lab.py capture-start` / `capture-stop`) — no separate install needed
      for basic after-the-fact visibility. (Correction, 1.1.0: capture is
      not size/time bounded — the pcap grows until `capture-stop`.)
- Test coverage: 6 new unit tests in `tests/test_network_profiles.py` plus
  6 in `tests/test_lab.py::NetworkProfileEnforcementTests` (profile
  resolution, legacy-alias compatibility, risk classification, and that
  `create` actually refuses `monitored-nat` without the flag).
- Not yet done: FakeNet-NG/INetSim service simulation and Suricata/Zeek
  alerting are still manual setup on whatever VM you point `monitored-nat`
  at — this tool only makes the network choice explicit and gives you a
  pcap, it doesn't run an IDS for you.

## P4 — low-overhead endpoint telemetry (documented, not code)

- Evaluate Tetragon versus Tracee on Linux; enable only one.
- Keep osquery for periodic inventory, not continuous high-volume tracing.
- Use CAPE's native Windows instrumentation rather than duplicating it.
- Record sensor CPU/RAM overhead and dropped-event counts.
- [x] Written up honestly as [`docs/TELEMETRY.md`](TELEMETRY.md): the
      options (osquery, Sysmon-for-Linux+auditd, DRAKVUF, Tetragon/Tracee),
      why each lives on the *separate* Linux CAPE host rather than in
      `lab.py`, and what to correlate telemetry against (CAPE task IDs,
      detonation timestamps). No code shipped here deliberately — a
      Windows VBoxManage controller has no reach into that host's kernel,
      and pretending otherwise would mean a stub nobody could actually run.

## P5 — reporting and integrations (mostly done)

- [x] Read-only static triage before detonation — file-type sniffing,
      Shannon entropy, URL/IP extraction, optional YARA scan via the `yara`
      CLI (`triage.py`, `lab.py triage`).
- [x] CAPE report summarization — score, signatures, and network IOCs
      condensed from an already-fetched report, never the raw report or any
      dropped-file content (`report_summary.py`, `lab.py cape-summary`).
- [x] Static HTML summary page, self-contained, no external CSS/JS
      (`report_html.py`, `lab.py cape-summary --html`).
- [x] MISP-compatible IOC export (and a flat-list option), hosts/domains
      only -- never file hashes of dropped binaries
      (`ioc_export.py`, `lab.py cape-summary --export-iocs`).
- [x] Optional best-effort webhook notification (works with ntfy.sh or any
      plain-POST receiver), off unless `notify_webhook_url` is configured;
      a failed notification warns rather than failing the command
      (`notify.py`, `lab.py cape-summary --notify`).
- Test coverage: 11 new unit tests in `tests/test_triage.py`, 6 in
  `tests/test_report_summary.py`, 7 in `tests/test_ioc_export.py`, 7 in
  `tests/test_report_html.py`, 4 in `tests/test_notify.py` (magic-byte
  sniffing, entropy bounds, indicator extraction, missing/invalid report
  handling, IOC dedup/sort and format validation, HTML escaping, HTTPS/host
  enforcement for notifications, and that dropped-file content never
  leaks into the HTML, JSON summary, or IOC export).
- Not yet done: no Wazuh integration, and no MISP API push (the export is a
  file you still import yourself).

Running total: **83 unit tests passing** across the project.

## P7 — usability pass and research-informed hardening (done)

Prompted by an explicit ask to compare against CAPEv2/Cuckoo/DRAKVUF and
close any real gaps, plus make a now ~30-command tool approachable
(45 subcommands as of 1.1.0):

- [x] CAPE URL submission (`cape_client.submit_url`, `lab.py
      cape-submit-url`) — URL analysis is a baseline feature across nearly
      every tool compared (ANY.RUN, Joe Sandbox, Cuckoo/CAPE); file-only
      submission was a real, closeable gap.
- [x] VirtualBox anti-fingerprinting hardening (`hardening.py`, `lab.py
      harden`) — spoofs BIOS/DMI strings, disk model, MAC OUI, and the
      paravirt-provider CPUID leaf (MITRE ATT&CK T1497.001), the specific,
      well-documented weak point of naive VirtualBox-based sandboxes that
      tools like Pafish/al-khaser exist to probe. Explicitly documented as
      a visibility improvement, not a containment boundary — SECURITY.md's
      rules still apply regardless of whether a VM has been hardened.
- [x] `lab.py status` — one-screen dashboard (VBoxManage/YARA/CAPE/notify
      configuration, evidence quota usage, local CAPE task count, recent
      audit activity) so you don't have to run five commands to see where
      things stand.
- [x] `lab.py menu` — interactive, categorized menu over the subcommands
      (as of 1.1.0 it lists `check`/`run`/`pcap-summary` first and omits
      only `mcp-server` and `menu` itself),
      with a dry-run toggle, that delegates to the same `main()` dispatch
      as the CLI so it can't drift out of sync with real behavior.
- [x] Grouped `--help` epilog pointing to `status`/`menu` and summarizing
      command categories.
- Fixed in passing: `lab.ps1`'s usage-comment examples used PowerShell-style
  flags (`-Name`, `-Gui`, `-Note`) that `$Rest` forwards as-is to `argparse`,
  which needs `--name`/`--gui`/`--note` — every example was wrong and would
  have failed if copy-pasted. Corrected.
- Test coverage: 7 new unit tests in `tests/test_hardening.py` (MAC
  generation never collides with VirtualBox's OUI, is valid
  locally-administered-unicast, DMI/disk-model command shape, every
  hardening command targets the named VM), 3 new in `tests/test_cape_client.py`
  for `submit_url`, and 3 new in `tests/test_lab.py` (dry-run `harden`
  works without a real VM, explicit `--mac` is honored, `status` runs
  cleanly against a fresh config).
- Deliberately not done: this doesn't make the sandbox undetectable (no
  tool honestly can against a determined sample) and doesn't reach into
  the guest OS at all — only host-side VBoxManage settings.

Running total: **99 unit tests passing** across the project.

## P8 — benchmark gate and operational hygiene (partial)

- [x] `lab.py benchmark <name>` — times snapshot take/restore,
      start/stop dispatch, and `showvminfo`, against a real VM; writes the
      result to `runs/benchmark-<name>-<timestamp>.json` and exits non-zero
      with an `OVER BUDGET` list if any step exceeds a `perf_budgets` entry
      in `config.json` (`lab.py`, `Lab.benchmark`). Labelled honestly: this
      times VBoxManage command-dispatch latency, not guest-OS boot-complete
      — detecting true boot completion needs a guest-side agent this
      project doesn't ship, so claiming to measure "boot time" would be
      overclaiming what's actually tested. Not yet covered: peak host RAM,
      sensor CPU usage, events dropped — none of those have a sensor to
      read from yet.
- [x] Audit log rotation — `logs/audit.jsonl` now rotates to `.jsonl.1` at
      10 MB instead of growing forever (`audit.py`, `AuditLog._rotate_if_needed`),
      closing a real "this will eventually fill a disk" gap in a tool meant
      to run for a long time unattended.
- [x] `lab.py gc [--days N] [--yes]` — lists lab VMs whose `create`-time
      manifest is older than `stale_vm_days` (default 14), destroys them
      only with `--yes` (`lab.py`, `Lab.stale_vms`). Linked clones are easy
      to forget and don't reclaim their own disk space. Listing needs no
      VirtualBox install at all (it only reads `runs/*.json`); only the
      destroy path resolves VBoxManage, so a misconfigured/missing install
      doesn't block you from at least seeing what's stale.
- Test coverage: 3 new in `tests/test_lab.py` (`BenchmarkDryRunTests` —
  dry-run shape, budget-failure detection, non-lab-VM-name rejection), 2 new
  in `tests/test_audit.py` (rotates past `max_bytes`, rotation disabled at
  `max_bytes=0`), 4 new in `tests/test_lab.py` (`StaleVmsTests` — threshold
  filtering, empty when nothing's stale, missing `runs/` dir, config default
  used when `--days` omitted).
- Not yet done: no real-hardware benchmark history has been run yet (this
  ships the harness; running it repeatedly on real hardware to actually
  gate regressions is still something the user has to do), and peak
  RAM/CPU/dropped-event sensors are still unbuilt. `gc` also doesn't touch
  orphaned differencing disks left behind by a VM destroyed outside this
  tool (e.g. deleted by hand in the VirtualBox GUI) — it only knows about
  VMs it has a manifest for.

Running total: **108 unit tests passing** across the project.

## P9 — CAPE submission options (research-driven)

Researched CAPE's own REST API docs (capev2.readthedocs.io) to check this
connector against what CAPE itself actually supports, rather than guessing
at gaps. Finding: CAPE's `create/file` and `create/url` endpoints have
always accepted `package`, `timeout`, `priority`, `options`, and `machine`
as form parameters (same five every other CAPE client — XSOAR, Cuckoo's own
API — treats as baseline), and this connector only ever sent the bare file
or URL. Closed:

- [x] `cape_client.SubmissionOptions` — validates and forwards `package`,
      `timeout` (must be positive), `priority` (must be 1-3), `options`,
      `machine` to both `submit_sample` and `submit_url`
      (`cape_client.py`).
- [x] `lab.py cape-submit`/`cape-submit-url --package/--timeout/--priority/
      --options/--machine` — e.g. force a package instead of relying on
      CAPE's format guess, give a slow sample more time before CAPE kills
      the analysis, or pin a specific analysis machine instead of
      whichever one happens to be free.
- Test coverage: 6 new in `tests/test_cape_client.py`
  (`SubmissionOptionsTests` — defaults empty, all fields forwarded,
  non-positive timeout rejected, invalid priority rejected, both
  `submit_sample` and `submit_url` actually put the fields on the wire).

Running total: **114 unit tests passing** across the project.

## P10 — multi-OS base images, interactive-use purpose, and VRDE remote desktop

The ask: make sure the tool can "fully use a desktop... windows 11 or 10
or linux or whatever we setup", not just dispatch commands at a headless
VM. `--base-vm`/`--snapshot` already let you point `create` at any OS you'd
prepared, but there was no friendly way to remember or pick between several
prepared images, no opt-in for the clipboard/drag-and-drop convenience that
makes a VM pleasant to actually sit at, and no way to see its real desktop
short of the VirtualBox GUI on this one machine. Closed:

- [x] Named base images (`config.json`'s `base_images`) + `--os <name>` on
      `create`, resolved via `Lab.resolve_base_image()`. Unknown name ->
      a `LabError` listing what's actually configured, not a silent
      fallback. Explicit `--base-vm`/`--snapshot` still wins if given.
- [x] `lab.py base-images` — lists configured names, or prints a sample
      `base_images` JSON block (now also in `config.example.json`) if
      none are set up yet. No VirtualBox install required.
- [x] `create --purpose {analysis,testing}` — `analysis` (default,
      unchanged) keeps clipboard/drag-and-drop disabled; `testing` sets
      both to `bidirectional` for ordinary interactive app testing.
      Audio and USB stay disabled either way — this only touches the two
      channels that make a desktop pleasant to use by hand. Recorded on
      the VM's manifest (`purpose`, honest `data_channels`) so `report`
      reflects what was actually enabled, not an assumed default.
- [x] `lab.py vrde <name> {on,off} [--port] [--address]` — toggles
      VirtualBox's built-in RDP server (VRDE) on a stopped VM. This is
      the actual "fully use a desktop" answer: any RDP client (mstsc.exe,
      Remmina, xfreerdp, Microsoft Remote Desktop) can then open a real,
      interactive session into a Windows 11, Windows 10, or Linux guest,
      headless or not. Defaults to `127.0.0.1` — VirtualBox's own VRDE
      default is all-interfaces with no password, so widening the bind
      address is a deliberate opt-in, not the default, and the tool warns
      explicitly when a non-localhost address is chosen, naming
      `--vrdeauthtype external` or an SSH tunnel as the real fixes.
- [x] README: new multi-OS base-VM prep section (Windows 10/11 Guest
      Additions install, Linux guest package equivalent) replacing the
      Ubuntu/Kali-only version, plus usage examples for `--os`,
      `base_images`, `--purpose`, and `vrde`.
- Deliberately **not** touched: network-profile risk-gating
  (`monitored-nat` still requires `--i-understand-the-risk` + capture).
  "Fully use a desktop" is about interactivity, not network trust, and the
  tool can't tell ordinary app traffic from C2 traffic by looking at the
  wire — loosening that gate for convenience would undercut the one thing
  this project exists to do safely. VRDE itself doesn't touch guest
  network access at all; it's a side channel into the display, not a hole
  in the containment.
- Test coverage: 15 new (`tests/test_lab.py`) —
  `CreatePlanTests.test_default_purpose_is_analysis_locked_down`,
  `test_testing_purpose_enables_bidirectional_channels`,
  `test_unknown_purpose_rejected`; `ResolveBaseImageTests` (no-os-name,
  known name, unknown name lists known, no images configured, `create`
  resolves `--os` through to the right `clonevm` base, explicit
  `--base-vm` overrides `--os`); `VrdeDryRunTests` (localhost default,
  disable clears port/address, invalid port rejected both directions,
  non-lab VM name rejected); `CmdBaseImagesTests` (setup hint when empty,
  lists configured images).

Running total: **129 unit tests passing** across the project.

## P11 — memory forensics and simulated-internet (research-driven)

Researched what other sandboxes/malware-lab setups do that this tool
didn't yet: Volatility's own documentation and multiple independent
write-ups confirm `VBoxManage debugvm <name> dumpvmcore` has been the
standard way to pull a VirtualBox VM's RAM for Volatility analysis for
over a decade (Volatility added native support for VirtualBox's ELF64
core format back in 2013), and essentially every serious malware-analysis
reference (Practical Malware Analysis, FLARE's own blog posts, INetSim's
own docs) treats a "fake internet" VM (INetSim or FakeNet-NG) on an
isolated internal network as the standard way to observe a sample's
network behavior without giving it real egress. Both were real,
well-documented gaps, not invented ones. Closed:

- [x] `lab.py memdump <name> [--out path]` — wraps
      `VBoxManage debugvm <name> dumpvmcore --filename=<path>`. Requires
      the VM actually running (RAM has to be live to dump); defaults to
      `runs/memdumps/<name>-<timestamp>.elf` if `--out` isn't given.
      Doesn't run Volatility itself — only points at Volatility 3 directly
      or Volatility 2's `imagecopy` — since picking the right OS
      profile/symbols is an analysis-time decision, not something to
      hardcode into a VM-lifecycle tool.
- [x] `simulated-internet` network profile (`network_profiles.py`) —
      technically identical to `isolated-intnet` (same `intnet` NIC mode,
      same low risk, no capture requirement), but named for the
      INetSim/FakeNet-NG pattern specifically so `report`/`status`/audit
      logs show the actual intent instead of an ambiguous
      "isolated-intnet".
- [x] `scripts/setup-inetsim.sh` + `docs/SIMULATED_INTERNET.md` — a real,
      runnable provisioning script (Debian/Ubuntu: `apt-get install
      inetsim`, writes an `inetsim.conf` binding every service to the
      VM's own IP and answering all DNS with it per `dns_default_ip` in
      `inetsim.conf(5)`) plus the full walkthrough wiring it into
      `--network simulated-internet`: create the INetSim VM and victim VM
      on the same internal network, static-IP the INetSim VM, run the
      script, point the victim's DNS at it, verify, snapshot. Verified
      end-to-end during this round: the script's generated config parses
      successfully under a real `inetsim` binary and brings its DNS
      listener up bound to the configured address. Also documents the
      FakeNet-NG alternative (single-VM, no second machine needed) —
      using FakeNet-NG's *own* shipped config rather than a hand-rolled
      one, since this project couldn't independently verify FakeNet-NG's
      exact `config.ini` field names and shipping a guessed one would
      risk handing over something subtly broken.
- **Bug caught and fixed in the same round**: `create --network`'s
  argparse `choices` list was a hand-maintained literal
  (`["air-gapped", "isolated-intnet", "monitored-nat", "isolated", "nat",
  "none"]`) instead of being derived from `network_profiles.PROFILES` —
  so adding `simulated-internet` to the profiles module didn't make it
  selectable on the actual `create` command until this was caught by the
  smoke test and fixed. `choices` is now
  `sorted(set(network_profiles.PROFILES) | set(network_profiles.LEGACY_ALIASES))`,
  with a regression test (`CreateArgparseChoicesTests`) asserting the two
  never drift apart again — the same class of gap that's bitten
  `lab.ps1` twice already this project, now closed at the source instead
  of by remembering to check it each time.
- Not yet done: `lab.py` itself still doesn't launch or manage
  INetSim/FakeNet-NG (deliberately out of scope — those are full
  services with their own lifecycle running inside or alongside a guest
  this tool has no in-guest agent to talk to, same reasoning as P4's
  telemetry); the setup script only provisions and configures, it
  doesn't start/stop the service or check it's still healthy mid-run.
  `memdump` doesn't run Volatility or any other analysis on the dump —
  it only acquires it. No TLS-terminating proxy (PolarProxy) setup for
  inspecting HTTPS payloads INetSim decrypts — documented as a follow-on
  if needed, not built.
- Test coverage: 6 new — `MemdumpDryRunTests` (default output path shape,
  explicit `--out` honored, non-lab VM name rejected, confirms the actual
  `debugvm ... dumpvmcore` command dispatched), `test_resolves_named_profiles`
  extended for `simulated-internet`, `test_simulated_internet_is_low_risk_no_capture`,
  and `CreateArgparseChoicesTests.test_every_profile_and_alias_is_a_valid_create_choice`.

Running total: **135 unit tests passing** across the project.

## P12 — remote control of the INetSim VM over SSH

The previous round's honest caveat was "`lab.py` itself still doesn't
start/stop/health-check INetSim" — this round closes that gap the way the
project already closes gaps elsewhere: shell out, same argument-array/
no-shell/dry-run discipline as `VBoxManage`, nothing fancier.

- [x] `SSHRunner` class (`lab.py`) — a thin wrapper around the system
      `ssh` client mirroring `VBox`'s own shape exactly: `BatchMode=yes`
      and a 5s connect timeout so it fails fast with a clear error
      instead of hanging on a password prompt if key-based auth isn't
      already set up; `--dry-run` prints the exact `ssh` command instead
      of running it, same as every VBoxManage call.
- [x] `Lab.inetsim_control(action, host, user, key, dry_run)` —
      `start`/`stop` run `sudo systemctl <action> inetsim`; `status` runs
      `systemctl is-active inetsim` (piped through `2>&1; true` on the
      remote end so a non-"active" state, which `systemctl is-active`
      signals via a non-zero exit, doesn't look like an SSH failure).
      `inetsim_host`/`inetsim_ssh_user`/`inetsim_ssh_key` added to
      `LabConfig` (and `config.example.json`), all overridable per-call
      with `--host`/`--user`/`--key`.
- [x] `lab.py inetsim {start,stop,status}` — dispatched in the
      no-VBoxManage-needed branch (same as `base-images`/
      `network-profiles`), since this talks to a separate VM over SSH and
      never touches VirtualBox on the controller at all.
- [x] `docs/SIMULATED_INTERNET.md` extended with the setup (SSH key auth,
      `config.json` fields) and usage examples.
- **Bug caught by the new tests, fixed in the same round**: the first
  draft of `inetsim_control` called `self._log("inetsim_control",
  action=action, ...)`, colliding with `_log`'s own first positional
  parameter (also named `action`) and raising `TypeError: _log() got
  multiple values for argument 'action'` on every real (non-dry-run)
  call. Caught immediately by `InetsimControlTests` before this ever
  reached a smoke test, let alone the user's machine. Renamed the field
  to `inetsim_action` in the audit-log call.
- Deliberately thin, not a general remote-exec framework: no SSH key
  generation or `known_hosts` management, no retries, no connection
  pooling — this is for the one auxiliary service VM
  `scripts/setup-inetsim.sh` provisions, not a replacement for a real
  orchestration tool if someone's lab grows past one fake-internet VM.
- Test coverage: 11 new — `InetsimControlTests` (no host configured
  raises, unknown action raises, explicit `--host` overrides config,
  dry-run builds the command without executing, `status` dispatches
  `systemctl is-active` and parses its output, `start` dispatches
  `systemctl start`) and `SSHRunnerTests` (dry-run prints the plan without
  touching subprocess, `--key` is included in the built command, a
  missing `ssh` binary surfaces as a `LabError` not a raw
  `FileNotFoundError`).

Running total: **144 unit tests passing** across the project.

## P13 — terminal color pass and a browser-viewable HTML dashboard

Closed the "looks like a wall of plain text" gap: `status`/`menu` got a
careful ANSI color pass, and there's now a second, independent view of the
same state as a self-contained HTML file you can open, screenshot, or send
to someone who doesn't have a terminal.

- [x] `_Ansi` class (`lab.py`) — minimal color-capability detection, not a
      dependency: checks the `NO_COLOR`/`FORCE_COLOR` conventions and
      `sys.stdout.isatty()`, and best-effort enables Windows virtual
      terminal processing via `ctypes`/`kernel32` (wrapped in `try/except`
      — a failure there just means no color, never a crash). A new
      `--no-color` global flag forces it off regardless of TTY detection.
      `c_bold`/`c_dim`/`c_ok`/`c_warn`/`c_bad`/`c_label`/`c_risk` helpers
      wrap text in ANSI codes only when `_Ansi.enabled`; everywhere else
      they're a no-op passthrough, so every code path that prints through
      them still works when piped, redirected, or on a dumb terminal.
- [x] `cmd_status` and `cmd_menu` rewritten to use them — color-coded
      risk labels, VM states, and found/not-found rows; aligned two-column
      status lines via `_status_row()` (padding is computed on the *plain*
      label before coloring, specifically so ANSI escape bytes never throw
      off column alignment — this bit a naive first draft and is now
      covered by a regression test).
- [x] `dashboard_html.py` (new module, mirrors `report_html.py`'s
      pattern: `html.escape()`-based, pure `render_dashboard(data) -> str`
      function, zero file I/O inside it) — a dark, information-dense,
      deliberately plain status page: VM cards with state/base-image/
      network/purpose, a network-profiles table with risk badges, a
      recent-activity timeline, and an environment summary (VBoxManage,
      CAPE, INetSim, YARA, evidence-store usage bar). No gradients, no
      emoji, no external fonts/scripts/CDNs — opens correctly offline from
      a double-clicked file.
- [x] `gather_dashboard_data()` — the data-collection half, reusing the
      same sources `cmd_status` already reads (VM manifests under
      `runs/*.json`, the network-profiles table, the audit log, the
      evidence store) plus an optional live-state probe via
      `VBoxManage list vms` / `showvminfo --machinereadable`. Degrades on
      purpose: with no VirtualBox installed, VM state just shows
      "unknown" instead of failing the whole command — the manifest data
      is still useful on a machine that doesn't have VBoxManage at all.
- [x] `lab.py dashboard [--out PATH] [--open]` — writes the HTML (default
      `dashboard.html` under the project root) and optionally opens it
      with the stdlib `webbrowser` module. Dispatched in the
      no-VBoxManage-required branch, same reasoning as `inetsim`/
      `base-images`.
- Verified visually before shipping: rendered a sample-data page and
  screenshotted it in a real browser viewer rather than just trusting the
  CSS by eye — caught nothing broken, but this is now the standard for
  anything with real layout, not just a sanity check skipped for
  convenience.
- Test coverage: 17 new — `AnsiColorTests` (disabled passthrough, enabled
  wrapping/reset, `NO_COLOR` env var respected, `--no-color` flag
  respected, alignment is identical with color on vs. off after stripping
  ANSI codes), `GatherDashboardDataTests` (expected shape on a fresh
  config, picks up a VM manifest with no VBoxManage installed),
  `CmdDashboardTests` (writes a real file, `--open` calls
  `webbrowser.open`), and `RenderDashboardTests` in the new
  `test_dashboard_html.py` (complete HTML document, VM/network-profile/
  activity data appears, hostile VM names are escaped not injected, empty
  VM list and empty activity both render a sensible fallback instead of a
  blank section, a bare `{}` doesn't crash the renderer).
- Not done: no live-reload (re-run the command to refresh), no
  client-side filtering/sorting in the page itself — it's a snapshot, not
  a single-page app. If that turns out to matter, worth revisiting once
  there's a real multi-VM lab to look at.

Running total: **161 unit tests passing** across the project.

## P14 — break-glass kill switch and sample quarantine

Two gaps that had been sitting un-flagged: there was no single "stop
everything right now" command if something looked wrong, and `hash`
recorded a file's metadata but did nothing to get the file itself out of
harm's way (Downloads folder, Desktop, wherever it landed) afterward.

- [x] `Lab.panic()` / `lab.py panic` — force-poweroffs every lab VM
      (this project's `SL-` prefix) that's currently running, paused, or
      stuck. No confirmation prompt by design: a power-state change on an
      already-isolated VM isn't the kind of destructive action worth
      making someone type `--yes` for, and the entire point is not
      slowing someone down who wants everything stopped *now*, before
      diagnosing *why*. Deliberately **not** `destroy` — VMs stay
      registered with their disks intact (`controlvm poweroff`, never
      `unregistervm --delete`), so you can still snapshot, report on, or
      memdump them afterward. Skips (doesn't crash on) a VM whose
      `showvminfo` call fails, and reports a per-VM outcome
      (`powered-off` / `already-stopped` / `FAILED` / `skipped`) rather
      than a single pass/fail for the whole run, so a failure on one VM
      doesn't hide what happened to the rest. Logged to the audit trail
      with which VMs were stopped and which failed.
- [x] `evidence.quarantine_file()` / `lab.py quarantine <file>` —
      researched and followed the actual convention malware analysts use
      (SANS ISC's "Handling Malware Samples" diary, and the de-facto
      "infected"-password zip convention used across AV vendors and
      public malware-sample repositories like
      github.com/jstrosch/malware-samples), rather than inventing one:
      - Appends (never replaces) a `.vir` extension — not associated with
        any application, so the file can't be double-clicked into running
        by accident.
      - Moves it (by default; `--keep` copies instead) into a dedicated
        `quarantine/` directory, out of Downloads/Desktop/wherever it
        landed.
      - Makes it read-only.
      - If `7z` or `zip` is on PATH, also wraps it in a password-protected
        ("infected") zip — the actual reason that convention exists is so
        the file can be moved through mail/ticketing/cloud-storage
        pipelines without an automated scanner detonating on it in
        transit, not to hide it from the person who asked for it.
      - **Honestly scoped, like the FakeNet-NG decision in P11**: Python's
        stdlib `zipfile` module can only *read* password-protected zips,
        not create them — there is no pure-stdlib way to do this. Rather
        than silently skip the zip step or fake success, `quarantine_file`
        shells out to whatever archiver is actually on PATH and tells the
        caller plainly when neither is available (`zip_path: null` in the
        record, plus a printed warning) rather than claiming an encrypted
        copy exists when it doesn't.
      - A hash collision on the destination filename doesn't overwrite an
        existing quarantined file — falls back to a hash-suffixed name.
      - Writes a JSON sidecar record (hash, timestamps, whether the
        original was removed, which tool made the zip) next to the
        quarantined file, and the CLI command also logs to the audit
        trail.
- Test coverage: 12 new — `QuarantineFileTests` in `test_evidence.py`
  (moves and renames correctly, read-only afterward, `--keep` copies
  instead of moving, missing source raises, degrades gracefully with no
  archiver on PATH — this caught a real bug: the zip-building code had
  `"zip"` hardcoded instead of the resolved tool path, so a test that
  deliberately pointed at a nonexistent archiver silently fell through to
  the real system `zip` instead of exercising the no-archiver path; fixed
  before this reached the smoke test, same test-first discipline that's
  caught every other bug this project — and a real end-to-end zip
  creation check when an archiver is actually available), and
  `PanicTests` / `CmdQuarantineTests` in `test_lab.py` (powers off running
  VMs, leaves already-stopped ones alone, ignores non-lab VMs, reports a
  failure without raising, dry-run and empty-lab cases both return
  cleanly).
- Not done: no automatic "quarantine everything under evidence-status's
  quota that's about to be pruned" — this is a manual, explicit action
  only, on purpose; nothing in this project acts on a sample without
  being asked to by name.

Running total: **173 unit tests passing** across the project.

## P15 — evasion research, stronger hardening, consent-gated transfer, auto-panic tripwire, richer triage

Grounded in actual research this round rather than just "add more protection":
MITRE ATT&CK T1497.001, the Unit42/arXiv sandbox-evasion surveys, Pafish/
al-khaser, and a VirtualBox developer's own confirmation on the vbox-dev
mailing list of what actually suppresses the CPUID hypervisor-present bit.

- `hardening.py`:
  - `--paravirt none` on `lab.py harden` (plumbed through the existing
    `paravirtprovider` parameter) hides the CPUID hypervisor-present bit
    (EAX=1, ECX bit 31) and the hypervisor vendor leaf (EAX=0x40000000) —
    per a VirtualBox developer, this is the supported, one-line fix for
    the single most-cited VM-detection check in the research, at the cost
    of a paravirt timesync optimization. Default stayed `minimal` for
    backward compatibility at the time; as of 1.1.0 the default is
    `none` (`--paravirt minimal` opts out).
  - **Deliberately not done**, and said so out loud (`harden`/`doctor`
    print `describe_hardening_gaps()`): raw CPUID feature/family/model
    spoofing beyond the vendor ID (community guides exist, but they touch
    leaves guest drivers rely on to boot — a BSOD is a worse tell than a
    detectable VM), and ACPI table OEM-ID patching (needs a real DSDT dump
    from genuine hardware; a fabricated one can stop the guest booting).
    Also flagged: user-activity-pattern checks (T1497.002) need an
    in-guest humanizer agent this tool doesn't provide, and Guest
    Additions themselves are one of the largest artifact sources once
    installed — the fix is a practice (don't install them on a VM meant
    to run real samples), not code.
- `lab.py transfer-in <file> <vm>`: the one deliberate host→VM data path,
  wrapping the existing `stage_iso_readonly`/`attach_iso` (already
  one-way and read-only by construction — there is still no VM→host
  channel at all) with a mandatory confirmation step (file, size,
  SHA-256, destination; `--yes` to skip for scripted use) and an optional
  webhook notification via the existing `notify.py`, logged to the audit
  trail either way.
- `lab.py watch <name> [--auto-panic] [--interval] [--max-checks]`: polls
  a single VM's state and, with `--auto-panic`, powers it off if
  VBoxManage reports it `stuck`. Named and documented honestly — this is
  a crash/hang tripwire, not a malware or exfiltration detector; it
  reuses `panic()`'s poweroff logic but scoped to one VM at a time.
- `triage.py`: `compute_hashes()` (MD5+SHA1+SHA256, streamed over the
  whole file, not the capped entropy-scan window) so a human triaging a
  hit has VirusTotal/MalwareBazaar lookup keys immediately; and a
  dependency-free `parse_pe_overview()` (section table with per-section
  entropy, imported DLL names) wired into `triage_file()` for
  `pe_exe_or_dll` samples. The point is reducing false positives: a
  single aggregate entropy number can't distinguish a packed-but-legit
  installer from a packed trojan, but section-by-section entropy and the
  import list give a human more to go on. Explicitly not a full PE
  parser — no resources, certificates, relocations, or imphash; returns
  what it could parse plus a `parse_error` note rather than raising on a
  malformed header, since a hand-crafted header is itself a signal worth
  keeping.
- `SECURITY.md` gained a section stating plainly that nested virtualization
  does not add a security boundary (same host kernel either way; a
  separate physical host is still the only thing that does), and what
  `panic`/`watch --auto-panic` can and can't guarantee.
- Test coverage: 20 new, across `test_hardening.py` (paravirt plumbing,
  the CPUID-hide command shape, the gaps list), `test_lab.py`
  (`CmdTransferInTests`, `AutoPanicCheckTests`, `CmdWatchTests` — all via
  the existing `FakeVBox`/dry-run patterns, no real VBoxManage needed),
  and `test_triage.py` (`compute_hashes` against `hashlib` directly,
  `parse_pe_overview` against a hand-built minimal PE with one section
  and one imported DLL, both non-PE and malformed-PE inputs returning
  cleanly rather than raising).

Running total: **193 unit tests passing** across the project.

## P16 — isolation posture verification

A small, honestly-scoped follow-on: `lab.py verify-isolation` reads each
VM's manifest (`runs/<name>.json`, written once at `create` time) and
reports its recorded `data_channels` (clipboard/drag-and-drop/shared-
folders/USB) and network-profile risk, flagging anything that isn't the
locked-down default. Deliberately reads only data this project already
wrote and trusts, rather than re-querying VBoxManage's machine-readable
output with a field name (e.g. for live clipboard-mode) that couldn't be
confirmed against official docs — same discipline as everything else in
this project: don't guess at an unverified interface when a trustworthy
source (our own manifest) already has the answer. `doctor` now prints a
one-line isolation summary too. A flagged VM isn't necessarily wrong —
`purpose=testing` VMs legitimately loosen some of this for usability —
it's meant to catch a *surprise*, not enforce a policy.

Test coverage: 7 new (`IsolationReportTests`, `CmdVerifyIsolationTests` in
`test_lab.py` — clean VMs report no concerns, clipboard/high-risk-network
are each flagged independently, an unrecognized network profile name
degrades to `"unknown"` risk rather than raising, no `runs/` directory
returns an empty report cleanly).

Running total: **200 unit tests passing** across the project.

## P17 — guided setup, optional VirusTotal lookup, MCP server

Three usability/integration additions, all opt-in and none changing default
behavior:

- **`lab.py setup`** — a guided, idempotent first-run wizard: checks for
  VBoxManage on PATH, creates `config.json` from `config.example.json` only
  if one doesn't already exist (never overwrites), optionally stores a
  VirusTotal API key (interactively or via `--vt-key`), and creates every
  runtime directory this project writes into. Addresses the plain fact that
  a brand-new clone of this repo needs several things true before any other
  command works, and nothing previously told you that in one place.
- **`triage --vt-lookup`** (`vt_lookup.py`) — optionally checks a triaged
  file's SHA-256 against VirusTotal's public v3 API, surfacing third-party
  detection counts as extra context against false positives/negatives.
  Sends only the hash, confirmed against VT's own published API docs
  (`GET /api/files/{sha256}`, header `x-apikey`); there is no code path in
  this module that reads or transmits file bytes. Every failure mode (no
  key, 404 "not found", 401 bad key, 429 rate-limited, network error,
  malformed response) is caught and returned as a field rather than raised,
  so a flaky network connection or an unconfigured key never breaks
  `triage` itself — it just omits that one extra signal.
- **`mcp-server`** (`mcp_server.py`) — a dependency-free Model Context
  Protocol stdio server exposing a deliberately narrow, mostly read-only
  tool set (`lab_status`, `lab_list_vms`, `lab_verify_isolation`,
  `lab_doctor`, `lab_network_profiles`, `lab_audit_tail`,
  `lab_triage_file`) so an MCP client such as Claude Desktop or Claude Code
  can inspect this lab directly. Applies the same caution this whole
  project applies to malware samples to the MCP client itself: it is
  treated as an untrusted caller, so `create`/`start`/`stop`/`restore`/
  `snapshot`/`destroy`/`transfer-in`/`cape-submit` are never exposed as
  tools, with or without the opt-in `--allow-actions` flag (which adds
  only `lab_panic`, which can exclusively *stop* VMs, and
  `lab_quarantine_file`, which can exclusively move a file *away* from
  circulation). Every `tools/call` runs with stdout redirected into a
  buffer as a protocol-safety net, since the stdio transport reserves
  stdout entirely for JSON-RPC responses and a stray `print()` from a
  reused CLI function would otherwise corrupt the stream for every message
  after it. See `docs/MCP.md` for setup and the full tool table.

Test coverage: 8 new in `test_vt_lookup.py` (no-key short-circuit, found/
malicious hits, 404/401/429 handling, network errors, malformed responses —
none of which raise), 22 new in `test_mcp_server.py` (the security-boundary
tests are the ones that matter most: read-only mode exposes zero action
tools, `--allow-actions` adds *exactly* `lab_panic` and
`lab_quarantine_file` and nothing else, no mode ever exposes a destructive
tool; plus JSON-RPC dispatch correctness, notification handling, a stray
`print()` getting captured instead of corrupting the stream, and a full
stdin-to-stdout loop test), and 9 new in `test_lab.py` for `cmd_setup`
(idempotency, never overwriting an existing config, non-interactive
`--vt-key`) and `cmd_triage`'s VT wiring (flag off by default, missing-key
warning, key-configured calls the lookup).

Running total: **239 unit tests passing** across the project.

## P18 — visual polish, two more open-source scanners, banner

Three threads: a UX/visual overhaul of the HTML dashboard, two more opt-in
scanners layered onto `triage` so a human has more than one opinion to
weigh, and a small terminal banner for `status`/`menu` so the first screen
looks like a tool rather than a shell prompt.

**Dashboard rewrite (`dashboard_html.py`)**. Same single-file, zero-network
page as before (no CDNs, no external fonts, works offline from a double-
clicked file), but with a proper design system:
- Dark/light theme via CSS custom properties, following
  `prefers-color-scheme` by default, with a manual toggle stored in
  localStorage so a user's preference sticks per browser. The theme
  script runs inline before paint, so a user who picked light last visit
  doesn't flash dark for a frame.
- Four KPI tiles at the top (VMs / running / isolation flags / evidence
  used %) with colored accent bars that go green/warn/bad based on the
  underlying state — so a page open in another tab is readable at a
  glance without zooming in to read numbers.
- Per-VM cards now surface the isolation report inline: any concerns the
  manifest's data-channel/network posture generated appear as amber
  bullet lines directly on the card. Running VMs get a subtle live-dot
  pulse (motion only where it maps to real state, suppressed under
  `prefers-reduced-motion`).
- Inline SVG icons for section headers (overview, server, network,
  activity) — a tiny hand-picked set, all currentColor so they pick up
  the surrounding theme automatically. No icon library.
- Keyboard shortcuts: `r` reloads, `t` toggles the theme. Both discoverable
  from a one-line hint in the header.
- Subtle gradients and a soft background wash for depth; shadows and
  hover lifts on cards so interactive elements feel interactive.
- All existing dashboard tests still pass unchanged (the frontmatter
  and public API of `render_dashboard` didn't move; only the internals
  and styling did).

**Two new opt-in triage scanners.**
- `triage --mb-lookup` (`malware_bazaar.py`) — abuse.ch MalwareBazaar
  hash lookup. Open, community-run; **no API key required** (an optional
  `mb_auth_key` raises the rate limit but isn't needed to use it).
  Complements VirusTotal: different coverage, different submitter base,
  cheap to run both. Same security model as `vt_lookup.py`: sends only
  the SHA-256 hash (never the file), confirmed against abuse.ch's
  published API spec (POST to `mb-api.abuse.ch/api/v1/`, form-encoded
  `query=get_info` + `hash=<sha256>`, response JSON with `query_status`
  that distinguishes `ok`/`hash_not_found`/`illegal_hash`). Every
  failure mode degrades to a structured dict rather than raising.
- `triage --clamav` (`clamav_scan.py`) — opt-in wrapper around the
  `clamscan` CLI (the open-source AV standard). Entirely local — nothing
  leaves the machine. Same `shutil.which(...)` + subprocess pattern as
  the existing YARA integration, with a 60-second wall-clock cap so a
  hung scan can't block the command, and the subprocess parser is
  careful to split from the right so a colon in a Windows-style file
  path doesn't get mistaken for the signature separator.

**Terminal banner (`print_banner`)**. A small boxed banner using Unicode
box-drawing characters, shown atop `status` and the first draw of `menu`.
Falls back to pure ASCII `+/-/|` on terminals that can't encode the
Unicode (very old Windows cp437 consoles), and silently skips if even
that fails — a banner is decoration and must never fail a command.

**Dashboard data pipeline (`gather_dashboard_data`)**. Now reuses
`Lab.isolation_report()` directly to attach each VM's concerns to its
card data, rather than reimplementing the rules — one source of truth
between `verify-isolation` and the dashboard. Also now reports ClamAV
presence and VirusTotal configuration so the dashboard's "Scanners" row
shows the full picture.

Test coverage: 9 new in `test_malware_bazaar.py` (hash found with
metadata, `hash_not_found` is not an error, `illegal_hash` surfaces as
an error, 429 with the mb_auth_key hint, network error / non-JSON
response both degrade cleanly, Auth-Key header only sent when supplied,
`ok` with empty data returns a structured error). 9 new in
`test_clamav_scan.py` (resolve on/off, missing-file guard, clean/
infected parsing, path-with-colon parses correctly, timeout + OSError
both caught, exit-code-2 scanner error stays an error not an infection).
4 new / updated in `test_lab.py` for the extended `cmd_triage`
signature (no-lookup default, MB no-key notes shared rate limit, MB
with Auth-Key passes it through, ClamAV wiring calls scan_file).

Running total: **261 unit tests passing** across the project.

## P6 — performance gates (see P8 above for what's now implemented)

Benchmark and publish: linked-clone creation time, boot time, restore time, report time, peak host RAM, sensor CPU usage, disk growth, and events dropped. Reject changes that exceed agreed budgets without an explicit high-fidelity profile.
