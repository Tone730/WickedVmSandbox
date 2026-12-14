# Endpoint telemetry on the dedicated CAPEv2 host (P4)

This is documentation, not code shipped by this project. Roadmap item P4
(endpoint telemetry — syscall/process/file-access visibility during
detonation) is explicitly **out of scope for `lab.py`** because it has to
run as an agent *inside or alongside* the CAPEv2 host's hypervisor, on
Linux, with kernel-level hooks (eBPF) or hypervisor introspection. None of
that is something a Windows VBoxManage controller script can orchestrate
remotely — the most this tool could ever do is shell out to a telemetry
tool it has no business installing or configuring unattended. Documenting
the real options, honestly, is the useful thing this project can do here.

## Why this matters

CAPEv2's own in-guest agent (`agent.py`) reports API calls the sample made
*inside the Windows guest*. It does not give you a host-side, tamper-resistant
view of what the hypervisor itself saw — which matters if a sample tries to
kill or blind the in-guest agent before doing anything interesting. Host-side
or hypervisor-level telemetry closes that gap.

## Options, roughly cheapest to most capable

1. **osquery on the CAPE host itself** (not inside the guest). Scheduled
   queries against `processes`, `process_open_sockets`, and
   `file_events` tables during a detonation window give a coarse but easy
   host-side timeline. Cheapest to stand up; doesn't see inside the guest VM
   at all — only useful if you also care about host-level side effects
   (e.g. a hypervisor escape attempt, which is exactly the thing this
   project's SECURITY.md already treats as the real worst case).

2. **Sysmon for Linux + auditd** on the CAPE host, correlated by timestamp
   with the CAPE task ID. More detail than osquery's scheduled polling
   (event-driven rather than polled), still host-side only.

3. **DRAKVUF** (mentioned in README's "where this sits" comparison) —
   agentless, hypervisor-level (Xen-based) introspection of the *guest*
   itself: syscalls, memory access patterns, without anything running
   inside the guest to detect or kill. This is the real answer to "what if
   the sample detects or kills the CAPE agent" — but it's a different
   hypervisor stack (Xen, not VirtualBox/KVM) and a meaningfully bigger
   lift than anything else on this list. Treat it as the thing to evaluate
   if host-side telemetry alone proves insufficient, not a weekend add-on.

4. **Tetragon / Tracee** (eBPF-based) on the CAPE host, if it's Linux with a
   recent enough kernel — process/network/file eBPF tracing with less
   overhead than auditd, and easier correlation (structured JSON) than
   Sysmon-for-Linux's syslog output.

## What to actually correlate

Whatever you pick, key every event by:
- the CAPE **task ID** (from `cape_client.submit`/`submit_url`'s returned
  `task_id`) and detonation start/end timestamps (from `cape-status`), so
  host-side events can be sliced to the exact detonation window
- the VM name, if telemetry runs across multiple guests concurrently

None of this is wired into `lab.py` — there's no command here that reaches
the CAPE host's OS. If you stand one of these up, the natural next step
*this* tool could take is a thin read-only connector (parallel to
`cape_client.py`) that pulls a pre-correlated telemetry summary back, the
same way `cape-report`/`cape-summary` do for CAPE's own report — but that's
real new scope, not a documentation gap, and isn't started.
