# Feature comparison vs other sandboxes / VM tools

Researched feature sets: CAPE/Cuckoo, DRAKVUF, ANY.RUN, Joe Sandbox,
VMRay, Hybrid Analysis, FLARE-VM/REMnux, Noriben/ProcMon, FakeNet-NG/
INetSim, Regshot, PE-sieve, Volatility, Sigma/YARA/Suricata.

| Feature | Who has it | WickedVmSandbox | Why / notes |
|---|---|---|---|
| Static triage + verdict report | All | **Have** (`check`) | Layered rules + scanners, ATT&CK-mapped |
| One-command detonation run | CAPE, ANY.RUN, Joe | **Have** (`run`) | User runs sample in guest; never auto-executed |
| Packet capture + IOC extraction | CAPE, Joe, Hybrid | **Have** | Built-in pcap summarizer, no Wireshark needed |
| MITRE ATT&CK mapping | CAPE, Joe, VMRay | **Added** | Per-finding mapping + report section |
| Screenshot timeline | ANY.RUN, Joe | **Added** | Interval screenshots into bundle |
| Event timeline | ANY.RUN, CAPE | **Added** | Pre-flight/boot/network/tripwire/shutdown |
| Batch analysis | CAPE, Hybrid | **Added** | `check` multiple files / `--folder` + summary |
| Report history search | CAPE web UI | **Added** | `lab.py history [--verdict X]` |
| IOC exports (blocklist/Suricata/STIX) | CAPE, MISP ecosystem | **Added** | In every bundle |
| Sigma/YARA rule generation | Sigma/YARA projects | **Added** | Generated from findings+IOCs in bundle |
| Family/threat tagging | VT, MB, Hybrid | **Added** | From VT label / MB signature+tags / ClamAV |
| URL indicator analysis (offline) | Hybrid, Joe | **Added** | Extract + defang + score; never fetched |
| PDF/Office static indicators | Joe, VMRay | **Added** | JS/OpenAction/embedded files, auto-macros |
| Guest process/file/registry monitor | Noriben/ProcMon, Regshot | **Added** | Guest monitor script on ISO + log parser (process tree, dropped files, persistence diff) |
| Payload carving / unpack-lite | PE-sieve, CAPE | **Added** | Embedded PE, b64/hex decode, nested zip → quarantine, re-checked |
| Memory dump + scan | Volatility, CAPE | **Added** | `memdump` + `memscan`; Volatility hints in `tools` |
| Fake internet | FakeNet-NG, INetSim | **Added** | Built-in mini sinkhole (DNS+HTTP logging); INetSim docs for full sim |
| Local web UI | CAPE, ANY.RUN | **Added** | Localhost-only control panel (`panel`) |
| Tripwire auto-containment | (rare; manual in most) | **Added** | L1 warn / L2 contain / L3 self-destruct |
| Protection-layer grading | VMRay (partial) | **Added** | `layers` pre-flight gate |
| Normal-PC daily-driver mode | VMware/VirtualBox GUI | **Added** | `pc` commands, interlocked from lab mode |
| Tuning presets + sizing intelligence | — | **Added** | `tune` profiles + doctor host checks |
| In-guest API tracing / process tree (kernel monitor) | CAPE monitor, Joe | Roadmap | Needs in-guest agent + hooking; guest monitor covers polling-level view. CAPE connector exists for a separate CAPEv2 host |
| Hypervisor-level agentless introspection | DRAKVUF, VMRay | Roadmap | Needs KVM/Xen VMI; out of VirtualBox/stdlib scope |
| Auto-unpacking / config extraction per family | CAPE signatures | Roadmap | Carving covers generic payloads; family parsers are endless. CAPE connector covers |
| TLS MITM interception | FakeNet-NG (partial), Joe | Roadmap | Cert trust + interception risk; sinkhole logs SNI/HTTP instead |
| Multi-OS guests | CAPE, Joe | Partial | Windows + Linux base images supported; macOS guests not (licensing/hardware) |
| Interactive live session sharing | ANY.RUN | Roadmap | Local GUI + panel cover single-user case |

The CAPE connector (`cape-submit` etc.) already exists for when a
dedicated CAPEv2 + KVM host is available — that's the upgrade path
for kernel-level monitoring, not something to fake in stdlib.
