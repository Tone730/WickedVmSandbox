# Open-source research and feature map

Reviewed 2026-12-10 using project READMEs and GitHub repository metadata.

## Analysis platforms

| Project | Useful capability | Decision |
|---|---|---|
| [CAPEv2](https://github.com/kevoreilly/CAPEv2) | Dynamic API instrumentation, screenshots, PCAP, memory/process dumps, YARA and Suricata classification, unpacking, payload/config extraction, interactive desktop. Current docs recommend KVM. | **Primary high-risk analysis engine.** Do not reinvent its monitor. |
| [DRAKVUF Sandbox](https://github.com/CERT-Polska/drakvuf-sandbox) | Hypervisor-level black-box analysis without an agent in the guest. Requires Intel VT-x/EPT and supports specific host/guest combinations. | Optional stealth-analysis profile on a compatible dedicated host. |
| [Qiling](https://github.com/qilingframework/qiling) | Cross-platform/cross-architecture emulation with detailed hooks, state save/restore, debugging, and hot-patching. | Optional binary-specific emulation, not a substitute for a full Windows malware VM. |
| [PANDA](https://github.com/panda-re/panda) | Architecture-neutral dynamic analysis and record/replay research. | Research plugin for deep reverse engineering, not default due to complexity. |

## Isolation and fast execution

| Project | Capability | Decision |
|---|---|---|
| [QEMU/KVM](https://www.qemu.org/) + [libvirt](https://libvirt.org/) | Hardware virtualization, QCOW2 overlays, snapshots, virtual networks. | Preferred dedicated Linux hypervisor. |
| [Firecracker](https://github.com/firecracker-microvm/firecracker) | Minimal-device KVM microVMs, low overhead, device rate limits, seccomp/jailer. | Future short-lived Linux code-execution worker; not a Windows malware-analysis replacement. |
| [Kata Containers](https://github.com/kata-containers/kata-containers) | Container-like workflows with lightweight VM isolation. | Optional untrusted CI/plugin runner. |
| [gVisor](https://github.com/google/gvisor) | Application-kernel isolation for containers. | Defense-in-depth for compatible services; not equivalent to a VM. |
| [VirtualBox](https://www.virtualbox.org/) | Cross-platform desktop virtualization and linked clones. | Local, lower-risk app-test profile only. |

## Telemetry and detection

| Project | Capability | Decision |
|---|---|---|
| [Tetragon](https://github.com/cilium/tetragon) | eBPF process, syscall, network, file, credential, and privilege observability. | Preferred optional Linux runtime sensor; measure overhead before enabling broad tracing. |
| [Tracee](https://github.com/aquasecurity/tracee) | Linux runtime security and forensic events using eBPF. | Alternative sensor/evaluate against Tetragon; do not run both by default. |
| [osquery](https://github.com/osquery/osquery) | Scheduled SQL-based host state inspection. | Use for low-frequency inventory/drift checks, not as the sole runtime detector. |
| [Wazuh](https://github.com/wazuh/wazuh) | Centralized endpoint/security monitoring. | Optional multi-VM deployment; omit from the lightweight default. |
| [capa](https://github.com/mandiant/capa) | Static capability identification in executable files. | Fast pre-execution triage and report enrichment. |
| [YARA-X](https://github.com/VirusTotal/yara-x) | Rust implementation of YARA pattern matching. | Scan submitted files and extracted artifacts, with curated rules and scoped targets. |

## Network simulation and detection

| Project | Capability | Decision |
|---|---|---|
| [FakeNet-NG](https://github.com/mandiant/flare-fakenet-ng) | Redirects traffic, simulates services, captures packets, produces network-indicator reports. | Run only inside the isolated analysis network. |
| [INetSim](https://www.inetsim.org/) | Simulates common internet services for malware analysis. | Alternative service simulator on the dedicated sensor/router VM. |
| [Suricata](https://github.com/OISF/suricata) | Network IDS/NSM signatures and alerts. | Feed a bounded sensor VM; CAPE can also classify captures with it. |
| [Zeek](https://github.com/zeek/zeek) | Rich network metadata and protocol analysis. | Optional evidence enrichment when Suricata alone is insufficient. |

## Reporting and alerts

| Project | Capability | Decision |
|---|---|---|
| [Apprise](https://github.com/caronc/apprise) | Notifications across many platforms. | Single optional notification adapter. |
| [ntfy](https://github.com/binwiederhier/ntfy) | Simple self-hostable push notifications. | Lightweight alternative to Apprise. |
| [MISP](https://github.com/MISP/MISP) | Threat-intelligence sharing and IOC management. | Optional export after report generation, not required for local tests. |

## Missing features corrected by this design

- **Default deny networking:** no implicit NAT.
- **No inherited host shares:** explicitly remove them from clones.
- **No heavyweight default monitoring stack:** local JSON manifests first; optional sensors later.
- **Evidence is hostile:** PCAPs, dumps, screenshots, and reports are not automatically trusted or copied to a personal desktop.
- **Safe validation:** use a harmless canary, not a real miner.
- **Performance budgets:** linked clones, capped resources, bounded logs/captures, scoped scans, and measured telemetry overhead.
- **Layered analysis:** static triage, dynamic behavior, network evidence, and optional memory analysis rather than filename-only miner rules.
