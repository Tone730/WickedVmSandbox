# Getting the best VM: tuning, sizing, hypervisor tradeoffs

## Tuning presets (`lab.py tune <vm> --profile ...`)

| Setting | performance | balanced | stealth-lab | pc |
|---|---|---|---|---|
| Paravirt provider | Hyper-V | default | **none** | Hyper-V |
| Nested paging | on | on | on | on |
| Large pages | on | — | — | on |
| Graphics | VBoxSVGA 256MB | VBoxSVGA 128MB | VBoxSVGA 64MB | VBoxSVGA 256MB |
| 3D acceleration | on (glitch risk) | off | off | on (glitch risk) |
| Audio | unchanged | unchanged | unchanged | on |
| USB xHCI | unchanged | unchanged | unchanged | on |

All presets also set EFI firmware, IO APIC, PAE/NX, nested-hw-virt
off. Tuning **never** changes shared folders, clipboard, drag-drop,
or networking — isolation settings are not performance settings.

Paravirt tradeoff, plainly: Hyper-V paravirt makes Windows guests
faster (better timers/interrupts) but exposes a hypervisor interface
samples can detect. `stealth-lab` (paravirt none) removes the CPUID
hypervisor leaf — slower, less visible. PC mode wants speed; malware
analysis wants stealth. That's why the defaults differ.

Windows 11 guests want: EFI firmware, TPM 2.0
(`VBoxManage modifyvm <vm> --tpm-type 2.0`), Secure Boot optional,
VBoxSVGA + 128–256MB VRAM, SATA or NVMe storage controller, USB 3.0
xHCI (Extension Pack required for passthrough), HD audio, virtio-net
only where the guest has drivers (Linux yes; Windows needs them
installed). `lab.py doctor` checks host sizing and warns about
snapshot chains.

## Sizing intelligence

`doctor`/`tune` detect host CPUs/RAM/disk (stdlib) and recommend:
guest CPUs ≤ half the host's, guest RAM leaving the host ≥4GB.
Overcommitting makes host and guest both slow and can OOM the host
mid-detonation. Put VM disks on SSD; snapshot chains >5 slow the VM
and eat disk — delete old snapshots or clone fresh to compact.
Snapshot discipline: base `clean`, PC `pc-clean-start` auto-snapshot,
`pc snapshot` before risky installs, one-command `pc restore`.

## Windows host slowdown: Hyper-V / WSL2 / Memory Integrity

If VMs show a green turtle icon or feel slow on Windows, Hyper-V,
WSL2, or Memory Integrity (Core Isolation) is sharing VT-x/AMD-V
with VirtualBox (NEM mode). It works, just slower. Disabling Memory
Integrity restores full speed but reduces host security — a real
tradeoff, your call. Enable VT-x/AMD-V in BIOS/UEFI regardless.

Extension Pack note: it's PUEL-licensed, **not open source**. Needed
for USB 3.0 passthrough and VRDE encryption. Core VirtualBox + this
tool work fully without it.

Guest Additions should match the VirtualBox version; mismatched
additions cause display/clipboard weirdness. Update them in the base
VM, then re-snapshot `clean`.

## Hypervisor comparison (honest)

| | VirtualBox | VMware Workstation (free) | KVM | Hyper-V |
|---|---|---|---|---|
| Cost | Free (core) | Free for personal use | Free | Windows Pro+ |
| Hosts | Win/Mac/Linux | Win/Linux | Linux only | Windows only |
| Scriptable CLI | Excellent (VBoxManage) | vmrun, thinner | libvirt/virsh, excellent | PowerShell, good |
| Performance | Good; weaker with Hyper-V coexisting | Very good | Excellent | Excellent on Windows |
| Snapshots/clones | Linked clones, easy | Good | Good (qcow2) | Checkpoints |
| Malware-lab ecosystem | This tool, INetSim | Moderate | CAPEv2/DRAKVUF native | Limited |
| Weaknesses | 3D glitches, NEM slowdown | Licensing churn, closed | Linux host required | Fights VirtualBox for VT-x |

Why we stay on VirtualBox: cross-platform (Rafael's Windows host +
any Linux analysis box), free core, and VBoxManage makes every action
scriptable/auditable from stdlib Python. When KVM would be better: a
dedicated Linux analysis host running CAPEv2/DRAKVUF (the CAPE
connector already talks to it). When VMware would be better: heavy
3D/gaming guests on Windows. Neither changes the safety model here.
