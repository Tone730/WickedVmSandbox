# Does this actually run real VMs? Yes. Here's exactly how.

Short answer: **sandbox-lab is a Python controller that drives Oracle
VirtualBox.** It does not emulate or fake anything. Every
`lab.py create` / `start` / `stop` / `snapshot` / `destroy` is a real
subprocess call to `VBoxManage`, VirtualBox's command-line tool.
Running VMs appear in VirtualBox's own Manager window exactly as if you
had made them by hand through the GUI — because that's what happened,
you just scripted it.

This doc walks through what you install, what runs, and what you see
on screen at each step.

## The architecture, in one diagram

```
                                                           ┌───────────────────────────┐
                                                           │  real Windows 11 VM       │
   ┌──────────────┐       ┌──────────────┐       ┌──────▶  │  (its own desktop, apps,  │
   │              │       │ VBoxManage   │       │         │  installer, you can log   │
   │  lab.py      │──────▶│ CLI          │──────▶│         │  in, run things, etc.)    │
   │  (Python     │ shell │ (ships with  │ RPC   │         └───────────────────────────┘
   │   controller)│       │  VirtualBox) │       │
   │              │       │              │       │         ┌───────────────────────────┐
   └──────────────┘       └──────────────┘       │         │  real Ubuntu VM           │
                                                 ├──────▶  │  (its own desktop, ...)   │
                                                 │         └───────────────────────────┘
                                                 │
                                                 │         ┌───────────────────────────┐
                                                 └──────▶  │  real Windows 10 VM       │
                                                           │  (its own desktop, ...)   │
                                                           └───────────────────────────┘
                                                           Oracle VirtualBox hypervisor
```

`lab.py` owns the **policy**: naming prefix (`SL-*`), hardening flags,
network profile (`isolated-intnet` by default → no host or internet
access), clipboard/USB/drag-and-drop disabled, snapshot-and-restore
discipline, audit log of everything that happened, safety interlocks
so `panic` / `gc` / `tripwire` can only ever touch `SL-*` VMs and
never your personal VMs.

VirtualBox owns the **execution**: the actual x86 VM running a real
Windows/Linux kernel on real virtualized hardware, with its own CPU
time, RAM, disk, NIC. Standard Oracle VirtualBox — same thing you'd
use if you installed it manually from virtualbox.org.

## What you install

Two things, both free, both from vendors (not from this repo):

1. **Oracle VirtualBox** — the actual hypervisor. Downloads at
   <https://www.virtualbox.org/wiki/Downloads>. ~150 MB installer.
2. **A Windows 10/11 or Ubuntu ISO** — to install once in a VirtualBox
   VM, then snapshot it as your `clean` base image. Windows 11 is
   `~5.5 GB` from microsoft.com; Ubuntu Desktop is `~5 GB` from
   ubuntu.com. Microsoft also publishes free "Evaluation" Windows ISOs
   if you don't want to use a paid key for a throwaway lab VM.

That's it. `lab.py` is pure Python stdlib — no pip install. The
standalone `lab.exe` from the Releases page bundles Python too, so on
a fresh machine you just need VirtualBox + the ISO.

## End-to-end: what you actually do, and what you actually see

### Step 1. Install VirtualBox, build a base VM once

In the VirtualBox GUI (not sandbox-lab, just vanilla VirtualBox):

1. New → Windows 11 → attach your Win11 ISO → install Windows normally
   (~30–60 min, same as any Windows install). Name the VM
   **`Win11Base`** exactly, because that name is what `lab.py` will
   clone from.
2. When the install finishes and you're sitting at a fresh Windows
   desktop, in VirtualBox Manager right-click the VM → Snapshots →
   Take → name it **`clean`** exactly.
3. Shut the VM down.

That base VM is reusable forever — sandbox-lab never touches it; it
only clones FROM it.

### Step 2. Tell sandbox-lab about the base

```powershell
.\lab.exe doctor
```

Output (on a fresh Windows machine with VirtualBox installed):

```
Python: 3.12.3
VBoxManage: C:\Program Files\Oracle\VirtualBox\VBoxManage.exe
7.0.14r161095
Keep VirtualBox current: hypervisor escapes are patched in point
releases -- check virtualbox.org downloads monthly (doctor cannot
check online for you).
Registered VMs: 1
Default base VM present: True
```

"Registered VMs: 1" means VirtualBox reports one VM registered --
that's your `Win11Base`. "Default base VM present: True" means
sandbox-lab found it and is ready to clone from it.

### Step 3. Create a disposable analysis VM

```powershell
.\lab.exe create test1
```

What runs under the hood (visible verbatim via `.\lab.exe --dry-run create test1`):

```
+ VBoxManage clonevm Win11Base --name SL-test1 --register --snapshot clean --options Link
+ VBoxManage modifyvm SL-test1 --cpus 2 --memory 2048 --clipboard-mode disabled --clipboard-file-transfers disabled --drag-and-drop disabled --audio-enabled off --usb-ohci off --usb-ehci off --usb-xhci off
+ VBoxManage modifyvm SL-test1 --macaddress1 auto
+ VBoxManage modifyvm SL-test1 --nic1 intnet --intnet1 sandbox-net
Created SL-test1 (isolated-intnet, 2 CPU, 2048 MB, purpose=analysis)
```

Those are **real VBoxManage commands against the real hypervisor**:

- `clonevm --options Link` makes a **VirtualBox linked clone** of
  your `Win11Base` from the `clean` snapshot. Linked = only the diff
  is stored, so it takes seconds and ~50 MB instead of minutes and
  40 GB. Standard VirtualBox feature.
- `modifyvm --clipboard-mode disabled --drag-and-drop disabled ...`
  turns off every host↔guest data channel. If you open this VM in
  VirtualBox GUI and look at Settings → Shared Clipboard, it will
  literally say "Disabled" — the setting the API just set.
- `--nic1 intnet --intnet1 sandbox-net` plugs the VM's virtual NIC
  into an isolated internal network with no host and no internet
  reachability.

After the command completes, **open the VirtualBox Manager window**
yourself and you will see a new entry named `SL-test1` right below
your `Win11Base`. Its Settings → System will show 2 CPU, 2048 MB.
Its Settings → Network will show "Internal Network: sandbox-net."
It's a real VM, the exact same kind of entity as the one you built
by hand in step 1.

### Step 4. Start it and see the desktop

```powershell
.\lab.exe start test1 --gui
```

What runs:
```
+ VBoxManage startvm SL-test1 --type gui
```

A **VirtualBox window pops open on your screen** showing Windows 11
booting inside it. You click into the window, log in, open Explorer,
open Notepad, open Chrome — it's a real Windows 11 desktop, running
on a real virtualized CPU, in its own VM. Nothing fake here; this is
the native VirtualBox GUI showing you the VM's actual framebuffer.

Headless alternative (no window, useful on a server) is
`.\lab.exe start test1` without `--gui`, in which case VirtualBox
runs the VM in the background and you connect to it over RDP via
`.\lab.exe vrde test1 on` → then any RDP client → `localhost:3389`.

### Step 5. Attach a sample as a read-only CD, work with it

```powershell
.\lab.exe transfer-in C:\Downloads\something.exe test1
```

This builds a real **ISO 9660 / Joliet .iso** containing your file
(plus a `README.TXT` with its SHA-256 and the filename it was
transferred under), attaches it to the VM's virtual optical drive,
and logs the transfer. Inside the guest Windows desktop, you see a
new CD/DVD drive appear with your file sitting on it, read-only. You
double-click into the DVD, drag the file to the guest desktop
yourself, and run it there. Nothing on the host ever executed it;
there's no shared folder in either direction, no clipboard, no
drag-and-drop.

### Step 6. Blow the VM away when done

```powershell
.\lab.exe stop test1               # ACPI power-off (or --hard to force)
.\lab.exe restore test1 clean      # roll back to the clean snapshot
.\lab.exe destroy test1            # permanently delete
.\lab.exe panic                    # emergency: force-poweroff EVERY SL-* VM
```

What these run (dry-run output), real VBoxManage again:

```
+ VBoxManage controlvm SL-test1 acpipowerbutton
+ VBoxManage snapshot SL-test1 restore clean
+ VBoxManage unregistervm SL-test1 --delete
+ VBoxManage controlvm SL-test1 poweroff
```

`destroy` is permanent, so the controller refuses to touch anything
that doesn't start with your configured `vm_prefix` (default `SL-`)
— your `Win11Base`, your personal VMs, anything else is
categorically off-limits. The safety checks are in `require_safe_name`
in `lab.py` and covered by `tests/test_lab.py::SafetyTests`.

## What sandbox-lab's own UI (the dashboard, triage report) adds

Those are **in addition to** the real VirtualBox GUI, not instead of
it. The dashboard shows cross-VM status at a glance (which VMs are
running / flagged / what network they're on / evidence-store size)
plus an audit timeline — stuff VirtualBox Manager doesn't surface.
The triage report (`lab.py triage --html`) is for a specific file
analysis workflow where you want a themed verdict page you can
save or share, separate from any VM activity.

Both are standalone HTML pages served from sandbox-lab's own state.
They are **not** the VM. The VM is the thing with a Windows desktop
inside VirtualBox's own window.

## What this project does NOT do

- **Not a hypervisor.** It doesn't execute guest code itself. All
  virtualization is VirtualBox/KVM.
- **Not a web app.** The dashboard is a self-contained HTML file
  rendered from local state, not a service. There's no server to
  attack.
- **Not a Windows ISO provider.** You have to bring your own OS
  install media (free from microsoft.com / ubuntu.com).
- **Not a CAPEv2 replacement** for high-risk hostile code. See
  `SECURITY.md`: that goes on separate physical hardware with
  CAPEv2 + KVM, not here.

## TL;DR

If you install VirtualBox, build a `Win11Base` with a `clean`
snapshot, and run `lab.py create test1 && lab.py start test1 --gui`,
a real Windows 11 VM pops open on your screen. `lab.py` is the
scripting layer that makes doing this (and the hundred related
safety/isolation/triage/report things) one command instead of
dozens of GUI clicks.
