# Simulated internet for the `simulated-internet` network profile

This walks through actually wiring up the pattern the `simulated-internet`
network profile (`network_profiles.py`) is named for: a victim VM that
gets DNS/HTTP/HTTPS/etc. responses that *look* like the internet, with no
real egress at any point. This is the standard setup described in
Practical Malware Analysis, FLARE's own FakeNet-NG write-ups, and
INetSim's own documentation — two services do the actual simulating
(INetSim or FakeNet-NG); this project's job is only to get the networking
and VM lifecycle right around them.

Two ways to do it, pick one:

- **INetSim** — runs on a *separate* Linux VM, so it can sit on the same
  internal network as one or more victim VMs and answer for all of them.
  This is the setup sandbox-lab actively helps with (`scripts/setup-inetsim.sh`,
  below).
- **FakeNet-NG** — runs *on* the victim machine itself (Windows or Linux),
  so there's no second VM, but it only covers that one machine and you
  have to stop it before snapshotting a "clean" state. See the FakeNet-NG
  section at the end.

## Option A: INetSim on a second VM (recommended for repeated runs)

### 1. Create both VMs on the same internal network

```powershell
# The fake-internet VM. Use whatever Linux base image you've already
# prepared (see README's "Prepare a base VM once" for Guest Additions etc.)
python lab.py create --name inetsim --os ubuntu --network simulated-internet

# The victim VM -- same network name, so they can see each other.
python lab.py create --name victim --os win11 --network simulated-internet
```

Both land on VirtualBox's internal network named by `config.json`'s
`internal_network` (default `sandbox-net`) — `simulated-internet` and
`isolated-intnet` use the exact same `intnet` NIC mode under the hood (see
`network_profiles.py`); `simulated-internet` just names the intent so it
shows up correctly in `report`/`status`/audit output instead of as an
ambiguous "isolated-intnet".

### 2. Give the INetSim VM a static IP on that network

This part is plain OS networking, not something `lab.py` does for you —
the exact steps depend on your Ubuntu version. For modern Ubuntu Server
(netplan):

```yaml
# /etc/netplan/01-sandbox-net.yaml inside the SL-inetsim guest
network:
  version: 2
  ethernets:
    enp0s3:               # check `ip link` for the actual interface name
      addresses: [10.60.0.2/24]
```

```bash
sudo netplan apply
```

Pick any private range not used elsewhere on this host; this walkthrough
uses `10.60.0.2` throughout.

### 3. Run the setup script inside the INetSim VM

Copy `scripts/setup-inetsim.sh` into the VM (shared folder, scp over a
temporary NAT adapter you remove afterward, or a USB-less transfer method
of your choice — the internal network itself has no route to the host),
then:

```bash
sudo bash ./setup-inetsim.sh 10.60.0.2
```

This installs INetSim, writes an `/etc/inetsim/inetsim.conf` that binds
every service to `10.60.0.2` and answers *every* DNS query with that same
IP (the actual mechanism that makes this work — see `dns_default_ip` in
`inetsim.conf(5)`), and leaves starting the service to you:

```bash
sudo inetsim                      # foreground, for one analysis session
# or
sudo systemctl enable --now inetsim   # background, always-on
```

### 3a. Or control it remotely with `lab.py inetsim` (optional)

**Read this first — the obvious setup does not work.** The INetSim VM's
internal-network address (`10.60.0.2` in this walkthrough) is only
reachable from other VMs on that same internal network. The host has
**no route onto an `intnet`** — that's the point of it — so SSH from
the host to `10.60.0.2` will simply time out. For `lab.py inetsim` to
reach the VM, one of these has to be true:

- **Second NIC, host-only (the practical option):** add a second
  network adapter to the INetSim VM only, attached to a VirtualBox
  **host-only** network, and give it a static IP on that network. SSH
  then goes to that host-only address, while INetSim keeps serving
  DNS/fake services on `10.60.0.2` to the victim. ⚠️ That second NIC
  must be host-only **only** — never bridged to your real LAN and
  never NAT/internet-facing. A bridged or NAT adapter on the
  fake-internet VM would give anything that compromises it (or
  misroutes through it) a path to your real network, undoing the
  isolation this whole setup exists for. Victim VMs never get this
  second NIC.
- **No SSH at all:** drive the VM from its VirtualBox console, or via
  `VBoxManage guestcontrol` if Guest Additions are installed in the
  INetSim VM (acceptable there — it's your service VM, not a victim).
  `lab.py inetsim` itself only speaks SSH, so with this option you run
  the `systemctl` commands by hand.

With the host-only NIC in place, set up SSH key-based auth from the
controller to that address (`ssh-copy-id` or equivalent — this project
doesn't manage keys for you), add the **host-only** address (not
`10.60.0.2`) to `config.json`, and `lab.py inetsim` drives the same
systemd unit over SSH:

```json
{
  "inetsim_host": "<the INetSim VM's host-only IP>",
  "inetsim_ssh_user": "root",
  "inetsim_ssh_key": null
}
```

```powershell
python lab.py inetsim start           # sudo systemctl start inetsim, over SSH
python lab.py inetsim status          # systemctl is-active inetsim
python lab.py inetsim stop
# or override config.json per-call:
python lab.py inetsim start --host <host-only-ip> --user analyst --key C:\keys\inetsim_id_ed25519
```

This is deliberately thin — a direct `ssh ... sudo systemctl <action>
inetsim` and nothing more (`BatchMode=yes`, so it fails fast with a
clear error instead of hanging on a password prompt if key auth isn't
already set up). One consequence: because SSH is non-interactive,
`sudo` inside the VM must not prompt either — the SSH user needs
**passwordless sudo for those `systemctl` commands** (a narrow
`sudoers` rule for `systemctl start/stop inetsim`, or log in as root),
or `start`/`stop` will hang/fail on a password prompt nobody can
answer. It doesn't install SSH, generate keys, or manage `known_hosts`
for you; it also doesn't replace the agent-based control CAPEv2 has
for its own guests — this is specifically for the one auxiliary
service VM this project's setup script provisions, not a general
remote-exec framework.

Verified locally: `inetsim --config /etc/inetsim/inetsim.conf` parses the
generated config successfully and brings its DNS listener up bound to the
configured address — confirmed by running it end-to-end during this
project's own testing. (The script's inline comments explain each
setting; `man inetsim.conf` has the full option reference if you need to
tune anything further, like adding `irc`, `ntp`, or `tftp`.)

### 4. Point the victim VM's DNS at the INetSim VM

**Windows victim** (PowerShell, run inside the guest):

```powershell
Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses 10.60.0.2
```

**Linux victim**:

```bash
sudo resolvectl dns eth0 10.60.0.2    # systemd-resolved
# or edit /etc/resolv.conf directly on older setups
```

### 5. Verify, then snapshot the victim VM's "clean" state

From inside the victim VM:

```powershell
nslookup anything-at-all.example.com    # should resolve to 10.60.0.2
curl http://anything-at-all.example.com # should get INetSim's fake HTML back
```

Once that works, you can snapshot this victim (`lab.py snapshot`) so
`restore` on **this clone** returns it to the DNS-configured state.
But be clear about what that does *not* do: snapshotting a victim clone
does not make future `lab.py create` runs inherit the DNS setting —
`create` clones the **base VM's** snapshot, not this clone. To have
every new victim start already pointed at the fake internet, configure
the DNS server in the base image itself (boot the base VM, set DNS to
`10.60.0.2`, shut down, retake its `clean` snapshot), or redo the DNS
change per clone.

### What this doesn't cover

- **HTTPS content inspection**: INetSim terminates TLS with its own
  cert, so connections succeed, but if you need to *decrypt and inspect*
  the HTTPS payload in your packet capture (`lab.py capture-start`), pair
  INetSim with a TLS-terminating proxy like PolarProxy in front of it —
  that's a separate, optional piece this project doesn't set up.
- **Reaching real-looking responses for a specific protocol/sample**:
  INetSim's defaults are generic fake files/banners. If a sample needs a
  very specific HTTP response to keep progressing, INetSim supports
  custom fake files and static DNS mappings (`dns_static`,
  `http_fakefile`) — see `man inetsim.conf`.
- **Running INetSim itself from `lab.py`**: deliberately out of scope.
  INetSim is a full service with its own lifecycle (start/stop/logs);
  this project manages VirtualBox VMs, not services inside guests it has
  no in-guest agent to talk to (same reasoning as `docs/TELEMETRY.md`'s
  P4 — anything that has to run and be managed *inside* a guest or on a
  separate host is out of scope for a VBoxManage-only controller).

## Option B: FakeNet-NG on the victim machine itself

FakeNet-NG runs directly on the machine whose traffic you want to fake —
usually the victim VM — rather than needing a second VM. Use this when
you want a quick one-off capture without standing up INetSim, or when
you're analyzing on a single Windows machine and don't want a second VM
at all.

Setup is a few verified commands (from FakeNet-NG's own project README):

- **Windows**: download the compiled release from the project's GitHub
  releases page and run `fakenet.exe` as Administrator — no install step.
- **Linux**: `git clone` the source, install its Python dependencies, free
  port 53 first since `systemd-resolved` usually already holds it
  (`sudo systemctl stop systemd-resolved`), then run `fakenet` from a
  privileged shell.

This project does not ship a customized FakeNet-NG config — its own
default `configs/default.ini` already covers the common HTTP/HTTPS/DNS/
generic-listener cases reasonably well, and guessing at specific option
names here rather than pointing you at the real, versioned config
shipped with the tool would risk handing you something subtly wrong.
Tune FakeNet-NG's own config file for anything a sample specifically
needs (a particular port, a custom response) per its own documentation.

Because FakeNet-NG runs *on* the victim, remember to stop it
(`Ctrl+C`, or kill the process) before taking a `clean` snapshot of that
VM, the same way you wouldn't want to snapshot CAPE's in-guest agent
mid-analysis.
