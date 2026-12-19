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

If you'd rather not shell into the INetSim VM by hand every time, set up
SSH key-based auth from the controller to it (`ssh-copy-id` or equivalent —
this project doesn't manage keys for you), add its address to
`config.json`, and `lab.py inetsim` drives the same systemd unit over SSH:

```json
{
  "inetsim_host": "10.60.0.2",
  "inetsim_ssh_user": "root",
  "inetsim_ssh_key": null
}
```

```powershell
python lab.py inetsim start           # systemctl start inetsim, over SSH
python lab.py inetsim status          # systemctl is-active inetsim
python lab.py inetsim stop
# or override config.json per-call:
python lab.py inetsim start --host 10.60.0.2 --user analyst --key C:\keys\inetsim_id_ed25519
```

This is deliberately thin — a direct `ssh ... systemctl <action> inetsim`
and nothing more (`BatchMode=yes`, so it fails fast with a clear error
instead of hanging on a password prompt if key auth isn't already set up).
It doesn't install SSH, generate keys, or manage `known_hosts` for you; it
also doesn't replace the agent-based control CAPEv2 has for its own
guests — this is specifically for the one auxiliary service VM this
project's setup script provisions, not a general remote-exec framework.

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

Once that works, take the victim's `clean` snapshot (`lab.py snapshot`) so
every future `lab.py create`/`restore` for this victim starts already
pointed at the fake internet — you don't want to redo the DNS change by
hand each run.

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
