#!/usr/bin/env bash
#
# setup-inetsim.sh -- provision an INetSim "fake internet" VM for
# sandbox-lab's simulated-internet network profile.
#
# Run this ONCE, as root, inside the Linux VM you intend to use as the
# fake-internet machine -- NOT inside the victim/malware VM, and not on
# the Windows controller host. That Linux VM should already be:
#   - created via sandbox-lab with `--network simulated-internet` (or
#     `isolated-intnet` -- same VirtualBox internal network under the
#     hood; see docs/SIMULATED_INTERNET.md), so it shares the victim's
#     intnet and has no real internet access itself, and
#   - given a static IP on that internal network (this script does not
#     configure networking for you -- see docs/SIMULATED_INTERNET.md for
#     the netplan/nmcli steps, which vary by distro/version).
#
# What this does:
#   1. Installs INetSim from the distro's package repos (Debian/Ubuntu).
#   2. Writes a malware-lab-tuned /etc/inetsim/inetsim.conf: binds every
#      service to the VM's internal-network IP, answers every DNS query
#      with that same IP (the standard INetSim pattern -- see
#      dns_default_ip in inetsim.conf(5)), starts the common service
#      set, and turns on per-session reports.
#   3. Leaves it to you to actually start inetsim (see the printed
#      instructions at the end) -- this script provisions, it doesn't
#      silently bring up a service that then needs tending.
#
# What this does NOT do: configure the victim VM's DNS/network settings
# (see docs/SIMULATED_INTERNET.md), set up TLS interception for HTTPS
# content inspection (INetSim's own certs just terminate TLS -- see
# PolarProxy if you need to decrypt into a separate HTTPS capture), or
# run INetSim as a persistent systemd service across reboots (it ships
# one; enabling it is an explicit extra step, intentionally not silent).
#
# Usage:
#   sudo ./setup-inetsim.sh <static-ip-on-the-internal-network>
#   sudo ./setup-inetsim.sh 10.60.0.2

set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "Run this as root (sudo ./setup-inetsim.sh <ip>)." >&2
    exit 1
fi

IP="${1:-}"
if [ -z "$IP" ]; then
    echo "Usage: $0 <static-ip-on-the-internal-network>" >&2
    echo "Example: $0 10.60.0.2" >&2
    exit 1
fi

if ! command -v apt-get >/dev/null 2>&1; then
    echo "This script expects a Debian/Ubuntu base (apt-get not found)." >&2
    echo "INetSim is packaged for Debian/Ubuntu; on another distro, install" >&2
    echo "from source per inetsim.org's own instructions, then adapt the" >&2
    echo "inetsim.conf block this script writes." >&2
    exit 1
fi

echo "== Installing INetSim =="
apt-get update -qq
apt-get install -y inetsim

CONF=/etc/inetsim/inetsim.conf
if [ ! -f "$CONF" ]; then
    echo "Expected $CONF after install but it's missing -- aborting." >&2
    exit 1
fi
cp "$CONF" "${CONF}.sandbox-lab.bak.$(date +%s)"
echo "Backed up existing config before overwriting."

echo "== Writing $CONF =="
cat > "$CONF" <<EOF
# Written by sandbox-lab's scripts/setup-inetsim.sh -- see
# docs/SIMULATED_INTERNET.md for the full setup this belongs to.
# Full option reference: man inetsim.conf

# Bind every service to this VM's static IP on the shared internal
# network -- NOT 0.0.0.0. The internal network has no other traffic on
# it besides the victim VM(s), so there's no reason to bind wider, and
# binding only here makes it obvious in \`ss -tlnp\` what's actually
# listening on the fake-internet interface.
service_bind_address $IP

# The core services most malware dynamic-analysis actually needs:
# DNS so lookups resolve, HTTP(S)/FTP/SMTP(S)/POP3(S) so the common
# C2/exfil/beacon patterns get *something* to talk to instead of a
# connection refused. Commented-out extras below are easy to turn on
# if a sample needs them (see inetsim.conf(5) for the full service list:
# also tftp, ntp, irc, finger, syslog, time/daytime/echo/discard/quotd/
# chargen, dummy_tcp/dummy_udp for anything with no dedicated service).
start_service dns
start_service http
start_service https
start_service ftp
start_service ftps
start_service smtp
start_service smtps
start_service pop3
start_service pop3s
# start_service irc
# start_service ntp
# start_service tftp

# This is the actual trick that makes "fake internet" work: answer
# EVERY DNS query -- whatever domain was asked for -- with this VM's
# own IP. The victim's malware resolves evil-c2.example, gets $IP back,
# and connects here instead of nowhere. (inetsim.conf(5): dns_default_ip)
dns_default_ip $IP

# Write a per-session summary report on shutdown (connections seen,
# protocols, requested URLs/hosts) -- the first thing worth reading
# after a run, in /var/log/inetsim/report/ by default.
create_reports yes
EOF

echo
echo "== Done =="
echo "INetSim is installed and configured to answer as $IP."
echo
echo "To run it in the foreground for a single analysis session (recommended --"
echo "see this project's SECURITY.md stance on not silently leaving services"
echo "running longer than an analysis needs):"
echo "  sudo inetsim"
echo
echo "To run it as a background systemd service instead (only if you actually"
echo "want it always-on across victim VM runs):"
echo "  sudo systemctl enable --now inetsim"
echo
echo "Next: point the victim VM's DNS at $IP -- see docs/SIMULATED_INTERNET.md"
echo "for the exact Windows/Linux steps, then verify with nslookup from inside it."
