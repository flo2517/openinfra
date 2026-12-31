#!/usr/bin/env bash
# First setup of the test-network VM (level one), run once as root inside the VM,
# after cloud-init. It takes a blank second disk, makes the XFS volume with project
# quotas that Docker's overlay2 needs, installs Docker, the log limits, the address
# pool, and the VM's own firewall. It writes no secret and no key.
#
# Usage (inside the VM):
#   sudo DATA_DEV=/dev/vdb HOST_ADDRESSES="203.0.113.7" bash prepare-vm.sh
# HOST_ADDRESSES: the public IPv4 addresses the host answers on, separated by spaces.
# Safe to run again: each step checks what is already there. Docker is restarted, so the
# containers stop for a moment.
#
# This firewall is a second line only: root in the VM can remove it, and a provider's Agent
# is as strong as root. The host must refuse the same traffic itself: host-guard.sh, run on
# the host before this VM runs anything.
set -euo pipefail

DATA_DEV=${DATA_DEV:-/dev/vdb}
GATEWAY=${GATEWAY:-192.168.250.1}   # the host's bridge address: DNS and the operator's SSH
HOST_ADDRESSES=${HOST_ADDRESSES:?the public IPv4 addresses of the host, separated by spaces}

# The mount options of a volume, one per line, on stdin: true when project quotas are on.
# XFS writes the option as prjquota in the mount table, whatever the fstab says, so both
# spellings count. Kept as a function so that deployments/testnet/vm/test-mount-check.sh
# can test it.
project_quota_on() {
  tr , '\n' | grep -qxE 'pquota|prjquota'
}

if [ "$(id -u)" != 0 ]; then
  echo "run as root (sudo)" >&2
  exit 1
fi
if [ ! -b "$DATA_DEV" ]; then
  echo "$DATA_DEV is not a block device" >&2
  exit 1
fi

for address in $GATEWAY $HOST_ADDRESSES; do
  if ! [[ $address =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
    echo "$address is not an IPv4 address" >&2
    exit 1
  fi
done
# The interface that leaves the VM. The firewall is written on it, so it holds for every
# container network, whatever its addresses are.
UPLINK=$(ip -4 -o route get "$GATEWAY" | sed -n 's/.* dev \([^ ]*\).*/\1/p')
if ! [[ $UPLINK =~ ^e[a-z0-9]+$ ]]; then
  echo "the interface towards $GATEWAY is '$UPLINK': expected the VM's Ethernet interface" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq docker.io xfsprogs nftables ca-certificates curl

# 1. Data disk: XFS with project quotas, mounted on /srv/docker. A blank disk is formatted;
#    a disk that already holds another filesystem is refused.
if ! blkid -s TYPE -o value "$DATA_DEV" >/dev/null 2>&1; then
  mkfs.xfs -q "$DATA_DEV"
fi
if [ "$(blkid -s TYPE -o value "$DATA_DEV")" != xfs ]; then
  echo "$DATA_DEV holds something other than XFS: refusing" >&2
  exit 1
fi
UUID=$(blkid -s UUID -o value "$DATA_DEV")
install -d -m 0755 /srv/docker
if ! grep -q "UUID=$UUID " /etc/fstab; then
  echo "UUID=$UUID /srv/docker xfs defaults,pquota 0 2" >> /etc/fstab
fi
if ! mountpoint -q /srv/docker; then
  mount /srv/docker
fi
if ! findmnt -no OPTIONS /srv/docker | project_quota_on; then
  echo "pquota is not active on /srv/docker: the disk quota cannot be enforced" >&2
  exit 1
fi

# 2. Docker: overlay2 on that volume, classic snapshotter (the containerd image store
#    ignores the quota), log limits (section 1.3), and address pools that stay out of the
#    private ranges the firewall below refuses (198.18.0.0/15 is for benchmarks).
systemctl stop docker.socket docker.service 2>/dev/null || true
install -d -m 0755 /etc/docker
cat > /etc/docker/daemon.json <<'JSON'
{
  "data-root": "/srv/docker/data",
  "storage-driver": "overlay2",
  "features": {"containerd-snapshotter": false},
  "log-driver": "json-file",
  "log-opts": {"max-size": "10m", "max-file": "3"},
  "bip": "198.18.0.1/24",
  "default-address-pools": [{"base": "198.18.0.0/16", "size": 24}]
}
JSON
systemctl enable --now docker.service
if [ "$(docker info -f '{{.Driver}}')" != overlay2 ]; then
  echo "Docker does not use overlay2" >&2
  exit 1
fi
usermod -aG docker openinfra   # the operator's account, which already has sudo

# 3. SSH: keys only, no root login. The operator logs in as openinfra from the host.
install -d -m 0755 /etc/ssh/sshd_config.d
# sshd keeps the FIRST value it reads, and cloud-init may write 50-cloud-init.conf.
cat > /etc/ssh/sshd_config.d/00-openinfra.conf <<'SSHD'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
SSHD
install -d -m 0755 /run/sshd
sshd -t
for setting in 'passwordauthentication no' 'kbdinteractiveauthentication no' 'permitrootlogin no'; do
  if ! sshd -T | grep -x "$setting" >/dev/null; then
    echo "sshd does not apply '$setting'" >&2
    exit 1
  fi
done
systemctl reload ssh 2>/dev/null || systemctl reload sshd

# 4. The VM's own firewall, in its own table (Docker's rules and the Agent's isolation table
#    are not touched).
#    Inbound: SSH and DHCP answers from the host only; no new connection from outside reaches
#    a container. Outbound: the host's DNS is the only private address; the private ranges
#    (the host, the LAN, the other VMs, a VPN's range) and the host's public addresses are
#    refused, for the VM and for every container, whatever source address it writes.
#    IPv6 does not leave the VM.
cat > /etc/nftables.conf <<NFT
#!/usr/sbin/nft -f
add table inet openinfra_host
delete table inet openinfra_host
table inet openinfra_host {
  set refused {
    type ipv4_addr; flags interval; auto-merge;
    elements = { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 224.0.0.0/4, 240.0.0.0/4, ${HOST_ADDRESSES// /, } }
  }
  chain input {
    type filter hook input priority 0; policy drop;
    iif lo accept
    ct state established,related accept
    ct state invalid drop
    icmp type echo-request accept
    iifname "$UPLINK" ip saddr $GATEWAY tcp dport 22 accept
    iifname "$UPLINK" ip saddr $GATEWAY udp sport 67 udp dport 68 accept
  }
  chain output {
    type filter hook output priority 0; policy accept;
    oifname != "$UPLINK" accept
    ct state established,related accept
    udp sport 68 udp dport 67 accept
    ip daddr $GATEWAY meta l4proto { tcp, udp } th dport 53 accept
    ip daddr @refused drop
    meta nfproto ipv6 drop
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    iifname "$UPLINK" drop
    oifname != "$UPLINK" accept
    ip daddr $GATEWAY meta l4proto { tcp, udp } th dport 53 accept
    ip daddr @refused drop
    meta nfproto ipv4 accept
  }
}
NFT
nft -c -f /etc/nftables.conf
# The packaged unit empties every table when it stops, Docker's and the Agent's isolation included.
install -d -m 0755 /etc/systemd/system/nftables.service.d
cat > /etc/systemd/system/nftables.service.d/openinfra.conf <<'UNIT'
[Service]
ExecStop=
UNIT
systemctl daemon-reload
systemctl enable nftables.service
systemctl restart nftables.service

# 5. A marker for the next steps (contains no secret).
install -d -m 0755 /etc/openinfra
date -u +%Y-%m-%dT%H:%M:%SZ > /etc/openinfra/vm-prepared
echo "VM prepared: Docker $(docker info -f '{{.Driver}}') on $(findmnt -no FSTYPE,OPTIONS /srv/docker)"
