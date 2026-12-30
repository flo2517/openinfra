#!/usr/bin/env bash
# First setup of the test-network VM (level one), run once as root inside the VM,
# after cloud-init. It takes a blank second disk, makes the XFS volume with project
# quotas that Docker's overlay2 needs, installs Docker, the log limits, the address
# pool, and the VM's own firewall. It writes no secret and no key.
#
# Usage (inside the VM):  sudo DATA_DEV=/dev/vdb bash prepare-vm.sh
# Safe to run again: each step checks what is already there.
set -euo pipefail

DATA_DEV=${DATA_DEV:-/dev/vdb}
GATEWAY=${GATEWAY:-192.168.250.1}   # the host's bridge address: DNS and the operator's SSH

if [ "$(id -u)" != 0 ]; then
  echo "run as root (sudo)" >&2
  exit 1
fi
if [ ! -b "$DATA_DEV" ]; then
  echo "$DATA_DEV is not a block device" >&2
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
if ! findmnt -no OPTIONS /srv/docker | tr , '\n' | grep -qx pquota; then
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
usermod -aG docker openinfra 2>/dev/null || true

# 3. SSH: keys only, no root login. The operator logs in as openinfra from the host.
install -d -m 0755 /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/90-openinfra.conf <<'SSHD'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
SSHD
sshd -t
systemctl reload ssh 2>/dev/null || systemctl reload sshd

# 4. The VM's own firewall, in its own table (Docker's rules are not touched).
#    Inbound: SSH and DHCP answers from the host only. Outbound: the host's DNS only
#    to private addresses; the private ranges (the host, the LAN, the other VMs, the
#    ZeroTier range 172.16/12) are refused. Containers are refused the same ranges
#    when they forward to them.
cat > /etc/nftables.conf <<NFT
#!/usr/sbin/nft -f
add table inet openinfra_vm
flush table inet openinfra_vm
table inet openinfra_vm {
  set private_ranges {
    type ipv4_addr; flags interval;
    elements = { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16 }
  }
  chain input {
    type filter hook input priority 0; policy drop;
    iif lo accept
    ct state established,related accept
    ct state invalid drop
    icmp type echo-request accept
    ip saddr $GATEWAY tcp dport 22 accept
    ip saddr $GATEWAY udp sport 67 udp dport 68 accept
  }
  chain output {
    type filter hook output priority 0; policy accept;
    oif lo accept
    ct state established,related accept
    udp dport 67 accept
    ip daddr $GATEWAY udp dport 53 accept
    ip daddr $GATEWAY tcp dport 53 accept
    ip daddr @private_ranges drop
  }
  chain forward {
    type filter hook forward priority 0; policy accept;
    ct state established,related accept
    ip saddr 198.18.0.0/16 ip daddr $GATEWAY udp dport 53 accept
    ip saddr 198.18.0.0/16 ip daddr $GATEWAY tcp dport 53 accept
    ip saddr 198.18.0.0/16 ip daddr @private_ranges drop
  }
}
NFT
nft -c -f /etc/nftables.conf
nft -f /etc/nftables.conf
systemctl enable --now nftables.service

# 5. A marker for the next steps (contains no secret).
install -d -m 0755 /etc/openinfra
date -u +%Y-%m-%dT%H:%M:%SZ > /etc/openinfra/vm-prepared
echo "VM prepared: Docker $(docker info -f '{{.Driver}}') on $(findmnt -no FSTYPE,OPTIONS /srv/docker)"
