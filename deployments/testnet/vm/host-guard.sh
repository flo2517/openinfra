#!/usr/bin/env bash
# The host's side of the test-network VM (level one), run as root on the HOST, before the VM runs
# anything. What runs in the VM may become root there, so the host refuses by itself: from the
# VM's bridge, only DHCP and DNS reach the host, and nothing reaches a private address or
# another VM. It touches one nftables table of its own and nothing else on the host.
#
# Usage (on the host):  sudo BRIDGE=virbr-testnet bash host-guard.sh
# Remove:               sudo nft delete table inet openinfra_vm_guard
# It must be loaded again after a reboot: run it from the unit or hook that starts the VM's network,
# before the VM starts.
set -euo pipefail

BRIDGE=${BRIDGE:?the bridge the VM is on, used by this VM only}
if ! [[ $BRIDGE =~ ^[a-zA-Z0-9_.-]{1,15}$ ]] || ! [ -d "/sys/class/net/$BRIDGE/bridge" ]; then
  echo "$BRIDGE is not a bridge of this host" >&2
  exit 1
fi

nft -f - <<NFT
add table inet openinfra_vm_guard
delete table inet openinfra_vm_guard
table inet openinfra_vm_guard {
  chain input {
    type filter hook input priority filter - 10; policy accept;
    iifname != "$BRIDGE" return
    ct state established,related accept
    udp dport 67 accept
    meta l4proto { tcp, udp } th dport 53 accept
    drop
  }
  chain forward {
    type filter hook forward priority filter - 10; policy accept;
    iifname != "$BRIDGE" return
    ct state established,related accept
    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } drop
    meta nfproto ipv6 drop
  }
}
NFT
nft list table inet openinfra_vm_guard
