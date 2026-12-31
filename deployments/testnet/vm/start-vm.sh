#!/usr/bin/env bash
# Starts the test VM on the HOST, as root, only behind the rules of host-guard.sh. Run by
# openinfra-test-vm.service. It touches the VM and the network it is given, and no other.
set -euo pipefail
export LC_ALL=C

BRIDGE=${BRIDGE:?the bridge the VM is on, used by this VM only}
NETWORK=${NETWORK:?the libvirt network of the VM}
VM=${VM:?the libvirt name of the VM}
virsh() { command virsh --connect qemu:///system "$@"; }

for what in "net-info $NETWORK" "dominfo $VM"; do
  read -r info name <<<"$what"
  if ! facts=$(virsh "$info" "$name"); then
    echo "libvirt does not answer for $name" >&2
    exit 1
  fi
  if ! grep -Eq '^Autostart:[[:space:]]+(no|disable)$' <<<"$facts"; then
    echo "libvirt starts $name by itself: turn its autostart off first" >&2
    exit 1
  fi
done
if ! grep -Eq "<bridge name=['\"]${BRIDGE}['\"]" <<<"$(virsh net-dumpxml "$NETWORK")"; then
  echo "$NETWORK is not on the bridge $BRIDGE that the rules name" >&2
  exit 1
fi
rules=$(nft list table inet openinfra_vm_guard) || rules=
if [ "$(grep -Fc "iifname != \"$BRIDGE\" return" <<<"$rules")" != 2 ] ||
  [ "$(grep -Ec 'hook (input|forward) priority' <<<"$rules")" != 2 ]; then
  echo "the host's rules for $BRIDGE are not in place: the VM is not started" >&2
  exit 1
fi

if ! grep -Eq '^Active:[[:space:]]+yes$' <<<"$(virsh net-info "$NETWORK")"; then
  virsh net-start "$NETWORK"
fi
if ! grep -qx running <<<"$(virsh domstate "$VM")"; then
  virsh start "$VM"
fi
