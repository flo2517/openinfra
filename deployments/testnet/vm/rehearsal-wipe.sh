#!/usr/bin/env bash
# Removes everything a rehearsal put on the test VM: its containers and volumes, the Agent, every
# key and state folder, the sources, the build caches and the build swap file. Run as root inside
# the VM, once the rehearsal has ended. It ends with a check, and fails when something is left.
#
# It never runs on another machine, nor on the real network: it wants the marker of prepare-vm.sh,
# the VM's own address, the VM's Docker, and /etc/openinfra/rehearsal-only. The operator makes that
# last file before the first key of a rehearsal, and never for a network that must last:
#   sudo touch /etc/openinfra/rehearsal-only
#
# It keeps what prepare-vm.sh set up (the XFS volume and its quota, Docker's configuration, the
# firewall, sshd), the operator's ~/.ssh, and the images named in KEEP_IMAGES.
#
# Usage (inside the VM), the images to keep separated by spaces, or "" for none:
#   sudo CONFIRM_WIPE=yes KEEP_IMAGES="openinfra-node:testnet" bash rehearsal-wipe.sh
#
# On a virtual disk an overwrite does not reach every copy of a block. The keys are gone for good
# only once the disk is destroyed, so no key of a rehearsal is ever used again.
set -euo pipefail
cd /

# The one system file the final check may keep: the key of the fwupd package, installed by
# prepare-vm.sh, not written by a rehearsal. Exactly this path, a regular file owned by root; any
# other path, even with the same name, still stops the check.
SYSTEM_KEY=/var/lib/fwupd/pki/secret.key
keep_system_file() {
  local path
  while IFS= read -r path; do
    [ -n "$path" ] || continue
    if [ "$path" = "$SYSTEM_KEY" ] && [ -f "$path" ] && [ ! -L "$path" ] && [ "$(stat -c '%u' "$path")" = 0 ]; then
      echo "system file, kept: $path" >&2
    else
      printf '%s\n' "$path"
    fi
  done
}

# The whole script is one function, read before it starts: the wipe also overwrites this file, and
# bash reads a script again from the disk while it runs.
main() {
VM_ADDRESS=192.168.250.10
OPERATOR_HOME=/home/openinfra
DOCKER_ROOT=/srv/docker/data

stop() { echo "rehearsal-wipe: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || stop "run as root (sudo)"
[ "${CONFIRM_WIPE:-}" = yes ] || stop "this deletes the rehearsal's chain, keys and data: set CONFIRM_WIPE=yes to go on"
[ -n "${KEEP_IMAGES+set}" ] || stop 'say which images stay, KEEP_IMAGES="name:tag name:tag", or KEEP_IMAGES="" for none'

# Only this VM, and only a rehearsal.
[ -f /etc/openinfra/vm-prepared ] || stop "this machine was not set up by prepare-vm.sh: nothing is removed"
systemd-detect-virt --vm --quiet || stop "this is not a virtual machine: nothing is removed"
grep -qF " $VM_ADDRESS/" <<<"$(ip -4 -o addr show)" || stop "this machine is not $VM_ADDRESS: nothing is removed"
[ -f /etc/openinfra/rehearsal-only ] || stop "/etc/openinfra/rehearsal-only is missing: this may be the real network, nothing is removed"
# The Docker of this machine, whatever the environment or a Docker context names.
unset DOCKER_HOST DOCKER_CONTEXT
docker() { command docker -H unix:///var/run/docker.sock "$@"; }
[ "$(docker info -f '{{.DockerRootDir}}')" = "$DOCKER_ROOT" ] || stop "Docker's data is not in $DOCKER_ROOT: nothing is removed"
for image in $KEEP_IMAGES; do
  docker image inspect "$image" >/dev/null 2>&1 || stop "there is no image $image to keep: nothing is removed"
done

agents() { pgrep -f '(^|/)(openinfra-agent|agent-cli)( |$)' || true; }

# 1. The Agent and its network watch first: they would start containers and write their state again.
mapfile -t units < <(systemctl list-unit-files --no-legend 'openinfra*.service' | cut -d' ' -f1)
for unit in "${units[@]}"; do
  systemctl disable --now "$unit"
  rm -f -- "/etc/systemd/system/$unit"
  rm -rf -- "/etc/systemd/system/$unit.d"
done
systemctl daemon-reload
agents | xargs -r kill
for _ in $(seq 1 30); do
  [ -n "$(agents)" ] || break
  sleep 1
done
agents | xargs -r kill -9

# 2. Every container, volume and network of this Docker.
for id in $(docker ps -aq); do docker rm -f -v "$id" >/dev/null; done
for volume in $(docker volume ls -q); do docker volume rm -f "$volume" >/dev/null; done
docker network prune -f >/dev/null

# 3. Images: only the named ones stay. The build cache goes.
while read -r reference; do
  case " $KEEP_IMAGES " in *" $reference "*) continue ;; esac
  docker image rm -f "$reference" >/dev/null
done < <(docker image ls --format '{{.Repository}}:{{.Tag}}' | grep -v '<none>' | sort -u)
docker image prune -f >/dev/null
docker builder prune -af >/dev/null

# 4. Files: the operator's whole home but ~/.ssh, the Agent's folders, and the temporary ones.
#    Small files, which the keys are, are overwritten first. Nothing on another mount is touched.
erase() {
  find "$1" -xdev -type f -size -1024k -exec shred -n 1 {} +
  rm -rf --one-file-system -- "$1"
}
while IFS= read -r -d '' path; do
  erase "$path"
done < <(
  find "$OPERATOR_HOME" -mindepth 1 -maxdepth 1 ! -name .ssh -print0
  find /tmp /var/tmp -mindepth 1 -maxdepth 1 ! -name 'systemd-private-*' ! -name 'snap-private-tmp' -print0
  find /var/lib /srv/docker -mindepth 1 -maxdepth 1 -name 'openinfra*' -print0
  find /root -mindepth 1 -maxdepth 1 \( -name '.openinfra*' -o -name .bash_history \) -print0
  find /etc/openinfra -mindepth 1 -maxdepth 1 ! -name vm-prepared ! -name rehearsal-only -print0
)

# 5. The build swap file.
if grep -qx /swapfile <<<"$(swapon --show=NAME --noheadings)"; then
  swapoff /swapfile
fi
rm -f /swapfile
sed -i '\#^/swapfile[[:space:]]#d' /etc/fstab
sync

# 6. The check. Paths only, never a key.
left=$(
  agents | sed 's/^/process /'
  docker ps -aq | sed 's/^/container /'
  docker volume ls -q | sed 's/^/volume /'
  find "$OPERATOR_HOME" -mindepth 1 -maxdepth 1 ! -name .ssh
  find /etc/systemd/system /srv/docker -maxdepth 1 -name 'openinfra*'
  # Wherever else a rehearsal wrote: node keys, keystores, seeds, Agent states, private keys.
  find / /srv/docker -xdev \
    \( -path /proc -o -path /sys -o -path /dev -o -path /usr -o -path /snap -o -path /etc/ssh \
       -o -path /etc/ssl/private -o -path "$DOCKER_ROOT/overlay2" \) -prune -o \
    \( -name '*.mldsa' -o -name node.key -o -name bootnode.key -o -name '.openinfra-state' \
       -o -name '61757261*' -o -name '6772616e*' -o -name keystore \) -print
  find / -xdev \
    \( -path /proc -o -path /sys -o -path /dev -o -path /usr -o -path /snap -o -path /etc/ssh \
       -o -path /etc/ssl/private -o -path /var/lib/cloud \) -prune -o \
    -type f -size -64k -exec grep -lE -e '-----BEGIN [A-Z ]*PRIVATE KEY-----' {} + || true
)
left=$(printf '%s\n' "$left" | keep_system_file || true)
if [ -n "$left" ]; then
  echo "rehearsal-wipe: NOT finished, this is left:" >&2
  sort -u <<<"$left" >&2
  exit 1
fi
rm -f /etc/openinfra/rehearsal-only

echo "rehearsal wiped: Agent, containers, volumes, keys, state, sources, build cache and swap"
echo "images kept:"
docker image ls --format '  {{.Repository}}:{{.Tag}} {{.ID}}'
echo "still in place: the XFS volume and its quota, Docker's configuration, the firewall, sshd"
echo "restart the VM now: it clears the Agent's network rules and what memory still holds"
exit 0
}
main "$@"
