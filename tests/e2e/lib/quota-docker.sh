#!/usr/bin/env bash
# A separate Docker daemon for suite 93's disk-quota step (ADR-075 Amendment 1).
#
# The runner's own Docker is never touched. This starts a second dockerd whose data root is an XFS
# image mounted with pquota, on its own socket. mdb_quota_docker_stop removes all of it; the suite
# calls it from its EXIT trap, so a failure cleans up too. If the disk cannot be prepared, the start
# function fails with the reason: the suite must never pass with the quota step skipped.

MDB_QUOTA_DIR=""

mdb_quota_docker_start() {
  MDB_QUOTA_DIR="$(mktemp -d)"
  local dir="$MDB_QUOTA_DIR"
  local image="$dir/xfs.img" mnt="$dir/mnt" sock="$dir/docker.sock"
  mkdir -p "$mnt" "$dir/exec"
  if ! truncate -s 4G "$image"; then
    echo "[quota-docker] cannot create the 4 GiB image" >&2
    return 1
  fi
  if ! sudo -n mkfs.xfs -q -f "$image" >/dev/null 2>&1; then
    echo "[quota-docker] mkfs.xfs failed: the runner has no XFS tools" >&2
    return 1
  fi
  if ! sudo -n mount -o loop,pquota "$image" "$mnt" 2>"$dir/mount.err"; then
    echo "[quota-docker] the XFS image cannot be mounted with pquota: $(cat "$dir/mount.err")" >&2
    return 1
  fi
  sudo -n mkdir -p "$mnt/data"
  local save
  for save in iptables-save ip6tables-save; do
    sudo -n "$save" >"$dir/$save.before" 2>/dev/null || : >"$dir/$save.before"
  done
  sudo -n dockerd --data-root "$mnt/data" --exec-root "$dir/exec" \
    --pidfile "$dir/dockerd.pid" --host "unix://$sock" >"$dir/dockerd.log" 2>&1 &
  local i
  for i in $(seq 1 60); do
    if [ -S "$sock" ] && DOCKER_HOST="unix://$sock" docker info >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  if ! DOCKER_HOST="unix://$sock" docker info >/dev/null 2>&1; then
    echo "[quota-docker] the separate daemon did not start; see $dir/dockerd.log" >&2
    return 1
  fi
  if ! mdb_quota_docker_keep_rules; then
    echo "[quota-docker] the first daemon's firewall rules could not be put back" >&2
    return 1
  fi
  export DOCKER_HOST="unix://$sock"
  echo "[quota-docker] separate daemon on $DOCKER_HOST, data root on XFS with pquota"
}

# mdb_quota_docker_lost_rules <before> <after>: an iptables-restore file with the rules of Docker's own
# chains, and of nat POSTROUTING, that <before> has and <after> lacks, in their first order.
mdb_quota_docker_lost_rules() {
  awk '
    NR == FNR { if (/^\*/) table = $0; else if (/^-A /) kept[table, $0] = 1; next }
    /^\*/ { table = $0; print; next }
    /^COMMIT/ { print; next }
    (/^-A DOCKER/ || (table == "*nat" && /^-A POSTROUTING /)) && !((table, $0) in kept) { print }
  ' "$2" "$1"
}

# A Docker daemon empties the chains named DOCKER* when it starts, and the two daemons share them. Without
# this, the stack's containers lose each other as soon as bridged traffic passes the firewall, which Docker
# turns on with the first network that forbids traffic between its containers. Each rule names its own
# bridge, so the first daemon's rules can stand after the second one's.
mdb_quota_docker_keep_rules() {
  local dir="$MDB_QUOTA_DIR" tool
  for tool in iptables ip6tables; do
    [ -s "$dir/$tool-save.before" ] || continue
    sudo -n "$tool-save" >"$dir/$tool-save.after" || return 1
    mdb_quota_docker_lost_rules "$dir/$tool-save.before" "$dir/$tool-save.after" >"$dir/$tool.lost"
    sudo -n "$tool-restore" --noflush <"$dir/$tool.lost" || return 1
  done
}

mdb_quota_docker_stop() {
  local dir="$MDB_QUOTA_DIR"
  [ -n "$dir" ] || return 0
  unset DOCKER_HOST
  if [ -f "$dir/dockerd.pid" ]; then
    sudo -n kill "$(cat "$dir/dockerd.pid")" >/dev/null 2>&1 || true
  fi
  sleep 2
  sudo -n umount "$dir/mnt" >/dev/null 2>&1 || true
  sudo -n rm -rf "$dir" >/dev/null 2>&1 || rm -rf "$dir"
  MDB_QUOTA_DIR=""
}
