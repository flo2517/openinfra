#!/usr/bin/env bash
# A separate Docker daemon for suite 93's disk-quota step (ADR-075 Amendment 1).
#
# The runner's own Docker is never touched. This starts a second dockerd whose data root is an XFS
# image mounted with pquota, on its own socket. mdb_quota_docker_stop removes all of it; the suite
# calls it from its EXIT trap, so a failure cleans up too. If the disk cannot be prepared, the start
# function fails with the reason: the suite must never pass with the quota step skipped.

MDB_QUOTA_DIR=""

mdb_quota_docker_start() {
  # The job's one daemon is already on the quota mount: the workflow started it before the stack
  # (its step checks the data root and pquota). A second daemon here would break the stack's network.
  if [ "${OPENINFRA_QUOTA_DAEMON:-}" = "1" ]; then
    local root
    root="$(docker info --format '{{.DockerRootDir}}' 2>/dev/null || true)"
    if [ -z "$root" ]; then
      echo "[quota-docker] the job's Docker daemon does not answer" >&2
      return 1
    fi
    echo "[quota-docker] the job's one daemon, data root $root on the quota mount"
    return 0
  fi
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
  export DOCKER_HOST="unix://$sock"
  echo "[quota-docker] separate daemon on $DOCKER_HOST, data root on XFS with pquota"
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
