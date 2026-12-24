# Helpers for the managed database host suite (93). Sourced, not executed.
# They only use the Docker CLI and the Agent binaries, never the control plane.
#
# Requires: a root shell (or sudo), Docker, and the Agent built as agent-cli.

# Mounts an XFS image with project quotas and makes it Docker's data root, so
# `--storage-opt size=` is enforced (ADR-079 section 4). Destructive to that
# Docker daemon's data: run it only on a dedicated runner.
mdb_xfs_docker_root() {
  local img="$1" mnt="$2"
  truncate -s 12G "$img"
  mkfs.xfs -q "$img"
  mkdir -p "$mnt"
  mount -o loop,pquota "$img" "$mnt"
  mkdir -p "$mnt/docker"
}

# Refuses unless the pinned image is a digest reference (ADR-058 section 1).
mdb_require_digest() {
  [[ "$1" =~ ^[a-z0-9./-]+@sha256:[0-9a-f]{64}$ ]] || {
    echo "image is not a digest reference: $1" >&2
    return 1
  }
}

# Writes past a quota-bound container's limit and expects the write to fail. The create must succeed: a
# refused create (this daemon cannot enforce the quota) is a failed check, not a passed one. The exit code
# is dd's own, so a write the quota stops gives a non-zero code.
mdb_expect_quota_enforced() {
  local image="$1" limit="$2" name="$3" code
  if ! docker create --name "$name" --storage-opt "size=$limit" "$image" \
    sh -c 'dd if=/dev/zero of=/var/tmp/fill bs=1M count=2048 2>/dev/null' >/dev/null; then
    docker rm -f "$name" >/dev/null 2>&1 || true
    return 1
  fi
  docker start "$name" >/dev/null 2>&1 || true
  code="$(docker wait "$name")"
  docker rm -f "$name" >/dev/null 2>&1 || true
  [ "$code" != "0" ]
}
