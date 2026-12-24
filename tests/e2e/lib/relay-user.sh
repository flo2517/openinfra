# shellcheck shell=bash
# The ingress relay's own user (ADR-069 Amendment 5, AW12). Shared by suite 102 and its probe.
# The Agent runs as an ordinary user that is a member of the relay's group. The relay runs as its own
# user. The relay folder is root-owned, group-owned by the relay's group and group-writable, so the
# Agent can create its socket there and the relay's user can enter it. Only the root-only commands go
# through passwordless sudo; a caller that is already root runs them directly.
# Sourced, not executed. Needs bash.

# Run one root-only command: directly as root, otherwise through non-interactive sudo.
relay_root() {
  if [[ "$(id -u)" -eq 0 ]]; then "$@"; else sudo -n -- "$@"; fi
}

# Create the relay's user and group once, and add the caller's user to that group.
relay_user_setup() { # $1 relay user
  local relay_user="$1" caller
  caller="$(id -un)"
  id -u "$relay_user" >/dev/null 2>&1 || relay_root useradd -r -U "$relay_user" || return 1
  if [[ "$(id -u)" -ne 0 ]] && ! getent group "$relay_user" | cut -d: -f4 | tr ',' '\n' | grep -qx "$caller"; then
    relay_root usermod -aG "$relay_user" "$caller" || return 1
  fi
}

# The relay folder: root:<relay group>, 0770. Created by root, writable by the group's members.
relay_folder_make() { # $1 folder, $2 relay user
  relay_root mkdir -p "$1" && relay_root chown "root:$2" "$1" && relay_root chmod 0770 "$1"
}

relay_folder_remove() { # $1 folder
  relay_root rm -rf -- "$1"
}

# Run a command as the caller with the relay's group as its primary group, so the sockets it creates
# belong to that group (the Agent's socket must be readable by the relay's user). The environment is
# kept, since the Agent's settings come in through it.
relay_run_agent() { # $1 relay user, rest: command
  local relay_user="$1" gid
  shift
  if [[ "$(id -u)" -eq 0 ]]; then
    gid="$(getent group "$relay_user" | cut -d: -f3)"
    exec setpriv --regid="$gid" --keep-groups -- "$@"
  fi
  exec sudo -n -E -g "$relay_user" -u "$(id -un)" -- "$@"
}

# Run a command as the relay's user. It replaces the calling shell, so a background job's pid is the
# relay's own process.
relay_as() { # $1 relay user, rest: command
  local relay_user="$1"
  shift
  if [[ "$(id -u)" -eq 0 ]]; then
    exec runuser -u "$relay_user" -- "$@"
  fi
  exec sudo -n -u "$relay_user" -- "$@"
}
