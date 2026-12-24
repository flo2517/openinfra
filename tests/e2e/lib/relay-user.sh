# shellcheck shell=bash
# The ingress relay's own user (ADR-069 Amendment 5, AW12). Shared by suite 102 and anything else that
# runs the relay as its own user. The Agent runs as an ordinary user (the caller). Its relay folder is
# owned by that user, with the relay's group and mode 2710 (setgid, so the Agent's socket takes the
# group). The relay's user can enter the folder and reach the socket through the group, and the Agent
# binds its socket there without any group membership or sudo. Only the root-only steps use sudo; a
# caller that is already root runs them directly.
# Sourced, not executed. Needs bash.

# Run one root-only command: directly as root, otherwise through non-interactive sudo.
relay_root() {
  if [[ "$(id -u)" -eq 0 ]]; then "$@"; else sudo -n -- "$@"; fi
}

# Create the relay's user and group, once.
relay_user_setup() { # $1 relay user
  id -u "$1" >/dev/null 2>&1 || relay_root useradd -r -U "$1"
}

# The relay folder: owned by the caller (the Agent's user), group = the relay's group, mode 2710.
relay_folder_make() { # $1 folder, $2 relay user
  relay_root mkdir -p "$1" \
    && relay_root chown "$(id -un):$2" "$1" \
    && relay_root chmod 2710 "$1"
}

relay_folder_remove() { # $1 folder
  relay_root rm -rf -- "$1"
}

# Run a command as the relay's user. It replaces the calling shell, so a background job's pid is the
# relay's own process (or its sudo wrapper, which relays signals).
relay_as() { # $1 relay user, rest: command
  local relay_user="$1"
  shift
  if [[ "$(id -u)" -eq 0 ]]; then
    exec runuser -u "$relay_user" -- "$@"
  fi
  exec sudo -n -u "$relay_user" -- "$@"
}
