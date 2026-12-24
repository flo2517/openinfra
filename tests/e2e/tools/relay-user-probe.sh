#!/usr/bin/env bash
# Proves the relay user setup of suite 102 without the stack. It creates the relay's user and folder the
# same way the suite does, runs an Agent socket as the caller (an ordinary user in the relay's group),
# and checks that the relay's user connects to it and reads what the Agent sends.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/relay-user.sh
source "$here/../lib/relay-user.sh"

relay_user=ingressrelay
dir="/run/e2e-relay-probe-$$"
sock="$dir/agent.sock"
cleanup() { relay_folder_remove "$dir" >/dev/null 2>&1 || true; }
trap cleanup EXIT

relay_user_setup "$relay_user"
relay_folder_make "$dir" "$relay_user"

agent_py='
import os, socket, sys
path = sys.argv[1]
print("agent: start as uid", os.getuid(), "gid", os.getgid(), "groups", sorted(os.getgroups()), flush=True)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.bind(path)
except OSError as e:
    print("agent: bind failed:", e, flush=True)
    raise
os.chmod(path, 0o660)
print("agent: bound", path, flush=True)
s.listen(1)
c, _ = s.accept()
c.sendall(b"agent-says-hello\n")
c.close()
'
agent_log="$(mktemp)"
relay_run_agent "$relay_user" python3 -c "$agent_py" "$sock" >"$agent_log" 2>&1 &
agent_pid=$!
for _ in $(seq 1 150); do
  relay_root test -S "$sock" && break
  sleep 0.2
done
if ! relay_root test -S "$sock"; then
  echo "PROBE FAIL: the Agent did not open its socket" >&2
  echo "--- caller: $(id)" >&2
  echo "--- folder: $(ls -ld "$dir" 2>&1)" >&2
  echo "--- group $relay_user: $(getent group "$relay_user" 2>&1)" >&2
  echo "--- agent process: $(ps -o pid,user,group,args -p "$agent_pid" 2>&1 || true)" >&2
  for child in $(pgrep -P "$agent_pid" 2>/dev/null || true); do
    echo "--- child $child: $(grep -E '^(State|Uid|Gid|Groups)' "/proc/$child/status" 2>/dev/null | tr '\n' ' ')" >&2
  done
  echo "--- folder listing: $(ls -la "$dir" 2>&1 | tr '\n' ' ')" >&2
  echo "--- agent output:" >&2
  cat "$agent_log" >&2 || true
  exit 1
fi

got="$(relay_as "$relay_user" python3 -c \
  'import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
print(s.recv(64).decode().strip())' "$sock")"
wait "$agent_pid" || true

[[ "$got" == "agent-says-hello" ]] || { echo "PROBE FAIL: the relay's user read '$got'" >&2; exit 1; }
echo "PROBE OK: agent user $(id -un) and relay user $(relay_as "$relay_user" id -un) talk over $sock"
