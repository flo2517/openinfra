#!/usr/bin/env bash
# Tests the one exception of rehearsal-wipe.sh's final check (keep_system_file), without a VM.
# The real case, a root-owned regular file at /var/lib/fwupd/pki/secret.key, is seen in the VM.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# Load only the exception's definitions from the script, not the wipe itself.
eval "$(sed -n '/^SYSTEM_KEY=/,/^}/p' "$here/rehearsal-wipe.sh")"

fail() { echo "test-keep-system-file: $*" >&2; exit 1; }

# 1. Same file name elsewhere is still reported.
out=$(printf '%s\n' /tmp/elsewhere/var/lib/fwupd/pki/secret.key /home/openinfra/secret.key | keep_system_file)
[ "$out" = "$(printf '%s\n' /tmp/elsewhere/var/lib/fwupd/pki/secret.key /home/openinfra/secret.key)" ] \
  || fail "a path other than $SYSTEM_KEY was not reported: $out"

# 2. The exact path is reported too when it is not a root-owned regular file here (this machine has none).
if [ ! -e "$SYSTEM_KEY" ]; then
  out=$(printf '%s\n' "$SYSTEM_KEY" | keep_system_file)
  [ "$out" = "$SYSTEM_KEY" ] || fail "the exact path was kept although the file does not exist"
fi

# 3. Empty lines are dropped, and nothing else is.
out=$(printf '\n/tmp/one\n\n' | keep_system_file)
[ "$out" = "/tmp/one" ] || fail "empty lines were not dropped: [$out]"

echo "test-keep-system-file: ok"
