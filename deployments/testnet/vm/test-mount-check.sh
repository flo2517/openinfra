#!/usr/bin/env bash
# Tests the project-quota check of prepare-vm.sh with both spellings of the option.
# Runs anywhere (no mount needed): it reads the function from the script.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
eval "$(sed -n '/^project_quota_on() {/,/^}/p' "$here/prepare-vm.sh")"

fail=0
check() { # expected options
  local want=$1 opts=$2
  if printf '%s\n' "$opts" | project_quota_on; then got=yes; else got=no; fi
  if [ "$got" != "$want" ]; then
    echo "FAIL: '$opts' gave $got, expected $want" >&2
    fail=1
  fi
}
check yes 'rw,relatime,prjquota'
check yes 'rw,relatime,pquota'
check no 'rw,relatime'
check no 'rw,relatime,noquota'
check no 'rw,relatime,prjquota_extra'
[ "$fail" = 0 ] && echo "mount check: all cases pass"
exit "$fail"
