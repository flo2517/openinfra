#!/usr/bin/env bash
# Suite 108: a VM and a container on one Agent, through real signed leases (ADR-033, ADR-079).
#
# STEP 1 ONLY: this file checks that the runner gives /dev/kvm to this user. The rest of the suite
# (the VM option on the Agent, the VM and container deploys, the restart and the kill) is not written
# yet, and this file must not be read as a passing suite 108.
set -euo pipefail

echo "suite 108 step 1: the runner's KVM"
uname -r
if [[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]]; then
  echo "kvm: /dev/kvm is readable and writable by $(id -un)"
else
  echo "kvm: /dev/kvm is missing or not usable by $(id -un)" >&2
  ls -l /dev/kvm 2>&1 || true
  exit 1
fi
grep -c -E 'vmx|svm' /proc/cpuinfo || true
