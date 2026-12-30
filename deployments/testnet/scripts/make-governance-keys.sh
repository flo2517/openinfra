#!/usr/bin/env bash
# Makes the governance member keys of a test network on the machine where it runs
# (the operator's own computer, not the VM). Each member gets an Ed25519 key in PKCS#8
# PEM, mode 0400, and the list of public keys goes to governance-members.txt.
#
# Prints the public keys only. It never prints, copies or logs a private key.
#
#   make-governance-keys.sh <empty directory>        (GOV_MEMBERS=6 by default)
#
# Refuses a directory that is not empty. Back up the directory offline and encrypted
# before the first vote, then keep the copy off the VM (docs/testnet/install-plan.md, section 2).
set -euo pipefail
umask 077

dir="${1:-}"
count="${GOV_MEMBERS:-6}"

[[ -n "$dir" ]] || { echo "usage: make-governance-keys.sh <empty directory>" >&2; exit 2; }
[[ "$count" =~ ^[0-9]+$ ]] && (( count >= 2 )) || { echo "GOV_MEMBERS must be a number of at least 2" >&2; exit 2; }
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }

if [[ -e "$dir" ]] && [[ -n "$(ls -A "$dir" 2>/dev/null)" ]]; then
  echo "refusing: $dir is not empty; choose an empty directory" >&2
  exit 1
fi
mkdir -p "$dir"

list="$dir/governance-members.txt"
: > "$list"
for i in $(seq 1 "$count"); do
  key="$dir/member-$i.pem"
  openssl genpkey -algorithm ED25519 -out "$key" 2>/dev/null
  chmod 400 "$key"
  # The raw 32-byte public key is the last 32 bytes of the DER encoding.
  pub="$(openssl pkey -in "$key" -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n')"
  [[ ${#pub} -eq 64 ]] || { echo "member $i: the public key is not 32 bytes" >&2; exit 1; }
  printf '%s\n' "$pub" >> "$list"
done
chmod 444 "$list"

members="$(wc -l < "$list")"
[[ "$members" -eq "$count" ]] || { echo "expected $count public keys, wrote $members" >&2; exit 1; }
echo "wrote $count governance member keys to $dir (private keys mode 0400; list: governance-members.txt)"
echo "public keys:"
cat "$list"
