#!/usr/bin/env bash
# Makes the governance member keys of a test network on the machine where it runs
# (the operator's own computer, not the VM). Each member gets an Ed25519 key in PKCS#8
# PEM, mode 0400, and the list of public keys goes to governance-members.txt. Two more keys that
# stay off the VM are made the same way: treasury.pem (receives the protocol fees) and funding.pem
# (used only to fund other accounts). Their public keys go to other-accounts.txt.
#
# Prints the public keys only. It never prints, copies or logs a private key.
#
#   make-governance-keys.sh <empty directory>        (GOV_MEMBERS=6 by default)
#
# The private keys are not encrypted: use a disk that is, and no folder that a cloud service copies.
# Refuses a directory that is not empty, is inside a git working tree, or does not keep file modes.
# macOS: its own openssl cannot make these keys. Install openssl@3 and set OPENSSL=<its path>.
# Back up the directory offline and encrypted
# before the first vote, then keep the copy off the VM (docs/testnet/install-plan.md, section 2).
set -euo pipefail
umask 077

dir="${1:-}"
count="${GOV_MEMBERS:-6}"

[[ -n "$dir" ]] || { echo "usage: make-governance-keys.sh <empty directory>" >&2; exit 2; }
[[ "$count" =~ ^[1-9][0-9]?$ ]] && (( count >= 3 )) || { echo "GOV_MEMBERS must be a number from 3 to 99 (the chain spec refuses fewer than 3)" >&2; exit 2; }
openssl="${OPENSSL:-openssl}"
command -v "$openssl" >/dev/null || { echo "openssl is required" >&2; exit 1; }
"$openssl" genpkey -algorithm ED25519 -out /dev/null 2>/dev/null || {
  echo "$("$openssl" version) cannot make Ed25519 keys: install OpenSSL 3 and set OPENSSL=<its path> (macOS: brew install openssl@3)" >&2
  exit 1
}

if [[ -e "$dir" ]] && [[ -n "$(ls -A "$dir" 2>/dev/null)" ]]; then
  echo "refusing: $dir is not empty; choose an empty directory" >&2
  exit 1
fi
mkdir -p "$dir"
chmod 700 "$dir"
if git -C "$dir" rev-parse --show-toplevel >/dev/null 2>&1; then
  echo "refusing: $dir is inside a git working tree; choose a folder outside it" >&2
  exit 1
fi

# make_key <file>: writes the private key, prints the public key.
make_key() {
  local key="$1" pub
  "$openssl" genpkey -algorithm ED25519 -out "$key" || return 1
  chmod 400 "$key"
  [[ "$(ls -l "$key" | cut -c1-10)" == "-r--------" ]] || {
    echo "refusing: $dir does not keep file modes, so others could read the keys. Delete it and use a folder of your own system's disk (on WSL, not under /mnt)" >&2
    return 1
  }
  # The raw 32-byte public key is the last 32 bytes of the DER encoding.
  pub="$("$openssl" pkey -in "$key" -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n')"
  [[ ${#pub} -eq 64 ]] || { echo "$key: the public key is not 32 bytes" >&2; return 1; }
  printf '%s\n' "$pub"
}

list="$dir/governance-members.txt"
: > "$list"
for i in $(seq 1 "$count"); do
  pub="$(make_key "$dir/member-$i.pem")"
  printf '%s\n' "$pub" >> "$list"
done
others="$dir/other-accounts.txt"
for name in treasury funding; do
  pub="$(make_key "$dir/$name.pem")"
  printf '%s %s\n' "$name" "$pub" >> "$others"
done
chmod 444 "$list" "$others"

members="$(wc -l < "$list")"
[[ "$members" -eq "$count" ]] || { echo "expected $count public keys, wrote $members" >&2; exit 1; }
echo "wrote $count governance member keys, a treasury key and a funding key to $dir (private keys mode 0400)"
echo "public keys of the members (governance-members.txt):"
cat "$list"
echo "public keys of the other accounts (other-accounts.txt):"
cat "$others"
echo "Only these two .txt files leave this computer. Now make an encrypted backup of the folder on another device: a lost key cannot be made again."
