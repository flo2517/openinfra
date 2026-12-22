#!/usr/bin/env bash
# Scans the files that will be uploaded as a CI artifact for credential
# material. Prints the file name and the rule that matched, never the matched
# text (the step's output is public as well). Exits 1 on any match.
#
# Usage: scan_artifact.sh <dir>
#
# Bare hex (hashes, public keys, account ids) is deliberately NOT a rule: those
# are common in E2E logs. Hex only counts when a label says it is a secret.
set -uo pipefail

dir=${1:?usage: scan_artifact.sh <dir>}
[[ -d "$dir" ]] || { echo "scan_artifact: $dir is not a directory" >&2; exit 1; }

# rule name | extended regex (case-insensitive)
rules=(
  "private-key-pem|-----BEGIN [A-Z ]*PRIVATE KEY-----"
  "openssh-private-key|-----BEGIN OPENSSH PRIVATE KEY-----"
  "aws-access-key-id|AKIA[0-9A-Z]{16}"
  "github-token|gh[pousr]_[A-Za-z0-9]{30,}"
  "bearer-token|bearer[[:space:]]+[A-Za-z0-9._~+/=-]{20,}"
  "labelled-api-key|api[_-]?key[\"']?[[:space:]]*[:=][[:space:]]*[\"']?[A-Za-z0-9._-]{12,}"
  "labelled-password|password[\"']?[[:space:]]*[:=][[:space:]]*[\"']?[^[:space:]\"']{6,}"
  "labelled-secret-or-token|(secret|token)[\"']?[[:space:]]*[:=][[:space:]]*[\"']?[A-Za-z0-9._/+=-]{16,}"
  "labelled-seed-or-mnemonic|(seed|mnemonic|wallet_seed|signing_seed)[\"']?[[:space:]]*[:=][[:space:]]*[\"']?(0x)?[0-9a-fA-F]{32,}"
  "labelled-seed-words|mnemonic[^[:cntrl:]]{0,20}([a-z]+ ){11,}[a-z]+"
)

matches=0
while IFS= read -r -d '' file; do
  for rule in "${rules[@]}"; do
    name="${rule%%|*}"
    pattern="${rule#*|}"
    if grep -qiIE -e "$pattern" -- "$file" 2>/dev/null; then
      echo "scan_artifact: $file matches rule '$name'" >&2
      matches=$((matches + 1))
    fi
  done
done < <(find "$dir" -type f -print0)

if [[ $matches -gt 0 ]]; then
  echo "scan_artifact: $matches credential-like match(es); the upload is refused" >&2
  exit 1
fi
echo "scan_artifact: no credential-like content in $dir"
