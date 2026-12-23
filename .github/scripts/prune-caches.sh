#!/usr/bin/env bash
# Deletes every GitHub Actions cache entry whose key starts with <prefix> except
# the newest one.
#
# Usage: prune-caches.sh <key prefix> <workflow file>...
#
# Needs GH_TOKEN with actions: write, and GITHUB_REPOSITORY and GITHUB_RUN_ID as
# set by Actions. It skips the whole pass while another run of the listed
# workflows is queued or running: such a run may restore an entry about to go.
set -uo pipefail

prefix=${1:?usage: prune-caches.sh <key prefix> <workflow file>...}
shift
[[ $# -gt 0 ]] || { echo "prune-caches: name at least one workflow file" >&2; exit 1; }

busy=0
for workflow in "$@"; do
  n=$(gh run list --repo "$GITHUB_REPOSITORY" --workflow "$workflow" --limit 50 --json databaseId,status \
        | jq --arg self "$GITHUB_RUN_ID" '[.[] | select(.status != "completed" and (.databaseId | tostring) != $self)] | length') || n=1
  busy=$((busy + n))
done
if [[ $busy -ne 0 ]]; then
  echo "Keeping the older $prefix entries: $busy other run(s) not completed."
  exit 0
fi

gh cache list --repo "$GITHUB_REPOSITORY" --key "$prefix" --limit 100 \
    --sort created-at --order desc --json id,key,sizeInBytes \
  | jq -r '.[1:][] | "\(.id) \(.key)"' \
  | while read -r id key; do
      if gh cache delete "$id" --repo "$GITHUB_REPOSITORY"; then
        echo "deleted $id ($key)"
      else
        echo "could not delete $id ($key)"
      fi
    done
echo "newest $prefix entry kept"
