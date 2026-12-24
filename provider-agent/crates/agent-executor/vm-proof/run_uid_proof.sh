#!/usr/bin/env bash
# Per-VM uid proof (ADR-079 amendment 1). Usage: run_uid_proof.sh PROOF_DIR VM_PROOF_DIR
# Runs the victim and the attacker as the VMs' ids, in three cases, then checks them.
set -eu
P="$1"
UID_A=200000
UID_B=200001

# PROOF_DIR must sit outside any home directory: the VMs' ids have to reach it and the scripts
# in it, and a home directory is usually closed to other users.
sudo rm -rf "$P"
mkdir -p "$P"
cp -r "$2" "$P/scripts"
chmod -R a+rX "$P"
V="$P/scripts"

# Lay out two VM folders, each 0700 and owned by its uid, with a copy in each.
setup() {
  sudo rm -rf "$P/work"
  mkdir -p "$P/work/vm0" "$P/work/vm1"
  echo "copy of vm0" > "$P/work/vm0/disk.qcow2"
  echo "copy of vm1" > "$P/work/vm1/disk.qcow2"
  sudo chown -R "$1" "$P/work/vm0"
  sudo chown -R "$2" "$P/work/vm1"
  sudo chmod 0700 "$P/work/vm0" "$P/work/vm1"
  sudo chmod 0600 "$P/work/vm0/disk.qcow2" "$P/work/vm1/disk.qcow2"
}

# Starts the second VM's VMM stand-in as uid $1; sets VPID to its real pid.
start_victim() {
  rm -f "$P/victim.log"
  sudo setpriv --reuid "$1" --regid "$1" --clear-groups \
    python3 -I "$V/uid_probe.py" victim "$P/work/vm1/vm.sock" > "$P/victim.log" 2>&1 &
  for _ in $(seq 1 50); do
    if grep -q '"listening"' "$P/victim.log" 2>/dev/null; then break; fi
    sleep 0.2
  done
  VPID=$(python3 -c 'import json,sys; print(json.loads(open(sys.argv[1]).readline())["pid"])' "$P/victim.log")
}

stop_victim() {
  sudo kill "$VPID" 2>/dev/null || true
}

# Case 1: distinct uids, no Landlock. The uid alone must refuse the attempts.
setup "$UID_A" "$UID_B"
start_victim "$UID_B"
sudo setpriv --reuid "$UID_A" --regid "$UID_A" --clear-groups \
  python3 -I "$V/uid_probe.py" attack "$P/work/vm1/vm.sock" "$VPID" > "$P/uid_only.jsonl"
stop_victim

# Case 2: distinct uids, with Landlock on the attacker. Both layers must refuse.
setup "$UID_A" "$UID_B"
start_victim "$UID_B"
sudo setpriv --reuid "$UID_A" --regid "$UID_A" --clear-groups \
  python3 -I "$V/uid_probe.py" attack "$P/work/vm1/vm.sock" "$VPID" --confined > "$P/uid_and_landlock.jsonl"
stop_victim

# Case 3: one shared uid. Every attempt must work, so the first two cases test the uids.
setup "$UID_A" "$UID_A"
start_victim "$UID_A"
sudo setpriv --reuid "$UID_A" --regid "$UID_A" --clear-groups \
  python3 -I "$V/uid_probe.py" attack "$P/work/vm1/vm.sock" "$VPID" > "$P/shared.jsonl"
stop_victim

echo "--- uid case results"
cat "$P/uid_only.jsonl" "$P/uid_and_landlock.jsonl" "$P/shared.jsonl"
python3 -I "$V/check_uid.py" "$P/uid_only.jsonl" "$P/uid_and_landlock.jsonl" "$P/shared.jsonl"
