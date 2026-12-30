#!/usr/bin/env python3
"""Check the per-VM uid proof.

Usage: check_uid.py UID_ONLY.jsonl UID_AND_LANDLOCK.jsonl SHARED.jsonl
UID_ONLY: distinct uids, no Landlock. UID_AND_LANDLOCK: distinct uids and Landlock.
SHARED: one shared uid, no Landlock. Distinct uids must refuse every attempt with a
permission error, with or without Landlock; a shared uid must allow every attempt.
"""

import json
import sys

PERMISSION = ("EACCES", "EPERM")
ATTEMPTS = ("connect_other_socket", "read_other_folder", "signal_other_vmm")


def load(path):
    return {r["attempt"]: r["result"] for r in map(json.loads, open(path))}


uid_only, uid_and_landlock, shared = (load(p) for p in sys.argv[1:4])
failed = []
for name in ATTEMPTS:
    if uid_only.get(name) not in PERMISSION:
        failed.append(f"distinct uids, no Landlock: {name}={uid_only.get(name)}, want a permission error")
    if uid_and_landlock.get(name) not in PERMISSION:
        failed.append(f"distinct uids with Landlock: {name}={uid_and_landlock.get(name)}, want a permission error")
    if shared.get(name) != "ok":
        failed.append(f"shared uid: {name}={shared.get(name)}, want ok")
for name in ATTEMPTS:
    print(f"{name:22} uid only={uid_only.get(name):8} uid+Landlock={uid_and_landlock.get(name):8} shared uid={shared.get(name)}")
if failed:
    print("UID PROOF FAILED:")
    print("\n".join(failed))
    sys.exit(1)
print("UID PROOF PASSED: with distinct uids a VM cannot connect to, read from, or signal another VM, with or without Landlock; with a shared uid all three work")
