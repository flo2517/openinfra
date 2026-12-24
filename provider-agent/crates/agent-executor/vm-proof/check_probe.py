#!/usr/bin/env python3
"""Check the two Landlock probe runs: confined and unconfined, same attempts."""

import json
import sys

confined = {r["attempt"]: r["result"] for r in map(json.loads, open(sys.argv[1]))}
unconfined = {r["attempt"]: r["result"] for r in map(json.loads, open(sys.argv[2]))}

# Landlock v1 does not restrict connect() to a pathname unix socket, so the socket connect
# is not expected to be denied here. It is refused by the per-VM uid, see run_uid_proof.sh.
expect_denied = [
    "firmware_write",
    "other_copy_read",
    "other_copy_write",
    "other_seed_read",
    "other_socket_open",
    "other_folder_create",
]
expect_allowed = ["own_copy_write", "own_create_file", "firmware_read"]

failed = []
for name in expect_denied:
    if confined.get(name) != "EACCES":
        failed.append(f"confined {name}={confined.get(name)}, want EACCES")
    if unconfined.get(name) in ("EACCES", "EPERM"):
        failed.append(f"unconfined {name}={unconfined.get(name)}: refused without Landlock too")
for name in expect_allowed:
    if confined.get(name) != "ok":
        failed.append(f"confined {name}={confined.get(name)}, want ok")

for name in confined:
    print(f"{name:22} confined={confined[name]:14} unconfined={unconfined.get(name)}")
if failed:
    print("PROOF FAILED:")
    print("\n".join(failed))
    sys.exit(1)
print("PROOF PASSED: each blocked attempt is refused under Landlock and succeeds (or fails for a non-permission reason) without it")
