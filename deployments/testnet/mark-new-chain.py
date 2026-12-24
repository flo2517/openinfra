#!/usr/bin/env python3
"""Gives a chain spec a genesis hash that no earlier chain had.

    openinfra-node export-chain-spec --chain public-testnet --raw | mark-new-chain.py > chain-spec.json

A chain restarted from the same accounts and keys would have the same genesis
hash, so signed messages and the Agents' records of the old chain would still
fit the new one. This adds 32 random bytes to the genesis state, under a key
the runtime never reads.
"""
import json
import secrets
import sys

KEY = "0x" + b":openinfra:chain_nonce".hex()


def mark(spec):
    top = (spec.get("genesis", {}).get("raw") or {}).get("top")
    if not top:
        sys.exit("mark-new-chain: not a raw chain spec, export it with --raw")
    if KEY in top:
        sys.exit(
            "mark-new-chain: this spec already belongs to a chain. "
            "Export a new one: marking it again would split the network"
        )
    top[KEY] = "0x" + secrets.token_hex(32)


if __name__ == "__main__":
    spec = json.load(sys.stdin)
    mark(spec)
    json.dump(spec, sys.stdout, indent=2)
