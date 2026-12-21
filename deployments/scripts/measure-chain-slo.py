#!/usr/bin/env python3
"""Measure the chain service level indicators of docs/slo/README.md.

Samples one node over JSON-RPC and prints block interval, finality delay and
the longest finality stall. It only calls chain_getHeader and
chain_getFinalizedHead, so it works against a node run with
--rpc-methods=safe.

Times are this machine's, to the resolution of --poll: they say when the
node showed a height, not when the block was authored.
"""

import argparse
import json
import math
import sys
import time
import urllib.request


def rpc(url, method, params=()):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)})
    request = urllib.request.Request(
        url, data=body.encode(), headers={"content-type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        reply = json.load(response)
    if "error" in reply:
        raise RuntimeError(f"{method}: {reply['error']}")
    return reply["result"]


def heights(url):
    """Return (best height, finalized height)."""
    best = int(rpc(url, "chain_getHeader")["number"], 16)
    finalized_hash = rpc(url, "chain_getFinalizedHead")
    finalized = int(rpc(url, "chain_getHeader", [finalized_hash])["number"], 16)
    return best, finalized


def percentile(values, fraction):
    """Nearest-rank percentile; None for an empty list."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(fraction * len(ordered)))
    return ordered[rank - 1]


def summarize(samples):
    """Compute the indicators from [(time, best, finalized), ...].

    Heights already present in the first sample are not timed: when they
    appeared is unknown.
    """
    if len(samples) < 2:
        raise ValueError("need at least two samples")
    start, best_seen, finalized_seen = samples[0]
    best_at = {}
    finality_delays = []
    intervals = []
    last_block_at = None
    last_progress_at = start
    longest_stall = 0.0
    max_lag = max(0, best_seen - finalized_seen)

    for now, best, finalized in samples[1:]:
        if best > best_seen:
            new = best - best_seen
            if last_block_at is not None:
                # Several blocks inside one poll share the elapsed time.
                intervals.extend([(now - last_block_at) / new] * new)
            last_block_at = now
            for height in range(best_seen + 1, best + 1):
                best_at[height] = now
            best_seen = best
        longest_stall = max(longest_stall, now - last_progress_at)
        if finalized > finalized_seen:
            for height in range(finalized_seen + 1, finalized + 1):
                if height in best_at:
                    finality_delays.append(now - best_at.pop(height))
            finalized_seen = finalized
            last_progress_at = now
        max_lag = max(max_lag, best - finalized)

    def spread(values):
        return {
            "count": len(values),
            "p50": percentile(values, 0.50),
            "p95": percentile(values, 0.95),
            "p99": percentile(values, 0.99),
        }

    return {
        "duration_seconds": samples[-1][0] - start,
        "block_interval_seconds": spread(intervals),
        "finality_delay_seconds": spread(finality_delays),
        "max_finality_lag_blocks": max_lag,
        "longest_finality_stall_seconds": longest_stall,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rpc", default="http://127.0.0.1:9944", help="node JSON-RPC URL")
    parser.add_argument("--duration", type=float, default=600, help="seconds to sample")
    parser.add_argument("--poll", type=float, default=0.5, help="seconds between samples")
    args = parser.parse_args(argv)
    if args.duration <= 0 or args.poll <= 0:
        parser.error("--duration and --poll must be positive")

    samples = []
    errors = 0
    deadline = time.monotonic() + args.duration
    while True:
        try:
            best, finalized = heights(args.rpc)
            samples.append((time.monotonic(), best, finalized))
        except (OSError, RuntimeError, ValueError, KeyError, TypeError) as error:
            errors += 1
            print(f"sample failed: {error}", file=sys.stderr)
        if time.monotonic() >= deadline:
            break
        time.sleep(args.poll)

    if len(samples) < 2:
        print("not enough samples: is the node reachable?", file=sys.stderr)
        return 1
    report = summarize(samples)
    report["failed_samples"] = errors
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
