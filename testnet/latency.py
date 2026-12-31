# Copyright (c) Rattleglow contributors
# SPDX-License-Identifier: Apache-2.0
"""Measures finalization latency from the logs of testnet runs, and compares protocols.

Each log is one node's output with every line prefixed by the wall-clock time in milliseconds,
as `testnet/stamp.py` writes it. For every slot, the latency at a node is the time from the
slot's leader starting to produce the block to that node logging the slot as finalized. Times
on different machines are compared, so the result is only as good as their clock sync.

Usage: testnet/latency.py [NAME=]LOG_DIR...
With more than one directory, a table compares them at the end.
"""

import re
import statistics
import sys
from pathlib import Path

PRODUCING = re.compile(r"^(\d+) .*producing block in slot (\d+) ")
FINALIZED = re.compile(r"^(\d+) .*(fast|slow) finalized slot (\d+)$")
SKIPPED = re.compile(r"^(\d+) .*skipped slot (\d+)$")


def percentile(values, p):
    values = sorted(values)
    index = min(len(values) - 1, max(0, round(p / 100 * (len(values) - 1))))
    return values[index]


def analyse(name, log_dir):
    """Prints the latencies of one run and returns them over all nodes."""
    logs = sorted(Path(log_dir).glob("node_*.log"))
    if not logs:
        sys.exit(f"no node_*.log in {log_dir}")

    started = {}  # slot -> time the leader started producing it
    finalized = {}  # node -> slot -> (time, kind)
    skipped = set()
    for log in logs:
        node = log.stem
        finalized[node] = {}
        for line in log.read_text(errors="replace").splitlines():
            if m := PRODUCING.match(line):
                started.setdefault(int(m[2]), int(m[1]))
            elif m := FINALIZED.match(line):
                finalized[node].setdefault(int(m[3]), (int(m[1]), m[2]))
            elif m := SKIPPED.match(line):
                skipped.add(int(m[2]))

    print(f"== {name}: {len(logs)} nodes")
    print(f"slots produced: {len(started)}, skipped (skip cert seen): {len(skipped)}")
    all_latencies = []
    fast = slow = 0
    for node, slots in sorted(finalized.items()):
        latencies = []
        for slot, (time, kind) in slots.items():
            if slot in started:
                latencies.append(time - started[slot])
                if kind == "fast":
                    fast += 1
                else:
                    slow += 1
        all_latencies += latencies
        if latencies:
            print(
                f"{node}: {len(slots)} slots finalized, latency ms "
                f"median {statistics.median(latencies):.0f}, "
                f"p90 {percentile(latencies, 90):.0f}, max {max(latencies)}"
            )
        else:
            print(f"{node}: no finalized slot with a known start")
    if all_latencies:
        print(
            f"all: latency ms median {statistics.median(all_latencies):.0f}, "
            f"p10 {percentile(all_latencies, 10):.0f}, p90 {percentile(all_latencies, 90):.0f}; "
            f"{fast} fast and {slow} slow finalizations"
        )
    print()
    return {
        "produced": len(started),
        "skipped": len(skipped),
        "latencies": all_latencies,
        "fast": fast,
        "slow": slow,
    }


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    runs = []
    for arg in sys.argv[1:]:
        name, _, log_dir = arg.rpartition("=")
        runs.append((name or log_dir, analyse(name or log_dir, log_dir)))
    if len(runs) > 1:
        print("== comparison (latency in ms, from the leader starting the block)")
        print(f"{'protocol':<14}{'produced':>9}{'skipped':>9}{'median':>8}{'p10':>6}{'p90':>6}{'fast %':>8}")
        for name, r in runs:
            lat = r["latencies"]
            done = r["fast"] + r["slow"]
            if not lat:
                print(f"{name:<14}{r['produced']:>9}{r['skipped']:>9}  no finalized slots")
                continue
            print(
                f"{name:<14}{r['produced']:>9}{r['skipped']:>9}"
                f"{statistics.median(lat):>8.0f}{percentile(lat, 10):>6}{percentile(lat, 90):>6}"
                f"{100 * r['fast'] / done:>8.0f}"
            )
    print("note: latency includes the 400 ms the leader takes to produce a block")


if __name__ == "__main__":
    main()
