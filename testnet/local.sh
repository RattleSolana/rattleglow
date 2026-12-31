#!/usr/bin/env bash
# Copyright (c) Rattleglow contributors
# SPDX-License-Identifier: Apache-2.0
#
# Runs the same comparison as testnet/run.sh on this machine, with every node on localhost,
# to try the scripts before renting machines. See testnet/README.md.
#
# Usage: testnet/local.sh [NODES] [SECONDS]
# Set PROTOCOLS to run only some, e.g. PROTOCOLS=quantumglow.

set -euo pipefail

n=${1:-4}
seconds=${2:-60}
protocols=${PROTOCOLS:-quantumglow alpenglow}
ax_slots=$(( seconds * 3 + 1000 ))
repo=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=testnet/common.sh
source "$repo/testnet/common.sh"
run_dir="$repo/testnet/results/local-$(date -u +%Y%m%dT%H%M%SZ)"

summaries=()
for protocol in $protocols; do
    build_node "$protocol"
    dir="$run_dir/$protocol"
    mkdir -p "$dir/config" "$dir/logs"
    for i in $(seq 0 $((n - 1))); do echo "127.0.0.1:$((41000 + 100 * i))"; done > "$dir/config/ip_list"
    generate_configs "$protocol" "$dir/config" "$ax_slots"

    echo "== $protocol: running $n nodes for $seconds s"
    for i in $(seq 0 $((n - 1))); do
        (
            cd "$dir/config"
            # `timeout` ends the node with a failure status, which is expected here
            NO_COLOR=1 RUST_LOG=alpenglow=info HOTPATH_METRICS_PORT=$((6770 + i)) \
                timeout "$seconds" "$binary" --config-name "node_${i}.toml" 2>&1 \
                | python3 "$repo/testnet/stamp.py" > "$dir/logs/node_${i}.log" || true
        ) &
    done
    wait
    rm -rf "$dir/config"
    summaries+=("$protocol=$dir/logs")
done
python3 "$repo/testnet/latency.py" "${summaries[@]}" | tee "$run_dir/summary.txt"
