#!/usr/bin/env bash
# Copyright (c) Rattleglow contributors
# SPDX-License-Identifier: Apache-2.0
#
# Runs a cluster of the `node` binary on remote machines, one node each, first for Quantumglow
# and then for upstream Alpenglow on the same machines, collects the logs and compares their
# finalization latency. See testnet/README.md.
#
# Usage: testnet/run.sh HOSTS_FILE [SECONDS]
#   HOSTS_FILE  one line per machine: "SSH_TARGET PUBLIC_IP", e.g. "ubuntu@203.0.113.7 203.0.113.7"
#   SECONDS     how long each protocol runs, default 300
# Set PROTOCOLS to run only some, e.g. PROTOCOLS=quantumglow.

set -euo pipefail

hosts_file=${1:?usage: testnet/run.sh HOSTS_FILE [SECONDS]}
seconds=${2:-300}
protocols=${PROTOCOLS:-quantumglow alpenglow}
port=41000
# keys for this many slots: enough for the run at 400 ms a slot, with a margin
ax_slots=$(( seconds * 3 + 1000 ))
repo=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=testnet/common.sh
source "$repo/testnet/common.sh"
run_dir="$repo/testnet/results/$(date -u +%Y%m%dT%H%M%SZ)"
ssh_opts=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10)

mapfile -t lines < <(grep -v '^\s*#' "$hosts_file" | grep -v '^\s*$')
(( ${#lines[@]} >= 2 )) || { echo "need at least 2 hosts" >&2; exit 1; }
targets=(); ips=()
for line in "${lines[@]}"; do
    read -r target ip <<<"$line"
    targets+=("$target"); ips+=("$ip")
done
n=${#targets[@]}
echo "== $n nodes, $seconds s each for: $protocols; results in $run_dir"

echo "== checking clocks (latencies across machines need them in sync)"
for t in "${targets[@]}"; do
    offset=$(ssh "${ssh_opts[@]}" "$t" 'chronyc tracking 2>/dev/null | grep "System time" || timedatectl show -p NTPSynchronized 2>/dev/null || echo unknown')
    echo "   $t: $offset"
done

summaries=()
for protocol in $protocols; do
    echo "== $protocol: building"
    build_node "$protocol"
    dir="$run_dir/$protocol"
    mkdir -p "$dir/config" "$dir/logs"
    for ip in "${ips[@]}"; do echo "$ip:$port"; done > "$dir/config/ip_list"
    generate_configs "$protocol" "$dir/config" "$ax_slots"

    echo "== $protocol: copying to hosts"
    for i in $(seq 0 $((n - 1))); do
        t=${targets[$i]}
        mapfile -t files < <(node_files "$protocol" "$i")
        ssh "${ssh_opts[@]}" "$t" 'rm -rf ~/rattleglow && mkdir -p ~/rattleglow'
        scp -q "${ssh_opts[@]}" "$binary" "$repo/testnet/stamp.py" \
            "${files[@]/#/$dir/config/}" "$t:rattleglow/" &
    done
    wait

    echo "== $protocol: running for $seconds s"
    for i in $(seq 0 $((n - 1))); do
        # $seconds and $i are meant to expand here, before the command is sent
        # shellcheck disable=SC2029
        ssh "${ssh_opts[@]}" "${targets[$i]}" "cd ~/rattleglow && nohup sh -c \
            'NO_COLOR=1 RUST_LOG=alpenglow=info timeout $seconds ./node --config-name node_${i}.toml 2>&1 \
            | python3 stamp.py > node.log' > /dev/null 2>&1 < /dev/null &" &
    done
    wait
    sleep $(( seconds + 5 ))

    echo "== $protocol: collecting logs"
    for i in $(seq 0 $((n - 1))); do
        scp -q "${ssh_opts[@]}" "${targets[$i]}:rattleglow/node.log" "$dir/logs/node_${i}.log" &
    done
    wait
    # the configurations hold secret keys; only the logs are kept
    rm -rf "$dir/config"
    summaries+=("$protocol=$dir/logs")
done

for t in "${targets[@]}"; do ssh "${ssh_opts[@]}" "$t" 'rm -rf ~/rattleglow' & done
wait
python3 "$repo/testnet/latency.py" "${summaries[@]}" | tee "$run_dir/summary.txt"
