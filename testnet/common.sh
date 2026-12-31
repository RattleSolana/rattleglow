# shellcheck shell=bash
# Copyright (c) Rattleglow contributors
# SPDX-License-Identifier: Apache-2.0
#
# Shared by run.sh and local.sh: builds the node of either protocol and generates a cluster's
# configuration for it. Source it after setting `repo`.

: "${repo:?set repo before sourcing common.sh}"

# The upstream Alpenglow commit Rattleglow forked from: the baseline, with BLS signatures.
alpenglow_rev=6e8cf86104efc316e9e249cb17531d25e051859f
alpenglow_url=https://github.com/qkniep/alpenglow

# Builds the node binary of protocol $1 (quantumglow or alpenglow) and sets `binary`.
build_node() {
    case "$1" in
        quantumglow)
            (cd "$repo" && cargo build --release --features cli --bin node)
            binary="$repo/target/release/node"
            ;;
        alpenglow)
            local src="$repo/target/alpenglow-baseline"
            if [ ! -d "$src" ]; then
                git -C "$repo" cat-file -e "$alpenglow_rev^{commit}" 2>/dev/null \
                    || git -C "$repo" fetch --quiet "$alpenglow_url" "$alpenglow_rev"
                git -C "$repo" worktree add --detach "$src" "$alpenglow_rev"
            fi
            (cd "$src" && cargo build --release --features cli --bin node)
            binary="$src/target/release/node"
            ;;
        *)
            echo "unknown protocol $1: use quantumglow or alpenglow" >&2
            return 1
            ;;
    esac
}

# Generates the configuration of protocol $1 in directory $2, which holds `ip_list`, with Ax
# keys for $3 slots (Quantumglow only).
generate_configs() {
    local args=(--generate-config-files ip_list --config-name node)
    [ "$1" = quantumglow ] && args+=(--ax-slots "$3")
    (cd "$2" && "$binary" "${args[@]}" > /dev/null)
}

# Prints the files node $2 of protocol $1 needs, relative to the configuration directory.
node_files() {
    echo "node_$2.toml"
    if [ "$1" = quantumglow ]; then
        echo "node_$2_ax_used_keys.log"
        echo "node_ax_roots.bin"
    fi
}
