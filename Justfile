# Local task runner for Rattleglow. Run `just` to list recipes.
# Bootstrap `just` itself with `cargo install just`; then run `just setup` to
# install the rest of the dev toolchain.

# Test threads for nextest. Override with `just jobs=8 test` or JOBS=8.
jobs := env_var_or_default("JOBS", "16")

# List available recipes.
default:
    @just --list

# Install the dev tools `just check` and `just test-ci` need. Run once per machine.
setup:
    rustup toolchain install nightly --component rustfmt
    cargo install --locked cargo-nextest cargo-deny cargo-machete cargo-fuzz cargo-llvm-cov typos-cli
    @echo "Also install editorconfig-checker:"
    @echo "  go install github.com/editorconfig-checker/editorconfig-checker/v3/cmd/editorconfig-checker@latest"

# Full local check suite (mirrors the core CI). Roughly the old check.sh.
check: _check-tools editorconfig fmt clippy build doc deny machete typos license fuzz-build test-ci

# Check formatting (nightly rustfmt).
fmt:
    cargo +nightly fmt --all -- --check

# Lint with clippy, denying warnings.
clippy:
    cargo clippy --all-targets --all-features -- -D warnings

# Build all targets in debug mode, all features. `--locked` enforces a fresh lockfile.
build: _lockfile
    cargo build --all-targets --all-features --locked

# Build the documentation, denying warnings (mirrors CI and docs.rs conventions).
doc: _lockfile
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --document-private-items --all-features --locked

# Check the dependency tree (advisories, licenses, bans, sources).
deny:
    cargo deny check

# Find unused dependencies.
machete:
    cargo machete

# Check spelling.
typos:
    typos

# Check every source file starts with the copyright + SPDX license header.
license:
    #!/usr/bin/env bash
    set -euo pipefail
    fail=0
    while IFS= read -r f; do
        # Python uses '#' line comments, AnTT '--', everything else '//'.
        case "$f" in
            *.py) c='#' ;;
            *.antt) c='--' ;;
            *)    c='//' ;;
        esac
        line1="" line2=""
        { IFS= read -r line1; IFS= read -r line2; } < "$f" || true
        # Files from upstream keep Anza's line; files new in Rattleglow carry their own.
        if { [ "$line1" != "$c Copyright (c) Anza Technology, Inc." ] \
                && [ "$line1" != "$c Copyright (c) Rattleglow contributors" ]; } \
            || [ "$line2" != "$c SPDX-License-Identifier: Apache-2.0" ]; then
            echo "missing/malformed license header: $f" >&2
            fail=1
        fi
    done < <(git ls-files --cached --others --exclude-standard -- '*.rs' '*.py' '*.antt')
    [ "$fail" -eq 0 ] || { echo "Headers must be a Copyright line (upstream files: Anza Technology, Inc.; new files: Rattleglow contributors) and an SPDX-License-Identifier line." >&2; exit 1; }

# Rattle commit whose AnTT checker and standard library check proofs/.
rattle_rev := "3237c1496bb7566637d2bacf51c67d8c984d4e56"

# Check the AnTT proofs in proofs/. The first run fetches Rattle and builds AnTT (about 15 minutes, 4 GB of memory).
proofs:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ ! -e .antt/rattle ]; then
        git init -q .antt/rattle
        git -C .antt/rattle fetch -q --depth 1 https://github.com/anthropics/rattle {{rattle_rev}}
        git -C .antt/rattle checkout -q FETCH_HEAD
    fi
    rev=$(git -C .antt/rattle rev-parse HEAD)
    [ "$rev" = "{{rattle_rev}}" ] || { echo ".antt/rattle is at $rev, not {{rattle_rev}}: remove it and run again" >&2; exit 1; }
    (cd .antt/rattle/antt && cargo build --release --package antt)
    antt=$PWD/.antt/rattle/antt/target/release/antt
    cd proofs
    "$antt" fmt --check src/*.antt
    # --no-cache: check every declaration, imports included, rather than trusting a cached verdict.
    "$antt" check --no-cache src

# Uses the AnTT that `just proofs` builds.
# Check the votor's rules in rattle/votor/logic, and its bridge to `Run` in rattle/votor/bridge.
votor-logic:
    #!/usr/bin/env bash
    set -euo pipefail
    [ -x .antt/rattle/antt/target/release/antt ] || just proofs
    antt=$PWD/.antt/rattle/antt/target/release/antt
    for lib in rattle/votor/logic rattle/votor/bridge; do
        (cd "$lib" && "$antt" fmt --check src/*.antt && "$antt" check --no-cache src)
    done

# Needs a Rattle checkout at `rattle_rev` in .rattle with its compiler built (`rattle/bootstrap.sh`
# there: hours, and about 30 GB of memory). Building checks every proof of the contracts; it fails
# on an open goal or a hole, and the grep below on an axiom or an unproved target other than the
# replay binaries, which only read and print.
# Build and check the Rattle votor and Ax verifier, then test them against the Rust code.
rattle: votor-logic _lockfile
    #!/usr/bin/env bash
    set -euo pipefail
    [ -x .rattle/rattle/build/rattle ] || { echo "no compiler in .rattle/rattle/build: check out Rattle at {{rattle_rev}} in .rattle and run rattle/bootstrap.sh there" >&2; exit 1; }
    rev=$(git -C .rattle rev-parse HEAD)
    [ "$rev" = "{{rattle_rev}}" ] || { echo ".rattle is at $rev, not {{rattle_rev}}" >&2; exit 1; }
    if grep -rnE 'proved *= *False|unproved|axioms' --include=BUILD.bazel rattle/votor rattle/ax \
        | grep -vE '^rattle/(votor|ax)/replay/BUILD.bazel:[0-9]*: *proved = False,$'; then
        echo "only the replay binaries may be unproved" >&2
        exit 1
    fi
    (cd rattle/votor && bazel build //:votor //replay)
    (cd rattle/ax && bazel build //:ax //replay)
    RATTLE_VOTOR=$PWD/rattle/votor/bazel-bin/replay/replay \
        RATTLE_AX=$PWD/rattle/ax/bazel-bin/replay/replay \
        cargo nextest run --lib --release --run-ignored only \
        -E 'test(rattle_votor_agrees) | test(rattle_ax_agrees)' --no-capture

# Lint the GitHub Actions workflows.
actionlint:
    actionlint

# Check that all files follow the editorconfig.
editorconfig:
    editorconfig-checker

# Default test suite: fast tests, all targets/features.
test: _lockfile
    RUST_BACKTRACE=1 cargo nextest run --all-targets --all-features --test-threads={{ jobs }}

# Documentation tests (nextest doesn't run these).
test-doc: _lockfile
    RUST_BACKTRACE=1 cargo test --doc --all-features

# Ignored-by-default smoke tests, in release mode.
test-smoke: _lockfile
    RUST_BACKTRACE=1 cargo nextest run --all-features --release \
        --test smoke_tests --run-ignored=all

# Performance-sensitive tests that must run sequentially, in release mode.
test-sequential: _lockfile
    RUST_BACKTRACE=1 cargo nextest run --all-features --release --jobs=1 --run-ignored=only \
        network::simulated::core::tests::asymmetric \
        network::simulated::core::tests::symmetric \
        network::simulated::token_bucket::tests::extreme_rate \
        max_crashes \
        one_byzantine_validator \
        repair::tests::repair_large_block \
        three_nodes_crash \
        two_byzantine_validators

# What CI runs: fast + doc + smoke + sequential.
test-ci: test test-doc test-smoke test-sequential

# Write the conformance test vectors in vectors/ again, after an intended change.
vectors:
    UPDATE_VECTORS=1 cargo test --lib vectors::vectors_match

# Full slow suite (release ignored-only then fast). May take ~10 minutes.
test-slow:
    cargo nextest run --all-features --release --jobs=1 --run-ignored=only
    RUST_BACKTRACE=1 cargo nextest run --all-features

# Run the fast + sequential suite 50 times to surface flaky tests.
test-many:
    #!/usr/bin/env bash
    set -euo pipefail
    for i in $(seq 1 50); do
        echo "Iteration $i/50:"
        if ! { just test && just test-sequential; }; then
            echo "❌ Test failed in one iteration, maybe some tests are flaky."
            exit 1
        fi
    done

# Plants known bugs, one at a time, and checks that the tests catch each: the pool's thresholds
# and liveness duties (the adversarial simulation), and the votor's rules that the safety and liveness proofs take
# as hypotheses (`follows_proved_rules`, `parent_ready_leads_to_votes_in_its_window`). Restores
# the files afterwards.
mutation-check:
    #!/usr/bin/env bash
    set -euo pipefail
    pool=src/consensus/pool/slot_state.rs
    votor=src/consensus/votor.rs
    core=src/consensus/votor/logic.rs
    events=src/consensus/pool.rs
    backups=$(mktemp -d)
    cp "$pool" "$backups/pool"
    cp "$votor" "$backups/votor"
    cp "$core" "$backups/core"
    cp "$events" "$backups/events"
    restore() { cp "$backups/pool" "$pool"; cp "$backups/votor" "$votor"; cp "$backups/core" "$core"; cp "$backups/events" "$events"; }
    trap 'restore; rm -rf "$backups"' EXIT
    trap 'exit 1' INT TERM
    # name@file@test filter@from@to
    mutants=(
        "weak cert from 7% of approvals@$pool@adversarial_tests@is_weakest_quorum(stake) &&@is_weakest_quorum(stake + stake + stake) &&"
        "strong cert from 20% of approvals@$pool@adversarial_tests@let strong_now = epoch_info.is_quorum(@let strong_now = epoch_info.is_weakest_quorum("
        "notarization at 40%@$pool@adversarial_tests@is_quorum(notar_stake) && self.certificates.notar.is_none()@is_weak_quorum(notar_stake) && self.certificates.notar.is_none()"
        "safe-to-notar below 20% notar@$pool@adversarial_tests@if !self.epoch_info.epoch_info().is_weakest_quorum(notar_stake) {@if false {"
        "skip cert at 40%@$pool@adversarial_tests@is_quorum(total_skip_stake)@is_weak_quorum(total_skip_stake)"
        "finalization at 40%@$pool@adversarial_tests@.is_quorum(self.votes.stakes().finalize)@.is_weak_quorum(self.votes.stakes().finalize)"
        "safe-to-skip at 20%@$pool@adversarial_tests@.is_weak_quorum(self.votes.stakes().notar_or_skip@.is_weakest_quorum(self.votes.stakes().notar_or_skip"
        "fast finalization at 60%@$pool@adversarial_tests@is_strong_quorum(notar_stake)@is_quorum(notar_stake)"
        "no SafeToNotar after the own vote@$pool@adversarial_tests@if voter == self.epoch_info.own_id() {@if false {"
        "no finalization cert@$pool@adversarial_tests@.is_quorum(self.votes.stakes().finalize)@.is_quorum(self.votes.stakes().finalize) && false"
        "no skip approval@$events@adversarial_tests@self.send_votor_event(PoolEvent::Approve(slot, approval))@if approval != ApprovalKind::Skip { self.send_votor_event(PoolEvent::Approve(slot, approval)).await; } async {}"
        "no ParentReady from strong certs@$events@adversarial_tests@self.send_parent_ready_events(new_parents_ready).await;@let _ = new_parents_ready;"
        "notarization with a parent from an earlier slot@$core@follows_proved_rules@} else if *parent_slot != slot.prev()@} else if false"
        "notarization without voting for the parent@$core@follows_proved_rules@!= Some(parent_hash)@!= Some(parent_hash) && false"
        "notarization without ParentReady@$core@follows_proved_rules@if !valid_parent {@if false {"
        "skip vote after a vote in the slot@$core@follows_proved_rules@            if self.has_voted(s) {@            if false {"
        "finalization after a fallback vote@$core@follows_proved_rules@let not_bad = !state.is_some_and(|s| s.bad_window);@let not_bad = true;"
        "finalization without a notarization cert@$core@follows_proved_rules@let notarized = state.and_then(|s| s.block_notarized.as_ref()) == Some(hash);@let notarized = true;"
        "finalization without a notarization vote@$core@follows_proved_rules@let voted_notar = state.and_then(|s| s.voted_notar.as_ref()) == Some(hash);@let voted_notar = true;"
        "fallback vote after finalization@$core@follows_proved_rules@slot < self.first_unpruned_slot() || self.is_retired(slot)@slot < self.first_unpruned_slot()"
        "no timeouts on ParentReady@$core@parent_ready_leads_to_votes_in_its_window@fx.set_timeouts(slot);@let _ = slot;"
        "no vote on timeout@$core@follows_proved_rules@if !self.has_voted(slot) {@if false {"
        "no skip-fallback vote on SafeToSkip@$core@follows_proved_rules@fx.cast(Intent::SkipFallback(slot));@let _ = slot;"
        "no notar-fallback vote on SafeToNotar@$core@follows_proved_rules@fx.cast(Intent::NotarFallback(slot, hash));@let _ = hash;"
        "timeouts 10 ms late@$votor@follows_timed_rules@tokio::time::sleep(DELTA_BLOCK.saturating_sub(DELTA_FIRST_SLICE)).await;@tokio::time::sleep(DELTA_BLOCK).await;"
        "crashed-leader skip despite a shred@$core@follows_timed_rules@if !self.received_shred(slot) && !self.has_voted(slot) {@if !self.has_voted(slot) {"
        "slot retired on a skip vote@$core@follows_proved_rules@state.bad_window = true;@state.bad_window = true; state.retired = true;"
    )
    survived=0
    for mutant in "${mutants[@]}"; do
        IFS='@' read -r name file test from to <<< "$mutant"
        restore
        python3 -c 'import sys; p, a, b = sys.argv[1:]; s = open(p).read(); assert a in s, a; open(p, "w").write(s.replace(a, b))' "$file" "$from" "$to"
        if cargo test --release --all-features --lib "$test" >/dev/null 2>&1; then
            echo "SURVIVED: $name"
            survived=$((survived + 1))
        else
            echo "caught:   $name"
        fi
    done
    exit "$survived"

# Build all fuzz targets (compile-check only).
fuzz-build:
    cargo +nightly fuzz build

# Run every fuzz target for 30s.
fuzz:
    #!/usr/bin/env bash
    set -euo pipefail
    host=$(rustc -vV | sed -n 's/^host: //p')
    targets=$(cargo +nightly fuzz list)
    if [ -z "$targets" ]; then
        echo "⚠️  No fuzz targets found, skipping."
        exit 0
    fi
    for target in $targets; do
        echo "Fuzzing $target..."
        cargo +nightly fuzz run --target "$host" "$target" -- -max_total_time=30
    done

# Compile-check benchmarks. CI never runs benches.
# `test-utils` unlocks the `slice`/`SlotState` helpers that most benches need.
bench-build: _lockfile
    cargo bench --no-run --locked --features test-utils

# Run benchmarks (divan). For local profiling only.
bench:
    cargo bench --features test-utils

# Latency of Quantumglow against Alpenglow in one model, on Solana's validators and ping
# data (needs ./download_data.sh). Writes data/output/simulations/latency/*-comparison.csv.
sim-quantumglow runs="100":
    cargo run --release --features "cli simulations" --bin simulations -- --quantumglow --quantumglow-runs {{runs}}

# Generate an HTML coverage report and open it.
coverage:
    cargo llvm-cov --all-features --open nextest

# Revert every SHA-pinned action (@<sha> # vX) to its mutable tag (@vX). Use sparingly.
# Actions ship SHA-pinned for supply-chain safety; run this once if you'd rather
# track tags. The new ref is read from the `# vX` comment. Dependabot updates either form.
unpin:
    #!/usr/bin/env bash
    set -euo pipefail
    find .github -type f \( -name '*.yml' -o -name '*.yaml' \) -print0 \
        | xargs -0 perl -i -pe 's/uses:(\s*)([^@\s]+)@[0-9a-fA-F]{40}\s+#\s+(\S+)/uses:$1$2\@$3/g'
    echo "Unpinned all actions to tag refs. Review with: git diff .github"

# List unfinished work: todo!/unimplemented! macros and TODO-style comments.
todo:
    -rg 'todo!\(\)|unimplemented!\(\)' --iglob='!Justfile'
    -rg 'TODO|XXX|HACK|PERF|FIXME|BUG' --iglob='!Justfile'

# Ensure a Cargo.lock exists before the `--locked` recipes run (hidden helper).
_lockfile:
    [ -f Cargo.lock ] || cargo generate-lockfile

# Report any tools `just check` needs that aren't installed (hidden helper).
_check-tools:
    #!/usr/bin/env bash
    set -euo pipefail
    missing=()
    command -v cargo-nextest         >/dev/null 2>&1 || missing+=("cargo-nextest")
    command -v cargo-deny            >/dev/null 2>&1 || missing+=("cargo-deny")
    command -v cargo-machete         >/dev/null 2>&1 || missing+=("cargo-machete")
    command -v cargo-fuzz            >/dev/null 2>&1 || missing+=("cargo-fuzz")
    command -v typos                 >/dev/null 2>&1 || missing+=("typos-cli")
    command -v editorconfig-checker  >/dev/null 2>&1 || missing+=("editorconfig-checker")
    cargo +nightly fmt --version     >/dev/null 2>&1 || missing+=("nightly rustfmt")
    if [ ${#missing[@]} -ne 0 ]; then
        echo "Missing tools: ${missing[*]}" >&2
        echo "Run \`just setup\` to install most of them (editorconfig-checker is a Go binary)." >&2
        exit 1
    fi
