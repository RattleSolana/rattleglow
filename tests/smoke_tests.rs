// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Smoke tests for all Alpenglow binaries.
//!
//! These tests ensure that each binary starts up correctly and runs successfully,
//! preventing regressions where a binary becomes broken and cannot be invoked.
//!
//! Tests are organized in two tiers:
//! - **Help tests** (fast, always run): verify the CLI parses and the binary links.
//! - **Launch tests** (slow, `#[ignore]`): actually start the binary, let it run for
//!   a few seconds, and verify it makes progress. Run via `just test-smoke` or
//!   `cargo nextest run --test smoke_tests --run-ignored=all`.

use std::io::{BufRead, Write};
use std::process::Stdio;
use std::time::{Duration, Instant};

use assert_cmd::cargo_bin_cmd;

#[test]
fn local_cluster_help() {
    cargo_bin_cmd!("local_cluster")
        .arg("--help")
        .assert()
        .success();
}

#[test]
fn node_help() {
    cargo_bin_cmd!("node").arg("--help").assert().success();
}

#[test]
fn all2all_test_help() {
    cargo_bin_cmd!("all2all_test")
        .arg("--help")
        .assert()
        .success();
}

#[test]
fn workload_generator_help() {
    cargo_bin_cmd!("workload_generator")
        .arg("--help")
        .assert()
        .success();
}

#[test]
fn simulations_help() {
    cargo_bin_cmd!("simulations")
        .arg("--help")
        .assert()
        .success();
}

#[test]
fn performance_test_help() {
    cargo_bin_cmd!("performance_test")
        .arg("--help")
        .assert()
        .success();
}

/// Generates per-node config files from an IP list and checks the files exist.
#[test]
fn node_generate_config_files() {
    let dir = tempfile::tempdir().unwrap();

    let ip_file_path = dir.path().join("ips.txt");
    let mut ip_file = std::fs::File::create(&ip_file_path).unwrap();
    writeln!(ip_file, "127.0.0.1:8000").unwrap();
    writeln!(ip_file, "127.0.0.1:8100").unwrap();

    let config_prefix = dir.path().join("node").to_str().unwrap().to_string();

    cargo_bin_cmd!("node")
        .arg("--generate-config-files")
        .arg(&ip_file_path)
        .arg("--config-name")
        .arg(&config_prefix)
        .assert()
        .success();

    for file in [
        "node_0.toml",
        "node_1.toml",
        "node_ax_roots.bin",
        "node_0_ax_used_keys.log",
        "node_1_ax_used_keys.log",
    ] {
        assert!(dir.path().join(file).exists(), "{file} is missing");
    }

    // generating again would overwrite a cluster's files, so it fails
    cargo_bin_cmd!("node")
        .arg("--generate-config-files")
        .arg(&ip_file_path)
        .arg("--config-name")
        .arg(&config_prefix)
        .arg("--ax-slots")
        .arg("4")
        .assert()
        .failure();
}

/// Launches a local cluster and verifies it finalizes a slot within 60 seconds and
/// is still running then.
///
/// The cluster first generates its nodes' Ax keys, which takes a few seconds and longer
/// on a loaded machine (the other launch tests run at the same time), so the test waits
/// for the first finalized slot rather than for a fixed time.
#[test]
#[ignore = "slow launch test; runs via `just test-smoke`"]
fn local_cluster_short() {
    // `assert_cmd::Command` doesn't expose `spawn()`, so use `std::process::Command`
    // directly with the Cargo-provided binary path.
    let bin = env!("CARGO_BIN_EXE_local_cluster");
    let mut child = std::process::Command::new(bin)
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn local_cluster");

    // Read stderr in a background thread, line by line, so the pipe buffer never fills
    // up and blocks the child process while we wait.
    let stderr_pipe = child.stderr.take().unwrap();
    let (lines_tx, lines_rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in std::io::BufReader::new(stderr_pipe).lines() {
            // The receiver is gone once the test has seen enough; keep draining the pipe.
            let _ = lines_tx.send(line.unwrap());
        }
    });

    let deadline = Instant::now() + Duration::from_secs(60);
    let mut stderr = String::new();
    let mut finalized = false;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        let Ok(line) = lines_rx.recv_timeout(left) else {
            break;
        };
        stderr.push_str(&line);
        stderr.push('\n');
        if line.contains("finalized slot") {
            finalized = true;
            break;
        }
    }

    // Verify the process is still alive — a crash would show up here.
    let exited = child.try_wait().unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    reader.join().unwrap();

    assert!(
        exited.is_none(),
        "local_cluster exited unexpectedly before being killed:\n{stderr}"
    );
    assert!(
        finalized,
        "expected a finalized slot in stderr output within 60 seconds, got:\n{stderr}"
    );
}

/// Runs the performance test (11 nodes, simulated network) for 5 seconds and
/// verifies that nodes actually finalize blocks, not just that the binary exits.
#[test]
#[ignore = "slow launch test; runs via `just test-smoke`"]
fn performance_test_short() {
    let output = cargo_bin_cmd!("performance_test")
        .arg("--duration-secs")
        .arg("5")
        .output()
        .expect("failed to run performance_test");

    assert!(
        output.status.success(),
        "performance_test exited with non-zero status: {:?}",
        output.status
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("finalized new block"),
        "expected to see block finalization progress in stderr, got:\n{stderr}"
    );
}

// NOTE: `simulations` does not have a launch smoke test.
// The binary takes many minutes to complete - too long for this test.
// The help test above verifies the binary compiles and starts up correctly.
