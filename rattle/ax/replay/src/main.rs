// Copyright (c) Rattleglow contributors
// SPDX-License-Identifier: Apache-2.0

//! Runs the Rattle Ax verifier on cases read from standard input, one per line, and writes
//! `true` or `false` for each. The test `rattle_ax_agrees` in `src/crypto/ax/rattle_tests.rs`
//! writes the cases and compares the answers with the Rust verifier's. Byte strings are hex,
//! lists are comma-separated, and `-` is an empty list or string.
//!
//! - `wots PUBLIC_KEY KEY_ID MESSAGE SIGNATURE`
//! - `merkle LEAF INDEX ROOT PROOF`
//! - `ax CLUSTER FIRST_SLOT NUM_SLOTS ROOTS SLOT_KEYS PATH SIGNER SLOT KIND HASH KEY_INDEX BODY`,
//!   where `KIND` is 0 to 8 in the order of `AxMessage::key_indices`, `HASH` is `-` for the
//!   kinds that sign no block, and `BODY` is `block:SIGNATURE` or `preimage:PREIMAGE`.

use std::io::BufRead;

use ax::{
    Body, EpochRoots, Message, WotsSignature, CHAINS, COUNTER_BYTES, HASH_BYTES, KEYS_PER_SLOT,
    RANDOMNESS_BYTES,
};

fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("not hex"),
    }
}

fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < b.len() {
        out.push(nibble(b[i]) * 16 + nibble(b[i + 1]));
        i += 2;
    }
    out
}

fn array<const N: usize>(s: &str) -> [u8; N] {
    let v = hex(s);
    let mut a = [0u8; N];
    let mut i = 0;
    while i < N {
        a[i] = v[i];
        i += 1;
    }
    a
}

fn list32(s: &str) -> Vec<[u8; 32]> {
    if s == "-" {
        return Vec::new();
    }
    s.split(',').map(|x| array::<32>(x)).collect()
}

fn number(s: &str) -> u64 {
    match s.parse::<u64>() {
        Ok(n) => n,
        Err(_) => panic!("not a number"),
    }
}

fn signature(s: &str) -> WotsSignature {
    let v = hex(s);
    let mut randomness = [0u8; RANDOMNESS_BYTES];
    let mut counter = [0u8; COUNTER_BYTES];
    let mut chains = [[0u8; HASH_BYTES]; CHAINS];
    let mut i = 0;
    while i < RANDOMNESS_BYTES {
        randomness[i] = v[i];
        i += 1;
    }
    let mut j = 0;
    while j < COUNTER_BYTES {
        counter[j] = v[RANDOMNESS_BYTES + j];
        j += 1;
    }
    let start = RANDOMNESS_BYTES + COUNTER_BYTES;
    let mut c = 0;
    while c < CHAINS {
        let mut b = 0;
        while b < HASH_BYTES {
            chains[c][b] = v[start + c * HASH_BYTES + b];
            b += 1;
        }
        c += 1;
    }
    WotsSignature { randomness, counter, chains }
}

fn message(kind: u64, hash: &str) -> Message {
    match kind {
        0 => Message::NotarVote(array::<32>(hash)),
        1 => Message::NotarFallbackVote(array::<32>(hash)),
        2 => Message::NotarApproval(array::<32>(hash)),
        3 => Message::NotarFallbackApproval(array::<32>(hash)),
        4 => Message::SkipVote,
        5 => Message::SkipFallbackVote,
        6 => Message::SkipApproval,
        7 => Message::FinalVote,
        _ => Message::FinalApproval,
    }
}

fn answer(line: &str) -> bool {
    let t: Vec<&str> = line.split_ascii_whitespace().collect();
    match t[0] {
        "wots" => ax::wots_verify(
            &array::<24>(t[1]),
            &array::<28>(t[2]),
            &array::<32>(t[3]),
            &signature(t[4]),
        ),
        "merkle" => ax::check_proof(&hex(t[1]), number(t[2]), &array::<32>(t[3]), &list32(t[4])),
        _ => {
            let roots = list32(t[4]);
            let epoch = EpochRoots {
                cluster: array::<11>(t[1]),
                first_slot: number(t[2]),
                num_slots: number(t[3]),
                roots: &roots,
            };
            let flat = hex(t[5]);
            let mut slot_keys = [[0u8; HASH_BYTES]; KEYS_PER_SLOT];
            let mut k = 0;
            while k < KEYS_PER_SLOT {
                let mut b = 0;
                while b < HASH_BYTES {
                    slot_keys[k][b] = flat[k * HASH_BYTES + b];
                    b += 1;
                }
                k += 1;
            }
            let path = list32(t[6]);
            let body = match t[12].split_once(':') {
                Some(("block", sig)) => Body::Block(signature(sig)),
                Some((_, preimage)) => Body::Preimage(array::<24>(preimage)),
                None => panic!("no body"),
            };
            ax::verify_with_proof(
                &epoch,
                &slot_keys,
                &path,
                number(t[7]),
                number(t[8]),
                &message(number(t[9]), t[10]),
                number(t[11]) as u8,
                &body,
            )
        }
    }
}

fn main() {
    let stdin = std::io::stdin();
    let mut out = String::new();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(_) => panic!("unreadable input"),
        };
        if line.is_empty() {
            continue;
        }
        out.push_str(if answer(&line) { "true\n" } else { "false\n" });
    }
    print!("{}", out);
}
