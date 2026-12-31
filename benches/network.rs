// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Benchmarks of serializing and deserializing network messages.

#![expect(clippy::unwrap_used, reason = "benchmarks panic on setup failure")]

use alpenglow::ValidatorIndex;
use alpenglow::consensus::{Approval, ApprovalKind, ConsensusMessage, Vote};
use alpenglow::crypto::merkle::GENESIS_BLOCK_HASH;
use alpenglow::shredder::{MAX_DATA_PER_SLICE, RegularShredder, Shred, Shredder};
use alpenglow::test_utils::test_ax_signer;
use alpenglow::types::Slot;
use alpenglow::types::slice::create_slice_with_invalid_txs;
use divan::counter::{BytesCount, ItemsCount};

fn main() {
    // run registered benchmarks.
    divan::main();
}

fn generate_vote() -> Vote {
    let hash = GENESIS_BLOCK_HASH;
    let sk = test_ax_signer(0);
    Vote::new_notar(Slot::new(0), hash, &sk, ValidatorIndex::new(0)).unwrap()
}

#[divan::bench]
fn serialize_vote(bencher: divan::Bencher) {
    bencher
        .counter(ItemsCount::new(1_usize))
        .with_inputs(|| ConsensusMessage::Vote(generate_vote()))
        .bench_values(|msg: ConsensusMessage| wincode::serialize(&msg).unwrap());
}

#[divan::bench]
fn deserialize_vote(bencher: divan::Bencher) {
    bencher
        .counter(ItemsCount::new(1_usize))
        .with_inputs(|| {
            let msg = ConsensusMessage::Vote(generate_vote());
            wincode::serialize(&msg).unwrap()
        })
        .bench_values(|bytes: Vec<u8>| {
            let _msg: ConsensusMessage = wincode::deserialize(&bytes).unwrap();
        });
}

fn generate_approval() -> Approval {
    let kind = ApprovalKind::NotarFallback(GENESIS_BLOCK_HASH);
    let sk = test_ax_signer(0);
    Approval::new(Slot::new(0), kind, &sk, ValidatorIndex::new(0)).unwrap()
}

#[divan::bench]
fn serialize_approval(bencher: divan::Bencher) {
    bencher
        .counter(ItemsCount::new(1_usize))
        .with_inputs(|| ConsensusMessage::Approval(generate_approval()))
        .bench_values(|msg: ConsensusMessage| wincode::serialize(&msg).unwrap());
}

#[divan::bench]
fn deserialize_approval(bencher: divan::Bencher) {
    bencher
        .counter(ItemsCount::new(1_usize))
        .with_inputs(|| {
            let msg = ConsensusMessage::Approval(generate_approval());
            wincode::serialize(&msg).unwrap()
        })
        .bench_values(|bytes: Vec<u8>| {
            let _msg: ConsensusMessage = wincode::deserialize(&bytes).unwrap();
        });
}

#[divan::bench]
fn serialize_slice(bencher: divan::Bencher) {
    bencher
        .counter(ItemsCount::new(1_usize))
        .counter(BytesCount::new(MAX_DATA_PER_SLICE))
        .with_inputs(|| {
            let slice = create_slice_with_invalid_txs(MAX_DATA_PER_SLICE);
            RegularShredder::default()
                .shred(&slice)
                .unwrap()
                .into_iter()
                .map(|v| v.into_shred())
                .collect::<Vec<_>>()
        })
        .bench_values(|shreds: Vec<Shred>| {
            for shred in shreds {
                let _bytes = wincode::serialize(&shred).unwrap();
            }
        });
}

#[divan::bench]
fn serialize_slice_into(bencher: divan::Bencher) {
    bencher
        .counter(ItemsCount::new(1_usize))
        .counter(BytesCount::new(MAX_DATA_PER_SLICE))
        .with_inputs(|| {
            let slice = create_slice_with_invalid_txs(MAX_DATA_PER_SLICE);
            let shreds = RegularShredder::default()
                .shred(&slice)
                .unwrap()
                .into_iter()
                .map(|v| v.into_shred())
                .collect::<Vec<_>>();
            let buf = vec![0; 1500];
            (buf, shreds)
        })
        .bench_values(|(mut buf, shreds): (Vec<u8>, Vec<Shred>)| {
            for shred in shreds {
                wincode::serialize_into(&mut buf, &shred).expect("serialization should not panic");
            }
        });
}

#[divan::bench]
fn deserialize_slice(bencher: divan::Bencher) {
    bencher
        .counter(ItemsCount::new(1_usize))
        .counter(BytesCount::new(MAX_DATA_PER_SLICE))
        .with_inputs(|| {
            let slice = create_slice_with_invalid_txs(MAX_DATA_PER_SLICE);
            let shreds = RegularShredder::default().shred(&slice).unwrap();
            let mut serialized = Vec::new();
            for shred in shreds {
                let bytes = wincode::serialize(&shred.into_shred()).unwrap();
                serialized.push(bytes);
            }
            serialized
        })
        .bench_values(|serialized: Vec<Vec<u8>>| {
            for bytes in serialized {
                let _shred: Shred = wincode::deserialize(&bytes).unwrap();
            }
        });
}
