// Copyright (c) Rattleglow contributors
// SPDX-License-Identifier: Apache-2.0

//! Byzantine validators attacking a running local cluster.
//!
//! The byzantine validators' nodes are not run. Instead, the test sends what byzantine
//! validators could send, signed with their keys: conflicting block commitments when one
//! of them leads (an equivocating leader, Definition 53), shreds of made-up slices for
//! correct leaders' upcoming slots (byzantine relays, as shreds carry no signature),
//! conflicting votes and approvals for current slots, messages claiming to come from
//! correct validators, messages for slots far in the past or future, and malformed or
//! truncated messages.
//!
//! Checks that all correct nodes keep finalizing, and that whatever block any of them
//! proves finalized in a slot is the same block, with a proof that verifies (safety, as
//! far as sampled).
//!
//! The equivocating leader commits to blocks it never disseminates, so its slots would
//! be skipped even if the equivocation went unnoticed. That nodes detect it is covered
//! by the blockstore's unit tests instead.

#![expect(
    clippy::arithmetic_side_effects,
    reason = "tests compute expected values freely"
)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use alpenglow::consensus::{
    Approval, ApprovalKind, ConsensusMessage, NotarVote, SharedPool, ValidatorEpochInfo, Vote,
};
use alpenglow::crypto::hash;
use alpenglow::crypto::merkle::BlockHash;
use alpenglow::disseminator::{BlockCommitment, DisseminatorMessage};
use alpenglow::shredder::{MAX_DATA_PER_SLICE, RegularShredder, Shredder, TOTAL_SHREDS};
use alpenglow::types::slice::create_slice_with_invalid_txs;
use alpenglow::types::{SliceIndex, Slot};
use alpenglow::{LOCAL_AX_SLOTS, TestAdversary, ValidatorIndex, create_test_nodes_with_adversary};
use rand::prelude::*;
use tokio_util::sync::CancellationToken;

const NODES: u64 = 11;
/// How many slots ahead of the highest finalized slot the attacker equivocates.
///
/// Spans several leader windows of every byzantine validator, so some of their slots are
/// always upcoming, also far ahead of the slots being voted on.
const EQUIVOCATION_HORIZON: u64 = 64;
/// Number of relay positions for block commitments in Rotor.
const COMMITMENT_POSITIONS: u16 = TOTAL_SHREDS as u16;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "slow multi-node test; runs as part of `just test-sequential`"]
async fn one_byzantine_validator() {
    attack(&[10]).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "slow multi-node test; runs as part of `just test-sequential`"]
async fn two_byzantine_validators() {
    // 18% of stake, just below the 20% the protocol tolerates
    attack(&[4, 10]).await;
}

async fn attack(byzantine: &[u64]) {
    // with `RUST_LOG=alpenglow=warn`, the logs show the attacks being detected
    static LOGGING: std::sync::Once = std::sync::Once::new();
    if std::env::var_os("RUST_LOG").is_some() {
        LOGGING.call_once(alpenglow::logging::enable_logforth);
    }
    let byzantine: Vec<_> = byzantine.iter().map(|&v| ValidatorIndex::new(v)).collect();
    let (nodes, adversary) = create_test_nodes_with_adversary(NODES, &byzantine);
    let mut pools = Vec::new();
    let mut cancel_tokens = Vec::new();
    for node in nodes {
        if byzantine.contains(&node.get_info().id) {
            continue;
        }
        pools.push(node.get_pool());
        cancel_tokens.push(node.get_cancel_token());
        tokio::spawn(node.run());
    }

    let observer =
        ValidatorEpochInfo::new(ValidatorIndex::new(0), Arc::new(adversary.epoch().clone()));
    let stop = CancellationToken::new();
    let attacker = {
        let pools = pools.clone();
        let stop = stop.clone();
        tokio::spawn(async move { run_attacker(adversary, pools, stop).await })
    };
    let checker = tokio::spawn(check_progress_and_safety(pools, observer));

    let res = tokio::select! {
        () = tokio::time::sleep(Duration::from_secs(60)) => Ok(()),
        res = checker => res,
    };
    stop.cancel();
    attacker.await.expect("attacker does not panic");
    for token in cancel_tokens {
        token.cancel();
    }
    if let Err(err) = res {
        std::panic::resume_unwind(err.into_panic());
    }
}

/// Returns the highest slot any correct node finalized.
async fn highest_finalized(pools: &[SharedPool]) -> Slot {
    let mut highest = Slot::genesis();
    for pool in pools {
        highest = highest.max(pool.read().await.finalized_slot());
    }
    highest
}

/// Checks every 10 s that every correct node finalized more, and every 200 ms that the
/// finality proofs nodes can give agree and verify.
async fn check_progress_and_safety(pools: Vec<SharedPool>, epoch: ValidatorEpochInfo) {
    let mut finalized = vec![Slot::genesis(); pools.len()];
    let mut proven: BTreeMap<Slot, BlockHash> = BTreeMap::new();
    for tick in 1u64.. {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let roots = epoch
            .ax_keys()
            .expect("local clusters have Ax keys")
            .roots();
        for (i, pool) in pools.iter().enumerate() {
            let (slot, proof) = {
                let pool = pool.read().await;
                let slot = pool.finalized_slot();
                (slot, pool.finality_proof(slot))
            };
            let Some(proof) = proof else {
                continue;
            };
            if let Err(err) = proof.verify(epoch.epoch_info(), roots) {
                panic!("node {i}'s finality proof for slot {slot} does not verify: {err}");
            }
            let hash = proven
                .entry(slot)
                .or_insert_with(|| proof.block_hash.clone());
            assert_eq!(
                hash, &proof.block_hash,
                "two blocks finalized in slot {slot}"
            );
        }
        if tick.is_multiple_of(50) {
            for (i, pool) in pools.iter().enumerate() {
                let slot = pool.read().await.finalized_slot();
                assert!(
                    slot > finalized[i],
                    "no progress on node {i} after {} s",
                    tick / 5
                );
                finalized[i] = slot;
            }
            assert!(!proven.is_empty(), "no finality proof checked yet");
        }
    }
}

/// Sends byzantine messages until stopped.
async fn run_attacker(adversary: TestAdversary, pools: Vec<SharedPool>, stop: CancellationToken) {
    let mut rng = StdRng::seed_from_u64(rand::rng().random());
    while !stop.is_cancelled() {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let current = highest_finalized(&pools).await;
        let slot = Slot::new(current.inner() + rng.random_range(0..12));
        let byzantine = adversary.byzantine().to_vec();
        let v = byzantine[rng.random_range(0..byzantine.len())];
        match rng.random_range(0..11) {
            0..=2 => equivocate(&adversary, &mut rng, current),
            3..=5 => send_vote_or_approval(&adversary, &mut rng, v, slot),
            6 => impersonate(&adversary, &mut rng, v, slot),
            7 => forge_shreds(&adversary, &mut rng, v, current),
            8 => {
                // far in the past, far in the future, or beyond the slots with keys
                let far = match rng.random_range(0..3) {
                    0 => current.inner().saturating_sub(200),
                    1 => (current.inner() + 500).min(LOCAL_AX_SLOTS - 1),
                    _ => current.inner() + 5000,
                };
                send_vote_or_approval(&adversary, &mut rng, v, Slot::new(far));
            }
            _ => send_garbage(&adversary, &mut rng, v, slot),
        }
    }
}

/// Has a byzantine leader of an upcoming slot commit to two different blocks.
///
/// Sends each correct node commitments for one block at all relay positions, then for
/// the other, so that they hold proof of equivocation.
fn equivocate(adversary: &TestAdversary, rng: &mut StdRng, current: Slot) {
    let epoch = adversary.epoch();
    let upcoming = (current.inner()..current.inner() + EQUIVOCATION_HORIZON).map(Slot::new);
    let Some(slot) = upcoming
        .filter(|s| adversary.byzantine().contains(&epoch.leader(*s).id))
        .choose(rng)
    else {
        return;
    };
    let leader = epoch.leader(slot).id;
    let hashes: [BlockHash; 2] = [random_hash(), random_hash()];
    let signer = adversary.signer(leader);
    let first =
        NotarVote::new(slot, hashes[0].clone(), &signer, leader).expect("a fresh signer signs");
    let signer = adversary.signer(leader);
    let second =
        NotarVote::new(slot, hashes[1].clone(), &signer, leader).expect("a fresh signer signs");
    for to in epoch.validators() {
        if adversary.byzantine().contains(&to.id) {
            continue;
        }
        let (a, b) = if rng.random_bool(0.5) {
            (&first, &second)
        } else {
            (&second, &first)
        };
        for vote in [a, b] {
            for position in 0..COMMITMENT_POSITIONS {
                let commitment = BlockCommitment {
                    vote: vote.clone(),
                    position,
                };
                let msg = DisseminatorMessage::Commitment(commitment);
                adversary.send_disseminator(leader, &msg, to);
            }
        }
    }
}

/// Has byzantine `v` send the shreds of a made-up slice of an upcoming slot to all
/// correct nodes, at every position.
///
/// Rotor takes the shreds only at the positions `v` is the relay of, where they may arrive
/// before the leader's; the nodes must still reconstruct the leader's slice from the
/// shreds of the other positions.
fn forge_shreds(adversary: &TestAdversary, rng: &mut StdRng, v: ValidatorIndex, current: Slot) {
    let slot = Slot::new(current.inner() + rng.random_range(1..8));
    // leaves room for the parent, which the payload does not count yet
    let mut slice = create_slice_with_invalid_txs(MAX_DATA_PER_SLICE - 64);
    slice.slot = slot;
    slice.slice_index = SliceIndex::new_for_test(rng.random_range(0..4));
    slice.is_last = rng.random_bool(0.5);
    slice.parent = Some((Slot::new(slot.inner() - 1), random_hash()));
    let shreds = RegularShredder::default()
        .shred(&slice)
        .expect("a slice that fits shreds");
    for to in adversary.epoch().validators() {
        if adversary.byzantine().contains(&to.id) {
            continue;
        }
        for shred in &shreds {
            let msg = DisseminatorMessage::Shred(shred.as_shred().clone());
            adversary.send_disseminator(v, &msg, to);
        }
    }
}

/// Sends a random validly signed vote or approval of `v` to random correct nodes.
fn send_vote_or_approval(
    adversary: &TestAdversary,
    rng: &mut StdRng,
    v: ValidatorIndex,
    slot: Slot,
) {
    let msg = random_message(adversary, rng, v, slot);
    for to in adversary.epoch().validators() {
        if rng.random_bool(0.5) {
            adversary.send_consensus(&msg, to);
        }
    }
}

fn random_message(
    adversary: &TestAdversary,
    rng: &mut StdRng,
    v: ValidatorIndex,
    slot: Slot,
) -> ConsensusMessage {
    let signer = adversary.signer(v);
    let hash = random_hash();
    let msg: Option<ConsensusMessage> = match rng.random_range(0..8) {
        0 => Vote::new_notar(slot, hash, &signer, v).map(Into::into),
        1 => Vote::new_notar_fallback(slot, hash, &signer, v).map(Into::into),
        2 => Vote::new_skip(slot, &signer, v).map(Into::into),
        3 => Vote::new_skip_fallback(slot, &signer, v).map(Into::into),
        4 => Vote::new_final(slot, &signer, v).map(Into::into),
        5 => Approval::new(slot, ApprovalKind::Notar(hash), &signer, v).map(Into::into),
        6 => Approval::new(slot, ApprovalKind::NotarFallback(hash), &signer, v).map(Into::into),
        _ => Approval::new(slot, ApprovalKind::Skip, &signer, v).map(Into::into),
    };
    msg.expect("a fresh signer signs")
}

/// Sends a message signed by byzantine `v` that claims to come from a correct validator.
fn impersonate(adversary: &TestAdversary, rng: &mut StdRng, v: ValidatorIndex, slot: Slot) {
    let epoch = adversary.epoch();
    let victim = loop {
        let candidate = ValidatorIndex::new(rng.random_range(0..NODES));
        if !adversary.byzantine().contains(&candidate) {
            break candidate;
        }
    };
    let signer = adversary.signer(v);
    // signed with the byzantine key, but claiming the victim as signer
    let vote = Vote::new_skip(slot, &signer, victim).expect("a fresh signer signs");
    for to in epoch.validators() {
        adversary.send_consensus(&vote.clone().into(), to);
    }
}

/// Sends random bytes, or a truncated or bit-flipped valid message, to random ports.
fn send_garbage(adversary: &TestAdversary, rng: &mut StdRng, v: ValidatorIndex, slot: Slot) {
    let msg = random_message(adversary, rng, v, slot);
    let mut bytes = wincode::serialize(&msg).expect("serializing works");
    match rng.random_range(0..3) {
        0 => bytes.truncate(rng.random_range(0..bytes.len())),
        1 => {
            let i = rng.random_range(0..bytes.len());
            bytes[i] ^= 1 << rng.random_range(0..8);
        }
        _ => {
            let len = rng.random_range(0..1500);
            bytes = (0..len).map(|_| rng.random()).collect();
        }
    }
    let to = &adversary.epoch().validators()[rng.random_range(0..NODES as usize)];
    let address = match rng.random_range(0..4) {
        0 => to.all2all_address,
        1 => to.disseminator_address,
        2 => to.repair_requester_address,
        _ => to.repair_responder_address,
    };
    adversary.send_raw(&bytes, address);
}

fn random_hash() -> BlockHash {
    hash(&rand::rng().random::<[u8; 32]>()).into()
}
