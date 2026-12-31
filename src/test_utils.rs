// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Utility types and functions for tests and benchmarks.

#![expect(clippy::arithmetic_side_effects, reason = "test helpers")]

use std::sync::Arc;

use rand::prelude::*;
use wincode::{SchemaRead, SchemaWrite};

use crate::all2all::TrivialAll2All;
use crate::consensus::{ConsensusMessage, EpochInfo};
use crate::crypto::ax::{AxClusterTag, AxSigner};
use crate::crypto::merkle::{BlockHash, DoubleMerkleTree, GENESIS_BLOCK_HASH};
use crate::crypto::relay::RelayPublicKey;
use crate::crypto::{Hash, signature};
use crate::network::simulated::SimulatedNetworkCore;
use crate::network::{SimulatedNetwork, localhost_ip_sockaddr};
use crate::shredder::{MAX_DATA_PER_SLICE, RegularShredder, Shredder, ValidatedShred};
use crate::types::{Slice, SliceHeader, SliceIndex, SlicePayload};
use crate::{
    BlockId, MAX_TRANSACTION_SIZE, Slot, Stake, Transaction, ValidatorIndex, ValidatorInfo,
};

/// A simple ping network message.
#[derive(Clone, Debug, Default, SchemaRead, SchemaWrite)]
pub struct Ping(pub [u8; 32]);

/// A simple pong network message.
#[derive(Clone, Debug, Default, SchemaRead, SchemaWrite)]
pub struct Pong(pub [u8; 32]);

/// A simple network message that can be either a ping or a pong.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub enum PingOrPong {
    /// A ping with arbitrary content.
    Ping([u8; 32]),
    /// A pong with arbitrary content.
    Pong([u8; 32]),
}

/// Cluster all test validators sign in.
pub const TEST_AX_CLUSTER: AxClusterTag = AxClusterTag::new(&[0xa5; 32]);

/// Number of slots, starting at genesis, that test validators hold Ax public keys for.
///
/// Key generation takes about 0.3 ms per slot and validator, so tests keep epochs short.
pub const TEST_AX_SLOTS: u64 = 256;

/// Creates the Ax signer of test validator `index`, with a seed that follows from the index.
#[must_use]
pub fn test_ax_signer(index: u64) -> AxSigner {
    let mut seed = [0x5e; 32];
    seed[..8].copy_from_slice(&index.to_le_bytes());
    AxSigner::new(seed, TEST_AX_CLUSTER, ValidatorIndex::new(index))
}

/// Generates [`ValidatorInfo`] for the given number of validators.
///
/// Returns each validator's Ax signer along with the epoch info. The epoch info has no Ax
/// public keys, so signatures do not verify against it; see
/// [`generate_validators_with_ax_keys`] for that.
pub fn generate_validators(num_validators: u64) -> (Vec<AxSigner>, EpochInfo) {
    let mut rng = rand::rng();
    let mut signers = Vec::new();
    let mut validators = Vec::new();
    for i in 0..num_validators {
        let sk = signature::SecretKey::new(&mut rng);
        signers.push(test_ax_signer(i));
        validators.push(ValidatorInfo {
            id: ValidatorIndex::new(i),
            stake: Stake::new(1),
            pubkey: sk.to_pk(),
            relay_key: RelayPublicKey::unused(),
            all2all_address: localhost_ip_sockaddr(0),
            disseminator_address: localhost_ip_sockaddr(0),
            repair_requester_address: localhost_ip_sockaddr(0),
            repair_responder_address: localhost_ip_sockaddr(0),
        });
    }
    (signers, EpochInfo::new(validators))
}

/// Adds the Ax roots and public keys of the given signers to `epoch_info`.
///
/// They cover the `num_slots` slots from genesis on, so every node built from the result
/// can verify what the signers sign for those slots.
#[must_use]
pub fn with_ax_keys(epoch_info: EpochInfo, signers: &[AxSigner], num_slots: u64) -> EpochInfo {
    epoch_info.with_generated_ax_keys(signers, num_slots)
}

/// Generates validators like [`generate_validators`], whose Ax public keys for the first
/// [`TEST_AX_SLOTS`] slots are part of the epoch info.
pub fn generate_validators_with_ax_keys(num_validators: u64) -> (Vec<AxSigner>, EpochInfo) {
    let (signers, epoch_info) = generate_validators(num_validators);
    let epoch_info = with_ax_keys(epoch_info, &signers, TEST_AX_SLOTS);
    (signers, epoch_info)
}

/// Creates [`TrivialAll2All`] instances for the given validators.
///
/// These are connected via a [`SimulatedNetworkCore`].
pub async fn generate_all2all_instances(
    mut validators: Vec<ValidatorInfo>,
) -> Vec<TrivialAll2All<SimulatedNetwork<ConsensusMessage, ConsensusMessage>>> {
    let core = Arc::new(
        SimulatedNetworkCore::default()
            .with_jitter(0.0)
            .with_packet_loss(0.0),
    );
    for (i, val) in validators.iter_mut().enumerate() {
        val.all2all_address = localhost_ip_sockaddr(
            i.try_into()
                .expect("validator count fits in the address type"),
        );
    }
    let mut all2all = Vec::new();
    for i in 0..validators.len() {
        let network = core.join_unlimited(ValidatorIndex::new(i as u64)).await;
        all2all.push(TrivialAll2All::new(validators.clone(), network));
    }
    all2all
}

/// Creates a random block with the given number of slices and shreds it.
///
/// Returns the block hash, the double-Merkle tree, and all shreds by slice.
pub fn create_random_shredded_block(
    slot: Slot,
    num_slices: usize,
) -> (BlockHash, DoubleMerkleTree, Vec<Vec<ValidatedShred>>) {
    let mut shredder = RegularShredder::default();
    let mut shreds = Vec::with_capacity(num_slices);
    for slice in create_random_block(slot, num_slices) {
        shreds.push(
            shredder
                .shred(&slice)
                .expect("shredding a valid slice cannot fail")
                .to_vec(),
        );
    }
    let slice_roots = shreds
        .iter()
        .map(|slice_shreds| slice_shreds[0].slice_root());
    let tree = DoubleMerkleTree::new(slice_roots);
    let block_hash = tree.get_root();
    (block_hash, tree, shreds)
}

/// Returns the [`BlockId`] of the genesis block.
pub const fn genesis_block_id() -> BlockId {
    (Slot::genesis(), GENESIS_BLOCK_HASH)
}

/// Returns a [`BlockId`] for `slot` with a fresh random block hash.
pub fn random_block_id(slot: Slot) -> BlockId {
    (slot, Hash::random_for_test().into())
}

/// Creates a random block with the given number of slices.
///
/// In most cases, you should use [`create_random_shredded_block`] instead.
///
/// Returns all slices, as [`Slice`].
///
/// # Panics
///
/// Panics if `slot` is genesis, as a block's parent has to be in an earlier slot, or if
/// `num_slices` is zero.
pub fn create_random_block(slot: Slot, num_slices: usize) -> Vec<Slice> {
    let final_slice_index = SliceIndex::new_for_test(num_slices - 1);
    let parent_slot = Slot::genesis();
    assert_ne!(slot, parent_slot);
    let mut slices = Vec::new();
    for slice_index in final_slice_index.until() {
        let parent = if slice_index.is_first() {
            Some((parent_slot, Hash::random_for_test().into()))
        } else {
            None
        };
        let payload = create_random_slice_payload_valid_txs(parent);
        let header = SliceHeader {
            slot,
            slice_index,
            is_last: slice_index == final_slice_index,
        };
        slices.push(Slice::from_parts(header, payload));
    }
    slices
}

/// Creates a valid [`SlicePayload`] which contains valid transactions that can be decoded.
fn create_random_slice_payload_valid_txs(parent: Option<BlockId>) -> SlicePayload {
    // HACK: manually picked number of maximally sized transactions that fit in the slice
    // without going over the [`MAX_DATA_PER_SLICE`] limit.
    const NUM_TXS_PER_SLICE: usize = 61;

    let mut data = vec![0; MAX_TRANSACTION_SIZE];
    rand::rng().fill_bytes(&mut data);
    let tx = Transaction(data);
    let tx = crate::serialize(&tx);
    let txs = vec![tx; NUM_TXS_PER_SLICE];
    let txs = crate::serialize(&txs);
    let payload = SlicePayload::new(parent, txs);
    let payload: Vec<u8> = payload.into();
    assert!(payload.len() <= MAX_DATA_PER_SLICE);
    SlicePayload::try_from(payload.as_slice()).expect("payload should deserialize")
}
