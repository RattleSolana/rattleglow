// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Data structure holding shreds, slices and blocks for a specific slot.
//!
//! Two nested containers organize a slot's data:
//! - [`SlotBlockData`] is the per-slot entry point.
//!   Holds at most one block from dissemination but may hold multiple from repair.
//!   Repaired blocks are kept separately in map keyed by [`BlockHash`].
//! - [`BlockData`] holds everything for a single block.
//!   It holds received shreds, the slices reconstructed from them,
//!   and the fully reconstructed block once all slices are present.
//!
//! Reconstruction is bottom-up:
//! 1. enough shreds in a slice reconstruct that slice, and
//! 2. enough slices (through the one marked last) reconstruct the block.
//!
//! Shreds carry no signature (white paper v1.2, Definition 51). They come from either of
//! two paths:
//! - Dissemination shreds ([`SlotBlockData::add_shred_from_dissemination`]) feed a single
//!   [`BlockData`]. The disseminator authenticated the relay that sent each, so a position
//!   of a slice holds at most one shred, the first from its relay. A byzantine relay can
//!   still send a shred with any header and root, so a slice is put together only from the
//!   shreds that agree on its predominant [`SliceKey`]. A slice made up by byzantine relays
//!   gives a block whose hash does not match the leader's block commitment, so the
//!   blockstore never reports it.
//! - Repair shreds ([`SlotBlockData::add_shred_from_repair`]) are filed under their block
//!   hash (which is known when initiating repair), and each was checked against it.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use log::{debug, trace, warn};
use thiserror::Error;
use wincode::config::DefaultConfig;

use super::{BlockInfo, BlockstoreEvent};
use crate::crypto::merkle::{BlockHash, DoubleMerkleTree};
use crate::shredder::{
    DATA_SHREDS, DeshredError, MAX_DATA_PER_SLICE, RegularShredder, Shredder, SliceKey,
    TOTAL_SHREDS, ValidatedShred,
};
use crate::types::{ReconstructedSlice, SliceIndex, SlicePayload};
use crate::{Block, Slot};

/// Errors that may be encountered when adding a shred.
///
/// Shreds are not signed, so no shred proves that the leader equivocated: two block
/// commitments do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum AddShredError {
    /// A shred is already stored at this position of the slice.
    #[error("shred is already stored")]
    Duplicate,
    /// The shred does not fit the block, as for a slice after the last one.
    ///
    /// Any relay can send such a shred, so it says nothing about the leader.
    #[error("shred does not fit the block")]
    InvalidShred,
    /// The slice the shreds agree on, or the block of such slices, is not valid.
    ///
    /// Unless byzantine relays held at least half the positions of a slice, the leader
    /// made it, so the caller flags the leader as misbehaving.
    #[error("slice or block is not valid")]
    InvalidSlice,
}

/// Holds all data corresponding to any blocks for a single slot.
pub(super) struct SlotBlockData {
    /// Slot number this data corresponds to.
    slot: Slot,
    /// Spot for storing the block that was received via block dissemination.
    pub(super) disseminated: BlockData,
    /// Spot for storing blocks that might later be received via repair.
    pub(super) repaired: BTreeMap<BlockHash, BlockData>,
    /// Tracks whether we observed the leader misbehaving.
    /// If we do, we stop adding [`ValidatedShred`]s from dissemination.
    leader_misbehaved: bool,
}

impl SlotBlockData {
    /// Creates a new empty structure for a slot's block data.
    pub(super) fn new(slot: Slot) -> Self {
        Self {
            slot,
            disseminated: BlockData::new(slot),
            repaired: BTreeMap::new(),
            leader_misbehaved: false,
        }
    }

    /// Adds a shred received via block dissemination in the corresponding spot.
    ///
    /// The disseminator must have authenticated the relay that sent it.
    pub(super) fn add_shred_from_dissemination(
        &mut self,
        shred: ValidatedShred,
        shredder: &mut RegularShredder,
    ) -> Result<Option<BlockstoreEvent>, AddShredError> {
        debug_assert_eq!(shred.payload().header.slot, self.slot);
        if self.leader_misbehaved {
            debug!("received shred from misbehaving leader, not adding to blockstore");
            return Err(AddShredError::InvalidShred);
        }
        self.disseminated.add_shred(shred, shredder)
    }

    /// Adds a shred received via repair to the spot given by block hash.
    ///
    /// The shred must already be checked against the block hash, see [`crate::repair`].
    pub(super) fn add_shred_from_repair(
        &mut self,
        hash: BlockHash,
        shred: ValidatedShred,
        shredder: &mut RegularShredder,
    ) -> Result<Option<BlockstoreEvent>, AddShredError> {
        debug_assert_eq!(shred.payload().header.slot, self.slot);
        let block_data = self
            .repaired
            .entry(hash)
            .or_insert_with(|| BlockData::new(self.slot));
        block_data.add_shred(shred, shredder)
    }

    /// Ingests a slice that the local node produced itself (as the leader).
    ///
    /// Unlike [`Self::add_shred_from_dissemination`] and [`Self::add_shred_from_repair`],
    /// the caller already holds all [`TOTAL_SHREDS`] freshly produced shreds
    /// and the decoded slice payload.
    /// No deshredding or Merkle verification are performed.
    ///
    /// Returns `(is_first_slice, completed_block)`.
    /// The first flag urges the caller to emit a [`BlockstoreEvent::FirstShred`],
    /// the second entry urges the caller to emit a [`BlockstoreEvent::Block`].
    pub(super) fn add_own_slice(
        &mut self,
        payload: SlicePayload,
        shreds: [ValidatedShred; TOTAL_SHREDS],
    ) -> (bool, Option<BlockInfo>) {
        self.disseminated.add_own_slice(payload, shreds)
    }

    /// Records that the leader was observed equivocating for this slot.
    ///
    /// Returns `true` iff this was the first time this method was called.
    pub(super) fn mark_leader_misbehaved(&mut self) -> bool {
        if self.leader_misbehaved {
            return false;
        }
        self.leader_misbehaved = true;
        true
    }
}

/// Returned value from [`BlockData::try_reconstruct_slice`]
enum ReconstructSliceResult {
    /// Either slice was already reconstructed or not enough data.
    NoAction,
    /// Encountered an error reconstructing the slice.
    Error,
    /// Slice successfully reconstructed.
    Complete,
}

/// Returned value from [`BlockData::try_reconstruct_block`]
enum ReconstructBlockResult {
    /// Either block was already reconstructed or not enough data.
    NoAction,
    /// Encountered an error reconstructing the block.
    Error,
    /// Block successfully reconstructed.
    /// [`BlockInfo`] describing the block is returned.
    Complete(BlockInfo),
}

/// Holds all data corresponding to a single block.
pub(super) struct BlockData {
    /// Slot number this block is in.
    slot: Slot,
    /// Potentially completely restored block.
    pub(super) completed: Option<(BlockHash, Block)>,
    /// Any shreds of this block stored so far, indexed by slice index.
    ///
    /// The shreds of a slice may disagree on its [`SliceKey`], if byzantine relays sent some.
    pub(super) shreds: BTreeMap<SliceIndex, [Option<ValidatedShred>; TOTAL_SHREDS]>,
    /// Any already reconstructed slices of this block.
    pub(super) slices: BTreeMap<SliceIndex, ReconstructedSlice>,
    /// Index of the slice marked as last, if any.
    pub(super) last_slice: Option<SliceIndex>,
    /// Double merkle tree of this block, only known if block has been reconstructed.
    pub(super) double_merkle_tree: Option<DoubleMerkleTree>,
}

impl BlockData {
    /// Create a new spot for storing data of a single block.
    pub(super) fn new(slot: Slot) -> Self {
        Self {
            slot,
            completed: None,
            shreds: BTreeMap::new(),
            slices: BTreeMap::new(),
            last_slice: None,
            double_merkle_tree: None,
        }
    }

    /// Adds a shred to this block.
    fn add_shred(
        &mut self,
        shred: ValidatedShred,
        shredder: &mut RegularShredder,
    ) -> Result<Option<BlockstoreEvent>, AddShredError> {
        let header = &shred.payload().header;
        debug_assert_eq!(header.slot, self.slot);
        let slice_index = header.slice_index;

        // NOTE: Only a reconstructed slice sets the last slice: one shred's header is no
        // evidence, as any relay can send a shred with any header.
        if self.last_slice.is_some_and(|l| slice_index > l) {
            return Err(AddShredError::InvalidShred);
        }
        if self.slices.contains_key(&slice_index) {
            return Err(AddShredError::Duplicate);
        }

        let is_first_shred = self.shreds.is_empty();
        let shred_index = shred.payload().shred_index;
        let slice_shreds = self
            .shreds
            .entry(slice_index)
            .or_insert([const { None }; TOTAL_SHREDS]);
        if slice_shreds[*shred_index].is_some() {
            debug!(
                "dropping duplicate shred {}-{} in slot {}",
                slice_index, shred_index, self.slot
            );
            return Err(AddShredError::Duplicate);
        }
        slice_shreds[*shred_index] = Some(shred);

        if is_first_shred {
            return Ok(Some(BlockstoreEvent::FirstShred(self.slot)));
        }

        match self.try_reconstruct_slice(slice_index, shredder) {
            ReconstructSliceResult::NoAction => Ok(None),
            ReconstructSliceResult::Error => Err(AddShredError::InvalidSlice),
            ReconstructSliceResult::Complete => match self.try_reconstruct_block() {
                ReconstructBlockResult::NoAction => Ok(None),
                ReconstructBlockResult::Error => Err(AddShredError::InvalidSlice),
                ReconstructBlockResult::Complete(block_info) => Ok(Some(BlockstoreEvent::Block {
                    slot: self.slot,
                    block_info,
                })),
            },
        }
    }

    /// Marks `slice_index` as the block's last slice and prunes anything after it.
    fn mark_last_slice(&mut self, slice_index: SliceIndex) {
        debug_assert!(self.last_slice.is_none());
        self.last_slice = Some(slice_index);
        self.slices.retain(|&ind, _| ind <= slice_index);
        self.shreds.retain(|&ind, _| ind <= slice_index);
    }

    /// Ingests a slice that the local node produced itself (as the leader).
    fn add_own_slice(
        &mut self,
        payload: SlicePayload,
        shreds: [ValidatedShred; TOTAL_SHREDS],
    ) -> (bool, Option<BlockInfo>) {
        let slot = self.slot;
        let any_shred = &shreds[0];
        let slice_index = any_shred.payload().header.slice_index;
        let key = any_shred.key();
        // check consistency of the shreds
        debug_assert!(
            shreds.iter().all(|s| s.key() == key),
            "own shreds inconsistent for slice {slice_index} in slot {slot}",
        );
        // build the slice from the shreds so the two can't disagree
        let slice =
            ReconstructedSlice::from_parts(payload, any_shred, any_shred.slice_root().clone());
        debug_assert_eq!(slice.slot, slot);
        let is_first = self.shreds.is_empty();

        debug_assert!(
            !self.slices.contains_key(&slice_index),
            "own slice {slice_index} added twice in slot {slot}"
        );

        // leader produces each slice once, in order, and stops after the last,
        // so the `last_slice` index must never already be set
        assert!(
            self.last_slice.is_none(),
            "own slice {slice_index} added after the last slice in slot {slot}",
        );
        if slice.is_last {
            self.mark_last_slice(slice_index);
        }

        // store everything directly
        self.shreds.insert(slice_index, shreds.map(Some));
        self.slices.insert(slice_index, slice);

        let block_info = match self.try_reconstruct_block() {
            ReconstructBlockResult::NoAction => None,
            ReconstructBlockResult::Complete(block_info) => Some(block_info),
            ReconstructBlockResult::Error => {
                unreachable!("own block failed reconstruction: slot {slot}, slice {slice_index}",);
            }
        };
        (is_first, block_info)
    }

    /// Reconstructs the slice if the blockstore contains enough shreds.
    ///
    /// See [`ReconstructSliceResult`] for more info on what the function returns.
    #[hotpath::measure]
    fn try_reconstruct_slice(
        &mut self,
        index: SliceIndex,
        shredder: &mut RegularShredder,
    ) -> ReconstructSliceResult {
        let slot = self.slot;
        if let Some((hash, _)) = &self.completed {
            trace!("already have block {} for slot {slot}", hash.short_hex());
            return ReconstructSliceResult::NoAction;
        }

        let entry = match self.slices.entry(index) {
            Entry::Occupied(_) => return ReconstructSliceResult::NoAction,
            Entry::Vacant(entry) => entry,
        };

        let slice_shreds = self
            .shreds
            .get_mut(&index)
            .expect("caller must insert at least one shred before reconstructing");
        let Some(key) = predominant_key(slice_shreds) else {
            return ReconstructSliceResult::NoAction;
        };
        // NOTE: Only the shreds with the predominant key take part; missing shreds are
        // reconstructed in place into `matching`.
        let mut matching = slice_shreds
            .clone()
            .map(|shred| shred.filter(|shred| shred.key() == key));
        let reconstructed_slice = match shredder.deshred(&mut matching) {
            Ok(slice) => slice,
            Err(DeshredError::NotEnoughShreds) => return ReconstructSliceResult::NoAction,
            rest => {
                warn!("deshreding failed with {rest:?}");
                return ReconstructSliceResult::Error;
            }
        };
        if reconstructed_slice.parent.is_none() && reconstructed_slice.slice_index.is_first() {
            warn!("reconstructed slice {index} in slot {slot} expected to contain parent");
            return ReconstructSliceResult::Error;
        }
        *slice_shreds = matching;

        let is_last = reconstructed_slice.is_last;
        entry.insert(reconstructed_slice);
        match self.last_slice {
            None if is_last => self.mark_last_slice(index),
            None => {}
            Some(l) => {
                let consistent = (index < l && !is_last) || (index == l && is_last);
                if !consistent {
                    warn!("slice {index} in slot {slot} contradicts last slice {l}");
                    return ReconstructSliceResult::Error;
                }
            }
        }
        if let Some(l) = self.last_slice
            && self.slices.range(..l).any(|(_, s)| s.is_last)
        {
            warn!("slot {slot} has a slice marked last before slice {l}");
            return ReconstructSliceResult::Error;
        }
        trace!("reconstructed slice {index} in slot {slot}");

        ReconstructSliceResult::Complete
    }

    /// Reconstructs the block if the blockstore contains all slices.
    ///
    /// See [`ReconstructBlockResult`] for more info on what the function returns.
    #[hotpath::measure]
    fn try_reconstruct_block(&mut self) -> ReconstructBlockResult {
        let slot = self.slot;
        if let Some((hash, _)) = &self.completed {
            trace!("already have block {} for slot {slot}", hash.short_hex());
            return ReconstructBlockResult::NoAction;
        }
        let Some(last_slice) = self.last_slice else {
            return ReconstructBlockResult::NoAction;
        };
        if self.slices.len() != last_slice.inner().saturating_add(1) {
            trace!("don't have all slices for slot {slot} yet");
            return ReconstructBlockResult::NoAction;
        }

        // calculate double-Merkle tree & block hash
        let slice_roots = self.slices.values().map(|s| s.slice_root());
        let tree = DoubleMerkleTree::new(slice_roots);
        let block_hash = tree.get_root();
        self.double_merkle_tree = Some(tree);

        // reconstruct block header
        let first_slice = self
            .slices
            .get(&SliceIndex::first())
            .expect("all slices are present, including the first");
        let mut parent = first_slice
            .parent
            .clone()
            .expect("first slice contains a parent, validated in `try_reconstruct_slice`");
        let mut parent_switched = false;

        let mut transactions = vec![];
        for (ind, slice) in &self.slices {
            // handle optimistic handover
            if !ind.is_first()
                && let Some(new_parent) = slice.parent.clone()
            {
                if new_parent == parent {
                    warn!("parent switched to same value");
                    return ReconstructBlockResult::Error;
                }
                if parent_switched {
                    warn!("parent switched more than once");
                    return ReconstructBlockResult::Error;
                }
                parent_switched = true;
                parent = new_parent;
            }

            // cap preallocation to the slice size limit (wincode has a 4 MiB default)
            let config =
                DefaultConfig::default().with_preallocation_size_limit::<MAX_DATA_PER_SLICE>();
            let mut txs = match wincode::config::deserialize_exact(&slice.data, config) {
                Ok(r) => r,
                Err(err) => {
                    warn!("decoding slice {ind} failed with {err:?}");
                    return ReconstructBlockResult::Error;
                }
            };
            transactions.append(&mut txs);
        }

        // NOTE: The leader chose the parent. Others build on and vote for this block
        // based on it, and expect parents to come before their children.
        if parent.0 >= slot {
            warn!("block in slot {slot} names parent in slot {}", parent.0);
            return ReconstructBlockResult::Error;
        }

        let block = Block {
            _slot: slot,
            hash: block_hash.clone(),
            parent: parent.0,
            parent_hash: parent.1,
            _transactions: transactions,
        };
        let block_info = BlockInfo::from(&block);
        self.completed = Some((block_hash, block));

        // clean up raw slices
        for slice_index in last_slice.until() {
            self.slices.remove(&slice_index);
        }

        ReconstructBlockResult::Complete(block_info)
    }
}

/// Returns the [`SliceKey`] that at least [`DATA_SHREDS`] of the shreds share, if any.
///
/// At most one key can be shared by [`DATA_SHREDS`] of the [`TOTAL_SHREDS`] positions,
/// unless two keys have exactly half each; then the smaller key is returned. Either way
/// the slice put together is only used if the block's hash matches the leader's commitment.
fn predominant_key(shreds: &[Option<ValidatedShred>; TOTAL_SHREDS]) -> Option<SliceKey> {
    let mut counts: BTreeMap<SliceKey, usize> = BTreeMap::new();
    for shred in shreds.iter().flatten() {
        let count = counts.entry(shred.key()).or_default();
        // NOTE: At most `TOTAL_SHREDS` shreds, so this cannot overflow.
        *count = count.saturating_add(1);
    }
    counts
        .into_iter()
        .find(|(_, count)| *count >= DATA_SHREDS)
        .map(|(key, _)| key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shredder::{DATA_SHREDS, ShredIndex, TOTAL_SHREDS};
    use crate::test_utils::create_random_block;
    use crate::types::Slice;

    fn handle_slice(
        block_data: &mut BlockData,
        slice: Slice,
    ) -> (Vec<BlockstoreEvent>, Result<(), AddShredError>) {
        let mut shredder = RegularShredder::default();
        let shreds = shredder.shred(&slice).unwrap();
        let mut events = vec![];
        for shred in shreds {
            match block_data.add_shred(shred, &mut shredder) {
                Ok(Some(event)) => {
                    events.push(event);
                }
                Ok(None) | Err(AddShredError::Duplicate) => (),
                Err(err) => return (events, Err(err)),
            }
        }
        (events, Ok(()))
    }

    fn get_block_hash_from_votor_event(event: &BlockstoreEvent) -> BlockHash {
        match event {
            BlockstoreEvent::Block {
                slot: _,
                block_info: BlockInfo { hash, parent: _ },
            } => hash.clone(),
            _ => panic!(),
        }
    }

    #[test]
    fn reconstruct_slice_and_shreds() {
        let slot = Slot::new(123);

        // manage to construct block from just enough shreds
        let slices = create_random_block(slot, 1);
        let mut block_data = BlockData::new(slot);
        let mut shredder = RegularShredder::default();
        let shreds = shredder.shred(&slices[0]).unwrap();
        let mut events = vec![];
        for shred in shreds.into_iter().skip(TOTAL_SHREDS - DATA_SHREDS) {
            if let Some(event) = block_data.add_shred(shred, &mut shredder).unwrap() {
                events.push(event);
            }
        }
        assert!(block_data.completed.is_some());

        // all shreds should have been reconstructed
        let slice_shreds = block_data.shreds.get(&SliceIndex::first()).unwrap();
        assert_eq!(slice_shreds.len(), TOTAL_SHREDS);
        for shred_index in ShredIndex::all() {
            assert!(slice_shreds[*shred_index].is_some());
        }
    }

    #[test]
    fn reconstruct_slice_invalid_parent() {
        let slot = Slot::new(123);

        // manage to construct a valid block
        let slices = create_random_block(slot, 1);
        let (events, res) = handle_slice(&mut BlockData::new(slices[0].slot), slices[0].clone());
        let () = res.unwrap();
        assert_eq!(events.len(), 2);
        let first_shred_event = BlockstoreEvent::FirstShred(slot);
        assert_eq!(events[0].clone(), first_shred_event);
        let hash = get_block_hash_from_votor_event(&events[1]);
        let block_event = BlockstoreEvent::Block {
            slot,
            block_info: BlockInfo {
                hash,
                parent: slices[0].parent.clone().unwrap(),
            },
        };
        assert_eq!(events[1].clone(), block_event);

        // do not construct a valid block when slice is invalid
        let mut slices = create_random_block(slot, 1);
        slices[0].parent = None;
        let (events, res) = handle_slice(&mut BlockData::new(slices[0].slot), slices[0].clone());
        assert_eq!(res.unwrap_err(), AddShredError::InvalidSlice);
        assert_eq!(events.len(), 1);
        let first_shred_event = BlockstoreEvent::FirstShred(slot);
        assert_eq!(events[0].clone(), first_shred_event);
    }

    // If a subsequent slice switches parent to the original, the block is not reconstructed.
    #[test]
    fn reconstruct_block_optimistic_handover_duplicate_parent() {
        let slot = Slot::new(123);
        let mut slices = create_random_block(slot, 3);
        slices[2].parent = slices[0].parent.clone();

        let mut block_data = BlockData::new(slot);
        let mut events = vec![];
        for (ind, slice) in slices.into_iter().enumerate() {
            let (mut evs, res) = handle_slice(&mut block_data, slice);
            events.append(&mut evs);
            if ind == 0 || ind == 1 {
                let () = res.unwrap();
            } else {
                assert_eq!(res.unwrap_err(), AddShredError::InvalidSlice);
            }
        }
        assert_eq!(events.len(), 1);
        match events[0] {
            BlockstoreEvent::FirstShred(s) => assert_eq!(slot, s),
            _ => panic!(),
        }
    }

    // Two switches of parents do not reconstruct block.
    #[test]
    fn reconstruct_block_optimistic_handover_two_switches() {
        let slot = Slot::new(123);
        let mut slices = create_random_block(slot, 3);
        let parent = slices[0].parent.clone().unwrap();
        let slice_1_parent = (parent.0.next(), parent.1.clone());
        assert!(slice_1_parent.0 < slot);
        let slice_2_parent = (parent.0.next().next(), parent.1);
        assert!(slice_2_parent.0 < slot);
        slices[1].parent = Some(slice_1_parent);
        slices[2].parent = Some(slice_2_parent);

        let mut block_data = BlockData::new(slot);
        let mut events = vec![];
        for (ind, slice) in slices.into_iter().enumerate() {
            let (mut evs, res) = handle_slice(&mut block_data, slice);
            events.append(&mut evs);
            if ind == 0 || ind == 1 {
                let () = res.unwrap();
            } else {
                assert_eq!(res.unwrap_err(), AddShredError::InvalidSlice);
            }
        }
        assert_eq!(events.len(), 1);
        match events[0] {
            BlockstoreEvent::FirstShred(s) => assert_eq!(slot, s),
            _ => panic!(),
        }
    }

    // A parent in the same or a later slot does not reconstruct block.
    #[test]
    fn reconstruct_block_parent_not_before_slot() {
        let slot = Slot::new(123);
        for (parent_slot, switch) in [(slot, false), (slot.next(), false), (slot, true)] {
            let mut slices = create_random_block(slot, 2);
            let index = usize::from(switch);
            let hash = slices[0].parent.clone().unwrap().1;
            slices[index].parent = Some((parent_slot, hash));

            let mut block_data = BlockData::new(slot);
            for (ind, slice) in slices.into_iter().enumerate() {
                let (_, res) = handle_slice(&mut block_data, slice);
                if ind == 0 {
                    let () = res.unwrap();
                } else {
                    assert_eq!(res.unwrap_err(), AddShredError::InvalidSlice);
                }
            }
        }
    }

    // Optimistic handover works.
    #[test]
    fn reconstruct_block_optimistic_handover_works() {
        let slot = Slot::new(123);
        let mut slices = create_random_block(slot, 3);
        let parent = slices[0].parent.clone().unwrap();
        let slice_1_parent = (parent.0.next(), parent.1);
        assert!(slice_1_parent.0 < slot);
        slices[1].parent = Some(slice_1_parent.clone());

        let mut block_data = BlockData::new(slot);
        let mut events = vec![];
        for slice in slices {
            let (mut evs, res) = handle_slice(&mut block_data, slice);
            events.append(&mut evs);
            let () = res.unwrap();
        }
        assert_eq!(events.len(), 2);
        match events[0] {
            BlockstoreEvent::FirstShred(s) => assert_eq!(slot, s),
            _ => panic!(),
        }
        match &events[1] {
            BlockstoreEvent::Block {
                slot: ret_slot,
                block_info,
            } => {
                assert_eq!(*ret_slot, slot);
                assert_eq!(block_info.parent, slice_1_parent);
            }
            _ => panic!(),
        }
    }

    /// Declares slice 2 of a 3-slice block as its last, then adds the shreds of a slice at
    /// `index` with the given last-slice flag, and returns what adding them gave.
    fn add_conflicting_slice(
        index: usize,
        is_last: bool,
    ) -> (BlockData, Result<(), AddShredError>) {
        let slot = Slot::new(123);
        let base = create_random_block(slot, 3);
        let mut block_data = BlockData::new(slot);
        let (_, res) = handle_slice(&mut block_data, base[2].clone());
        res.expect("valid last slice should be accepted");
        assert_eq!(block_data.last_slice, Some(SliceIndex::new_for_test(2)));

        let mut conflicting = base[1].clone();
        conflicting.slice_index = SliceIndex::new_for_test(index);
        conflicting.is_last = is_last;
        let (_, res) = handle_slice(&mut block_data, conflicting);
        (block_data, res)
    }

    #[test]
    fn second_last_slice_before_declared_last_is_invalid() {
        let (_, res) = add_conflicting_slice(1, true);
        assert_eq!(res, Err(AddShredError::InvalidSlice));
    }

    #[test]
    fn slices_beyond_declared_last_are_rejected() {
        for is_last in [true, false] {
            let (_, res) = add_conflicting_slice(3, is_last);
            assert_eq!(res, Err(AddShredError::InvalidShred));
        }
    }

    #[test]
    fn shreds_for_a_reconstructed_slice_are_duplicates() {
        let (block_data, res) = add_conflicting_slice(2, false);
        assert_eq!(res, Ok(()));
        assert_eq!(block_data.last_slice, Some(SliceIndex::new_for_test(2)));
    }

    /// Returns the shreds of `slice`, with those at `forged` positions taken from `fake`.
    fn mixed_shreds(
        slice: &Slice,
        fake: &Slice,
        forged: std::ops::Range<usize>,
    ) -> Vec<ValidatedShred> {
        let mut shredder = RegularShredder::default();
        let real = shredder.shred(slice).unwrap();
        let fake = shredder.shred(fake).unwrap();
        real.into_iter()
            .zip(fake)
            .enumerate()
            .map(|(i, (real, fake))| if forged.contains(&i) { fake } else { real })
            .collect()
    }

    /// Adds the shreds, and returns the block hash if they completed the block.
    fn add_all(block_data: &mut BlockData, shreds: Vec<ValidatedShred>) -> Option<BlockHash> {
        let mut shredder = RegularShredder::default();
        let mut hash = None;
        for shred in shreds {
            if let Ok(Some(event @ BlockstoreEvent::Block { .. })) =
                block_data.add_shred(shred, &mut shredder)
            {
                hash = Some(get_block_hash_from_votor_event(&event));
            }
        }
        hash
    }

    #[test]
    fn slice_from_predominant_root() {
        let slot = Slot::new(123);
        let real = create_random_block(slot, 1);
        let fake = create_random_block(slot, 1);
        let mut shredder = RegularShredder::default();
        let real_root = shredder.shred(&real[0]).unwrap()[0].slice_root().clone();
        let expected = DoubleMerkleTree::new([&real_root]).get_root();

        // byzantine relays send a fake slice at fewer than half the positions,
        // some of them before any correct relay
        for forged in [0..DATA_SHREDS - 1, 10..30, TOTAL_SHREDS - 20..TOTAL_SHREDS] {
            let mut block_data = BlockData::new(slot);
            let shreds = mixed_shreds(&real[0], &fake[0], forged);
            assert_eq!(add_all(&mut block_data, shreds), Some(expected.clone()));
            // only shreds of the real slice are kept
            let kept = block_data.shreds.get(&SliceIndex::first()).unwrap();
            assert!(kept.iter().flatten().all(|s| s.slice_root() == &real_root));
        }
    }

    #[test]
    fn forged_last_flag_does_not_cut_the_block() {
        let slot = Slot::new(123);
        let real = create_random_block(slot, 2);
        // a fake slice 0 that claims to be the last, at a few positions
        let mut fake = real[0].clone();
        fake.is_last = true;
        let mut block_data = BlockData::new(slot);
        let mut shreds = mixed_shreds(&real[0], &fake, 0..5);
        shreds.extend(mixed_shreds(&real[1], &real[1], 0..0));
        let hash = add_all(&mut block_data, shreds);
        assert!(hash.is_some(), "block should complete with both slices");
        assert_eq!(block_data.last_slice, Some(SliceIndex::new_for_test(1)));
    }

    #[test]
    fn half_forged_slice_gives_another_block() {
        // NOTE: Byzantine relays holding half the positions can make up a slice; its
        // block's hash then does not match the leader's commitment, which the blockstore
        // waits for before reporting a block.
        let slot = Slot::new(123);
        let real = create_random_block(slot, 1);
        let fake = create_random_block(slot, 1);
        let mut block_data = BlockData::new(slot);
        let shreds = mixed_shreds(&real[0], &fake[0], 0..DATA_SHREDS);
        let hash = add_all(&mut block_data, shreds);
        assert!(hash.is_some());
    }
}
