// Copyright (c) Rattleglow contributors
// SPDX-License-Identifier: Apache-2.0

//! Tracks the leader's block commitments received for a slot (white paper v1.2, Def. 53).
//!
//! A validator only takes a disseminated block as received, and emits the `Block` event
//! for it, once it holds the leader's commitment to that block through at least γ
//! different relay positions. Blocks reconstructed before that wait here.

use std::collections::{BTreeMap, BTreeSet};

use super::BlockInfo;
use crate::consensus::NotarVote;
use crate::crypto::merkle::BlockHash;

/// Outcome of adding a commitment to [`SlotCommitments`].
#[derive(Debug, PartialEq, Eq)]
pub(super) enum CommitmentInsertion {
    /// The commitment was counted.
    ///
    /// Holds the block that was waiting for it, if it now has enough commitments.
    Counted(Option<BlockInfo>),
    /// The commitment came through a position counted before.
    Duplicate,
    /// The commitment is for another block than an earlier one: the leader equivocated.
    ///
    /// Holds `true` only the first time, so the equivocation is reported once.
    Equivocation(bool),
}

/// Most blocks of one slot that commitments are kept for: two prove equivocation.
const MAX_BLOCKS_PER_SLOT: usize = 2;

/// The block commitments received for one slot, see the [module documentation](self).
#[derive(Debug, Default)]
pub(super) struct SlotCommitments {
    /// The first commitment for each block, and the positions it came through.
    by_hash: BTreeMap<BlockHash, (NotarVote, BTreeSet<u16>)>,
    /// Reconstructed blocks that wait for enough commitments.
    waiting: Vec<BlockInfo>,
    /// Whether an equivocation was reported for the slot.
    equivocation_reported: bool,
}

impl SlotCommitments {
    /// Adds a copy of a commitment with a valid leader signature, received through
    /// relay `position`.
    ///
    /// A block that was waiting for commitments is released once it holds `threshold`.
    pub(super) fn insert(
        &mut self,
        vote: NotarVote,
        position: u16,
        threshold: usize,
    ) -> CommitmentInsertion {
        let hash = vote.block_hash().clone();
        let is_new_block = !self.by_hash.contains_key(&hash);
        if is_new_block && self.by_hash.len() >= MAX_BLOCKS_PER_SLOT {
            // NOTE: Two commitments already prove the equivocation, so further blocks are
            // dropped, which bounds the memory an equivocating leader can make us use.
            return CommitmentInsertion::Equivocation(false);
        }
        if is_new_block && !self.by_hash.is_empty() {
            // NOTE: Both commitments are kept, together they prove the equivocation.
            self.by_hash
                .insert(hash, (vote, BTreeSet::from([position])));
            let first_report = !self.equivocation_reported;
            self.equivocation_reported = true;
            return CommitmentInsertion::Equivocation(first_report);
        }
        let (_, positions) = self
            .by_hash
            .entry(hash.clone())
            .or_insert_with(|| (vote, BTreeSet::new()));
        if !positions.insert(position) {
            return CommitmentInsertion::Duplicate;
        }
        if positions.len() < threshold {
            return CommitmentInsertion::Counted(None);
        }
        let released = self
            .waiting
            .iter()
            .position(|block| block.hash == hash)
            .map(|i| self.waiting.swap_remove(i));
        CommitmentInsertion::Counted(released)
    }

    /// Returns `true` iff a copy of a commitment to `hash` through `position` would add
    /// nothing: that copy was counted before, or the slot already holds proof of
    /// equivocation for two other blocks.
    ///
    /// Lets the caller skip verifying and forwarding replayed copies.
    pub(super) fn knows(&self, hash: &BlockHash, position: u16) -> bool {
        match self.by_hash.get(hash) {
            Some((_, positions)) => positions.contains(&position),
            None => self.by_hash.len() >= MAX_BLOCKS_PER_SLOT,
        }
    }

    /// Returns `true` iff the block has commitments through at least `threshold` positions.
    pub(super) fn is_committed(&self, hash: &BlockHash, threshold: usize) -> bool {
        self.by_hash
            .get(hash)
            .is_some_and(|(_, positions)| positions.len() >= threshold)
    }

    /// Keeps a reconstructed block until it has enough commitments.
    pub(super) fn wait_for_commitments(&mut self, block: BlockInfo) {
        if !self.waiting.contains(&block) {
            self.waiting.push(block);
        }
    }

    /// Returns the leader's commitments for different blocks, if it equivocated.
    #[must_use]
    pub(super) fn equivocation_proof(&self) -> Option<(&NotarVote, &NotarVote)> {
        let mut commitments = self.by_hash.values().map(|(vote, _)| vote);
        Some((commitments.next()?, commitments.next()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Hash;
    use crate::test_utils::test_ax_signer;
    use crate::{Slot, ValidatorIndex};

    fn commitment(hash: &BlockHash) -> NotarVote {
        // a fresh signer each time, so that equivocating commitments can be signed
        let signer = test_ax_signer(0);
        NotarVote::new(Slot::new(1), hash.clone(), &signer, ValidatorIndex::new(0)).unwrap()
    }

    fn block(hash: &BlockHash) -> BlockInfo {
        BlockInfo {
            hash: hash.clone(),
            parent: (Slot::new(0), Hash::random_for_test().into()),
        }
    }

    #[test]
    fn waiting_block_released_at_threshold() {
        let hash: BlockHash = Hash::random_for_test().into();
        let waiting = block(&hash);
        let mut commitments = SlotCommitments::default();
        commitments.wait_for_commitments(waiting.clone());
        for position in 0..2 {
            let res = commitments.insert(commitment(&hash), position, 3);
            assert_eq!(res, CommitmentInsertion::Counted(None));
        }
        assert!(!commitments.is_committed(&hash, 3));
        // the same position again does not count
        let res = commitments.insert(commitment(&hash), 1, 3);
        assert_eq!(res, CommitmentInsertion::Duplicate);
        let res = commitments.insert(commitment(&hash), 7, 3);
        assert_eq!(res, CommitmentInsertion::Counted(Some(waiting)));
        assert!(commitments.is_committed(&hash, 3));
        // released once only
        let res = commitments.insert(commitment(&hash), 8, 3);
        assert_eq!(res, CommitmentInsertion::Counted(None));
    }

    #[test]
    fn no_block_waiting() {
        let hash: BlockHash = Hash::random_for_test().into();
        let mut commitments = SlotCommitments::default();
        let res = commitments.insert(commitment(&hash), 0, 1);
        assert_eq!(res, CommitmentInsertion::Counted(None));
        assert!(commitments.is_committed(&hash, 1));
    }

    #[test]
    fn equivocation_reported_once() {
        let (hash1, hash2, hash3): (BlockHash, BlockHash, BlockHash) = (
            Hash::random_for_test().into(),
            Hash::random_for_test().into(),
            Hash::random_for_test().into(),
        );
        let mut commitments = SlotCommitments::default();
        assert!(commitments.equivocation_proof().is_none());
        commitments.insert(commitment(&hash1), 0, 2);
        let res = commitments.insert(commitment(&hash2), 1, 2);
        assert_eq!(res, CommitmentInsertion::Equivocation(true));
        let res = commitments.insert(commitment(&hash3), 2, 2);
        assert_eq!(res, CommitmentInsertion::Equivocation(false));
        let (a, b) = commitments.equivocation_proof().unwrap();
        assert_ne!(a.block_hash(), b.block_hash());
    }

    #[test]
    fn replays_and_third_blocks_are_known() {
        let mut commitments = SlotCommitments::default();
        let (first, second, third): (BlockHash, BlockHash, BlockHash) = (
            Hash::random_for_test().into(),
            Hash::random_for_test().into(),
            Hash::random_for_test().into(),
        );
        assert!(!commitments.knows(&first, 0));
        commitments.insert(commitment(&first), 0, 2);
        assert!(commitments.knows(&first, 0));
        assert!(!commitments.knows(&first, 1));
        assert!(!commitments.knows(&second, 0));

        commitments.insert(commitment(&second), 0, 2);
        // with proof of equivocation in hand, further blocks add nothing
        assert!(commitments.knows(&third, 5));
        assert_eq!(
            commitments.insert(commitment(&third), 5, 2),
            CommitmentInsertion::Equivocation(false)
        );
        assert_eq!(commitments.by_hash.len(), 2);
        // but new positions of the two blocks still count
        assert!(!commitments.knows(&second, 1));
    }
}
