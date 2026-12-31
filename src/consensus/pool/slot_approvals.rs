// Copyright (c) Rattleglow contributors
// SPDX-License-Identifier: Apache-2.0

//! Approvals received for a single slot, and their running stake totals.
//!
//! Approvals are how Quantumglow nodes agree on certs without aggregate signatures
//! (white paper v1.2, Definitions 60 to 63). Per validator and slot this stores:
//! - the first notarization approval,
//! - up to [`MAX_NOTAR_FALLBACK_APPROVALS`] notar-fallback approvals for distinct blocks, and
//! - the first skip approval.
//!
//! This matches what a correct validator can send: it records at most one notarization
//! cert and at most four notar-fallback certs per slot (Lemmas 26 and 48), and Ax gives
//! it exactly that many one-time keys for approvals (Table 14).
//!
//! A notarization approval also counts as the notar-fallback approval for its block,
//! with the stake of each validator counted at most once per block.

use std::collections::{BTreeMap, BTreeSet};

use crate::consensus::{Approval, ApprovalKind};
use crate::crypto::merkle::BlockHash;
use crate::{Stake, ValidatorIndex};

/// Most notar-fallback approvals stored per validator and slot.
pub(super) const MAX_NOTAR_FALLBACK_APPROVALS: usize = 4;

/// What happened to an approval passed to [`SlotApprovals::insert`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ApprovalInsertion {
    /// The approval was stored and counted.
    Counted,
    /// The same approval was stored before.
    Duplicate,
    /// The signer already sent a different notarization approval in this slot.
    ///
    /// A correct validator never does, so this is proof of misbehavior,
    /// and the signer reused an Ax one-time key.
    ConflictingNotar,
    /// The signer already sent the most notar-fallback approvals a correct validator can.
    TooManyNotarFallback,
}

/// All approvals of one slot, see the [module documentation](self).
#[derive(Default)]
pub(super) struct SlotApprovals {
    /// Notarization approval of each validator.
    notar: BTreeMap<ValidatorIndex, Approval>,
    /// Notar-fallback approvals of each validator, by block.
    notar_fallback: BTreeMap<ValidatorIndex, BTreeMap<BlockHash, Approval>>,
    /// Skip approval of each validator.
    skip: BTreeMap<ValidatorIndex, Approval>,

    /// Stake of notarization approvals, by block.
    notar_stake: BTreeMap<BlockHash, Stake>,
    /// Stake of validators with a notarization or notar-fallback approval, by block.
    notar_fallback_stake: BTreeMap<BlockHash, Stake>,
    /// Validators counted in [`Self::notar_fallback_stake`], by block.
    notar_fallback_counted: BTreeMap<BlockHash, BTreeSet<ValidatorIndex>>,
    /// Stake of skip approvals.
    skip_stake: Stake,
}

impl SlotApprovals {
    /// Stores and counts an approval with valid signature from a validator with `stake`.
    pub(super) fn insert(&mut self, approval: Approval, stake: Stake) -> ApprovalInsertion {
        let signer = approval.signer();
        match approval.kind().clone() {
            ApprovalKind::Notar(hash) => {
                if let Some(existing) = self.notar.get(&signer) {
                    return if existing.kind() == approval.kind() {
                        ApprovalInsertion::Duplicate
                    } else {
                        ApprovalInsertion::ConflictingNotar
                    };
                }
                self.notar.insert(signer, approval);
                *self.notar_stake.entry(hash.clone()).or_default() += stake;
                self.count_notar_fallback(hash, signer, stake);
            }
            ApprovalKind::NotarFallback(hash) => {
                let approvals = self.notar_fallback.entry(signer).or_default();
                if approvals.contains_key(&hash) {
                    return ApprovalInsertion::Duplicate;
                }
                if approvals.len() >= MAX_NOTAR_FALLBACK_APPROVALS {
                    return ApprovalInsertion::TooManyNotarFallback;
                }
                approvals.insert(hash.clone(), approval);
                self.count_notar_fallback(hash, signer, stake);
            }
            ApprovalKind::Skip => {
                if self.skip.contains_key(&signer) {
                    return ApprovalInsertion::Duplicate;
                }
                self.skip.insert(signer, approval);
                self.skip_stake += stake;
            }
        }
        ApprovalInsertion::Counted
    }

    /// Counts `signer` towards the notar-fallback approvals of the block, at most once.
    fn count_notar_fallback(&mut self, hash: BlockHash, signer: ValidatorIndex, stake: Stake) {
        let counted = self.notar_fallback_counted.entry(hash.clone()).or_default();
        if counted.insert(signer) {
            *self.notar_fallback_stake.entry(hash).or_default() += stake;
        }
    }

    /// Returns the stake of the approvals that count towards a cert of the given kind.
    ///
    /// For notar-fallback, that includes the notarization approvals of the same block.
    #[must_use]
    pub(super) fn stake(&self, kind: &ApprovalKind) -> Stake {
        match kind {
            ApprovalKind::Notar(hash) => self.notar_stake.get(hash).copied().unwrap_or_default(),
            ApprovalKind::NotarFallback(hash) => self
                .notar_fallback_stake
                .get(hash)
                .copied()
                .unwrap_or_default(),
            ApprovalKind::Skip => self.skip_stake,
        }
    }

    /// Returns the notarization approvals for the block.
    pub(super) fn notar_approvals(&self, block_hash: &BlockHash) -> Vec<Approval> {
        self.notar
            .values()
            .filter(|approval| approval.kind().block_hash() == Some(block_hash))
            .cloned()
            .collect()
    }

    /// Returns the approvals the validator sent in this slot.
    pub(super) fn approvals_of(&self, validator: ValidatorIndex) -> Vec<Approval> {
        let notar = self.notar.get(&validator).cloned();
        let notar_fallback = self
            .notar_fallback
            .get(&validator)
            .into_iter()
            .flat_map(|approvals| approvals.values().cloned());
        let skip = self.skip.get(&validator).cloned();
        notar
            .into_iter()
            .chain(notar_fallback)
            .chain(skip)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Slot;
    use crate::test_utils::{random_block_id, test_ax_signer};

    /// Signs an approval of `kind` in `slot` by test validator `i`.
    fn approval(slot: Slot, kind: ApprovalKind, i: u64) -> Approval {
        Approval::new(slot, kind, &test_ax_signer(i), ValidatorIndex::new(i)).unwrap()
    }

    #[test]
    fn stake_counts_each_validator_once_per_block() {
        let (slot, hash) = random_block_id(Slot::new(1));
        let other_hash = random_block_id(slot).1;
        let notar = ApprovalKind::Notar(hash.clone());
        let nf = ApprovalKind::NotarFallback(hash);
        let mut approvals = SlotApprovals::default();

        // validator 0: notar, then notar-fallback for the same block
        let signer = test_ax_signer(0);
        let v0 = ValidatorIndex::new(0);
        let notar_0 = Approval::new(slot, notar.clone(), &signer, v0).unwrap();
        let nf_0 = Approval::new(slot, nf.clone(), &signer, v0).unwrap();
        assert_eq!(
            approvals.insert(notar_0, Stake::new(3)),
            ApprovalInsertion::Counted
        );
        assert_eq!(
            approvals.insert(nf_0, Stake::new(3)),
            ApprovalInsertion::Counted
        );
        // validator 1: notar-fallback only
        let nf_1 = approval(slot, nf.clone(), 1);
        assert_eq!(
            approvals.insert(nf_1, Stake::new(5)),
            ApprovalInsertion::Counted
        );

        assert_eq!(approvals.stake(&notar), Stake::new(3));
        assert_eq!(approvals.stake(&nf), Stake::new(8));
        assert_eq!(
            approvals.stake(&ApprovalKind::NotarFallback(other_hash)),
            Stake::new(0)
        );
        assert_eq!(approvals.stake(&ApprovalKind::Skip), Stake::new(0));
        assert_eq!(approvals.approvals_of(v0).len(), 2);
        assert!(approvals.approvals_of(ValidatorIndex::new(2)).is_empty());
    }

    #[test]
    fn rejects_what_a_correct_validator_never_sends() {
        let slot = Slot::new(1);
        let hashes: Vec<BlockHash> = (0..=MAX_NOTAR_FALLBACK_APPROVALS)
            .map(|_| random_block_id(slot).1)
            .collect();
        let mut approvals = SlotApprovals::default();
        let stake = Stake::new(1);

        let skip = approval(slot, ApprovalKind::Skip, 0);
        assert_eq!(
            approvals.insert(skip.clone(), stake),
            ApprovalInsertion::Counted
        );
        assert_eq!(approvals.insert(skip, stake), ApprovalInsertion::Duplicate);

        // NOTE: Each signer refuses to reuse its keys, so fresh signers equivocate.
        let notar_a = approval(slot, ApprovalKind::Notar(hashes[0].clone()), 0);
        let notar_b = approval(slot, ApprovalKind::Notar(hashes[1].clone()), 0);
        assert_eq!(approvals.insert(notar_a, stake), ApprovalInsertion::Counted);
        assert_eq!(
            approvals.insert(notar_b, stake),
            ApprovalInsertion::ConflictingNotar
        );

        // the first `MAX_NOTAR_FALLBACK_APPROVALS` count, the one after is too many
        let (allowed, excess) = hashes.split_at(MAX_NOTAR_FALLBACK_APPROVALS);
        for hash in allowed {
            let nf = approval(slot, ApprovalKind::NotarFallback(hash.clone()), 1);
            assert_eq!(approvals.insert(nf, stake), ApprovalInsertion::Counted);
        }
        let nf = approval(slot, ApprovalKind::NotarFallback(excess[0].clone()), 1);
        assert_eq!(
            approvals.insert(nf, stake),
            ApprovalInsertion::TooManyNotarFallback
        );
        assert_eq!(
            approvals.approvals_of(ValidatorIndex::new(1)).len(),
            MAX_NOTAR_FALLBACK_APPROVALS
        );
    }
}
