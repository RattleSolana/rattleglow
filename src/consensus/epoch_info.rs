// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Validator set, stakes, leader schedule and Ax public keys of an epoch.

use std::sync::Arc;

use crate::consensus::{
    QUORUM_THRESHOLD, STRONG_QUORUM_THRESHOLD, WEAK_QUORUM_THRESHOLD, WEAKEST_QUORUM_THRESHOLD,
};
use crate::crypto::ax::{AxEpochKeys, AxEpochRoots, AxSigner, EpochPublicKeys};
use crate::types::SLOTS_PER_WINDOW;
use crate::{Slot, Stake, ValidatorIndex, ValidatorInfo};

/// Shared epoch information, identical across all validators.
///
/// Contains the validator set and derived data for one epoch.
/// Constructed once per epoch and shared via [`std::sync::Arc`].
#[derive(Clone, Debug)]
pub struct EpochInfo {
    validators: Vec<ValidatorInfo>,
    total_stake: Stake,
    /// Roots of the validators' Ax public keys for this epoch, if they committed to any.
    ax_roots: Option<Arc<AxEpochRoots>>,
    /// Ax public keys of the validators, if they are handed to every node up front.
    ///
    /// NOTE: Validators are meant to send their public keys to each other before the
    /// epoch, which is not implemented yet. Until then, a cluster can hand them to every
    /// node with its epoch configuration. Each node still checks them against the roots.
    ax_public_keys: Option<Arc<[Arc<EpochPublicKeys>]>>,
}

/// Per-validator epoch information, wrapping shared [`EpochInfo`].
///
/// Adds the node's own identity on top of the shared epoch data,
/// and the Ax public keys the node received from the validators of the epoch.
#[derive(Clone, Debug)]
pub struct ValidatorEpochInfo {
    own_id: ValidatorIndex,
    epoch: Arc<EpochInfo>,
    /// Ax public keys received so far, if the validators committed to any.
    ax_keys: Option<AxEpochKeys>,
}

impl EpochInfo {
    /// Creates a new `EpochInfo` from the given validator set.
    ///
    /// # Panics
    ///
    /// Panics if `validators` is empty, if any validator's `id` does not match its index in
    /// the vector, or if the validators' stakes do not sum to a `u64`.
    pub fn new(validators: Vec<ValidatorInfo>) -> Self {
        assert!(!validators.is_empty(), "an epoch needs validators");
        for (i, v) in validators.iter().enumerate() {
            assert!(
                v.id.as_usize() == i,
                "validator at index {i} has id {}, expected {i}",
                v.id
            );
        }
        let total_stake = validators
            .iter()
            .try_fold(Stake::default(), |total, v| total.checked_add(v.stake))
            .expect("total stake should fit in u64");
        Self {
            validators,
            total_stake,
            ax_roots: None,
            ax_public_keys: None,
        }
    }

    /// Adds the roots of the validators' Ax public keys for this epoch.
    ///
    /// # Panics
    ///
    /// Panics if there is not exactly one root per validator.
    #[must_use]
    pub fn with_ax_roots(mut self, ax_roots: AxEpochRoots) -> Self {
        assert!(
            ax_roots.num_validators() == self.validators.len(),
            "{} Ax roots for {} validators",
            ax_roots.num_validators(),
            self.validators.len()
        );
        self.ax_roots = Some(Arc::new(ax_roots));
        self
    }

    /// Adds the validators' Ax public keys, which every node then holds from the start.
    ///
    /// Each node checks them against the roots, see [`ValidatorEpochInfo::new`].
    ///
    /// # Panics
    ///
    /// Panics if there is not exactly one set of public keys per validator, or if no
    /// roots were added before, see [`Self::with_ax_roots`].
    #[must_use]
    pub fn with_ax_public_keys(mut self, public_keys: Vec<Arc<EpochPublicKeys>>) -> Self {
        assert!(
            self.ax_roots.is_some(),
            "Ax public keys without roots to check them against"
        );
        assert!(
            public_keys.len() == self.validators.len(),
            "{} sets of Ax public keys for {} validators",
            public_keys.len(),
            self.validators.len()
        );
        self.ax_public_keys = Some(public_keys.into());
        self
    }

    /// Derives the Ax public keys of the given signers, and adds them and their roots.
    ///
    /// The signers are those of the validators, in order. The public keys cover the
    /// `num_slots` slots from genesis on. This suits clusters whose nodes all start from
    /// one configuration, such as local test clusters.
    ///
    /// # Panics
    ///
    /// Panics if there is not exactly one signer per validator, if the signers are not
    /// all of one cluster, or if `num_slots` is zero.
    #[must_use]
    pub fn with_generated_ax_keys<'a>(
        self,
        signers: impl IntoIterator<Item = &'a AxSigner>,
        num_slots: u64,
    ) -> Self {
        let signers: Vec<&AxSigner> = signers.into_iter().collect();
        let cluster = signers.first().expect("at least one signer").cluster();
        assert!(signers.iter().all(|signer| signer.cluster() == cluster));
        let public_keys: Vec<_> = signers
            .iter()
            .map(|signer| Arc::new(signer.epoch_public_keys(Slot::genesis(), num_slots)))
            .collect();
        let roots = public_keys.iter().map(|keys| keys.root()).collect();
        let roots = AxEpochRoots::new(cluster, Slot::genesis(), num_slots, roots);
        self.with_ax_roots(roots).with_ax_public_keys(public_keys)
    }

    /// Returns all validators in this epoch.
    #[must_use]
    pub fn validators(&self) -> &[ValidatorInfo] {
        &self.validators
    }

    /// Gives the validator info for the given validator index.
    ///
    /// # Panics
    ///
    /// Panics if the validator index is out of range.
    #[must_use]
    pub fn validator(&self, id: ValidatorIndex) -> &ValidatorInfo {
        &self.validators[id.as_usize()]
    }

    /// Gives the validator info for the leader for the given slot.
    #[must_use]
    pub fn leader(&self, slot: Slot) -> &ValidatorInfo {
        let window = slot.inner() / SLOTS_PER_WINDOW;
        let leader_id = window
            .checked_rem(self.validators.len() as u64)
            .expect("an epoch has validators");
        self.validator(ValidatorIndex::new(leader_id))
    }

    /// Gives the total stake over all validators.
    #[must_use]
    pub fn total_stake(&self) -> Stake {
        self.total_stake
    }

    /// Returns `true` if `stake` meets the weakest quorum threshold (20%).
    #[must_use]
    pub fn is_weakest_quorum(&self, stake: Stake) -> bool {
        WEAKEST_QUORUM_THRESHOLD.is_met(stake.inner(), self.total_stake().inner())
    }

    /// Returns `true` if `stake` meets the weak quorum threshold (40%).
    #[must_use]
    pub fn is_weak_quorum(&self, stake: Stake) -> bool {
        WEAK_QUORUM_THRESHOLD.is_met(stake.inner(), self.total_stake().inner())
    }

    /// Returns `true` if `stake` meets the standard quorum threshold (60%).
    #[must_use]
    pub fn is_quorum(&self, stake: Stake) -> bool {
        QUORUM_THRESHOLD.is_met(stake.inner(), self.total_stake().inner())
    }

    /// Returns `true` if `stake` meets the strong quorum threshold (80%).
    #[must_use]
    pub fn is_strong_quorum(&self, stake: Stake) -> bool {
        STRONG_QUORUM_THRESHOLD.is_met(stake.inner(), self.total_stake().inner())
    }
}

impl ValidatorEpochInfo {
    /// Creates a per-validator view of the given epoch info.
    ///
    /// # Panics
    ///
    /// Panics if `own_id` is not a valid validator index.
    pub fn new(own_id: ValidatorIndex, epoch: Arc<EpochInfo>) -> Self {
        assert!(
            own_id.as_usize() < epoch.validators.len(),
            "own_id {own_id} is out of range for {} validators",
            epoch.validators.len()
        );
        let ax_keys = epoch.ax_roots.clone().map(AxEpochKeys::new);
        if let (Some(keys), Some(public_keys)) = (&ax_keys, &epoch.ax_public_keys) {
            for (index, validator_keys) in public_keys.iter().enumerate() {
                let validator = ValidatorIndex::new(index as u64);
                if let Err(err) = keys.insert(validator, Arc::clone(validator_keys)) {
                    log::warn!("ignoring Ax public keys of validator {validator}: {err}");
                }
            }
        }
        Self {
            own_id,
            epoch,
            ax_keys,
        }
    }

    /// Returns our own validator index.
    #[must_use]
    pub fn own_id(&self) -> ValidatorIndex {
        self.own_id
    }

    /// Returns the shared epoch information.
    #[must_use]
    pub fn epoch_info(&self) -> &EpochInfo {
        &self.epoch
    }

    /// Returns the Ax public keys received from the validators of the epoch so far.
    ///
    /// Returns `None` if the validators did not commit to any, see
    /// [`EpochInfo::with_ax_roots`]. Public keys are added as they are received,
    /// see [`AxEpochKeys::insert`].
    #[must_use]
    pub fn ax_keys(&self) -> Option<&AxEpochKeys> {
        self.ax_keys.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::ValidatorEpochInfo;
    use crate::crypto::Hash;
    use crate::crypto::ax::{AxClusterTag, AxEpochRoots, AxMessage, AxSignatureError, AxSigner};
    use crate::test_utils::generate_validators;
    use crate::{Slot, Stake, ValidatorIndex};

    #[test]
    fn quorums() {
        let (_, epoch_info) = generate_validators(6);
        assert!(epoch_info.is_weak_quorum(Stake::new(3)));
        assert!(!epoch_info.is_quorum(Stake::new(3)));
        assert!(epoch_info.is_quorum(Stake::new(4)));
        assert!(!epoch_info.is_strong_quorum(Stake::new(4)));
        assert!(epoch_info.is_strong_quorum(Stake::new(5)));

        let (_, epoch_info) = generate_validators(11);
        assert!(epoch_info.is_weak_quorum(Stake::new(5)));
        assert!(!epoch_info.is_quorum(Stake::new(5)));
        assert!(epoch_info.is_quorum(Stake::new(7)));
        assert!(!epoch_info.is_strong_quorum(Stake::new(7)));
        assert!(epoch_info.is_strong_quorum(Stake::new(9)));
    }
    #[test]
    fn ax_keys_are_received_per_node() {
        let (_, epoch_info) = generate_validators(2);
        let (v0, v1) = (ValidatorIndex::new(0), ValidatorIndex::new(1));
        // there are no public keys to receive unless the validators committed to roots
        let without_roots = ValidatorEpochInfo::new(v0, Arc::new(epoch_info.clone()));
        assert!(without_roots.ax_keys().is_none());

        let (first_slot, num_slots) = (Slot::new(0), 2);
        let cluster = AxClusterTag::new(&[42; 32]);
        let signer = AxSigner::new([1; 32], cluster, v1);
        let public_keys = Arc::new(signer.epoch_public_keys(first_slot, num_slots));
        let roots = vec![Hash::random_for_test(), public_keys.root()];
        let roots = AxEpochRoots::new(cluster, first_slot, num_slots, roots);
        let epoch_info = Arc::new(epoch_info.with_ax_roots(roots));

        // the epoch info is shared, but what one node received is of no use to another
        let node0 = ValidatorEpochInfo::new(v0, Arc::clone(&epoch_info));
        let node1 = ValidatorEpochInfo::new(v1, epoch_info);
        let (keys0, keys1) = (node0.ax_keys().unwrap(), node1.ax_keys().unwrap());
        keys0.insert(v1, public_keys).unwrap();
        let sig = signer.sign(first_slot, AxMessage::SkipVote).unwrap();
        let verify = |keys| sig.verify(keys, v1, first_slot, AxMessage::SkipVote);
        assert_eq!(verify(keys0), Ok(()));
        assert_eq!(verify(keys1), Err(AxSignatureError::UnknownPublicKeys));
    }
}
