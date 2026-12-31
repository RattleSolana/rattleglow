// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Defines the [`ValidatedVote`] type.

use thiserror::Error;

use super::{ValidatorEpochInfo, Vote};
use crate::Slot;

/// Different errors returned from [`ValidatedVote::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum VoteValidationError {
    /// The signer is not a validator in the current epoch.
    #[error("signer is not a validator in the current epoch")]
    UnknownSigner,
    /// The node holds no Ax public keys to check signatures with.
    #[error("no Ax public keys to check the signature with")]
    NoPublicKeys,
    /// The signature verification failed.
    #[error("invalid signature on the vote")]
    InvalidSignature,
}

/// A validated wrapper around a [`Vote`].
///
/// It uses the new type pattern to encode verification in the type system.
/// The encapsulated [`Vote`] has passed all signature-level checks:
/// - the signer is a known validator in the epoch, and
/// - the signature is valid under that validator's Ax one-time public key for the slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedVote {
    vote: Vote,
}

impl ValidatedVote {
    /// Verifies the signer and signature of `vote`.
    ///
    /// Returns a [`ValidatedVote`] on success.
    ///
    /// # Errors
    ///
    /// Returns [`VoteValidationError`] if the [`Vote`] does not pass all verification checks.
    #[hotpath::measure]
    pub fn try_new(
        vote: Vote,
        epoch_info: &ValidatorEpochInfo,
    ) -> Result<Self, VoteValidationError> {
        // reject votes from validators outside the current epoch's set,
        // before anything indexes by the signer, which a peer chose
        if vote.signer().as_usize() >= epoch_info.epoch_info().validators().len() {
            return Err(VoteValidationError::UnknownSigner);
        }
        // verify the Ax signature under the signer's one-time public key for the slot
        let keys = epoch_info
            .ax_keys()
            .ok_or(VoteValidationError::NoPublicKeys)?;
        if !vote.check_sig(keys) {
            return Err(VoteValidationError::InvalidSignature);
        }
        Ok(Self { vote })
    }

    /// Returns the slot this vote is for.
    #[must_use]
    pub const fn slot(&self) -> Slot {
        self.vote.slot()
    }

    /// Consumes `self`, returning the inner [`Vote`].
    #[must_use]
    pub fn into_vote(self) -> Vote {
        self.vote
    }

    /// Wraps a vote without checking its signature.
    ///
    /// Lets tests of the vote-counting logic skip the cost of Ax verification.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn new_unchecked(vote: Vote) -> Self {
        Self { vote }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::ValidatorIndex;
    use crate::crypto::merkle::GENESIS_BLOCK_HASH;
    use crate::test_utils::{generate_validators, generate_validators_with_ax_keys};

    fn node_epoch_info(epoch_info: crate::consensus::EpochInfo) -> ValidatorEpochInfo {
        ValidatorEpochInfo::new(ValidatorIndex::new(0), Arc::new(epoch_info))
    }

    #[test]
    fn valid_vote() {
        let (sks, epoch_info) = generate_validators_with_ax_keys(4);
        let epoch_info = node_epoch_info(epoch_info);
        let v = ValidatorIndex::new(1);
        let slot = Slot::new(3);
        for vote in [
            Vote::new_notar(slot, GENESIS_BLOCK_HASH, &sks[1], v),
            Vote::new_notar_fallback(slot, GENESIS_BLOCK_HASH, &sks[1], v),
            // the signer casts one of a notarization and a skip vote per slot
            Vote::new_skip(slot.next(), &sks[1], v),
            Vote::new_skip_fallback(slot, &sks[1], v),
            Vote::new_final(slot, &sks[1], v),
        ] {
            let vote = vote.unwrap();
            let validated = ValidatedVote::try_new(vote.clone(), &epoch_info).unwrap();
            assert_eq!(validated.into_vote(), vote);
        }
    }

    #[test]
    fn invalid_signature() {
        let (sks, epoch_info) = generate_validators_with_ax_keys(4);
        let epoch_info = node_epoch_info(epoch_info);
        // sign with validator 1's key but claim to be validator 0
        let v = ValidatorIndex::new(0);
        let vote = Vote::new_notar(Slot::new(0), GENESIS_BLOCK_HASH, &sks[1], v).unwrap();
        assert_eq!(
            ValidatedVote::try_new(vote, &epoch_info),
            Err(VoteValidationError::InvalidSignature)
        );
    }

    #[test]
    fn signature_of_another_message() {
        let (sks, epoch_info) = generate_validators_with_ax_keys(4);
        let epoch_info = node_epoch_info(epoch_info);
        let v = ValidatorIndex::new(2);
        // a notarization vote's signature does not carry over to a notar-fallback vote
        let Some(Vote::Notar(notar)) =
            Vote::new_notar(Slot::new(1), GENESIS_BLOCK_HASH, &sks[2], v)
        else {
            unreachable!()
        };
        let forged = crate::consensus::NotarFallbackVote::from_parts_for_test(
            notar.slot(),
            notar.block_hash().clone(),
            notar.sig_for_test().clone(),
            v,
        );
        assert_eq!(
            ValidatedVote::try_new(Vote::NotarFallback(forged), &epoch_info),
            Err(VoteValidationError::InvalidSignature)
        );
    }

    #[test]
    fn slot_without_public_keys() {
        let (sks, epoch_info) = generate_validators_with_ax_keys(4);
        let epoch_info = node_epoch_info(epoch_info);
        let v = ValidatorIndex::new(0);
        let slot = Slot::new(crate::test_utils::TEST_AX_SLOTS);
        let vote = Vote::new_skip(slot, &sks[0], v).unwrap();
        assert_eq!(
            ValidatedVote::try_new(vote, &epoch_info),
            Err(VoteValidationError::InvalidSignature)
        );
    }

    #[test]
    fn no_public_keys() {
        let (sks, epoch_info) = generate_validators(4);
        let epoch_info = node_epoch_info(epoch_info);
        let v = ValidatorIndex::new(0);
        let vote = Vote::new_skip(Slot::new(0), &sks[0], v).unwrap();
        assert_eq!(
            ValidatedVote::try_new(vote, &epoch_info),
            Err(VoteValidationError::NoPublicKeys)
        );
    }

    #[test]
    fn unknown_signer() {
        let (sks, epoch_info) = generate_validators(4);
        let num_validators = epoch_info.validators().len() as u64;
        let epoch_info = node_epoch_info(epoch_info);

        // claim a `signer` out-of-bounds for the validator set
        let signer = ValidatorIndex::new(num_validators);
        let vote = Vote::new_notar(Slot::new(0), GENESIS_BLOCK_HASH, &sks[0], signer).unwrap();
        assert_eq!(
            ValidatedVote::try_new(vote, &epoch_info),
            Err(VoteValidationError::UnknownSigner)
        );
    }
}
