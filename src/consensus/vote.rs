// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Vote types used for the consensus protocol.
//!
//! Each vote kind is represented by its own concrete struct:
//! - [`NotarVote`]
//! - [`NotarFallbackVote`]
//! - [`SkipVote`]
//! - [`SkipFallbackVote`]
//! - [`FinalVote`]
//!
//! The [`Vote`] enum is a sum type over all these vote kinds.

use wincode::{SchemaRead, SchemaWrite};

use crate::crypto::ax::{
    AxEpochKeys, AxEpochRoots, AxMessage, AxSignature, AxSigner, SlotKeysProof,
};
use crate::crypto::merkle::BlockHash;
use crate::{Slot, ValidatorIndex};

/// Payload used internally for computing bytes to sign for a vote.
///
/// This type is intentionally not part of the public API.
/// Each typed vote struct signs the corresponding `VotePayload` variant.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub(crate) enum VotePayload {
    /// A notarization vote for a given block hash in a given slot.
    Notar(Slot, BlockHash),
    /// A notar-fallback vote for a given block hash in a given slot.
    NotarFallback(Slot, BlockHash),
    /// A skip vote for a given slot.
    Skip(Slot),
    /// A skip-fallback vote for a given slot.
    SkipFallback(Slot),
    /// A finalization vote for a given slot.
    Final(Slot),
}

impl VotePayload {
    /// Returns the message an Ax signature of this vote signs.
    ///
    /// The slot and the signer are not part of it, as they select the one-time key.
    const fn ax_message(&self) -> AxMessage {
        match self {
            Self::Notar(_, hash) => AxMessage::NotarVote(hash.to_bytes()),
            Self::NotarFallback(_, hash) => AxMessage::NotarFallbackVote(hash.to_bytes()),
            Self::Skip(_) => AxMessage::SkipVote,
            Self::SkipFallback(_) => AxMessage::SkipFallbackVote,
            Self::Final(_) => AxMessage::FinalVote,
        }
    }
}

/// Trait for signed typed votes, providing access to signature and signer.
///
/// Implemented by all concrete vote structs, so that certs can be built from any of them.
pub(crate) trait SignedVote {
    fn signer(&self) -> ValidatorIndex;
}

/// A signed notarization vote.
///
/// This vote is cast immediately after obtaining a valid block.
/// With synchronous execution, this is only after successful execution.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct NotarVote {
    slot: Slot,
    block_hash: BlockHash,
    sig: AxSignature,
    signer: ValidatorIndex,
}

impl NotarVote {
    /// Creates a new notarization vote.
    ///
    /// Returns `None` if the signer refuses to sign it, as its one-time keys for this kind
    /// of vote already signed other messages in the slot, see [`AxSigner::sign`].
    #[must_use]
    pub fn new(
        slot: Slot,
        block_hash: BlockHash,
        sk: &AxSigner,
        signer: ValidatorIndex,
    ) -> Option<Self> {
        let payload = VotePayload::Notar(slot, block_hash.clone());
        let sig = sk.sign(slot, payload.ax_message())?;
        Some(Self {
            slot,
            block_hash,
            sig,
            signer,
        })
    }

    /// Returns the slot this vote is for.
    #[must_use]
    pub const fn slot(&self) -> Slot {
        self.slot
    }

    /// Returns the block hash this vote is for.
    #[must_use]
    pub const fn block_hash(&self) -> &BlockHash {
        &self.block_hash
    }

    /// Checks whether this vote carries its signer's Ax signature, under the given keys.
    #[must_use]
    pub fn check_sig(&self, keys: &AxEpochKeys) -> bool {
        let message = self.payload().ax_message();
        self.sig
            .verify(keys, self.signer, self.slot, message)
            .is_ok()
    }

    /// Checks whether this vote carries its signer's Ax signature, with the signer's
    /// public keys proven against the on-chain `roots`, see [`AxSignature::verify_with_proof`].
    #[must_use]
    pub fn check_sig_with_proof(&self, roots: &AxEpochRoots, proof: &SlotKeysProof) -> bool {
        let message = self.payload().ax_message();
        self.sig
            .verify_with_proof(roots, proof, self.signer, self.slot, message)
            .is_ok()
    }

    /// Returns the signer of this vote.
    #[must_use]
    pub const fn signer(&self) -> ValidatorIndex {
        self.signer
    }

    /// Returns the payload whose bytes this vote signs.
    fn payload(&self) -> VotePayload {
        VotePayload::Notar(self.slot, self.block_hash.clone())
    }
}

#[cfg(test)]
impl NotarVote {
    /// Returns the signature, for tests that move it onto other messages.
    pub(crate) const fn sig_for_test(&self) -> &AxSignature {
        &self.sig
    }

    /// Assembles a vote from arbitrary parts, as a malicious peer could send it.
    pub(crate) const fn from_parts_for_test(
        slot: Slot,
        block_hash: BlockHash,
        sig: AxSignature,
        signer: ValidatorIndex,
    ) -> Self {
        Self {
            slot,
            block_hash,
            sig,
            signer,
        }
    }
}

impl SignedVote for NotarVote {
    fn signer(&self) -> ValidatorIndex {
        self.signer
    }
}

/// A signed notar-fallback vote.
///
/// This vote is only cast after the validator initially:
/// - cast a [`SkipVote`], OR
/// - cast a [`NotarVote`] for a different block.
///
/// Requires the validator to see:
/// - 40% notar votes for the block, OR
/// - 60% skip votes + notar votes for the block, 20% of which are notar votes.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct NotarFallbackVote {
    slot: Slot,
    block_hash: BlockHash,
    sig: AxSignature,
    signer: ValidatorIndex,
}

impl NotarFallbackVote {
    /// Creates a new notar-fallback vote.
    ///
    /// Returns `None` if the signer refuses to sign it, as its one-time keys for this kind
    /// of vote already signed other messages in the slot, see [`AxSigner::sign`].
    #[must_use]
    pub fn new(
        slot: Slot,
        block_hash: BlockHash,
        sk: &AxSigner,
        signer: ValidatorIndex,
    ) -> Option<Self> {
        let payload = VotePayload::NotarFallback(slot, block_hash.clone());
        let sig = sk.sign(slot, payload.ax_message())?;
        Some(Self {
            slot,
            block_hash,
            sig,
            signer,
        })
    }

    /// Returns the slot this vote is for.
    #[must_use]
    pub const fn slot(&self) -> Slot {
        self.slot
    }

    /// Returns the block hash this vote is for.
    #[must_use]
    pub const fn block_hash(&self) -> &BlockHash {
        &self.block_hash
    }

    /// Checks whether this vote carries its signer's Ax signature, under the given keys.
    #[must_use]
    pub fn check_sig(&self, keys: &AxEpochKeys) -> bool {
        let message = self.payload().ax_message();
        self.sig
            .verify(keys, self.signer, self.slot, message)
            .is_ok()
    }

    /// Returns the signer of this vote.
    #[must_use]
    pub const fn signer(&self) -> ValidatorIndex {
        self.signer
    }

    /// Returns the payload whose bytes this vote signs.
    fn payload(&self) -> VotePayload {
        VotePayload::NotarFallback(self.slot, self.block_hash.clone())
    }
}

#[cfg(test)]
impl NotarFallbackVote {
    /// Assembles a vote from arbitrary parts, as a malicious peer could send it.
    pub(crate) const fn from_parts_for_test(
        slot: Slot,
        block_hash: BlockHash,
        sig: AxSignature,
        signer: ValidatorIndex,
    ) -> Self {
        Self {
            slot,
            block_hash,
            sig,
            signer,
        }
    }
}

impl SignedVote for NotarFallbackVote {
    fn signer(&self) -> ValidatorIndex {
        self.signer
    }
}

/// A signed skip vote.
///
/// This vote is cast when seeing an invalid block or timing out on a slot.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct SkipVote {
    slot: Slot,
    sig: AxSignature,
    signer: ValidatorIndex,
}

impl SkipVote {
    /// Creates a new skip vote.
    ///
    /// Returns `None` if the signer refuses to sign it, as its one-time keys for this kind
    /// of vote already signed other messages in the slot, see [`AxSigner::sign`].
    #[must_use]
    pub fn new(slot: Slot, sk: &AxSigner, signer: ValidatorIndex) -> Option<Self> {
        let payload = VotePayload::Skip(slot);
        let sig = sk.sign(slot, payload.ax_message())?;
        Some(Self { slot, sig, signer })
    }

    /// Returns the slot this vote is for.
    #[must_use]
    pub const fn slot(&self) -> Slot {
        self.slot
    }

    /// Checks whether this vote carries its signer's Ax signature, under the given keys.
    #[must_use]
    pub fn check_sig(&self, keys: &AxEpochKeys) -> bool {
        let message = self.payload().ax_message();
        self.sig
            .verify(keys, self.signer, self.slot, message)
            .is_ok()
    }

    /// Returns the signer of this vote.
    #[must_use]
    pub const fn signer(&self) -> ValidatorIndex {
        self.signer
    }

    /// Returns the payload whose bytes this vote signs.
    fn payload(&self) -> VotePayload {
        VotePayload::Skip(self.slot)
    }
}

impl SignedVote for SkipVote {
    fn signer(&self) -> ValidatorIndex {
        self.signer
    }
}

/// A signed skip-fallback vote.
///
/// This vote is only cast after the validator initially cast a [`NotarVote`].
///
/// Requires the validator to see `skip + sum_notar - max_notar` >= 40%, where:
/// - `skip` is the total stake of skip votes,
/// - `sum_notar` is the total stake of notar votes, and
/// - `max_notar` is the stake of notar votes for the most notarized block.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct SkipFallbackVote {
    slot: Slot,
    sig: AxSignature,
    signer: ValidatorIndex,
}

impl SkipFallbackVote {
    /// Creates a new skip-fallback vote.
    ///
    /// Returns `None` if the signer refuses to sign it, as its one-time keys for this kind
    /// of vote already signed other messages in the slot, see [`AxSigner::sign`].
    #[must_use]
    pub fn new(slot: Slot, sk: &AxSigner, signer: ValidatorIndex) -> Option<Self> {
        let payload = VotePayload::SkipFallback(slot);
        let sig = sk.sign(slot, payload.ax_message())?;
        Some(Self { slot, sig, signer })
    }

    /// Returns the slot this vote is for.
    #[must_use]
    pub const fn slot(&self) -> Slot {
        self.slot
    }

    /// Checks whether this vote carries its signer's Ax signature, under the given keys.
    #[must_use]
    pub fn check_sig(&self, keys: &AxEpochKeys) -> bool {
        let message = self.payload().ax_message();
        self.sig
            .verify(keys, self.signer, self.slot, message)
            .is_ok()
    }

    /// Returns the signer of this vote.
    #[must_use]
    pub const fn signer(&self) -> ValidatorIndex {
        self.signer
    }

    /// Returns the payload whose bytes this vote signs.
    fn payload(&self) -> VotePayload {
        VotePayload::SkipFallback(self.slot)
    }
}

impl SignedVote for SkipFallbackVote {
    fn signer(&self) -> ValidatorIndex {
        self.signer
    }
}

/// A signed finalization vote.
///
/// This vote is cast when a notarization certificate has been seen for a block.
///
/// Requires that the validator:
/// - previously voted notar on the block, AND
/// - did NOT previously vote skip, skip-fallback, or notar-fallback.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct FinalVote {
    slot: Slot,
    sig: AxSignature,
    signer: ValidatorIndex,
}

impl FinalVote {
    /// Creates a new finalization vote.
    ///
    /// Returns `None` if the signer refuses to sign it, as its one-time keys for this kind
    /// of vote already signed other messages in the slot, see [`AxSigner::sign`].
    #[must_use]
    pub fn new(slot: Slot, sk: &AxSigner, signer: ValidatorIndex) -> Option<Self> {
        let payload = VotePayload::Final(slot);
        let sig = sk.sign(slot, payload.ax_message())?;
        Some(Self { slot, sig, signer })
    }

    /// Returns the slot this vote is for.
    #[must_use]
    pub const fn slot(&self) -> Slot {
        self.slot
    }

    /// Checks whether this vote carries its signer's Ax signature, under the given keys.
    #[must_use]
    pub fn check_sig(&self, keys: &AxEpochKeys) -> bool {
        let message = self.payload().ax_message();
        self.sig
            .verify(keys, self.signer, self.slot, message)
            .is_ok()
    }

    /// Checks whether this vote carries its signer's Ax signature, with the signer's
    /// public keys proven against the on-chain `roots`, see [`AxSignature::verify_with_proof`].
    #[must_use]
    pub fn check_sig_with_proof(&self, roots: &AxEpochRoots, proof: &SlotKeysProof) -> bool {
        let message = self.payload().ax_message();
        self.sig
            .verify_with_proof(roots, proof, self.signer, self.slot, message)
            .is_ok()
    }

    /// Returns the signer of this vote.
    #[must_use]
    pub const fn signer(&self) -> ValidatorIndex {
        self.signer
    }

    /// Returns the payload whose bytes this vote signs.
    fn payload(&self) -> VotePayload {
        VotePayload::Final(self.slot)
    }
}

impl SignedVote for FinalVote {
    fn signer(&self) -> ValidatorIndex {
        self.signer
    }
}

/// A signed vote in consensus.
///
/// This is a sum type over all concrete vote kinds:
/// - [`NotarVote`]
/// - [`NotarFallbackVote`]
/// - [`SkipVote`]
/// - [`SkipFallbackVote`]
/// - [`FinalVote`]
///
/// Use this type in contexts where a generic vote is required,
/// such as when receiving a vote over the network or re-broadcasting during standstill recovery.
/// For type-safe storage or certificate construction, prefer the concrete vote types.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub enum Vote {
    /// A notarization vote.
    Notar(NotarVote),
    /// A notar-fallback vote.
    NotarFallback(NotarFallbackVote),
    /// A skip vote.
    Skip(SkipVote),
    /// A skip-fallback vote.
    SkipFallback(SkipFallbackVote),
    /// A finalization vote.
    Final(FinalVote),
}

impl Vote {
    /// Creates a new notarization vote.
    ///
    /// Returns `None` if the signer refuses to sign it, as its one-time keys for this kind
    /// of vote already signed other messages in the slot, see [`AxSigner::sign`].
    #[must_use]
    pub fn new_notar(
        slot: Slot,
        block_hash: BlockHash,
        sk: &AxSigner,
        signer: ValidatorIndex,
    ) -> Option<Self> {
        NotarVote::new(slot, block_hash, sk, signer).map(Self::Notar)
    }

    /// Creates a new notar-fallback vote.
    ///
    /// Returns `None` if the signer refuses to sign it, as its one-time keys for this kind
    /// of vote already signed other messages in the slot, see [`AxSigner::sign`].
    #[must_use]
    pub fn new_notar_fallback(
        slot: Slot,
        block_hash: BlockHash,
        sk: &AxSigner,
        signer: ValidatorIndex,
    ) -> Option<Self> {
        NotarFallbackVote::new(slot, block_hash, sk, signer).map(Self::NotarFallback)
    }

    /// Creates a new skip vote.
    ///
    /// Returns `None` if the signer refuses to sign it, as its one-time keys for this kind
    /// of vote already signed other messages in the slot, see [`AxSigner::sign`].
    #[must_use]
    pub fn new_skip(slot: Slot, sk: &AxSigner, signer: ValidatorIndex) -> Option<Self> {
        SkipVote::new(slot, sk, signer).map(Self::Skip)
    }

    /// Creates a new skip-fallback vote.
    ///
    /// Returns `None` if the signer refuses to sign it, as its one-time keys for this kind
    /// of vote already signed other messages in the slot, see [`AxSigner::sign`].
    #[must_use]
    pub fn new_skip_fallback(slot: Slot, sk: &AxSigner, signer: ValidatorIndex) -> Option<Self> {
        SkipFallbackVote::new(slot, sk, signer).map(Self::SkipFallback)
    }

    /// Creates a new finalization vote.
    ///
    /// Returns `None` if the signer refuses to sign it, as its one-time keys for this kind
    /// of vote already signed other messages in the slot, see [`AxSigner::sign`].
    #[must_use]
    pub fn new_final(slot: Slot, sk: &AxSigner, signer: ValidatorIndex) -> Option<Self> {
        FinalVote::new(slot, sk, signer).map(Self::Final)
    }

    /// Checks whether this vote carries its signer's Ax signature, under the given keys.
    #[must_use]
    #[hotpath::measure]
    pub fn check_sig(&self, keys: &AxEpochKeys) -> bool {
        match self {
            Self::Notar(v) => v.check_sig(keys),
            Self::NotarFallback(v) => v.check_sig(keys),
            Self::Skip(v) => v.check_sig(keys),
            Self::SkipFallback(v) => v.check_sig(keys),
            Self::Final(v) => v.check_sig(keys),
        }
    }

    /// Returns the slot number this vote corresponds to.
    #[must_use]
    pub const fn slot(&self) -> Slot {
        match self {
            Self::Notar(v) => v.slot,
            Self::NotarFallback(v) => v.slot,
            Self::Skip(v) => v.slot,
            Self::SkipFallback(v) => v.slot,
            Self::Final(v) => v.slot,
        }
    }

    /// Returns the block hash this vote corresponds to, if any.
    ///
    /// Returns `None` for skip(-fallback) and finalization votes.
    #[must_use]
    pub const fn block_hash(&self) -> Option<&BlockHash> {
        match self {
            Self::Notar(v) => Some(&v.block_hash),
            Self::NotarFallback(v) => Some(&v.block_hash),
            Self::Skip(_) | Self::SkipFallback(_) | Self::Final(_) => None,
        }
    }

    /// Returns the signer of this vote.
    #[must_use]
    pub const fn signer(&self) -> ValidatorIndex {
        match self {
            Self::Notar(v) => v.signer,
            Self::NotarFallback(v) => v.signer,
            Self::Skip(v) => v.signer,
            Self::SkipFallback(v) => v.signer,
            Self::Final(v) => v.signer,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::consensus::ValidatorEpochInfo;
    use crate::crypto::merkle::GENESIS_BLOCK_HASH;
    use crate::test_utils::{TEST_AX_SLOTS, generate_validators_with_ax_keys};

    #[test]
    fn basic() {
        let (signers, epoch_info) = generate_validators_with_ax_keys(1);
        let epoch_info = ValidatorEpochInfo::new(ValidatorIndex::new(0), Arc::new(epoch_info));
        let keys = epoch_info.ax_keys().expect("keys were generated");
        let sk = &signers[0];
        let v = ValidatorIndex::new(0);
        let slot = Slot::new(0);

        let vote = Vote::new_notar(slot, GENESIS_BLOCK_HASH, sk, v).unwrap();
        assert!(matches!(vote, Vote::Notar(_)));
        assert!(vote.check_sig(keys));

        let vote = Vote::new_notar_fallback(slot, GENESIS_BLOCK_HASH, sk, v).unwrap();
        assert!(matches!(vote, Vote::NotarFallback(_)));
        assert!(vote.check_sig(keys));

        // the signer casts one of a notarization and a skip vote per slot
        let vote = Vote::new_skip(slot.next(), sk, v).unwrap();
        assert!(matches!(vote, Vote::Skip(_)));
        assert!(vote.check_sig(keys));

        let vote = Vote::new_skip_fallback(slot, sk, v).unwrap();
        assert!(matches!(vote, Vote::SkipFallback(_)));
        assert!(vote.check_sig(keys));

        let vote = Vote::new_final(slot, sk, v).unwrap();
        assert!(matches!(vote, Vote::Final(_)));
        assert!(vote.check_sig(keys));
    }

    #[test]
    fn refuses_key_reuse() {
        let (signers, _) = generate_validators_with_ax_keys(1);
        let sk = &signers[0];
        let v = ValidatorIndex::new(0);
        let slot = Slot::new(1);
        assert!(Vote::new_skip(slot, sk, v).is_some());
        assert!(
            Vote::new_skip(slot, sk, v).is_some(),
            "same message, same key"
        );
        assert!(
            Vote::new_notar(slot, GENESIS_BLOCK_HASH, sk, v).is_none(),
            "skipped slot"
        );
        let next = slot.next();
        assert!(Vote::new_notar(next, GENESIS_BLOCK_HASH, sk, v).is_some());
        let other_hash = BlockHash::from(crate::crypto::Hash::random_for_test());
        assert!(Vote::new_notar(next, other_hash, sk, v).is_none());
    }

    #[test]
    fn wrong_slot_fails() {
        let (signers, epoch_info) = generate_validators_with_ax_keys(1);
        let epoch_info = ValidatorEpochInfo::new(ValidatorIndex::new(0), Arc::new(epoch_info));
        let keys = epoch_info.ax_keys().unwrap();
        let slot = Slot::new(TEST_AX_SLOTS - 1);
        let vote = Vote::new_final(slot, &signers[0], ValidatorIndex::new(0)).unwrap();
        assert!(vote.check_sig(keys));
        let Vote::Final(mut v) = vote else {
            unreachable!()
        };
        v.slot = Slot::new(0);
        assert!(!Vote::Final(v).check_sig(keys));
    }
}
