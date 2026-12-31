// Copyright (c) Rattleglow contributors
// SPDX-License-Identifier: Apache-2.0

//! Proofs that a block is finalized, for parties outside of consensus.
//!
//! Alpenglow's certificates double as such proofs. Quantumglow has no certificates to
//! hand out, so a node bundles the votes or approvals behind its finalization instead
//! (white paper v1.2, Section 5.7 and Lemma 73):
//! - notarization votes from 80% of stake (fast finalization), or
//! - notarization votes from 60% of stake, or notarization approvals from 20% of stake,
//!   together with finalization votes from 60% of stake (slow finalization).
//!
//! Validators check each other's signatures against one-time public keys they sent each
//! other. Others only know the roots of those keys, committed to on chain. So every
//! signature in a proof comes with the signer's public keys of the slot and their Merkle
//! path to its root, see [`SlotKeysProof`].

use std::collections::BTreeSet;

use thiserror::Error;
use wincode::{SchemaRead, SchemaWrite};

use super::{Approval, ApprovalKind, EpochInfo, FinalVote, NotarVote};
use crate::crypto::ax::{AxEpochRoots, SlotKeysProof};
use crate::crypto::merkle::BlockHash;
use crate::{BlockId, Slot, Stake, ValidatorIndex};

/// A signed message that counts towards finalization.
#[derive(Clone, Debug, SchemaRead, SchemaWrite)]
pub enum FinalityMessage {
    /// A notarization vote for the block.
    Notar(NotarVote),
    /// A notarization approval for the block.
    NotarApproval(Approval),
    /// A finalization vote for the slot.
    Final(FinalVote),
}

impl FinalityMessage {
    /// Returns the signer of the message.
    #[must_use]
    pub const fn signer(&self) -> ValidatorIndex {
        match self {
            Self::Notar(vote) => vote.signer(),
            Self::NotarApproval(approval) => approval.signer(),
            Self::Final(vote) => vote.signer(),
        }
    }
}

/// A signed message in a [`FinalityProof`], with what it takes to check its signature.
#[derive(Clone, Debug, SchemaRead, SchemaWrite)]
pub struct FinalityEntry {
    /// The signed message.
    pub message: FinalityMessage,
    /// The signer's public keys of the slot, proven against its on-chain root.
    pub keys: SlotKeysProof,
}

/// Proof for third parties that a block is finalized (white paper v1.2, Section 5.7).
///
/// It holds notarization votes from 80% of stake, or notarization votes from 60% of stake
/// or approvals from 20%, together with finalization votes from 60% of stake. Each comes
/// with the signer's public keys of the slot, proven against its on-chain root. It holds
/// at most one message of each kind per signer.
#[derive(Clone, Debug, SchemaRead, SchemaWrite)]
pub struct FinalityProof {
    /// The slot of the finalized block.
    pub slot: Slot,
    /// The hash of the finalized block.
    pub block_hash: BlockHash,
    /// The signed messages that finalize it.
    pub entries: Vec<FinalityEntry>,
}

/// How a [`FinalityProof`] shows the block is finalized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finalization {
    /// Notarization votes from 80% of stake.
    Fast,
    /// Notarization votes from 60% of stake, or approvals from 20%, and finalization
    /// votes from 60% of stake.
    Slow,
}

/// Different errors returned from [`FinalityProof::verify`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum FinalityProofError {
    /// The roots are for another number of validators than the epoch has.
    #[error("roots do not match the validators of the epoch")]
    RootsMismatch,
    /// A message is for another slot or block than the proof.
    #[error("message for another slot or block")]
    WrongBlock,
    /// A message is signed by someone who is not a validator.
    #[error("message signed by an unknown validator")]
    UnknownSigner,
    /// A message's signature does not verify against the signer's on-chain root.
    #[error("invalid signature or public key proof")]
    InvalidSignature,
    /// A message is a notar-fallback or skip approval, which say nothing about finality.
    #[error("approval of the wrong kind")]
    WrongApprovalKind,
    /// A signer's message of one kind is in the proof twice.
    #[error("message of one signer and kind repeated")]
    Duplicate,
    /// The messages do not reach the stake needed for finalization.
    #[error("not enough stake for finalization")]
    InsufficientStake,
}

impl FinalityProof {
    /// Returns the finalized block.
    #[must_use]
    pub fn block_id(&self) -> BlockId {
        (self.slot, self.block_hash.clone())
    }

    /// Checks that the proof shows its block is finalized.
    ///
    /// Needs nothing but the epoch's validators and stakes, and the roots of their
    /// one-time public keys, which are both on chain. Messages repeated by the same
    /// signer are counted once.
    ///
    /// # Errors
    ///
    /// - [`FinalityProofError::RootsMismatch`] if `roots` and `epoch` disagree on the
    ///   number of validators.
    /// - [`FinalityProofError::WrongBlock`], [`FinalityProofError::UnknownSigner`],
    ///   [`FinalityProofError::WrongApprovalKind`] or
    ///   [`FinalityProofError::InvalidSignature`] if any message is not a valid
    ///   message about the proof's block.
    /// - [`FinalityProofError::InsufficientStake`] if the messages do not finalize it.
    pub fn verify(
        &self,
        epoch: &EpochInfo,
        roots: &AxEpochRoots,
    ) -> Result<Finalization, FinalityProofError> {
        if roots.num_validators() != epoch.validators().len() {
            return Err(FinalityProofError::RootsMismatch);
        }
        let mut notar_voters = BTreeSet::new();
        let mut notar_approvers = BTreeSet::new();
        let mut final_voters = BTreeSet::new();
        for entry in &self.entries {
            let signer = entry.message.signer();
            // guard before anything indexes by the signer, which the prover chose
            if signer.as_usize() >= epoch.validators().len() {
                return Err(FinalityProofError::UnknownSigner);
            }
            let voters = match &entry.message {
                FinalityMessage::Notar(vote) => {
                    if vote.slot() != self.slot || vote.block_hash() != &self.block_hash {
                        return Err(FinalityProofError::WrongBlock);
                    }
                    &mut notar_voters
                }
                FinalityMessage::NotarApproval(approval) => {
                    let ApprovalKind::Notar(hash) = approval.kind() else {
                        return Err(FinalityProofError::WrongApprovalKind);
                    };
                    if approval.slot() != self.slot || hash != &self.block_hash {
                        return Err(FinalityProofError::WrongBlock);
                    }
                    &mut notar_approvers
                }
                FinalityMessage::Final(vote) => {
                    if vote.slot() != self.slot {
                        return Err(FinalityProofError::WrongBlock);
                    }
                    &mut final_voters
                }
            };
            // NOTE: Rejecting repeats before checking signatures bounds the work to
            // three signatures per validator, however long the proof.
            if !voters.insert(signer) {
                return Err(FinalityProofError::Duplicate);
            }
            let valid = match &entry.message {
                FinalityMessage::Notar(vote) => vote.check_sig_with_proof(roots, &entry.keys),
                FinalityMessage::NotarApproval(approval) => {
                    approval.check_sig_with_proof(roots, &entry.keys)
                }
                FinalityMessage::Final(vote) => vote.check_sig_with_proof(roots, &entry.keys),
            };
            if !valid {
                return Err(FinalityProofError::InvalidSignature);
            }
        }

        let stake = |voters: &BTreeSet<ValidatorIndex>| -> Stake {
            voters.iter().map(|v| epoch.validator(*v).stake).sum()
        };
        let (notar, approvals, finals) = (
            stake(&notar_voters),
            stake(&notar_approvers),
            stake(&final_voters),
        );
        if epoch.is_strong_quorum(notar) {
            Ok(Finalization::Fast)
        } else if (epoch.is_quorum(notar) || epoch.is_weakest_quorum(approvals))
            && epoch.is_quorum(finals)
        {
            Ok(Finalization::Slow)
        } else {
            Err(FinalityProofError::InsufficientStake)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::consensus::ValidatorEpochInfo;
    use crate::crypto::Hash;
    use crate::crypto::ax::{AxEpochKeys, AxSigner};
    use crate::test_utils::generate_validators_with_ax_keys;

    struct Ctx {
        signers: Vec<AxSigner>,
        epoch: EpochInfo,
        keys: AxEpochKeys,
        slot: Slot,
        hash: BlockHash,
    }

    fn setup() -> Ctx {
        let (signers, epoch) = generate_validators_with_ax_keys(11);
        let node = ValidatorEpochInfo::new(ValidatorIndex::new(0), Arc::new(epoch.clone()));
        let keys = node.ax_keys().unwrap().clone();
        Ctx {
            signers,
            epoch,
            keys,
            slot: Slot::new(7),
            hash: Hash::random_for_test().into(),
        }
    }

    impl Ctx {
        fn entry(&self, message: FinalityMessage) -> FinalityEntry {
            let keys = self
                .keys
                .slot_keys_proof(message.signer(), self.slot)
                .unwrap();
            FinalityEntry { message, keys }
        }

        fn notar(&self, v: u64) -> FinalityEntry {
            let vote = NotarVote::new(
                self.slot,
                self.hash.clone(),
                &self.signers[v as usize],
                ValidatorIndex::new(v),
            );
            self.entry(FinalityMessage::Notar(vote.unwrap()))
        }

        fn approval(&self, v: u64) -> FinalityEntry {
            let kind = ApprovalKind::Notar(self.hash.clone());
            let signer = &self.signers[v as usize];
            let approval = Approval::new(self.slot, kind, signer, ValidatorIndex::new(v));
            self.entry(FinalityMessage::NotarApproval(approval.unwrap()))
        }

        fn final_vote(&self, v: u64) -> FinalityEntry {
            let signer = &self.signers[v as usize];
            let vote = FinalVote::new(self.slot, signer, ValidatorIndex::new(v)).unwrap();
            self.entry(FinalityMessage::Final(vote))
        }

        fn proof(&self, entries: Vec<FinalityEntry>) -> FinalityProof {
            FinalityProof {
                slot: self.slot,
                block_hash: self.hash.clone(),
                entries,
            }
        }

        fn verify(&self, entries: Vec<FinalityEntry>) -> Result<Finalization, FinalityProofError> {
            self.proof(entries).verify(&self.epoch, self.keys.roots())
        }
    }

    #[test]
    fn fast_finalization() {
        let ctx = setup();
        let entries: Vec<_> = (0..9).map(|v| ctx.notar(v)).collect();
        assert_eq!(ctx.verify(entries), Ok(Finalization::Fast));
        let entries: Vec<_> = (0..8).map(|v| ctx.notar(v)).collect();
        assert_eq!(
            ctx.verify(entries),
            Err(FinalityProofError::InsufficientStake)
        );
    }

    #[test]
    fn slow_finalization_with_votes() {
        let ctx = setup();
        let mut entries: Vec<_> = (0..7).map(|v| ctx.notar(v)).collect();
        entries.extend((4..11).map(|v| ctx.final_vote(v)));
        assert_eq!(ctx.verify(entries), Ok(Finalization::Slow));

        // finalization votes alone, or 60% notarization alone, are not enough
        let entries: Vec<_> = (0..11).map(|v| ctx.final_vote(v)).collect();
        assert_eq!(
            ctx.verify(entries),
            Err(FinalityProofError::InsufficientStake)
        );
        let entries: Vec<_> = (0..7).map(|v| ctx.notar(v)).collect();
        assert_eq!(
            ctx.verify(entries),
            Err(FinalityProofError::InsufficientStake)
        );
    }

    #[test]
    fn slow_finalization_with_approvals() {
        let ctx = setup();
        let mut entries: Vec<_> = (0..3).map(|v| ctx.approval(v)).collect();
        entries.extend((0..7).map(|v| ctx.final_vote(v)));
        assert_eq!(ctx.verify(entries), Ok(Finalization::Slow));

        let mut entries: Vec<_> = (0..2).map(|v| ctx.approval(v)).collect();
        entries.extend((0..7).map(|v| ctx.final_vote(v)));
        assert_eq!(
            ctx.verify(entries),
            Err(FinalityProofError::InsufficientStake)
        );
    }

    #[test]
    fn rejects_repeated_messages() {
        let ctx = setup();
        let entries: Vec<_> = (0..9).map(|_| ctx.notar(0)).collect();
        assert_eq!(ctx.verify(entries), Err(FinalityProofError::Duplicate));
        // a repeat among messages of others is rejected too
        let mut entries: Vec<_> = (0..9).map(|v| ctx.notar(v)).collect();
        entries.push(ctx.notar(3));
        assert_eq!(ctx.verify(entries), Err(FinalityProofError::Duplicate));
    }

    #[test]
    fn rejects_messages_about_another_block() {
        let ctx = setup();
        let mut entries: Vec<_> = (0..9).map(|v| ctx.notar(v)).collect();
        let mut proof = ctx.proof(entries.clone());
        proof.block_hash = Hash::random_for_test().into();
        assert_eq!(
            proof.verify(&ctx.epoch, ctx.keys.roots()),
            Err(FinalityProofError::WrongBlock)
        );

        let skip = Approval::new(
            ctx.slot,
            ApprovalKind::Skip,
            &ctx.signers[9],
            ValidatorIndex::new(9),
        );
        entries.push(ctx.entry(FinalityMessage::NotarApproval(skip.unwrap())));
        assert_eq!(
            ctx.verify(entries),
            Err(FinalityProofError::WrongApprovalKind)
        );
    }

    #[test]
    fn rejects_bad_key_proofs() {
        let ctx = setup();
        let mut entries: Vec<_> = (0..9).map(|v| ctx.notar(v)).collect();
        // the public keys of another validator do not prove this signature
        entries[0].keys = ctx
            .keys
            .slot_keys_proof(ValidatorIndex::new(10), ctx.slot)
            .unwrap();
        assert_eq!(
            ctx.verify(entries),
            Err(FinalityProofError::InvalidSignature)
        );

        // nor do the signer's keys of another slot
        let mut entries: Vec<_> = (0..9).map(|v| ctx.notar(v)).collect();
        entries[0].keys = ctx
            .keys
            .slot_keys_proof(ValidatorIndex::new(0), Slot::new(8))
            .unwrap();
        assert_eq!(
            ctx.verify(entries),
            Err(FinalityProofError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_unknown_signer_and_other_roots() {
        let ctx = setup();
        let mut entries: Vec<_> = (0..9).map(|v| ctx.notar(v)).collect();
        let other = generate_validators_with_ax_keys(3).1;
        let node = ValidatorEpochInfo::new(ValidatorIndex::new(0), Arc::new(other));
        let other_roots = node.ax_keys().unwrap().roots().clone();
        let proof = ctx.proof(entries.clone());
        assert_eq!(
            proof.verify(&ctx.epoch, &other_roots),
            Err(FinalityProofError::RootsMismatch)
        );

        let FinalityMessage::Notar(vote) = &entries[0].message else {
            unreachable!()
        };
        let forged = NotarVote::from_parts_for_test(
            vote.slot(),
            vote.block_hash().clone(),
            vote.sig_for_test().clone(),
            ValidatorIndex::new(11),
        );
        entries[0].message = FinalityMessage::Notar(forged);
        assert_eq!(ctx.verify(entries), Err(FinalityProofError::UnknownSigner));
    }

    #[test]
    fn wire_roundtrip() {
        let ctx = setup();
        let entries: Vec<_> = (0..9).map(|v| ctx.notar(v)).collect();
        let proof = ctx.proof(entries);
        let bytes = wincode::serialize(&proof).unwrap();
        let decoded: FinalityProof = wincode::deserialize(&bytes).unwrap();
        assert_eq!(
            decoded.verify(&ctx.epoch, ctx.keys.roots()),
            Ok(Finalization::Fast)
        );
    }
}
