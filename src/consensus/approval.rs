// Copyright (c) Rattleglow contributors
// SPDX-License-Identifier: Apache-2.0

//! Approval messages of Quantumglow.
//!
//! Quantumglow has no aggregate signatures, so certificates are no longer sent over the
//! network. Instead, a node that records a weak cert broadcasts an [`Approval`], a single
//! signed message naming the cert (white paper v1.2, Definitions 60 and 62, Table 18).
//! Approvals from 20% of stake let a node record the weak cert as well, and approvals
//! from 60% of stake let it record the strong cert (Definitions 61 and 63).
//!
//! There are approvals for notarization, notar-fallback and skip certs only.
//! Fast-finalization and finalization certs have no approval.

use thiserror::Error;
use wincode::{SchemaRead, SchemaWrite};

use super::ValidatorEpochInfo;
use crate::crypto::ax::{
    AxEpochKeys, AxEpochRoots, AxMessage, AxSignature, AxSigner, SlotKeysProof,
};
use crate::crypto::merkle::BlockHash;
use crate::{Slot, ValidatorIndex};

/// The cert an [`Approval`] is for.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, SchemaRead, SchemaWrite)]
pub enum ApprovalKind {
    /// Approves the notarization cert for a block, `NotarApproval(slot, hash)`.
    ///
    /// It also counts as the notar-fallback approval for the same block,
    /// as a notarization cert also is a notar-fallback cert.
    Notar(BlockHash),
    /// Approves the notar-fallback cert for a block, `NotarFallbackApproval(slot, hash)`.
    NotarFallback(BlockHash),
    /// Approves the skip cert for the slot, `SkipApproval(slot)`.
    Skip,
}

impl ApprovalKind {
    /// Returns the message an Ax signature of an approval of this kind signs.
    const fn ax_message(&self) -> AxMessage {
        match self {
            Self::Notar(hash) => AxMessage::NotarApproval(hash.to_bytes()),
            Self::NotarFallback(hash) => AxMessage::NotarFallbackApproval(hash.to_bytes()),
            Self::Skip => AxMessage::SkipApproval,
        }
    }

    /// Returns the hash of the block this approval is about, if any.
    #[must_use]
    pub const fn block_hash(&self) -> Option<&BlockHash> {
        match self {
            Self::Notar(hash) | Self::NotarFallback(hash) => Some(hash),
            Self::Skip => None,
        }
    }
}

/// A signed approval of a cert, sent by a node once it recorded the weak cert.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct Approval {
    slot: Slot,
    kind: ApprovalKind,
    sig: AxSignature,
    signer: ValidatorIndex,
}

impl Approval {
    /// Creates a new approval of the given kind, signed by `sk` for `signer`.
    ///
    /// Returns `None` if the signer refuses to sign it, as its one-time keys for this kind
    /// of approval already signed other messages in the slot, see [`AxSigner::sign`].
    #[must_use]
    pub fn new(
        slot: Slot,
        kind: ApprovalKind,
        sk: &AxSigner,
        signer: ValidatorIndex,
    ) -> Option<Self> {
        let sig = sk.sign(slot, kind.ax_message())?;
        Some(Self {
            slot,
            kind,
            sig,
            signer,
        })
    }

    /// Returns the slot this approval is for.
    #[must_use]
    pub const fn slot(&self) -> Slot {
        self.slot
    }

    /// Returns the kind of cert this approval is for.
    #[must_use]
    pub const fn kind(&self) -> &ApprovalKind {
        &self.kind
    }

    /// Returns the validator that signed this approval.
    #[must_use]
    pub const fn signer(&self) -> ValidatorIndex {
        self.signer
    }

    /// Checks whether this approval carries its signer's Ax signature, under the given keys.
    #[must_use]
    pub fn check_sig(&self, keys: &AxEpochKeys) -> bool {
        let message = self.kind.ax_message();
        self.sig
            .verify(keys, self.signer, self.slot, message)
            .is_ok()
    }

    /// Checks whether this approval carries its signer's Ax signature, with the signer's
    /// public keys proven against the on-chain `roots`, see [`AxSignature::verify_with_proof`].
    #[must_use]
    pub fn check_sig_with_proof(&self, roots: &AxEpochRoots, proof: &SlotKeysProof) -> bool {
        let message = self.kind.ax_message();
        self.sig
            .verify_with_proof(roots, proof, self.signer, self.slot, message)
            .is_ok()
    }
}

/// Different errors returned from [`ValidatedApproval::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum ApprovalValidationError {
    /// The signer is not a validator in the current epoch.
    #[error("signer is not a validator in the current epoch")]
    UnknownSigner,
    /// The node holds no Ax public keys to check signatures with.
    #[error("no Ax public keys to check the signature with")]
    NoPublicKeys,
    /// The signature is not the signer's signature of the approval.
    #[error("invalid signature on the approval")]
    InvalidSignature,
}

/// An [`Approval`] whose signature has been checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedApproval {
    approval: Approval,
}

impl ValidatedApproval {
    /// Checks the signature of an approval received from the network.
    ///
    /// # Errors
    ///
    /// - [`ApprovalValidationError::UnknownSigner`] if the signer is not a validator.
    /// - [`ApprovalValidationError::NoPublicKeys`] if the node has no Ax public keys.
    /// - [`ApprovalValidationError::InvalidSignature`] if the signature does not verify,
    ///   including when the signer's public keys were not received.
    pub fn try_new(
        approval: Approval,
        epoch_info: &ValidatorEpochInfo,
    ) -> Result<Self, ApprovalValidationError> {
        // guard before anything indexes by the signer, which a peer chose
        if approval.signer.as_usize() >= epoch_info.epoch_info().validators().len() {
            return Err(ApprovalValidationError::UnknownSigner);
        }
        let keys = epoch_info
            .ax_keys()
            .ok_or(ApprovalValidationError::NoPublicKeys)?;
        if !approval.check_sig(keys) {
            return Err(ApprovalValidationError::InvalidSignature);
        }
        Ok(Self { approval })
    }

    /// Returns the slot of the approval.
    #[must_use]
    pub const fn slot(&self) -> Slot {
        self.approval.slot
    }

    /// Unwraps the checked approval.
    #[must_use]
    pub fn into_approval(self) -> Approval {
        self.approval
    }

    /// Wraps an approval without checking its signature.
    ///
    /// Lets tests of the counting logic skip the cost of Ax verification.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn new_unchecked(approval: Approval) -> Self {
        Self { approval }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::consensus::EpochInfo;
    use crate::crypto::Hash;
    use crate::test_utils::{TEST_AX_SLOTS, generate_validators, generate_validators_with_ax_keys};

    fn node_epoch_info(epoch_info: EpochInfo) -> ValidatorEpochInfo {
        ValidatorEpochInfo::new(ValidatorIndex::new(0), Arc::new(epoch_info))
    }

    fn random_hash() -> BlockHash {
        Hash::random_for_test().into()
    }

    #[test]
    fn valid_approvals() {
        let (sks, epoch_info) = generate_validators_with_ax_keys(4);
        let epoch_info = node_epoch_info(epoch_info);
        let v = ValidatorIndex::new(1);
        let slot = Slot::new(3);
        for kind in [
            ApprovalKind::Notar(random_hash()),
            ApprovalKind::NotarFallback(random_hash()),
            ApprovalKind::Skip,
        ] {
            let approval = Approval::new(slot, kind.clone(), &sks[1], v).unwrap();
            let validated = ValidatedApproval::try_new(approval, &epoch_info).unwrap();
            assert_eq!(validated.slot(), slot);
            let approval = validated.into_approval();
            assert_eq!(approval.kind(), &kind);
            assert_eq!(approval.signer(), v);
        }
    }

    #[test]
    fn wrong_signer() {
        let (sks, epoch_info) = generate_validators_with_ax_keys(4);
        let epoch_info = node_epoch_info(epoch_info);
        // signed with validator 1's keys, but claims to be from validator 0
        let approval = Approval::new(
            Slot::new(1),
            ApprovalKind::Skip,
            &sks[1],
            ValidatorIndex::new(0),
        );
        assert_eq!(
            ValidatedApproval::try_new(approval.unwrap(), &epoch_info).err(),
            Some(ApprovalValidationError::InvalidSignature)
        );
    }

    #[test]
    fn signature_of_another_message() {
        let (sks, epoch_info) = generate_validators_with_ax_keys(4);
        let epoch_info = node_epoch_info(epoch_info);
        let v = ValidatorIndex::new(2);
        let slot = Slot::new(5);
        let hash = random_hash();
        let notar = Approval::new(slot, ApprovalKind::Notar(hash.clone()), &sks[2], v).unwrap();

        // the signature does not carry over to another block, kind or slot
        for (slot, kind) in [
            (slot, ApprovalKind::Notar(random_hash())),
            (slot, ApprovalKind::NotarFallback(hash.clone())),
            (slot.next(), ApprovalKind::Notar(hash)),
        ] {
            let forged = Approval {
                slot,
                kind,
                sig: notar.sig.clone(),
                signer: v,
            };
            assert_eq!(
                ValidatedApproval::try_new(forged, &epoch_info).err(),
                Some(ApprovalValidationError::InvalidSignature)
            );
        }
    }

    #[test]
    fn slot_without_public_keys() {
        let (sks, epoch_info) = generate_validators_with_ax_keys(4);
        let epoch_info = node_epoch_info(epoch_info);
        let slot = Slot::new(TEST_AX_SLOTS);
        let v = ValidatorIndex::new(1);
        let approval = Approval::new(slot, ApprovalKind::Skip, &sks[1], v).unwrap();
        assert_eq!(
            ValidatedApproval::try_new(approval, &epoch_info).err(),
            Some(ApprovalValidationError::InvalidSignature)
        );
    }

    #[test]
    fn no_public_keys() {
        let (sks, epoch_info) = generate_validators(4);
        let epoch_info = node_epoch_info(epoch_info);
        let v = ValidatorIndex::new(1);
        let approval = Approval::new(Slot::new(1), ApprovalKind::Skip, &sks[1], v).unwrap();
        assert_eq!(
            ValidatedApproval::try_new(approval, &epoch_info).err(),
            Some(ApprovalValidationError::NoPublicKeys)
        );
    }

    #[test]
    fn unknown_signer() {
        let (sks, epoch_info) = generate_validators_with_ax_keys(4);
        let epoch_info = node_epoch_info(epoch_info);
        let v = ValidatorIndex::new(4);
        let approval = Approval::new(Slot::new(1), ApprovalKind::Skip, &sks[1], v).unwrap();
        assert_eq!(
            ValidatedApproval::try_new(approval, &epoch_info).err(),
            Some(ApprovalValidationError::UnknownSigner)
        );
    }

    #[test]
    fn wire_roundtrip() {
        let (sks, _) = generate_validators(1);
        let v = ValidatorIndex::new(0);
        let kind = ApprovalKind::NotarFallback(random_hash());
        let approval = Approval::new(Slot::new(7), kind, &sks[0], v).unwrap();
        let bytes = wincode::serialize(&approval).unwrap();
        let decoded: Approval = wincode::deserialize(&bytes).unwrap();
        assert_eq!(decoded.slot(), approval.slot());
        assert_eq!(decoded.kind(), approval.kind());
        assert_eq!(decoded.signer(), approval.signer());
        // fits in one packet with the message envelope
        assert!(bytes.len() + 16 < crate::network::MTU_BYTES);
    }
}
