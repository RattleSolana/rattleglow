// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Certificate types used for the consensus protocol.
//!
//! In Quantumglow, certificates are not network messages (white paper v1.2, Section 5.4).
//! A node records a cert locally, as a [`CertKind`], once it holds enough votes or
//! approvals. The cert types below hold the signers of the votes behind a cert. The pool
//! builds them to check the stake thresholds of certs from votes, independently of its
//! running stake totals.

use thiserror::Error;

use super::approval::ApprovalKind;
use super::signer_set::{SignerSet, SignerSetError};
use super::vote::{
    FinalVote, NotarFallbackVote, NotarVote, SignedVote, SkipFallbackVote, SkipVote,
};
use crate::consensus::EpochInfo;
use crate::crypto::merkle::BlockHash;
use crate::{Slot, Stake, ValidatorInfo};

/// The kind of a cert a node records, together with the block it is about, if any.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CertKind {
    /// Notarization cert: notarization votes from 60% of stake for the block.
    Notar(BlockHash),
    /// Notar-fallback cert: notarization or notar-fallback votes from 60% of stake.
    NotarFallback(BlockHash),
    /// Skip cert: skip or skip-fallback votes from 60% of stake.
    Skip,
    /// Fast-finalization cert: notarization votes from 80% of stake for the block.
    FastFinal(BlockHash),
    /// Finalization cert: finalization votes from 60% of stake.
    Final,
}

impl CertKind {
    /// Returns the hash of the block this cert is about, if any.
    #[must_use]
    pub const fn block_hash(&self) -> Option<&BlockHash> {
        match self {
            Self::Notar(hash) | Self::NotarFallback(hash) | Self::FastFinal(hash) => Some(hash),
            Self::Skip | Self::Final => None,
        }
    }

    /// Returns the approval that a node sends when it records this cert as weak cert.
    ///
    /// Fast-finalization and finalization certs have no approval (Table 18).
    #[must_use]
    pub fn approval(&self) -> Option<ApprovalKind> {
        match self {
            Self::Notar(hash) => Some(ApprovalKind::Notar(hash.clone())),
            Self::NotarFallback(hash) => Some(ApprovalKind::NotarFallback(hash.clone())),
            Self::Skip => Some(ApprovalKind::Skip),
            Self::FastFinal(_) | Self::Final => None,
        }
    }
}

/// Errors that can occur when building a cert from votes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub(crate) enum CertError {
    /// The votes are for different slots.
    #[error("votes for different slots")]
    SlotMismatch,
    /// The votes are for different blocks.
    #[error("votes for different block hashes")]
    BlockHashMismatch,
    /// The votes' signers lack the stake the cert needs.
    #[error("votes do not meet the stake threshold")]
    InsufficientStake,
    /// A vote's signer is not a validator of the epoch.
    #[error("signer of a vote is not a validator in the given epoch")]
    UnknownSigner,
    /// Two votes have the same signer.
    #[error("multiple votes from the same signer")]
    DuplicateSigner,
}

/// A notarization certificate: notarization votes from 60% of stake for one block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NotarCert {
    slot: Slot,
    block_hash: BlockHash,
    voters: SignerSet,
    stake: Stake,
}

impl NotarCert {
    /// Tries to create a new notarization certificate.
    ///
    /// # Errors
    ///
    /// - [`CertError::SlotMismatch`] if the votes have different slots.
    /// - [`CertError::BlockHashMismatch`] if the votes have different block hashes.
    /// - [`CertError::InsufficientStake`] if the votes do not meet the stake threshold,
    ///   see [`Self::check_threshold`]. This includes the case of no votes at all.
    /// - [`CertError::UnknownSigner`] if a signer of a vote is missing from `epoch_info`.
    /// - [`CertError::DuplicateSigner`] if multiple votes have the same signer.
    pub(crate) fn try_new(votes: &[NotarVote], epoch_info: &EpochInfo) -> Result<Self, CertError> {
        let validators = epoch_info.validators();
        let Some(first) = votes.first() else {
            return Err(CertError::InsufficientStake);
        };
        let slot = first.slot();
        let block_hash = first.block_hash().clone();

        for vote in votes {
            if vote.slot() != slot {
                return Err(CertError::SlotMismatch);
            } else if vote.block_hash() != &block_hash {
                return Err(CertError::BlockHashMismatch);
            }
        }

        let voters = signers_from_votes(votes, validators)?;
        let stake: Stake = votes
            .iter()
            .map(|v| validators[v.signer().as_usize()].stake)
            .sum();

        let cert = Self {
            slot,
            block_hash,
            voters,
            stake,
        };
        if !cert.check_threshold(epoch_info) {
            return Err(CertError::InsufficientStake);
        }
        Ok(cert)
    }

    /// Checks that the stake threshold is met.
    ///
    /// The threshold for [`NotarCert`] is >= 60% of the total stake.
    #[must_use]
    pub(crate) fn check_threshold(&self, epoch_info: &EpochInfo) -> bool {
        let stake: Stake = epoch_info
            .validators()
            .iter()
            .filter(|v| self.voters.is_signer(v.id))
            .map(|v| v.stake)
            .sum();

        epoch_info.is_quorum(stake)
    }
}

/// A notar-fallback certificate: notarization or notar-fallback votes from 60% of stake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NotarFallbackCert {
    slot: Slot,
    block_hash: BlockHash,
    voters_notar: Option<SignerSet>,
    voters_notar_fallback: Option<SignerSet>,
    stake: Stake,
}

impl NotarFallbackCert {
    /// Tries to create a new notar-fallback certificate.
    ///
    /// Accepts a mix of notarization and notar-fallback votes, passed as separate slices.
    /// At least one vote must be provided across both slices.
    ///
    /// # Errors
    ///
    /// - [`CertError::SlotMismatch`] if the votes have different slots.
    /// - [`CertError::BlockHashMismatch`] if the votes have different block hashes.
    /// - [`CertError::InsufficientStake`] if the votes do not meet the stake threshold,
    ///   see [`Self::check_threshold`]. This includes the case of no votes at all.
    /// - [`CertError::UnknownSigner`] if a signer of a vote is missing from `epoch_info`.
    /// - [`CertError::DuplicateSigner`] if multiple votes have the same signer.
    pub(crate) fn try_new(
        notar_votes: &[NotarVote],
        nf_votes: &[NotarFallbackVote],
        epoch_info: &EpochInfo,
    ) -> Result<Self, CertError> {
        let validators = epoch_info.validators();
        let (slot, block_hash) = if let Some(v) = notar_votes.first() {
            (v.slot(), v.block_hash().clone())
        } else if let Some(v) = nf_votes.first() {
            (v.slot(), v.block_hash().clone())
        } else {
            return Err(CertError::InsufficientStake);
        };

        for vote in notar_votes {
            if vote.slot() != slot {
                return Err(CertError::SlotMismatch);
            } else if vote.block_hash() != &block_hash {
                return Err(CertError::BlockHashMismatch);
            }
        }
        for vote in nf_votes {
            if vote.slot() != slot {
                return Err(CertError::SlotMismatch);
            } else if vote.block_hash() != &block_hash {
                return Err(CertError::BlockHashMismatch);
            }
        }

        let voters_notar = if notar_votes.is_empty() {
            None
        } else {
            Some(signers_from_votes(notar_votes, validators)?)
        };

        let voters_notar_fallback = if nf_votes.is_empty() {
            None
        } else {
            Some(signers_from_votes(nf_votes, validators)?)
        };
        if let Some(voters) = &voters_notar
            && nf_votes.iter().any(|v| voters.is_signer(v.signer()))
        {
            return Err(CertError::DuplicateSigner);
        }

        // NOTE: building the signer set checked the signers, so indexing cannot panic
        let stake: Stake = notar_votes
            .iter()
            .map(|v| validators[v.signer().as_usize()].stake)
            .chain(
                nf_votes
                    .iter()
                    .map(|v| validators[v.signer().as_usize()].stake),
            )
            .sum();

        let cert = Self {
            slot,
            block_hash,
            voters_notar,
            voters_notar_fallback,
            stake,
        };
        if !cert.check_threshold(epoch_info) {
            return Err(CertError::InsufficientStake);
        }
        Ok(cert)
    }

    /// Checks that the stake threshold is met.
    ///
    /// The threshold for [`NotarFallbackCert`] is >= 60% of the total stake.
    /// Each validator is counted only once, even if notar and notar-fallback are included for them.
    #[must_use]
    pub(crate) fn check_threshold(&self, epoch_info: &EpochInfo) -> bool {
        let stake: Stake = epoch_info
            .validators()
            .iter()
            .filter(|v| {
                self.voters_notar
                    .as_ref()
                    .is_some_and(|s| s.is_signer(v.id))
                    || self
                        .voters_notar_fallback
                        .as_ref()
                        .is_some_and(|s| s.is_signer(v.id))
            })
            .map(|v| v.stake)
            .sum();

        epoch_info.is_quorum(stake)
    }
}

/// A skip certificate: skip or skip-fallback votes from 60% of stake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SkipCert {
    slot: Slot,
    voters_skip: Option<SignerSet>,
    voters_skip_fallback: Option<SignerSet>,
    stake: Stake,
}

impl SkipCert {
    /// Tries to create a new skip certificate.
    ///
    /// Accepts a mix of skip and skip-fallback votes, passed as separate slices.
    /// At least one vote must be provided across both slices.
    ///
    /// # Errors
    ///
    /// - [`CertError::SlotMismatch`] if the votes have different slots.
    /// - [`CertError::InsufficientStake`] if the votes do not meet the stake threshold,
    ///   see [`Self::check_threshold`]. This includes the case of no votes at all.
    /// - [`CertError::UnknownSigner`] if a signer of a vote is missing from `epoch_info`.
    /// - [`CertError::DuplicateSigner`] if multiple votes have the same signer.
    pub(crate) fn try_new(
        skip_votes: &[SkipVote],
        sf_votes: &[SkipFallbackVote],
        epoch_info: &EpochInfo,
    ) -> Result<Self, CertError> {
        let validators = epoch_info.validators();
        let slot = if let Some(v) = skip_votes.first() {
            v.slot()
        } else if let Some(v) = sf_votes.first() {
            v.slot()
        } else {
            return Err(CertError::InsufficientStake);
        };

        for vote in skip_votes {
            if vote.slot() != slot {
                return Err(CertError::SlotMismatch);
            }
        }
        for vote in sf_votes {
            if vote.slot() != slot {
                return Err(CertError::SlotMismatch);
            }
        }

        let voters_skip = if skip_votes.is_empty() {
            None
        } else {
            Some(signers_from_votes(skip_votes, validators)?)
        };

        let voters_skip_fallback = if sf_votes.is_empty() {
            None
        } else {
            Some(signers_from_votes(sf_votes, validators)?)
        };
        if let Some(voters) = &voters_skip
            && sf_votes.iter().any(|v| voters.is_signer(v.signer()))
        {
            return Err(CertError::DuplicateSigner);
        }

        // NOTE: building the signer set checked the signers, so indexing cannot panic
        let stake: Stake = skip_votes
            .iter()
            .map(|v| validators[v.signer().as_usize()].stake)
            .chain(
                sf_votes
                    .iter()
                    .map(|v| validators[v.signer().as_usize()].stake),
            )
            .sum();

        let cert = Self {
            slot,
            voters_skip,
            voters_skip_fallback,
            stake,
        };
        if !cert.check_threshold(epoch_info) {
            return Err(CertError::InsufficientStake);
        }
        Ok(cert)
    }

    /// Checks that the stake threshold is met.
    ///
    /// The threshold for [`SkipCert`] is >= 60% of the total stake.
    /// Each validator is counted only once, even if skip and skip-fallback are included for them.
    #[must_use]
    pub(crate) fn check_threshold(&self, epoch_info: &EpochInfo) -> bool {
        let stake: Stake = epoch_info
            .validators()
            .iter()
            .filter(|v| {
                self.voters_skip.as_ref().is_some_and(|s| s.is_signer(v.id))
                    || self
                        .voters_skip_fallback
                        .as_ref()
                        .is_some_and(|s| s.is_signer(v.id))
            })
            .map(|v| v.stake)
            .sum();

        epoch_info.is_quorum(stake)
    }
}

/// A fast-finalization certificate: notarization votes from 80% of stake for one block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FastFinalCert {
    slot: Slot,
    block_hash: BlockHash,
    voters: SignerSet,
    stake: Stake,
}

impl FastFinalCert {
    /// Tries to create a new fast finalization certificate.
    ///
    /// # Errors
    ///
    /// - [`CertError::SlotMismatch`] if the votes have different slots.
    /// - [`CertError::BlockHashMismatch`] if the votes have different block hashes.
    /// - [`CertError::InsufficientStake`] if the votes do not meet the stake threshold,
    ///   see [`Self::check_threshold`]. This includes the case of no votes at all.
    /// - [`CertError::UnknownSigner`] if a signer of a vote is missing from `epoch_info`.
    /// - [`CertError::DuplicateSigner`] if multiple votes have the same signer.
    pub(crate) fn try_new(votes: &[NotarVote], epoch_info: &EpochInfo) -> Result<Self, CertError> {
        let validators = epoch_info.validators();
        let Some(first) = votes.first() else {
            return Err(CertError::InsufficientStake);
        };
        let slot = first.slot();
        let block_hash = first.block_hash().clone();

        for vote in votes {
            if vote.slot() != slot {
                return Err(CertError::SlotMismatch);
            } else if vote.block_hash() != &block_hash {
                return Err(CertError::BlockHashMismatch);
            }
        }

        let voters = signers_from_votes(votes, validators)?;
        let stake: Stake = votes
            .iter()
            .map(|v| validators[v.signer().as_usize()].stake)
            .sum();

        let cert = Self {
            slot,
            block_hash,
            voters,
            stake,
        };
        if !cert.check_threshold(epoch_info) {
            return Err(CertError::InsufficientStake);
        }
        Ok(cert)
    }

    /// Checks that the stake threshold is met.
    ///
    /// The threshold for [`FastFinalCert`] is >= 80% of the total stake.
    #[must_use]
    pub(crate) fn check_threshold(&self, epoch_info: &EpochInfo) -> bool {
        let stake: Stake = epoch_info
            .validators()
            .iter()
            .filter(|v| self.voters.is_signer(v.id))
            .map(|v| v.stake)
            .sum();

        epoch_info.is_strong_quorum(stake)
    }
}

/// A finalization certificate: finalization votes from 60% of stake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FinalCert {
    slot: Slot,
    voters: SignerSet,
    stake: Stake,
}

impl FinalCert {
    /// Tries to create a new finalization certificate.
    ///
    /// # Errors
    ///
    /// - [`CertError::SlotMismatch`] if the votes have different slots.
    /// - [`CertError::InsufficientStake`] if the votes do not meet the stake threshold,
    ///   see [`Self::check_threshold`]. This includes the case of no votes at all.
    /// - [`CertError::UnknownSigner`] if a signer of a vote is missing from `epoch_info`.
    /// - [`CertError::DuplicateSigner`] if multiple votes have the same signer.
    pub(crate) fn try_new(votes: &[FinalVote], epoch_info: &EpochInfo) -> Result<Self, CertError> {
        let validators = epoch_info.validators();
        let Some(first) = votes.first() else {
            return Err(CertError::InsufficientStake);
        };
        let slot = first.slot();

        for vote in votes {
            if vote.slot() != slot {
                return Err(CertError::SlotMismatch);
            }
        }

        let voters = signers_from_votes(votes, validators)?;
        let stake: Stake = votes
            .iter()
            .map(|v| validators[v.signer().as_usize()].stake)
            .sum();

        let cert = Self {
            slot,
            voters,
            stake,
        };
        if !cert.check_threshold(epoch_info) {
            return Err(CertError::InsufficientStake);
        }
        Ok(cert)
    }

    /// Checks that the stake threshold is met.
    ///
    /// The threshold for [`FinalCert`] is >= 60% of the total stake.
    #[must_use]
    pub(crate) fn check_threshold(&self, epoch_info: &EpochInfo) -> bool {
        let stake: Stake = epoch_info
            .validators()
            .iter()
            .filter(|v| self.voters.is_signer(v.id))
            .map(|v| v.stake)
            .sum();

        epoch_info.is_quorum(stake)
    }
}

/// Collects the signers of `votes`, which must not be empty.
///
/// # Errors
///
/// - [`CertError::UnknownSigner`] if a signer is missing from `validators`.
/// - [`CertError::DuplicateSigner`] if multiple votes have the same signer.
fn signers_from_votes<V: SignedVote>(
    votes: &[V],
    validators: &[ValidatorInfo],
) -> Result<SignerSet, CertError> {
    let indices = votes.iter().map(SignedVote::signer);
    SignerSet::try_new(indices, validators.len()).map_err(|err| match err {
        SignerSetError::Empty => CertError::InsufficientStake,
        SignerSetError::IndexOutOfBounds => CertError::UnknownSigner,
        SignerSetError::DuplicateIndex => CertError::DuplicateSigner,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::ValidatorIndex;
    use crate::crypto::Hash;
    use crate::crypto::merkle::GENESIS_BLOCK_HASH;
    use crate::test_utils::{generate_validators, test_ax_signer};

    // NOTE: Each vote is signed by a fresh signer, as some tests have one validator sign
    // conflicting messages, which a single `AxSigner` refuses. Certs do not check
    // signatures, so these votes need not verify against any public keys.

    /// Creates a notarization vote for `hash` in `slot`, signed as validator `v`.
    fn notar(slot: Slot, hash: &BlockHash, v: u64) -> NotarVote {
        NotarVote::new(
            slot,
            hash.clone(),
            &test_ax_signer(v),
            ValidatorIndex::new(v),
        )
        .unwrap()
    }

    /// Creates a notar-fallback vote for `hash` in `slot`, signed as validator `v`.
    fn notar_fallback(slot: Slot, hash: &BlockHash, v: u64) -> NotarFallbackVote {
        let signer = test_ax_signer(v);
        NotarFallbackVote::new(slot, hash.clone(), &signer, ValidatorIndex::new(v)).unwrap()
    }

    /// Creates a skip vote for `slot`, signed as validator `v`.
    fn skip(slot: Slot, v: u64) -> SkipVote {
        SkipVote::new(slot, &test_ax_signer(v), ValidatorIndex::new(v)).unwrap()
    }

    /// Creates a skip-fallback vote for `slot`, signed as validator `v`.
    fn skip_fallback(slot: Slot, v: u64) -> SkipFallbackVote {
        SkipFallbackVote::new(slot, &test_ax_signer(v), ValidatorIndex::new(v)).unwrap()
    }

    /// Creates a finalization vote for `slot`, signed as validator `v`.
    fn final_vote(slot: Slot, v: u64) -> FinalVote {
        FinalVote::new(slot, &test_ax_signer(v), ValidatorIndex::new(v)).unwrap()
    }

    fn notar_votes(slot: Slot, hash: &BlockHash, vs: std::ops::Range<u64>) -> Vec<NotarVote> {
        vs.map(|v| notar(slot, hash, v)).collect()
    }

    fn nf_votes(slot: Slot, hash: &BlockHash, vs: std::ops::Range<u64>) -> Vec<NotarFallbackVote> {
        vs.map(|v| notar_fallback(slot, hash, v)).collect()
    }

    fn skip_votes(slot: Slot, vs: std::ops::Range<u64>) -> Vec<SkipVote> {
        vs.map(|v| skip(slot, v)).collect()
    }

    fn final_votes(slot: Slot, vs: std::ops::Range<u64>) -> Vec<FinalVote> {
        vs.map(|v| final_vote(slot, v)).collect()
    }

    fn random_hash() -> BlockHash {
        Hash::random_for_test().into()
    }

    /// Any of the cert types, so that tests can check them alike.
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Cert {
        /// A notarization cert.
        Notar(NotarCert),
        /// A notar-fallback cert.
        NotarFallback(NotarFallbackCert),
        /// A skip cert.
        Skip(SkipCert),
        /// A fast-finalization cert.
        FastFinal(FastFinalCert),
        /// A finalization cert.
        Final(FinalCert),
    }

    impl Cert {
        /// Checks that the stake threshold is met.
        #[must_use]
        fn check_threshold(&self, epoch_info: &EpochInfo) -> bool {
            match self {
                Self::Notar(n) => n.check_threshold(epoch_info),
                Self::NotarFallback(n) => n.check_threshold(epoch_info),
                Self::Skip(s) => s.check_threshold(epoch_info),
                Self::FastFinal(f) => f.check_threshold(epoch_info),
                Self::Final(f) => f.check_threshold(epoch_info),
            }
        }

        /// Checks if the given validator is a signer of this certificate.
        #[must_use]
        fn is_signer(&self, v: ValidatorIndex) -> bool {
            match self {
                Self::Notar(n) => n.voters.is_signer(v),
                Self::NotarFallback(n) => {
                    let is_sig1_signer = n.voters_notar.as_ref().is_some_and(|s| s.is_signer(v));
                    let is_sig2_signer = n
                        .voters_notar_fallback
                        .as_ref()
                        .is_some_and(|s| s.is_signer(v));
                    is_sig1_signer || is_sig2_signer
                }
                Self::Skip(s) => {
                    let is_sig1_signer = s.voters_skip.as_ref().is_some_and(|s| s.is_signer(v));
                    let is_sig2_signer = s
                        .voters_skip_fallback
                        .as_ref()
                        .is_some_and(|s| s.is_signer(v));
                    is_sig1_signer || is_sig2_signer
                }
                Self::FastFinal(f) => f.voters.is_signer(v),
                Self::Final(f) => f.voters.is_signer(v),
            }
        }

        /// Iterates over the signers of this certificate, yielding their IDs.
        fn signers(&self) -> Box<dyn Iterator<Item = ValidatorIndex> + '_> {
            match self {
                Self::Notar(n) => Box::new(n.voters.signers()),
                Self::NotarFallback(n) => Box::new(
                    n.voters_notar
                        .as_ref()
                        .map(SignerSet::signers)
                        .into_iter()
                        .flatten()
                        .chain(
                            n.voters_notar_fallback
                                .as_ref()
                                .map(SignerSet::signers)
                                .into_iter()
                                .flatten(),
                        ),
                ),
                Self::Skip(s) => Box::new(
                    s.voters_skip
                        .as_ref()
                        .map(SignerSet::signers)
                        .into_iter()
                        .flatten()
                        .chain(
                            s.voters_skip_fallback
                                .as_ref()
                                .map(SignerSet::signers)
                                .into_iter()
                                .flatten(),
                        ),
                ),
                Self::FastFinal(f) => Box::new(f.voters.signers()),
                Self::Final(f) => Box::new(f.voters.signers()),
            }
        }

        /// Gives the combined stake of the validators who signed this certificate.
        #[must_use]
        const fn stake(&self) -> Stake {
            match self {
                Self::Notar(n) => n.stake,
                Self::NotarFallback(n) => n.stake,
                Self::Skip(s) => s.stake,
                Self::FastFinal(s) => s.stake,
                Self::Final(f) => f.stake,
            }
        }
    }

    fn check_full_cert(cert: &Cert, epoch_info: &EpochInfo) {
        assert!(cert.check_threshold(epoch_info));
        assert_eq!(cert.stake(), epoch_info.total_stake());
        let signers: BTreeSet<_> = cert.signers().collect();
        for v in epoch_info.validators() {
            assert!(cert.is_signer(v.id));
            assert!(signers.contains(&v.id));
        }
    }

    #[test]
    fn create() {
        let (_, epoch_info) = generate_validators(100);
        let slot = Slot::genesis();
        let all = 0..100;

        let votes = notar_votes(slot, &GENESIS_BLOCK_HASH, all.clone());
        let cert = Cert::Notar(NotarCert::try_new(&votes, &epoch_info).unwrap());
        check_full_cert(&cert, &epoch_info);

        let votes = nf_votes(slot, &GENESIS_BLOCK_HASH, all.clone());
        let cert = NotarFallbackCert::try_new(&[], &votes, &epoch_info).unwrap();
        check_full_cert(&Cert::NotarFallback(cert), &epoch_info);

        let votes = skip_votes(slot, all.clone());
        let cert = Cert::Skip(SkipCert::try_new(&votes, &[], &epoch_info).unwrap());
        check_full_cert(&cert, &epoch_info);

        let votes = notar_votes(slot, &GENESIS_BLOCK_HASH, all.clone());
        let cert = Cert::FastFinal(FastFinalCert::try_new(&votes, &epoch_info).unwrap());
        check_full_cert(&cert, &epoch_info);

        let votes = final_votes(slot, all);
        let cert = Cert::Final(FinalCert::try_new(&votes, &epoch_info).unwrap());
        check_full_cert(&cert, &epoch_info);
    }

    #[test]
    fn voters_are_vote_signers() {
        let (_, epoch_info) = generate_validators(11);
        let slot = Slot::new(3);
        let hash = random_hash();
        let expected = |vs: &[u64]| vs.iter().copied().map(ValidatorIndex::new).collect();

        let picked = [0, 2, 3, 5, 7, 8, 10];
        let votes: Vec<_> = picked.iter().map(|&v| notar(slot, &hash, v)).collect();
        let cert = Cert::Notar(NotarCert::try_new(&votes, &epoch_info).unwrap());
        assert_eq!(cert.signers().collect::<BTreeSet<_>>(), expected(&picked));
        assert_eq!(cert.stake(), Stake::new(picked.len() as u64));
        for v in [1, 4, 6, 9] {
            assert!(!cert.is_signer(ValidatorIndex::new(v)));
        }

        // voters of a cert from two kinds of votes are those of both
        let notar = [1, 4, 6, 9];
        let fallback = [0, 2, 3];
        let notar_votes: Vec<_> = notar.iter().map(|&v| self::notar(slot, &hash, v)).collect();
        let fallback_votes: Vec<_> = fallback
            .iter()
            .map(|&v| notar_fallback(slot, &hash, v))
            .collect();
        let cert = NotarFallbackCert::try_new(&notar_votes, &fallback_votes, &epoch_info).unwrap();
        let cert = Cert::NotarFallback(cert);
        let all: Vec<u64> = notar.iter().chain(&fallback).copied().collect();
        assert_eq!(cert.signers().collect::<BTreeSet<_>>(), expected(&all));

        let skips = [10, 8];
        let skip_fallbacks = [7, 5, 3, 1, 0];
        let skip_votes: Vec<_> = skips.iter().map(|&v| skip(slot, v)).collect();
        let sf_votes: Vec<_> = skip_fallbacks
            .iter()
            .map(|&v| skip_fallback(slot, v))
            .collect();
        let cert = Cert::Skip(SkipCert::try_new(&skip_votes, &sf_votes, &epoch_info).unwrap());
        let all: Vec<u64> = skips.iter().chain(&skip_fallbacks).copied().collect();
        assert_eq!(cert.signers().collect::<BTreeSet<_>>(), expected(&all));
    }

    #[test]
    fn mixed_notar_fallback() {
        let (_, epoch_info) = generate_validators(2);
        let slot = Slot::genesis();
        let notar_votes = [notar(slot, &GENESIS_BLOCK_HASH, 0)];
        let nf_votes = [notar_fallback(slot, &GENESIS_BLOCK_HASH, 1)];
        let cert = NotarFallbackCert::try_new(&notar_votes, &nf_votes, &epoch_info).unwrap();
        check_full_cert(&Cert::NotarFallback(cert), &epoch_info);
    }

    #[test]
    fn mixed_skip() {
        let (_, epoch_info) = generate_validators(2);
        let slot = Slot::genesis();
        let cert = SkipCert::try_new(&[skip(slot, 0)], &[skip_fallback(slot, 1)], &epoch_info);
        check_full_cert(&Cert::Skip(cert.unwrap()), &epoch_info);
    }

    #[test]
    fn notar_failure_cases() {
        let (_, epoch_info) = generate_validators(2);
        let hash = random_hash();
        let (s1, s2) = (Slot::new(1), Slot::new(2));

        let votes = [notar(s1, &hash, 0), notar(s2, &hash, 1)];
        let res = NotarCert::try_new(&votes, &epoch_info);
        assert_eq!(res.err(), Some(CertError::SlotMismatch));

        let votes = [notar(s1, &hash, 0), notar(s1, &random_hash(), 1)];
        let res = NotarCert::try_new(&votes, &epoch_info);
        assert_eq!(res.err(), Some(CertError::BlockHashMismatch));
    }

    #[test]
    fn notar_fallback_failure_cases() {
        let (_, epoch_info) = generate_validators(2);
        let hash = random_hash();
        let (s1, s2) = (Slot::new(1), Slot::new(2));

        // slot mismatch in notar-fallback votes
        let votes = [notar_fallback(s1, &hash, 0), notar_fallback(s2, &hash, 1)];
        let res = NotarFallbackCert::try_new(&[], &votes, &epoch_info);
        assert_eq!(res.err(), Some(CertError::SlotMismatch));

        // slot mismatch: notar vote in different slot than notar-fallback
        let res = NotarFallbackCert::try_new(
            &[notar(s2, &hash, 0)],
            &[notar_fallback(s1, &hash, 1)],
            &epoch_info,
        );
        assert_eq!(res.err(), Some(CertError::SlotMismatch));

        // block hash mismatch in notar-fallback votes
        let votes = [
            notar_fallback(s1, &hash, 0),
            notar_fallback(s1, &random_hash(), 1),
        ];
        let res = NotarFallbackCert::try_new(&[], &votes, &epoch_info);
        assert_eq!(res.err(), Some(CertError::BlockHashMismatch));

        // block hash mismatch: notar vote for a different block than notar-fallback
        let res = NotarFallbackCert::try_new(
            &[notar(s1, &random_hash(), 0)],
            &[notar_fallback(s1, &hash, 1)],
            &epoch_info,
        );
        assert_eq!(res.err(), Some(CertError::BlockHashMismatch));
    }

    #[test]
    fn skip_failure_cases() {
        let (_, epoch_info) = generate_validators(2);
        let (s1, s2) = (Slot::new(1), Slot::new(2));

        let res = SkipCert::try_new(&[skip(s1, 0), skip(s2, 1)], &[], &epoch_info);
        assert_eq!(res.err(), Some(CertError::SlotMismatch));

        let res = SkipCert::try_new(&[skip(s2, 0)], &[skip_fallback(s1, 1)], &epoch_info);
        assert_eq!(res.err(), Some(CertError::SlotMismatch));
    }

    #[test]
    fn fast_final_failure_cases() {
        let (_, epoch_info) = generate_validators(2);
        let hash = random_hash();
        let (s1, s2) = (Slot::new(1), Slot::new(2));

        let votes = [notar(s1, &hash, 0), notar(s2, &hash, 1)];
        let res = FastFinalCert::try_new(&votes, &epoch_info);
        assert_eq!(res.err(), Some(CertError::SlotMismatch));

        let votes = [notar(s1, &hash, 0), notar(s1, &random_hash(), 1)];
        let res = FastFinalCert::try_new(&votes, &epoch_info);
        assert_eq!(res.err(), Some(CertError::BlockHashMismatch));
    }

    #[test]
    fn final_failure_cases() {
        let (_, epoch_info) = generate_validators(2);
        let votes = [final_vote(Slot::new(1), 0), final_vote(Slot::new(2), 1)];
        let res = FinalCert::try_new(&votes, &epoch_info);
        assert_eq!(res.err(), Some(CertError::SlotMismatch));
    }

    #[test]
    fn empty_votes() {
        let (_, epoch_info) = generate_validators(2);

        let res = NotarCert::try_new(&[], &epoch_info);
        assert_eq!(res.err(), Some(CertError::InsufficientStake));
        let res = NotarFallbackCert::try_new(&[], &[], &epoch_info);
        assert_eq!(res.err(), Some(CertError::InsufficientStake));
        let res = SkipCert::try_new(&[], &[], &epoch_info);
        assert_eq!(res.err(), Some(CertError::InsufficientStake));
        let res = FastFinalCert::try_new(&[], &epoch_info);
        assert_eq!(res.err(), Some(CertError::InsufficientStake));
        let res = FinalCert::try_new(&[], &epoch_info);
        assert_eq!(res.err(), Some(CertError::InsufficientStake));
    }

    #[test]
    fn unknown_signer() {
        let (_, epoch_info) = generate_validators(2);
        let hash = random_hash();
        let slot = Slot::new(1);

        // validator index 2 does not exist among 2 validators
        let votes = [notar(slot, &hash, 0), notar(slot, &hash, 2)];
        let res = NotarCert::try_new(&votes, &epoch_info);
        assert_eq!(res.err(), Some(CertError::UnknownSigner));
        let res = FastFinalCert::try_new(&votes, &epoch_info);
        assert_eq!(res.err(), Some(CertError::UnknownSigner));

        let res = NotarFallbackCert::try_new(
            &[notar(slot, &hash, 0)],
            &[notar_fallback(slot, &hash, 2)],
            &epoch_info,
        );
        assert_eq!(res.err(), Some(CertError::UnknownSigner));

        let res = SkipCert::try_new(&[skip(slot, 0)], &[skip_fallback(slot, 2)], &epoch_info);
        assert_eq!(res.err(), Some(CertError::UnknownSigner));

        let votes = [final_vote(slot, 0), final_vote(slot, 2)];
        let res = FinalCert::try_new(&votes, &epoch_info);
        assert_eq!(res.err(), Some(CertError::UnknownSigner));
    }

    #[test]
    fn duplicate_signer() {
        let (_, epoch_info) = generate_validators(2);
        let hash = random_hash();
        let slot = Slot::new(1);

        // same signer twice in one slice
        let vote = notar(slot, &hash, 0);
        let res = NotarCert::try_new(&[vote.clone(), vote.clone()], &epoch_info);
        assert_eq!(res.err(), Some(CertError::DuplicateSigner));
        let res = FastFinalCert::try_new(&[vote.clone(), vote.clone()], &epoch_info);
        assert_eq!(res.err(), Some(CertError::DuplicateSigner));
        let vote_final = final_vote(slot, 0);
        let res = FinalCert::try_new(&[vote_final.clone(), vote_final], &epoch_info);
        assert_eq!(res.err(), Some(CertError::DuplicateSigner));

        // same signer in both slices
        let res =
            NotarFallbackCert::try_new(&[vote], &[notar_fallback(slot, &hash, 0)], &epoch_info);
        assert_eq!(res.err(), Some(CertError::DuplicateSigner));
        let res = SkipCert::try_new(&[skip(slot, 0)], &[skip_fallback(slot, 0)], &epoch_info);
        assert_eq!(res.err(), Some(CertError::DuplicateSigner));
    }

    #[test]
    fn notar_stake_threshold() {
        let (_, epoch_info) = generate_validators(11);
        let hash = random_hash();
        let slot = Slot::new(1);

        // 7/11 enough for 60% threshold
        assert!(NotarCert::try_new(&notar_votes(slot, &hash, 0..7), &epoch_info).is_ok());
        // 6/11 NOT enough for 60% threshold
        let res = NotarCert::try_new(&notar_votes(slot, &hash, 0..6), &epoch_info);
        assert_eq!(res.err(), Some(CertError::InsufficientStake));
    }

    #[test]
    fn notar_fallback_stake_threshold() {
        let (_, epoch_info) = generate_validators(11);
        let hash = random_hash();
        let slot = Slot::new(1);

        // 7/11 enough for 60% threshold (mixed notar + notar-fallback)
        let notar = notar_votes(slot, &hash, 0..4);
        let fallback = nf_votes(slot, &hash, 4..7);
        assert!(NotarFallbackCert::try_new(&notar, &fallback, &epoch_info).is_ok());

        // 6/11 NOT enough for 60% threshold
        let notar = notar_votes(slot, &hash, 0..3);
        let fallback = nf_votes(slot, &hash, 3..6);
        let res = NotarFallbackCert::try_new(&notar, &fallback, &epoch_info);
        assert_eq!(res.err(), Some(CertError::InsufficientStake));
    }

    #[test]
    fn skip_stake_threshold() {
        let (_, epoch_info) = generate_validators(11);
        let slot = Slot::new(1);

        // 7/11 enough for 60% threshold
        assert!(SkipCert::try_new(&skip_votes(slot, 0..7), &[], &epoch_info).is_ok());
        // 6/11 NOT enough for 60% threshold
        let res = SkipCert::try_new(&skip_votes(slot, 0..6), &[], &epoch_info);
        assert_eq!(res.err(), Some(CertError::InsufficientStake));
    }

    #[test]
    fn final_stake_threshold() {
        let (_, epoch_info) = generate_validators(11);
        let slot = Slot::new(1);

        // 7/11 enough for 60% threshold
        assert!(FinalCert::try_new(&final_votes(slot, 0..7), &epoch_info).is_ok());
        // 6/11 NOT enough for 60% threshold
        let res = FinalCert::try_new(&final_votes(slot, 0..6), &epoch_info);
        assert_eq!(res.err(), Some(CertError::InsufficientStake));
    }

    #[test]
    fn fast_final_stake_threshold() {
        let (_, epoch_info) = generate_validators(11);
        let hash = random_hash();
        let slot = Slot::new(1);

        // 9/11 enough for 80% threshold
        assert!(FastFinalCert::try_new(&notar_votes(slot, &hash, 0..9), &epoch_info).is_ok());
        // 8/11 NOT enough for 80% threshold
        let res = FastFinalCert::try_new(&notar_votes(slot, &hash, 0..8), &epoch_info);
        assert_eq!(res.err(), Some(CertError::InsufficientStake));
    }

    #[test]
    fn cert_kind_approvals() {
        let hash = random_hash();
        let approval = |kind: CertKind| kind.approval();
        assert_eq!(
            approval(CertKind::Notar(hash.clone())),
            Some(ApprovalKind::Notar(hash.clone()))
        );
        assert_eq!(
            approval(CertKind::NotarFallback(hash.clone())),
            Some(ApprovalKind::NotarFallback(hash.clone()))
        );
        assert_eq!(approval(CertKind::Skip), Some(ApprovalKind::Skip));
        // fast-finalization and finalization certs have no approvals (Table 18)
        assert_eq!(approval(CertKind::FastFinal(hash)), None);
        assert_eq!(approval(CertKind::Final), None);
    }
}
