// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Data structure handling votes, approvals and the certs recorded from them.
//!
//! Any received votes or approvals are placed into the pool.
//! The pool then tracks status for each slot and sends notification to votor.
//!
//! This follows Quantumglow (white paper v1.2, Section 5.4):
//! - Certs are recorded locally, never sent. A weak cert is recorded on votes meeting the
//!   Alpenglow thresholds, or on approvals from 20% of stake (Definition 61).
//! - Recording a weak notarization, notar-fallback or skip cert makes the node broadcast
//!   the corresponding approval (Definition 62), which votor signs and sends.
//! - A strong cert is recorded on approvals from 60% of stake (Definition 63).
//! - Weak certs take the place of Alpenglow's certificates everywhere, except for
//!   `ParentReady`, which needs strong notar-fallback and skip certs (Definition 64).
//!
//! Unlike upstream Alpenglow, finalizing a block makes no parent ready: its ancestors
//! and the slots skipped between them only count for `ParentReady` once their strong
//! certs are recorded, as Definitions 15 and 64 say and the safety proof in `proofs/`
//! assumes (`DECISIONS.md`, D4 and D21).

mod finality_tracker;
mod parent_ready_tracker;
mod slot_approvals;
mod slot_state;
mod slot_votes;
mod sorted_vec;

use std::collections::BTreeMap;
use std::ops::RangeBounds;
use std::sync::Arc;

use async_trait::async_trait;
use either::Either;
use log::{debug, info, trace, warn};
use smallvec::SmallVec;
use thiserror::Error;
use tokio::sync::mpsc::Sender;
use tokio::sync::{RwLock, oneshot};

use self::finality_tracker::FinalityTracker;
use self::parent_ready_tracker::ParentReadyTracker;
use self::slot_approvals::ApprovalInsertion;
use self::slot_state::{IgnoreReason, SlotState};
use super::finality_proof::{FinalityEntry, FinalityMessage, FinalityProof, Finalization};
use super::{Approval, ApprovalKind, ValidatedApproval, ValidatedVote, ValidatorEpochInfo, Vote};
use crate::consensus::cert::CertKind;
use crate::consensus::pool::finality_tracker::FinalizationEvent;
use crate::crypto::merkle::BlockHash;
use crate::{BlockId, Slot, Stake, ValidatorIndex};

/// Maximum number of slots ahead votes and approvals are accepted.
///
/// Votes and approvals are signed by a single validator each,
/// so a byzantine validator could otherwise make us store arbitrarily many of them.
const MAX_VOTE_SLOTS_AHEAD: u64 = 1024;

/// Events that can be emitted by the pool.
#[derive(Clone, Debug)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub enum PoolEvent {
    /// A block is ready to be built on as parent in a slot, backed by strong certs.
    ParentReady {
        /// Slot in which `parent` is a valid parent.
        slot: Slot,
        /// The block that is a valid parent.
        parent: BlockId,
    },
    /// It is safe to cast a notar-fallback vote for the block.
    SafeToNotar(BlockId),
    /// It is safe to cast a skip-fallback vote for the slot.
    SafeToSkip(Slot),
    /// A weak cert was recorded.
    WeakCert(Slot, CertKind),
    /// The node is to broadcast this approval, as it recorded the weak cert (Definition 62).
    Approve(Slot, ApprovalKind),
    /// No progress for a while; re-broadcast these own votes and approvals.
    Standstill(Slot, Vec<Vote>, Vec<Approval>),
}

impl PoolEvent {
    /// Returns the slot this event is for.
    pub(crate) const fn slot(&self) -> Slot {
        match self {
            Self::ParentReady { slot, .. }
            | Self::SafeToNotar((slot, _))
            | Self::SafeToSkip(slot)
            | Self::WeakCert(slot, _)
            | Self::Approve(slot, _)
            | Self::Standstill(slot, _, _) => *slot,
        }
    }
}

/// Different errors returned from [`Pool::add_vote`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum AddVoteError {
    /// The slot is too old or too far in the future.
    #[error("slot is either too old or too far in the future")]
    SlotOutOfBounds,
    /// The vote was received before, or is redundant with one received before.
    #[error("duplicate vote")]
    Duplicate,
    /// The vote proves that its signer misbehaved.
    #[error("vote constitutes a slashable offence")]
    Slashable(SlashableOffence),
}

/// Different errors returned from [`Pool::add_approval`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum AddApprovalError {
    /// The slot is too old or too far in the future.
    #[error("slot is either too old or too far in the future")]
    SlotOutOfBounds,
    /// The approval was received before.
    #[error("duplicate approval")]
    Duplicate,
    /// The approval proves that its signer misbehaved.
    #[error("approval constitutes a slashable offence")]
    Slashable(SlashableOffence),
}

/// Misbehavior that a correct validator never shows, and that its messages prove.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum SlashableOffence {
    /// Notarization votes for two different blocks in one slot.
    #[error("validator {0} already voted notar on slot {1} for a different hash")]
    NotarDifferentHash(ValidatorIndex, Slot),
    /// Skip and notarization votes in one slot.
    #[error("validator {0} voted both skip and notarize on slot {1}")]
    SkipAndNotarize(ValidatorIndex, Slot),
    /// Skip(-fallback) and finalization votes in one slot.
    #[error("validator {0} voted both skip(-fallback) and finalize on slot {1}")]
    SkipAndFinalize(ValidatorIndex, Slot),
    /// Notar-fallback and finalization votes in one slot.
    #[error("validator {0} voted both notar-fallback and finalize on slot {1}")]
    NotarFallbackAndFinalize(ValidatorIndex, Slot),
    /// Notarization approvals for two different blocks in one slot.
    #[error("validator {0} sent notar approvals for different hashes on slot {1}")]
    NotarApprovalDifferentHash(ValidatorIndex, Slot),
    /// More notar-fallback approvals in one slot than a correct validator sends.
    #[error("validator {0} sent too many notar-fallback approvals on slot {1}")]
    TooManyNotarFallbackApprovals(ValidatorIndex, Slot),
    /// More notar-fallback votes in one slot than a correct validator casts.
    ///
    /// Each takes a one-time key of its own, so the excess ones reuse keys.
    #[error("validator {0} cast too many notar-fallback votes on slot {1}")]
    TooManyNotarFallbackVotes(ValidatorIndex, Slot),
}

/// Interface of the pool, which tracks votes, approvals and the certs recorded from them.
#[async_trait]
#[cfg_attr(test, mockall::automock)]
pub trait Pool {
    /// Adds a vote with valid signature to the pool.
    ///
    /// # Errors
    ///
    /// Returns [`AddVoteError`] if the vote is out of bounds, a duplicate, or slashable.
    async fn add_vote(&mut self, vote: ValidatedVote) -> Result<(), AddVoteError>;

    /// Adds an approval with valid signature to the pool.
    ///
    /// # Errors
    ///
    /// Returns [`AddApprovalError`] if the approval is out of bounds, a duplicate, or
    /// slashable.
    async fn add_approval(&mut self, approval: ValidatedApproval) -> Result<(), AddApprovalError>;

    /// Notifies the pool that a block and its parent are known.
    async fn add_block(&mut self, block_id: BlockId, parent_id: BlockId);

    /// Makes votor re-broadcast own votes and approvals after a standstill.
    async fn recover_from_standstill(&self);

    /// Returns the highest finalized slot.
    fn finalized_slot(&self) -> Slot;

    /// Bundles the signed messages that finalize the slot's block into a proof for third
    /// parties, see [`FinalityProof`].
    ///
    /// Returns `None` if the slot is not finalized, was pruned, or was only finalized
    /// implicitly, through a finalized descendant. Also returns `None` if the node lacks
    /// the signers' public keys.
    fn finality_proof(&self, slot: Slot) -> Option<FinalityProof>;

    /// Returns all blocks that are ready to be built on as parents in the slot.
    fn parents_ready(&self, slot: Slot) -> &[BlockId];

    /// Returns a parent that is ready in the slot, or a channel that receives the first.
    fn wait_for_parent_ready(&mut self, slot: Slot) -> Either<BlockId, oneshot::Receiver<BlockId>>;
}

/// Pool shared between tasks.
pub type SharedPool = Arc<RwLock<dyn Pool + Send + Sync>>;

/// The pool, the implementation of [`Pool`].
pub struct PoolImpl {
    /// State for each slot.
    slot_states: BTreeMap<Slot, SlotState>,
    /// Tracks which parents are ready in which slots.
    parent_ready_tracker: ParentReadyTracker,
    /// Tracks which blocks are finalized.
    finality_tracker: FinalityTracker,
    /// Blocks waiting for their parent's notar-fallback cert to be safe-to-notar.
    ///
    /// Maps each parent to its children, from the first unpruned slot on.
    s2n_waiting_parent_cert: BTreeMap<BlockId, SmallVec<[BlockId; 1]>>,
    /// Information about the validators of the epoch.
    epoch_info: Arc<ValidatorEpochInfo>,
    /// Channel to send events to votor.
    votor_event_channel: Sender<PoolEvent>,
    /// Channel to request blocks from repair.
    repair_channel: Sender<BlockId>,
}

impl PoolImpl {
    /// Creates a new empty pool.
    pub fn new(
        epoch_info: Arc<ValidatorEpochInfo>,
        votor_event_channel: Sender<PoolEvent>,
        repair_channel: Sender<BlockId>,
    ) -> Self {
        Self {
            slot_states: BTreeMap::new(),
            parent_ready_tracker: ParentReadyTracker::default(),
            finality_tracker: FinalityTracker::default(),
            s2n_waiting_parent_cert: BTreeMap::new(),
            epoch_info,
            votor_event_channel,
            repair_channel,
        }
    }

    /// Records the weak certs that votes in `slot` met the thresholds of, and acts on them.
    async fn record_weak_certs(&mut self, slot: Slot, kinds: impl IntoIterator<Item = CertKind>) {
        let mut recorded = SmallVec::<[CertKind; 4]>::new();
        for kind in kinds {
            if self.slot_state(slot).add_weak_cert(kind.clone()) {
                recorded.push(kind);
            }
        }
        self.on_weak_certs(slot, recorded).await;
    }

    /// Acts on newly recorded weak certs of `slot`.
    ///
    /// Sends the approvals for them first (Definition 62), as a notarization approval
    /// stands in for the notar-fallback approval of the same block. Then reacts to each
    /// cert as Alpenglow reacts to a certificate, but without broadcasting it.
    async fn on_weak_certs(&mut self, slot: Slot, kinds: SmallVec<[CertKind; 4]>) {
        for kind in &kinds {
            let Some(approval) = kind.approval() else {
                continue;
            };
            if let CertKind::NotarFallback(hash) = kind
                && kinds.contains(&CertKind::Notar(hash.clone()))
            {
                continue;
            }
            self.send_votor_event(PoolEvent::Approve(slot, approval))
                .await;
        }
        for kind in kinds {
            self.on_weak_cert(slot, kind).await;
        }
    }

    /// Reacts to a newly recorded weak cert.
    async fn on_weak_cert(&mut self, slot: Slot, kind: CertKind) {
        trace!("recorded weak cert in slot {slot}: {kind:?}");
        match &kind {
            CertKind::Notar(block_hash) | CertKind::NotarFallback(block_hash) => {
                let block_id = (slot, block_hash.clone());
                info!(
                    "notarized(-fallback) block {} in slot {}",
                    block_hash.short_hex(),
                    slot
                );
                if matches!(kind, CertKind::Notar(_)) {
                    self.check_notar_matches_fast_final(slot);
                    if let Some(block) = self.slow_finalized_block(slot) {
                        let finalization_event = self.finality_tracker.mark_finalized(block);
                        self.handle_finalization(finalization_event).await;
                    }
                }

                // the parent of blocks waiting for safe-to-notar is now certified
                let children = self.s2n_waiting_parent_cert.remove(&block_id);
                for (child_slot, child_hash) in children.into_iter().flatten() {
                    let output = self
                        .slot_state(child_slot)
                        .notify_parent_certified(child_hash);
                    match output {
                        Some(Either::Left(event)) => self.send_votor_event(event).await,
                        Some(Either::Right((slot, hash))) => self.send_repair((slot, hash)).await,
                        None => {}
                    }
                }

                // repair the block, in case it was not received
                self.send_repair((slot, block_hash.clone())).await;
            }
            CertKind::Skip => {
                warn!("skipped slot {slot}");
            }
            CertKind::FastFinal(hash) => {
                info!("fast finalized slot {slot}");
                self.check_notar_matches_fast_final(slot);
                let finalization_event = self.finality_tracker.mark_finalized((slot, hash.clone()));
                self.handle_finalization(finalization_event).await;
            }
            CertKind::Final => {
                info!("slow finalized slot {slot}");
                if let Some(block) = self.slow_finalized_block(slot) {
                    let finalization_event = self.finality_tracker.mark_finalized(block);
                    self.handle_finalization(finalization_event).await;
                }
            }
        }
        self.send_votor_event(PoolEvent::WeakCert(slot, kind)).await;
    }

    /// Reacts to newly recorded strong certs, which can make parents ready.
    async fn on_strong_certs(&mut self, slot: Slot, kinds: impl IntoIterator<Item = CertKind>) {
        for kind in kinds {
            trace!("recorded strong cert in slot {slot}: {kind:?}");
            let new_parents_ready = match kind {
                CertKind::NotarFallback(hash) => {
                    self.parent_ready_tracker.mark_notar_fallback(&(slot, hash))
                }
                CertKind::Skip => self.parent_ready_tracker.mark_skipped(slot),
                CertKind::Notar(_) | CertKind::FastFinal(_) | CertKind::Final => continue,
            };
            self.send_parent_ready_events(new_parents_ready).await;
        }
    }

    /// Returns the slot state for the given slot, creating it if needed.
    fn slot_state(&mut self, slot: Slot) -> &mut SlotState {
        self.slot_states
            .entry(slot)
            .or_insert_with(|| SlotState::new(slot, Arc::clone(&self.epoch_info)))
    }

    /// Returns all own votes for the given slot range.
    fn get_own_votes(&self, slots: impl RangeBounds<Slot>) -> Vec<Vote> {
        let mut votes = Vec::new();
        let own_id = self.epoch_info.own_id();
        for (_, slot_state) in self.slot_states.range(slots) {
            if let Some(vote) = slot_state.votes.final_of(own_id) {
                votes.push(Vote::Final(vote.clone()));
            }
            if let Some(vote) = slot_state.votes.notar_of(own_id) {
                votes.push(Vote::Notar(vote.clone()));
            }
            for vote in slot_state.votes.notar_fallback_of(own_id).values() {
                votes.push(Vote::NotarFallback(vote.clone()));
            }
            if let Some(vote) = slot_state.votes.skip_of(own_id) {
                votes.push(Vote::Skip(vote.clone()));
            }
            if let Some(vote) = slot_state.votes.skip_fallback_of(own_id) {
                votes.push(Vote::SkipFallback(vote.clone()));
            }
        }
        votes
    }

    /// Returns all own approvals for the given slot range.
    fn get_own_approvals(&self, slots: impl RangeBounds<Slot>) -> Vec<Approval> {
        let own_id = self.epoch_info.own_id();
        self.slot_states
            .range(slots)
            .flat_map(|(_, slot_state)| slot_state.approvals.approvals_of(own_id))
            .collect()
    }

    /// Prunes all slot states that are no longer needed.
    fn prune(&mut self) {
        let first_unpruned_slot = self.first_unpruned_slot();
        self.slot_states = self.slot_states.split_off(&first_unpruned_slot);
        self.parent_ready_tracker.prune(first_unpruned_slot);
        // NOTE: Votes and approvals of pruned slots are ignored, so parents there are
        // never certified, and children there no longer matter.
        self.s2n_waiting_parent_cert
            .retain(|(parent_slot, _), children| {
                children.retain(|(child_slot, _)| *child_slot >= first_unpruned_slot);
                *parent_slot >= first_unpruned_slot && !children.is_empty()
            });
    }

    /// Returns the first slot that is not pruned.
    fn first_unpruned_slot(&self) -> Slot {
        self.finality_tracker.first_unpruned_slot()
    }

    /// Returns `true` iff the block is a ready parent in the slot.
    pub fn is_parent_ready(&self, slot: Slot, parent: &BlockId) -> bool {
        self.parent_ready_tracker
            .parents_ready(slot)
            .contains(parent)
    }

    /// Returns `true` iff a weak notarization or notar-fallback cert is recorded for the slot.
    pub fn has_notar_or_fallback_cert(&self, slot: Slot) -> bool {
        self.slot_states.get(&slot).is_some_and(|state| {
            state.certificates.notar.is_some() || !state.certificates.notar_fallback.is_empty()
        })
    }

    /// Returns the block with a weak notarization cert in the slot, if any.
    pub fn get_notarized_block(&self, slot: Slot) -> Option<&BlockHash> {
        self.slot_states
            .get(&slot)
            .and_then(|state| state.certificates.notar.as_ref())
    }

    /// Returns the slow-finalized block of the slot, if any.
    ///
    /// That is the notarized block, if there is a finalization cert.
    fn slow_finalized_block(&self, slot: Slot) -> Option<BlockId> {
        let certs = &self.slot_states.get(&slot)?.certificates;
        if !certs.finalize {
            return None;
        }
        let hash = certs.notar.as_ref()?;
        Some((slot, hash.clone()))
    }

    /// Returns `true` iff a (fast-)finalization cert is recorded for the slot.
    pub fn has_final_cert(&self, slot: Slot) -> bool {
        self.slot_states.get(&slot).is_some_and(|state| {
            state.certificates.fast_finalize.is_some() || state.certificates.finalize
        })
    }

    /// Returns `true` iff a weak notarization cert is recorded for the slot.
    pub fn has_notar_cert(&self, slot: Slot) -> bool {
        self.slot_states
            .get(&slot)
            .is_some_and(|state| state.certificates.notar.is_some())
    }

    /// Returns `true` iff a weak skip cert is recorded for the slot.
    pub fn has_skip_cert(&self, slot: Slot) -> bool {
        self.slot_states
            .get(&slot)
            .is_some_and(|state| state.certificates.skip)
    }

    /// Returns the votes behind a cert of the given kind in the slot, if this node holds
    /// enough of them to meet the cert's threshold.
    ///
    /// These votes prove the cert to anyone (Lemma 73). A cert recorded from approvals
    /// alone has no such votes here, as approvals only prove it to validators.
    #[must_use]
    pub fn cert_votes(&self, slot: Slot, kind: &CertKind) -> Option<Vec<Vote>> {
        self.slot_states.get(&slot)?.cert_votes(kind)
    }

    /// Returns `true` iff a strong skip cert is recorded for the slot.
    pub fn has_strong_skip_cert(&self, slot: Slot) -> bool {
        self.slot_states
            .get(&slot)
            .is_some_and(|state| state.certificates.strong_skip)
    }

    /// Returns `true` iff a strong notar-fallback cert is recorded for the block.
    pub fn has_strong_notar_fallback_cert(&self, slot: Slot, hash: &BlockHash) -> bool {
        self.slot_states
            .get(&slot)
            .is_some_and(|state| state.certificates.strong_notar_fallback.contains(hash))
    }

    /// Handles a finalization event: checks it against the certs and prunes.
    ///
    /// Finality never makes a parent ready by itself: `ParentReady` comes only from strong
    /// notar-fallback and skip certs (Definition 15), which the safety proof assumes (D21).
    async fn handle_finalization(&mut self, event: FinalizationEvent) {
        self.check_consistent_with_certs(&event);
        self.prune();
    }

    /// Checks that the notarized and fast-finalized blocks of the slot agree.
    ///
    /// They always do under the protocol's assumptions (Lemma 23).
    fn check_notar_matches_fast_final(&self, slot: Slot) {
        let Some(certs) = self.slot_states.get(&slot).map(|state| &state.certificates) else {
            return;
        };
        if let (Some(notar), Some(fast_final)) = (&certs.notar, &certs.fast_finalize) {
            assert_eq!(notar, fast_final, "consensus safety violation");
        }
    }

    /// Checks that no implicitly skipped slot has a finalization cert.
    fn check_consistent_with_certs(&self, event: &FinalizationEvent) {
        for slot in &event.implicitly_skipped {
            assert!(!self.has_final_cert(*slot), "consensus safety violation");
        }
    }

    /// Sends `ParentReady` events for the given new ready parents to votor.
    async fn send_parent_ready_events(&self, parents: impl IntoIterator<Item = (Slot, BlockId)>) {
        for (slot, parent) in parents {
            debug_assert!(slot.is_start_of_window());
            self.send_votor_event(PoolEvent::ParentReady { slot, parent })
                .await;
        }
    }

    /// Sends the event to votor.
    async fn send_votor_event(&self, event: PoolEvent) {
        self.votor_event_channel
            .send(event)
            .await
            .expect("votor should not drop the event receiver");
    }

    /// Asks repair to fetch the block.
    async fn send_repair(&self, block: BlockId) {
        self.repair_channel
            .send(block)
            .await
            .expect("repair loop should not drop the receiver");
    }

    /// Returns `true` iff the slot is pruned or too far ahead for votes and approvals.
    fn out_of_bounds(&self, slot: Slot) -> bool {
        let slot_far_in_future = Slot::new(
            self.finalized_slot()
                .inner()
                .saturating_add(MAX_VOTE_SLOTS_AHEAD),
        );
        slot < self.first_unpruned_slot() || slot >= slot_far_in_future
    }
}

#[async_trait]
impl Pool for PoolImpl {
    #[hotpath::measure]
    async fn add_vote(&mut self, vote: ValidatedVote) -> Result<(), AddVoteError> {
        let slot = vote.slot();
        if self.out_of_bounds(slot) {
            return Err(AddVoteError::SlotOutOfBounds);
        }
        let vote = vote.into_vote();
        let voter = vote.signer();
        let voter_stake = self.epoch_info.epoch_info().validator(voter).stake;
        let slot_state = self.slot_state(slot);
        if let Some(offence) = slot_state.check_slashable_offence(&vote) {
            return Err(AddVoteError::Slashable(offence));
        } else if let Some(reason) = slot_state.should_ignore_vote(&vote) {
            match reason {
                IgnoreReason::Duplicate => {}
                IgnoreReason::SkipSkipFallback => {
                    debug!("validator {voter} cast both skip and skip-fallback in slot {slot}");
                }
                IgnoreReason::NotarNotarFallback => {
                    debug!(
                        "validator {voter} cast both notar and notar-fallback for the same block in slot {slot}"
                    );
                }
            }
            return Err(AddVoteError::Duplicate);
        }

        trace!("adding vote to pool: {vote:?}");
        let (new_certs, votor_events, blocks_to_repair) = slot_state.add_vote(vote, voter_stake);
        self.record_weak_certs(slot, new_certs).await;
        for event in votor_events {
            self.send_votor_event(event).await;
        }
        for (slot, block_hash) in blocks_to_repair {
            self.send_repair((slot, block_hash)).await;
        }
        Ok(())
    }

    #[hotpath::measure]
    async fn add_approval(&mut self, approval: ValidatedApproval) -> Result<(), AddApprovalError> {
        let slot = approval.slot();
        if self.out_of_bounds(slot) {
            return Err(AddApprovalError::SlotOutOfBounds);
        }
        let approval = approval.into_approval();
        let signer = approval.signer();
        let stake = self.epoch_info.epoch_info().validator(signer).stake;
        trace!("adding approval to pool: {approval:?}");
        let (insertion, weak, strong) = self.slot_state(slot).add_approval(approval, stake);
        match insertion {
            ApprovalInsertion::Counted => {}
            ApprovalInsertion::Duplicate => return Err(AddApprovalError::Duplicate),
            ApprovalInsertion::ConflictingNotar => {
                let offence = SlashableOffence::NotarApprovalDifferentHash(signer, slot);
                return Err(AddApprovalError::Slashable(offence));
            }
            ApprovalInsertion::TooManyNotarFallback => {
                let offence = SlashableOffence::TooManyNotarFallbackApprovals(signer, slot);
                return Err(AddApprovalError::Slashable(offence));
            }
        }
        // NOTE: Weak certs first, as a strong cert is only acted on after its weak cert.
        self.on_weak_certs(slot, weak.into_iter().collect()).await;
        self.on_strong_certs(slot, strong).await;
        Ok(())
    }

    async fn add_block(&mut self, block_id: BlockId, parent_id: BlockId) {
        // NOTE: The blockstore rejects such blocks. This guards against other callers.
        if parent_id.0 >= block_id.0 {
            warn!(
                "ignoring block in slot {} with parent in slot {}",
                block_id.0, parent_id.0
            );
            return;
        }
        let (slot, block_hash) = &block_id;
        let (parent_slot, parent_hash) = &parent_id;

        let finalization_event = self
            .finality_tracker
            .add_parent(block_id.clone(), parent_id.clone());
        self.check_consistent_with_certs(&finalization_event);

        self.slot_state(*slot).notify_parent_known(block_hash);
        let parent_certified = self
            .slot_states
            .get(parent_slot)
            .is_some_and(|parent_state| parent_state.is_notar_fallback_or_stronger(parent_hash));
        if !parent_certified {
            if *parent_slot >= self.first_unpruned_slot() {
                self.s2n_waiting_parent_cert
                    .entry(parent_id)
                    .or_default()
                    .push(block_id);
            }
            return;
        }
        match self
            .slot_state(*slot)
            .notify_parent_certified(block_hash.clone())
        {
            Some(Either::Left(event)) => self.send_votor_event(event).await,
            Some(Either::Right((slot, hash))) => self.send_repair((slot, hash)).await,
            None => {}
        }
    }

    async fn recover_from_standstill(&self) {
        let slot = self.finalized_slot();
        let votes = self.get_own_votes(slot.next()..);
        let approvals = self.get_own_approvals(slot.next()..);
        warn!("recovering from standstill at slot {slot}");
        debug!(
            "re-broadcasting {} votes and {} approvals",
            votes.len(),
            approvals.len()
        );
        let event = PoolEvent::Standstill(slot.next(), votes, approvals);
        self.send_votor_event(event).await;
    }

    fn finalized_slot(&self) -> Slot {
        self.finality_tracker.highest_finalized_slot()
    }

    fn finality_proof(&self, slot: Slot) -> Option<FinalityProof> {
        let keys = self.epoch_info.ax_keys()?;
        let state = self.slot_states.get(&slot)?;
        let certs = &state.certificates;
        let (hash, finalization) = match (&certs.fast_finalize, &certs.notar) {
            (Some(hash), _) => (hash, Finalization::Fast),
            (None, Some(hash)) if certs.finalize => (hash, Finalization::Slow),
            _ => return None,
        };
        let epoch = self.epoch_info.epoch_info();
        let notar_votes = state.votes.notar_votes(hash);
        let notar_stake: Stake = notar_votes
            .iter()
            .map(|vote| epoch.validator(vote.signer()).stake)
            .sum();
        let mut messages: Vec<FinalityMessage> = match finalization {
            Finalization::Fast => notar_votes
                .into_iter()
                .map(FinalityMessage::Notar)
                .collect(),
            Finalization::Slow if epoch.is_quorum(notar_stake) => notar_votes
                .into_iter()
                .map(FinalityMessage::Notar)
                .collect(),
            Finalization::Slow => state
                .approvals
                .notar_approvals(hash)
                .into_iter()
                .map(FinalityMessage::NotarApproval)
                .collect(),
        };
        if finalization == Finalization::Slow {
            let final_votes = state.votes.final_votes().into_iter();
            messages.extend(final_votes.map(FinalityMessage::Final));
        }
        let entries = messages
            .into_iter()
            .map(|message| {
                let keys = keys.slot_keys_proof(message.signer(), slot)?;
                Some(FinalityEntry { message, keys })
            })
            .collect::<Option<Vec<_>>>()?;
        let proof = FinalityProof {
            slot,
            block_hash: hash.clone(),
            entries,
        };
        // the node may hold too few of the messages, so only hand out proofs that check out
        proof.verify(epoch, keys.roots()).ok()?;
        Some(proof)
    }

    fn parents_ready(&self, slot: Slot) -> &[BlockId] {
        self.parent_ready_tracker.parents_ready(slot)
    }

    fn wait_for_parent_ready(&mut self, slot: Slot) -> Either<BlockId, oneshot::Receiver<BlockId>> {
        self.parent_ready_tracker.wait_for_parent_ready(slot)
    }
}

#[cfg(feature = "test-utils")]
#[doc(hidden)]
pub fn bench_replay_votes(
    slot: Slot,
    epoch_info: Arc<ValidatorEpochInfo>,
    parents_certified: &[BlockHash],
    votes: &[(Vote, crate::Stake)],
) -> usize {
    let mut state = SlotState::new(slot, epoch_info);
    for hash in parents_certified {
        state.notify_parent_known(hash);
        let _ = state.notify_parent_certified(hash.clone());
    }
    let mut produced = 0_usize;
    for (vote, stake) in votes {
        let (certs, events, repair) = state.add_vote(vote.clone(), *stake);
        produced = produced
            .saturating_add(certs.len())
            .saturating_add(events.len())
            .saturating_add(repair.len());
    }
    produced
}

#[cfg(test)]
mod adversarial_tests;

#[cfg(test)]
mod tests {
    use std::ops::Range;

    use tokio::sync::mpsc;

    use super::*;
    use crate::ValidatorIndex;
    use crate::consensus::EpochInfo;
    use crate::crypto::Hash;
    use crate::crypto::ax::AxSigner;
    use crate::crypto::merkle::GENESIS_BLOCK_HASH;
    use crate::test_utils::{generate_validators, random_block_id, test_ax_signer};
    use crate::types::{SLOTS_PER_EPOCH, SLOTS_PER_WINDOW};

    /// Wraps shared `EpochInfo` with a `ValidatorEpochInfo` for validator 0.
    fn wrap_epoch_info(epoch_info: EpochInfo) -> Arc<ValidatorEpochInfo> {
        Arc::new(ValidatorEpochInfo::new(
            ValidatorIndex::new(0),
            Arc::new(epoch_info),
        ))
    }

    struct TestContext {
        signers: Vec<AxSigner>,
        pool: PoolImpl,
        votor_rx: mpsc::Receiver<PoolEvent>,
        _repair_rx: mpsc::Receiver<BlockId>,
    }

    fn setup() -> TestContext {
        setup_with_validators(11)
    }

    fn setup_with_validators(num_validators: u64) -> TestContext {
        let (signers, epoch_info) = generate_validators(num_validators);
        let epoch_info = wrap_epoch_info(epoch_info);
        let (votor_tx, votor_rx) = mpsc::channel(1 << 16);
        let (repair_tx, repair_rx) = mpsc::channel(1 << 16);
        let pool = PoolImpl::new(epoch_info, votor_tx, repair_tx);
        TestContext {
            signers,
            pool,
            votor_rx,
            _repair_rx: repair_rx,
        }
    }

    fn validators(range: Range<usize>) -> impl Iterator<Item = ValidatorIndex> {
        range.map(|v| ValidatorIndex::new(v as u64))
    }

    fn random_hash() -> BlockHash {
        Hash::random_for_test().into()
    }

    impl TestContext {
        /// Adds `vote` to the pool.
        async fn add_vote(&mut self, vote: Vote) -> Result<(), AddVoteError> {
            // NOTE: signature rejection is covered by the [`ValidatedVote`] tests
            self.pool.add_vote(ValidatedVote::new_unchecked(vote)).await
        }

        /// Adds `approval` to the pool.
        async fn add_approval(&mut self, approval: Approval) -> Result<(), AddApprovalError> {
            // NOTE: signature rejection is covered by the [`ValidatedApproval`] tests
            let approval = ValidatedApproval::new_unchecked(approval);
            self.pool.add_approval(approval).await
        }

        fn signer(&self, v: ValidatorIndex) -> &AxSigner {
            &self.signers[v.as_usize()]
        }

        /// Adds a notarization [`Vote`] for `hash` in `slot` from each of `validators`.
        async fn add_notar_votes(&mut self, slot: Slot, hash: &BlockHash, range: Range<usize>) {
            for v in validators(range) {
                let vote = Vote::new_notar(slot, hash.clone(), self.signer(v), v).unwrap();
                assert_eq!(self.add_vote(vote).await, Ok(()));
            }
        }

        /// Adds a notar-fallback [`Vote`] for `hash` in `slot` from each of `validators`.
        async fn add_notar_fallback_votes(
            &mut self,
            slot: Slot,
            hash: &BlockHash,
            range: Range<usize>,
        ) {
            for v in validators(range) {
                let vote = Vote::new_notar_fallback(slot, hash.clone(), self.signer(v), v).unwrap();
                assert_eq!(self.add_vote(vote).await, Ok(()));
            }
        }

        /// Adds a skip [`Vote`] for `slot` from each of `validators`.
        async fn add_skip_votes(&mut self, slot: Slot, range: Range<usize>) {
            for v in validators(range) {
                let vote = Vote::new_skip(slot, self.signer(v), v).unwrap();
                assert_eq!(self.add_vote(vote).await, Ok(()));
            }
        }

        /// Adds a finalization [`Vote`] for `slot` from each of `validators`.
        async fn add_final_votes(&mut self, slot: Slot, range: Range<usize>) {
            for v in validators(range) {
                let vote = Vote::new_final(slot, self.signer(v), v).unwrap();
                assert_eq!(self.add_vote(vote).await, Ok(()));
            }
        }

        /// Adds an [`Approval`] of `kind` in `slot` from each of `validators`.
        async fn add_approvals(&mut self, slot: Slot, kind: &ApprovalKind, range: Range<usize>) {
            for v in validators(range) {
                let approval = Approval::new(slot, kind.clone(), self.signer(v), v).unwrap();
                assert_eq!(self.add_approval(approval).await, Ok(()));
            }
        }

        /// Notarizes the block with votes and approvals from 7 of 11 validators.
        ///
        /// This records a weak notarization cert and a strong notar-fallback cert.
        async fn notarize_strongly(&mut self, slot: Slot, hash: &BlockHash) {
            self.add_notar_votes(slot, hash, 0..7).await;
            self.add_approvals(slot, &ApprovalKind::Notar(hash.clone()), 0..7)
                .await;
        }

        /// Skips the slot with votes and approvals from 7 of 11 validators.
        async fn skip_strongly(&mut self, slot: Slot) {
            self.add_skip_votes(slot, 0..7).await;
            self.add_approvals(slot, &ApprovalKind::Skip, 0..7).await;
        }

        /// Fast-finalizes the given block with notarization votes from all 11 validators.
        async fn fast_finalize(&mut self, slot: Slot, hash: &BlockHash) {
            self.add_notar_votes(slot, hash, 0..11).await;
        }

        /// Drains all pending votor events.
        fn drain_events(&mut self) -> Vec<PoolEvent> {
            let mut events = Vec::new();
            while let Ok(event) = self.votor_rx.try_recv() {
                events.push(event);
            }
            events
        }

        /// Drains all pending votor events and reports whether `SafeToNotar(slot, hash)` was emitted.
        fn drained_safe_to_notar(&mut self, slot: Slot, hash: &BlockHash) -> bool {
            self.drain_events()
                .iter()
                .any(|event| event == &PoolEvent::SafeToNotar((slot, hash.clone())))
        }
    }

    #[tokio::test]
    async fn notarize_block() {
        let mut ctx = setup();

        // all nodes notarize block in slot 0
        assert!(!ctx.pool.has_notar_cert(Slot::new(0)));
        ctx.add_notar_votes(Slot::new(0), &GENESIS_BLOCK_HASH, 0..11)
            .await;
        assert!(ctx.pool.has_notar_cert(Slot::new(0)));

        // just enough nodes notarize block in slot 1
        assert!(!ctx.pool.has_notar_cert(Slot::new(1)));
        ctx.add_notar_votes(Slot::new(1), &GENESIS_BLOCK_HASH, 0..7)
            .await;
        assert!(ctx.pool.has_notar_cert(Slot::new(1)));

        // just NOT enough nodes notarize block in slot 2
        assert!(!ctx.pool.has_notar_cert(Slot::new(2)));
        ctx.add_notar_votes(Slot::new(2), &GENESIS_BLOCK_HASH, 0..6)
            .await;
        assert!(!ctx.pool.has_notar_cert(Slot::new(2)));
    }

    #[tokio::test]
    async fn skip_block() {
        let mut ctx = setup();

        // all nodes vote skip on slot 0
        assert!(!ctx.pool.has_skip_cert(Slot::new(0)));
        ctx.add_skip_votes(Slot::new(0), 0..11).await;
        assert!(ctx.pool.has_skip_cert(Slot::new(0)));

        // just enough nodes vote skip on slot 1
        assert!(!ctx.pool.has_skip_cert(Slot::new(1)));
        ctx.add_skip_votes(Slot::new(1), 0..7).await;
        assert!(ctx.pool.has_skip_cert(Slot::new(1)));

        // just NOT enough nodes vote skip on slot 2
        assert!(!ctx.pool.has_skip_cert(Slot::new(2)));
        ctx.add_skip_votes(Slot::new(2), 0..6).await;
        assert!(!ctx.pool.has_skip_cert(Slot::new(2)));
    }

    #[tokio::test]
    async fn weak_cert_from_approvals() {
        let mut ctx = setup();
        let slot = Slot::new(1);
        let hash = random_hash();
        let kind = ApprovalKind::Notar(hash.clone());

        // approvals from 2 of 11 validators (18%) are not enough
        ctx.add_approvals(slot, &kind, 0..2).await;
        assert!(!ctx.pool.has_notar_cert(slot));
        assert!(ctx.drain_events().is_empty());

        // approvals from 3 of 11 validators (27%) record weak notar and notar-fallback certs
        ctx.add_approvals(slot, &kind, 2..3).await;
        assert_eq!(ctx.pool.get_notarized_block(slot), Some(&hash));
        assert!(ctx.pool.has_notar_or_fallback_cert(slot));
        assert!(!ctx.pool.has_strong_notar_fallback_cert(slot, &hash));

        // having recorded it, the node approves it too, but only once
        let events = ctx.drain_events();
        let approvals: Vec<_> = events
            .iter()
            .filter(|event| matches!(event, PoolEvent::Approve(..)))
            .collect();
        assert_eq!(approvals, [&PoolEvent::Approve(slot, kind)]);
        assert!(events.contains(&PoolEvent::WeakCert(slot, CertKind::Notar(hash.clone()))));
        assert!(events.contains(&PoolEvent::WeakCert(slot, CertKind::NotarFallback(hash))));
    }

    #[tokio::test]
    async fn weak_cert_from_votes_is_approved() {
        let mut ctx = setup();
        let slot = Slot::new(1);
        let hash = random_hash();

        ctx.add_skip_votes(slot, 0..7).await;
        let events = ctx.drain_events();
        assert!(events.contains(&PoolEvent::Approve(slot, ApprovalKind::Skip)));
        assert!(events.contains(&PoolEvent::WeakCert(slot, CertKind::Skip)));

        // a notarization cert is approved as such, not also as notar-fallback
        let slot = slot.next();
        ctx.add_notar_votes(slot, &hash, 0..7).await;
        let approvals: Vec<_> = ctx
            .drain_events()
            .into_iter()
            .filter(|event| matches!(event, PoolEvent::Approve(..)))
            .collect();
        assert_eq!(
            approvals,
            [PoolEvent::Approve(slot, ApprovalKind::Notar(hash))]
        );

        // finalization certs have no approval
        let slot = slot.next();
        ctx.add_final_votes(slot, 0..7).await;
        let events = ctx.drain_events();
        assert!(events.contains(&PoolEvent::WeakCert(slot, CertKind::Final)));
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, PoolEvent::Approve(..)))
        );
    }

    #[tokio::test]
    async fn strong_cert_from_approvals() {
        let mut ctx = setup();
        let slot = Slot::new(1);
        let hash = random_hash();
        let kind = ApprovalKind::NotarFallback(hash.clone());

        // approvals from 6 of 11 validators (55%) are not enough
        ctx.add_approvals(slot, &kind, 0..6).await;
        assert!(ctx.pool.has_notar_or_fallback_cert(slot));
        assert!(!ctx.pool.has_strong_notar_fallback_cert(slot, &hash));

        // approvals from 7 of 11 validators (64%) are
        ctx.add_approvals(slot, &kind, 6..7).await;
        assert!(ctx.pool.has_strong_notar_fallback_cert(slot, &hash));

        // notarization approvals count towards strong notar-fallback certs, too
        let slot = slot.next();
        let notar = ApprovalKind::Notar(hash.clone());
        ctx.add_approvals(slot, &notar, 0..4).await;
        ctx.add_approvals(slot, &kind, 4..7).await;
        assert!(ctx.pool.has_strong_notar_fallback_cert(slot, &hash));

        // skip approvals
        let slot = slot.next();
        ctx.add_approvals(slot, &ApprovalKind::Skip, 0..6).await;
        assert!(ctx.pool.has_skip_cert(slot));
        assert!(!ctx.pool.has_strong_skip_cert(slot));
        ctx.add_approvals(slot, &ApprovalKind::Skip, 6..7).await;
        assert!(ctx.pool.has_strong_skip_cert(slot));
    }

    #[tokio::test]
    async fn approvals_out_of_order() {
        // the strong cert can be seen before its own weak cert: both are recorded
        let mut ctx = setup();
        let slot = Slot::new(1);
        let hash = random_hash();
        ctx.add_approvals(slot, &ApprovalKind::Notar(hash.clone()), 0..11)
            .await;
        assert_eq!(ctx.pool.get_notarized_block(slot), Some(&hash));
        assert!(ctx.pool.has_strong_notar_fallback_cert(slot, &hash));
    }

    #[tokio::test]
    async fn finalize_block() {
        let mut ctx = setup();

        // just enough nodes vote notar, this is NOT enough on its own to finalize
        let slot1 = Slot::genesis().next();
        let hash1 = random_hash();
        ctx.add_notar_votes(slot1, &hash1, 0..7).await;
        assert!(!ctx.pool.has_final_cert(slot1));
        assert_eq!(ctx.pool.finalized_slot(), Slot::genesis());

        // just enough nodes vote final, NOW slot 1 should be finalized
        ctx.add_final_votes(slot1, 0..7).await;
        assert!(ctx.pool.has_final_cert(slot1));
        assert_eq!(ctx.pool.finalized_slot(), slot1);

        // just enough nodes vote final, this is NOT enough on its own to finalize
        let slot2 = slot1.next();
        ctx.add_final_votes(slot2, 0..7).await;
        assert!(ctx.pool.has_final_cert(slot2));
        assert_eq!(ctx.pool.finalized_slot(), slot1);

        // just enough nodes vote notar, NOW slot 2 should be finalized
        let hash2 = random_hash();
        ctx.add_notar_votes(slot2, &hash2, 0..7).await;
        assert!(ctx.pool.has_final_cert(slot2));
        assert_eq!(ctx.pool.finalized_slot(), slot2);

        // just NOT enough nodes vote notar + final on slot 3
        let slot3 = slot2.next();
        let hash3 = random_hash();
        ctx.add_notar_votes(slot3, &hash3, 0..6).await;
        ctx.add_final_votes(slot3, 0..6).await;
        assert!(!ctx.pool.has_final_cert(slot3));
        assert_eq!(ctx.pool.finalized_slot(), slot2);
    }

    #[tokio::test]
    async fn slow_finalize_with_notarization_from_approvals() {
        let mut ctx = setup();
        let slot = Slot::genesis().next();
        let hash = random_hash();
        ctx.add_final_votes(slot, 0..7).await;
        assert_eq!(ctx.pool.finalized_slot(), Slot::genesis());
        ctx.add_approvals(slot, &ApprovalKind::Notar(hash), 0..3)
            .await;
        assert_eq!(ctx.pool.finalized_slot(), slot);
    }

    #[tokio::test]
    async fn redundant_final_cert_keeps_implicit_finalization() {
        let mut ctx = setup();
        let b1 = random_block_id(Slot::new(1));
        let b2 = random_block_id(Slot::new(2));

        // fast-finalize slot 2 (notar + fast-final certs) before its parent is known
        ctx.fast_finalize(b2.0, &b2.1).await;
        assert_eq!(ctx.pool.finalized_slot(), b2.0);
        assert_eq!(ctx.pool.first_unpruned_slot(), Slot::genesis());
        // the final votes that follow produce a redundant final cert
        ctx.add_final_votes(b2.0, 0..11).await;

        // learning the parent edge still implicitly finalizes slot 1,
        // so pruning advances past both slots
        ctx.pool.add_block(b2.clone(), b1).await;
        assert_eq!(ctx.pool.first_unpruned_slot(), b2.0);
    }

    #[tokio::test]
    #[should_panic(expected = "consensus safety violation")]
    async fn skipping_slot_with_final_cert_panics() {
        let mut ctx = setup();
        let b2 = random_block_id(Slot::new(2));
        let b4 = random_block_id(Slot::new(4));
        ctx.add_final_votes(Slot::new(3), 0..7).await;
        // finalizing slot 4 with parent in slot 2 implicitly skips slot 3
        ctx.pool.add_block(b4.clone(), b2).await;
        ctx.fast_finalize(b4.0, &b4.1).await;
    }

    #[tokio::test]
    #[should_panic(expected = "consensus safety violation")]
    async fn fast_finalizing_non_notarized_block_panics() {
        let mut ctx = setup();
        let notarized = random_block_id(Slot::new(2));
        let other = random_block_id(Slot::new(2));
        // NOTE: approvals and votes are counted apart, so this is not caught as slashable
        let kind = ApprovalKind::Notar(notarized.1.clone());
        ctx.add_approvals(notarized.0, &kind, 0..3).await;
        ctx.fast_finalize(other.0, &other.1).await;
    }

    #[tokio::test]
    async fn conflicting_notar_cert_is_ignored() {
        let mut ctx = setup();
        let finalized = random_block_id(Slot::new(2));
        let other = random_block_id(Slot::new(2));
        ctx.fast_finalize(finalized.0, &finalized.1).await;
        // a weak notarization cert for another block can only come from byzantine stake
        // beyond the protocol's assumption, it is logged and ignored instead of a panic
        let kind = ApprovalKind::Notar(other.1.clone());
        ctx.add_approvals(other.0, &kind, 0..3).await;
        assert_eq!(ctx.pool.get_notarized_block(other.0), Some(&finalized.1));
    }

    #[tokio::test]
    async fn implicitly_finalizing_sibling_of_notarized_block() {
        // 10 validators allow a 60% / 40% split of the notar votes
        let mut ctx = setup_with_validators(10);
        let next_window = Slot::windows().nth(1).unwrap();
        let fork_slot = next_window.prev();
        // all earlier slots are finalized
        for slot in (1..fork_slot.inner()).map(Slot::new) {
            ctx.add_notar_votes(slot, &GENESIS_BLOCK_HASH, 0..10).await;
        }
        let parent = (fork_slot.prev(), GENESIS_BLOCK_HASH);

        // the leader of the window's last slot equivocates
        let notarized = random_block_id(fork_slot);
        let sibling = random_block_id(fork_slot);
        ctx.pool.add_block(notarized.clone(), parent.clone()).await;
        ctx.pool.add_block(sibling.clone(), parent).await;
        ctx.add_notar_votes(fork_slot, &notarized.1, 0..6).await;
        ctx.add_notar_votes(fork_slot, &sibling.1, 6..10).await;
        assert_eq!(ctx.pool.get_notarized_block(fork_slot), Some(&notarized.1));
        // having voted for the notarized block, we are told to notar-fallback the sibling
        assert!(ctx.drained_safe_to_notar(fork_slot, &sibling.1));
        ctx.add_notar_fallback_votes(fork_slot, &sibling.1, 0..6)
            .await;
        // all approve both blocks, which makes both valid parents for the next window,
        // so finalizing either one is no safety violation
        let notar = ApprovalKind::Notar(notarized.1.clone());
        let fallback = ApprovalKind::NotarFallback(sibling.1.clone());
        ctx.add_approvals(fork_slot, &notar, 0..10).await;
        ctx.add_approvals(fork_slot, &fallback, 0..10).await;
        assert!(ctx.pool.is_parent_ready(next_window, &notarized));
        assert!(ctx.pool.is_parent_ready(next_window, &sibling));

        // the next leader builds on the sibling and its block is finalized
        let child = random_block_id(next_window);
        ctx.pool.add_block(child.clone(), sibling).await;
        ctx.add_notar_votes(child.0, &child.1, 0..10).await;
        assert_eq!(ctx.pool.finalized_slot(), next_window);
        // the sibling is implicitly finalized, so all slots so far are decided
        assert_eq!(ctx.pool.first_unpruned_slot(), next_window);
    }

    #[tokio::test]
    async fn late_notar_cert_for_sibling_of_implicitly_finalized_block() {
        let mut ctx = setup();
        let next_window = Slot::windows().nth(1).unwrap();
        let notarized = random_block_id(next_window.prev());
        let sibling = random_block_id(next_window.prev());
        let child = random_block_id(next_window);
        // finalizing the child implicitly finalizes the sibling
        ctx.pool.add_block(child.clone(), sibling).await;
        ctx.fast_finalize(child.0, &child.1).await;
        // after an equivocation, the other block can still get a notar cert,
        // see `implicitly_finalizing_sibling_of_notarized_block`
        let kind = ApprovalKind::Notar(notarized.1.clone());
        ctx.add_approvals(notarized.0, &kind, 0..3).await;
        assert_eq!(
            ctx.pool.get_notarized_block(notarized.0),
            Some(&notarized.1)
        );
    }

    #[tokio::test]
    async fn late_notar_cert_agreeing_with_decision() {
        let mut ctx = setup();
        let b2 = random_block_id(Slot::new(2));
        let b3 = random_block_id(Slot::new(3));
        let b4 = random_block_id(Slot::new(4));
        // finalizing slot 4 with parent in slot 2 implicitly skips slot 3,
        // slot 1 stays undecided so none of these slots are pruned
        ctx.pool.add_block(b4.clone(), b2.clone()).await;
        ctx.fast_finalize(b4.0, &b4.1).await;
        assert_eq!(ctx.pool.first_unpruned_slot(), Slot::genesis());

        // notar certs for the implicitly finalized block, and a block that is skipped
        for (slot, hash) in [&b2, &b3] {
            let kind = ApprovalKind::Notar(hash.clone());
            ctx.add_approvals(*slot, &kind, 0..3).await;
            assert!(ctx.pool.has_notar_cert(*slot));
        }
        assert_eq!(ctx.pool.finalized_slot(), b4.0);
    }

    #[tokio::test]
    async fn fast_finalize_block() {
        let mut ctx = setup();

        // all nodes vote notarize on slot 0
        assert!(!ctx.pool.has_final_cert(Slot::new(0)));
        ctx.add_notar_votes(Slot::new(0), &GENESIS_BLOCK_HASH, 0..11)
            .await;
        assert!(ctx.pool.has_final_cert(Slot::new(0)));
        assert_eq!(ctx.pool.finalized_slot(), Slot::new(0));

        // just enough nodes to fast finalize slot 1
        assert!(!ctx.pool.has_final_cert(Slot::new(1)));
        ctx.add_notar_votes(Slot::new(1), &GENESIS_BLOCK_HASH, 0..9)
            .await;
        assert!(ctx.pool.has_final_cert(Slot::new(1)));
        assert_eq!(ctx.pool.finalized_slot(), Slot::new(1));

        // just NOT enough nodes to fast finalize slot 2
        assert!(!ctx.pool.has_final_cert(Slot::new(2)));
        ctx.add_notar_votes(Slot::new(2), &GENESIS_BLOCK_HASH, 0..8)
            .await;
        assert!(!ctx.pool.has_final_cert(Slot::new(2)));
        assert_eq!(ctx.pool.finalized_slot(), Slot::new(1));
    }

    #[tokio::test]
    async fn weak_certs_do_not_make_parents_ready() {
        let mut ctx = setup();
        let window: Vec<_> = Slot::genesis().slots_in_window().collect();
        let hashes: Vec<BlockHash> = window.iter().map(|_| random_hash()).collect();
        // weak notarization certs for all slots of the window, from votes alone
        for slot in window.iter().skip(1) {
            ctx.add_notar_votes(*slot, &hashes[slot.inner() as usize], 0..7)
                .await;
        }
        let last = *window.last().unwrap();
        let next = last.next();
        let parent = (last, hashes[last.inner() as usize].clone());
        assert!(!ctx.pool.is_parent_ready(next, &parent));

        // approvals from 60% of stake give the strong cert, which does
        ctx.add_approvals(last, &ApprovalKind::Notar(parent.1.clone()), 0..7)
            .await;
        assert!(ctx.pool.is_parent_ready(next, &parent));
    }

    #[tokio::test]
    async fn simple_branch_certified() {
        let mut ctx = setup();

        let window = Slot::genesis().slots_in_window().collect::<Vec<_>>();
        let hashes: Vec<BlockHash> = window.iter().map(|_| random_hash()).collect();
        for slot in window.iter().skip(1) {
            let hash = &hashes[slot.inner() as usize];
            ctx.notarize_strongly(*slot, hash).await;
        }
        let slot = *window.last().unwrap();
        let next = slot.next();
        assert!(
            ctx.pool
                .is_parent_ready(next, &(slot, hashes[next.inner() as usize - 1].clone()))
        );
    }

    #[tokio::test]
    async fn branch_certified_notar_fallback() {
        let mut ctx = setup();

        // receive mixed notar & notar-fallback votes, then notar-fallback approvals
        let window = Slot::genesis().slots_in_window().collect::<Vec<_>>();
        let hashes: Vec<BlockHash> = window.iter().map(|_| random_hash()).collect();
        for slot in window.iter().skip(1) {
            let hash = &hashes[slot.inner() as usize];
            assert!(
                !ctx.pool
                    .is_parent_ready(slot.next(), &(*slot, hash.clone()))
            );
            ctx.add_notar_votes(*slot, hash, 0..4).await;
            ctx.add_notar_fallback_votes(*slot, hash, 4..7).await;
            let kind = ApprovalKind::NotarFallback(hash.clone());
            ctx.add_approvals(*slot, &kind, 0..7).await;
        }
        let slot = *window.last().unwrap();
        let next = slot.next();
        let hash = hashes[next.inner() as usize - 1].clone();
        assert!(ctx.pool.is_parent_ready(next, &(slot, hash)));
    }

    #[tokio::test]
    async fn branch_certified_out_of_order() {
        let mut ctx = setup();

        // first see skips for later slots
        let mut window = Slot::new(0).slots_in_window().collect::<Vec<_>>();
        assert!(window.len() > 2);
        window.remove(0);
        window.remove(0);
        for slot in window.iter() {
            ctx.skip_strongly(*slot).await;
        }

        let next = window.last().unwrap().next();
        // no blocks are valid parents yet
        assert!(ctx.pool.parents_ready(next).is_empty());

        // then see notarization for slot 1
        let slot1 = Slot::new(1);
        let hash1 = random_hash();
        ctx.notarize_strongly(slot1, &hash1).await;

        // branch can only be certified once we saw votes other slots in window
        assert!(ctx.pool.is_parent_ready(next, &(slot1, hash1)));
        // no other blocks are valid parents
        assert_eq!(ctx.pool.parents_ready(next).len(), 1);
    }

    #[tokio::test]
    async fn branch_certified_from_approvals_alone() {
        let mut ctx = setup();

        // first see skips for later slots
        let window = Slot::genesis().slots_in_window().collect::<Vec<_>>();
        assert!(window.len() > 2);
        for slot in window.iter().skip(2) {
            ctx.add_approvals(*slot, &ApprovalKind::Skip, 0..7).await;
        }

        // no blocks are valid parents yet
        let next = window.last().unwrap().next();
        assert!(ctx.pool.parents_ready(next).is_empty());

        // then receive notarization approvals for slot 1, but never its votes
        let slot1 = Slot::new(1);
        let hash1 = random_hash();
        ctx.add_approvals(slot1, &ApprovalKind::Notar(hash1.clone()), 0..7)
            .await;
        assert!(ctx.pool.is_parent_ready(next, &(slot1, hash1)));
    }

    #[tokio::test]
    async fn regular_handover() {
        let mut ctx = setup();
        let hashes: Vec<BlockHash> = (0..SLOTS_PER_WINDOW).map(|_| random_hash()).collect();

        // notarize all slots of first window
        for slot in (1..SLOTS_PER_WINDOW).map(Slot::new) {
            ctx.notarize_strongly(slot, &hashes[slot.inner() as usize])
                .await;
        }

        let last = SLOTS_PER_WINDOW - 1;
        let parent = (Slot::new(last), hashes[last as usize].clone());
        assert!(
            ctx.pool
                .is_parent_ready(Slot::new(SLOTS_PER_WINDOW), &parent)
        );
    }

    #[tokio::test]
    async fn one_skip_handover() {
        let mut ctx = setup();
        let hashes: Vec<BlockHash> = (0..SLOTS_PER_WINDOW).map(|_| random_hash()).collect();

        // notarize all slots but last one
        for slot in (1..SLOTS_PER_WINDOW - 1).map(Slot::new) {
            ctx.notarize_strongly(slot, &hashes[slot.inner() as usize])
                .await;
        }

        // skip last slot
        ctx.skip_strongly(Slot::new(SLOTS_PER_WINDOW - 1)).await;

        let last = SLOTS_PER_WINDOW - 2;
        let parent = (Slot::new(last), hashes[last as usize].clone());
        assert!(
            ctx.pool
                .is_parent_ready(Slot::new(SLOTS_PER_WINDOW), &parent)
        );
    }

    #[tokio::test]
    async fn weak_skip_does_not_hand_over() {
        let mut ctx = setup();
        let hashes: Vec<BlockHash> = (0..SLOTS_PER_WINDOW).map(|_| random_hash()).collect();
        for slot in (1..SLOTS_PER_WINDOW - 1).map(Slot::new) {
            ctx.notarize_strongly(slot, &hashes[slot.inner() as usize])
                .await;
        }
        // skip last slot with a weak cert only
        ctx.add_skip_votes(Slot::new(SLOTS_PER_WINDOW - 1), 0..11)
            .await;
        assert!(
            ctx.pool
                .parents_ready(Slot::new(SLOTS_PER_WINDOW))
                .is_empty()
        );
    }

    #[tokio::test]
    async fn two_skip_handover() {
        let mut ctx = setup();
        let hashes: Vec<BlockHash> = (0..SLOTS_PER_WINDOW).map(|_| random_hash()).collect();

        // notarize all slots but last two
        for slot in (1..SLOTS_PER_WINDOW - 2).map(Slot::new) {
            ctx.notarize_strongly(slot, &hashes[slot.inner() as usize])
                .await;
        }

        // skip last 2 slots
        ctx.skip_strongly(Slot::new(SLOTS_PER_WINDOW - 2)).await;
        ctx.skip_strongly(Slot::new(SLOTS_PER_WINDOW - 1)).await;

        let last = SLOTS_PER_WINDOW - 3;
        let parent = (Slot::new(last), hashes[last as usize].clone());
        assert!(
            ctx.pool
                .is_parent_ready(Slot::new(SLOTS_PER_WINDOW), &parent)
        );
    }

    #[tokio::test]
    async fn skip_window_handover() {
        let mut ctx = setup();
        let hashes: Vec<BlockHash> = (0..SLOTS_PER_WINDOW).map(|_| random_hash()).collect();

        // notarize all slots in first window
        for slot in (1..SLOTS_PER_WINDOW).map(Slot::new) {
            ctx.notarize_strongly(slot, &hashes[slot.inner() as usize])
                .await;
        }

        // skip all slots in second window
        for slot in (SLOTS_PER_WINDOW..2 * SLOTS_PER_WINDOW).map(Slot::new) {
            ctx.skip_strongly(slot).await;
        }

        let last = SLOTS_PER_WINDOW - 1;
        let parent = (Slot::new(last), hashes[last as usize].clone());
        assert!(
            ctx.pool
                .is_parent_ready(Slot::new(2 * SLOTS_PER_WINDOW), &parent)
        );
    }

    #[tokio::test]
    async fn pruning() {
        let mut ctx = setup();
        let hashes: Vec<BlockHash> = (0..3 * SLOTS_PER_WINDOW + 10)
            .map(|_| random_hash())
            .collect();

        // all nodes vote to fast finalize 3 leader windows
        for slot in (1..3 * SLOTS_PER_WINDOW).map(Slot::new) {
            let hash: &BlockHash = &hashes[slot.inner() as usize];
            assert!(!ctx.pool.has_final_cert(slot));
            ctx.add_notar_votes(slot, hash, 0..11).await;
            assert!(ctx.pool.has_final_cert(slot));
        }
        let last_slot = Slot::new(3 * SLOTS_PER_WINDOW - 1);
        assert_eq!(ctx.pool.finalized_slot(), last_slot);

        // finalization triggers pruning, only last slot should be there
        for slot in 0..last_slot.inner() {
            let slot = Slot::new(slot);
            assert!(!ctx.pool.slot_states.contains_key(&slot));
        }
        assert!(ctx.pool.slot_states.contains_key(&(last_slot)));

        // NOT enough nodes vote to fast finalize next 10 slots
        for slot in last_slot.future_slots().take(10) {
            let hash: &BlockHash = &hashes[slot.inner() as usize];
            ctx.add_notar_votes(slot, hash, 0..8).await;
            assert!(!ctx.pool.has_final_cert(slot));
        }
        assert_eq!(ctx.pool.finalized_slot(), last_slot);

        // these slots should still be there
        for s in 0..=10 {
            let slot = Slot::new(last_slot.inner() + s);
            assert!(ctx.pool.slot_states.contains_key(&slot));
        }

        // add one more vote each to finalize next 10 slots
        for slot in last_slot.future_slots().take(10) {
            let hash = &hashes[slot.inner() as usize];
            ctx.add_notar_votes(slot, hash, 8..9).await;
            assert!(ctx.pool.has_final_cert(slot));
        }
        assert_eq!(ctx.pool.finalized_slot().inner(), last_slot.inner() + 10);

        // NOW next 10 slots should be gone
        for s in 0..10 {
            let slot = Slot::new(last_slot.inner() + s);
            assert!(!ctx.pool.slot_states.contains_key(&slot));
        }
        let new_last_slot = Slot::new(last_slot.inner() + 10);
        assert!(ctx.pool.slot_states.contains_key(&new_last_slot));
    }

    #[tokio::test]
    async fn duplicate_votes() {
        let mut ctx = setup();
        let slot = Slot::new(0);
        let (v0, v1) = (ValidatorIndex::new(0), ValidatorIndex::new(1));

        let vote1 = Vote::new_notar(slot, GENESIS_BLOCK_HASH, ctx.signer(v0), v0).unwrap();
        assert_eq!(ctx.add_vote(vote1.clone()).await, Ok(()));
        let vote2 = Vote::new_skip(slot, ctx.signer(v1), v1).unwrap();
        assert_eq!(ctx.add_vote(vote2.clone()).await, Ok(()));

        // inserting same votes again should fail
        assert_eq!(ctx.add_vote(vote1).await, Err(AddVoteError::Duplicate));
        assert_eq!(ctx.add_vote(vote2).await, Err(AddVoteError::Duplicate));
    }

    #[tokio::test]
    async fn duplicate_approvals() {
        let mut ctx = setup();
        let slot = Slot::new(1);
        let v0 = ValidatorIndex::new(0);
        let kind = ApprovalKind::Notar(random_hash());
        let approval = Approval::new(slot, kind, ctx.signer(v0), v0).unwrap();
        assert_eq!(ctx.add_approval(approval.clone()).await, Ok(()));
        assert_eq!(
            ctx.add_approval(approval).await,
            Err(AddApprovalError::Duplicate)
        );
        let skip = Approval::new(slot.next(), ApprovalKind::Skip, ctx.signer(v0), v0).unwrap();
        assert_eq!(ctx.add_approval(skip.clone()).await, Ok(()));
        assert_eq!(
            ctx.add_approval(skip).await,
            Err(AddApprovalError::Duplicate)
        );
    }

    #[tokio::test]
    async fn slashable_approvals() {
        let mut ctx = setup();
        let slot = Slot::new(1);
        let v0 = ValidatorIndex::new(0);
        let (hash1, hash2) = (random_hash(), random_hash());
        let first = Approval::new(slot, ApprovalKind::Notar(hash1), ctx.signer(v0), v0).unwrap();
        assert_eq!(ctx.add_approval(first).await, Ok(()));

        // the honest signer refuses to sign a conflicting approval, a byzantine one does not
        let byzantine = test_ax_signer(0);
        let second = Approval::new(slot, ApprovalKind::Notar(hash2), &byzantine, v0).unwrap();
        assert_eq!(
            ctx.add_approval(second).await,
            Err(AddApprovalError::Slashable(
                SlashableOffence::NotarApprovalDifferentHash(v0, slot)
            ))
        );

        // there is one notar-fallback approval key per notar-fallback block (Lemma 48)
        for _ in 0..4 {
            let kind = ApprovalKind::NotarFallback(random_hash());
            let approval = Approval::new(slot, kind, ctx.signer(v0), v0).unwrap();
            assert_eq!(ctx.add_approval(approval).await, Ok(()));
        }
        let kind = ApprovalKind::NotarFallback(random_hash());
        assert!(Approval::new(slot, kind.clone(), ctx.signer(v0), v0).is_none());
        let byzantine = test_ax_signer(0);
        let fifth = Approval::new(slot, kind, &byzantine, v0).unwrap();
        assert_eq!(
            ctx.add_approval(fifth).await,
            Err(AddApprovalError::Slashable(
                SlashableOffence::TooManyNotarFallbackApprovals(v0, slot)
            ))
        );
    }

    #[tokio::test]
    async fn out_of_bounds_votes_and_approvals() {
        let mut ctx = setup();

        // fast-finalize a contiguous run of slots so the pruning watermark advances
        let slot = Slot::new(3 * SLOTS_PER_WINDOW - 1);
        for s in 1..=slot.inner() {
            ctx.fast_finalize(Slot::new(s), &GENESIS_BLOCK_HASH).await;
        }
        assert_eq!(ctx.pool.finalized_slot(), slot);
        assert_eq!(ctx.pool.first_unpruned_slot(), slot);

        // dismiss old votes and approvals
        for slot in (0..3 * SLOTS_PER_WINDOW - 1).map(Slot::new) {
            for v in validators(0..11) {
                let vote = Vote::new_final(slot, ctx.signer(v), v).unwrap();
                assert_eq!(ctx.add_vote(vote).await, Err(AddVoteError::SlotOutOfBounds));
                let approval = Approval::new(slot, ApprovalKind::Skip, ctx.signer(v), v).unwrap();
                assert_eq!(
                    ctx.add_approval(approval).await,
                    Err(AddApprovalError::SlotOutOfBounds)
                );
            }
        }

        // dismiss far-in-the-future votes and approvals
        let slot = Slot::new(5 * SLOTS_PER_EPOCH);
        for v in validators(0..11) {
            let vote = Vote::new_final(slot, ctx.signer(v), v).unwrap();
            assert_eq!(ctx.add_vote(vote).await, Err(AddVoteError::SlotOutOfBounds));
            let approval = Approval::new(slot, ApprovalKind::Skip, ctx.signer(v), v).unwrap();
            assert_eq!(
                ctx.add_approval(approval).await,
                Err(AddApprovalError::SlotOutOfBounds)
            );
        }
    }

    #[tokio::test]
    async fn vote_and_approval_horizon() {
        let mut ctx = setup();
        let frontier = ctx.pool.finalized_slot();
        let v0 = ValidatorIndex::new(0);

        // a message exactly at the horizon is out of bounds; one slot below is fine
        let horizon = Slot::new(frontier.inner() + MAX_VOTE_SLOTS_AHEAD);
        let below = Vote::new_final(horizon.prev(), ctx.signer(v0), v0).unwrap();
        assert_eq!(ctx.add_vote(below).await, Ok(()));
        let at_horizon = Vote::new_final(horizon, ctx.signer(v0), v0).unwrap();
        assert_eq!(
            ctx.add_vote(at_horizon).await,
            Err(AddVoteError::SlotOutOfBounds)
        );
        let below = Approval::new(horizon.prev(), ApprovalKind::Skip, ctx.signer(v0), v0).unwrap();
        assert_eq!(ctx.add_approval(below).await, Ok(()));
        let at_horizon = Approval::new(horizon, ApprovalKind::Skip, ctx.signer(v0), v0).unwrap();
        assert_eq!(
            ctx.add_approval(at_horizon).await,
            Err(AddApprovalError::SlotOutOfBounds)
        );
    }

    #[tokio::test]
    async fn slow_finalize_closing_gap_makes_no_parent_ready() {
        let mut ctx = setup();
        let next_start = Slot::windows().nth(1).unwrap();
        let gap_slot = next_start.prev();
        let watermark_slot = gap_slot.prev();

        // fast-finalize every slot below `gap_slot`
        for s in 1..gap_slot.inner() {
            ctx.fast_finalize(Slot::new(s), &GENESIS_BLOCK_HASH).await;
        }
        // this moves the watermark just below it
        assert_eq!(ctx.pool.first_unpruned_slot(), watermark_slot);

        // `gap_slot` gets a final cert but no notarization yet
        let gap_hash = random_hash();
        ctx.add_final_votes(gap_slot, 0..7).await;
        assert!(ctx.pool.has_final_cert(gap_slot));
        assert_eq!(ctx.pool.first_unpruned_slot(), watermark_slot);

        // fast-finalize `next_start`, introducing a gap
        ctx.fast_finalize(next_start, &GENESIS_BLOCK_HASH).await;
        assert_eq!(ctx.pool.finalized_slot(), next_start);
        // cannot prune past the gap
        assert_eq!(ctx.pool.first_unpruned_slot(), watermark_slot);

        // `gap_slot`'s notarization closes the gap
        ctx.add_notar_votes(gap_slot, &gap_hash, 0..7).await;
        // jumping the watermark across both slots
        assert_eq!(ctx.pool.first_unpruned_slot(), next_start);

        // finalization alone makes no parent ready (D21), and a strong cert arriving for
        // the now pruned `gap_slot` does not either
        assert_eq!(ctx.pool.parents_ready(next_start).iter().count(), 0);
        let kind = ApprovalKind::Notar(gap_hash.clone());
        for v in validators(0..7) {
            let approval = Approval::new(gap_slot, kind.clone(), ctx.signer(v), v).unwrap();
            let _ = ctx.add_approval(approval).await;
        }
        assert_eq!(ctx.pool.parents_ready(next_start).iter().count(), 0);
    }

    /// Waits for the standstill event, skipping others.
    async fn recv_standstill(ctx: &mut TestContext) -> (Slot, Vec<Vote>, Vec<Approval>) {
        loop {
            match ctx.votor_rx.recv().await.unwrap() {
                PoolEvent::Standstill(slot, votes, approvals) => break (slot, votes, approvals),
                PoolEvent::ParentReady { .. } => unreachable!("no parent should be ready"),
                _ => {}
            }
        }
    }

    #[tokio::test]
    async fn standstill_recovery() {
        let mut ctx = setup();
        let own_id = ValidatorIndex::new(0);

        // all nodes vote for first slot (it's fast finalized)
        let slot1 = Slot::genesis().next();
        ctx.fast_finalize(slot1, &random_hash()).await;

        // we also vote for next slot, see only final votes (it's missing notar)
        let slot2 = slot1.next();
        ctx.add_final_votes(slot2, 0..7).await;

        // we also vote for next slot, see no other votes, but approve a skip
        let slot3 = slot2.next();
        let hash3 = random_hash();
        ctx.add_notar_votes(slot3, &hash3, 0..1).await;
        ctx.add_approvals(slot3, &ApprovalKind::Skip, 0..2).await;

        ctx.pool.recover_from_standstill().await;
        let (slot, votes, approvals) = recv_standstill(&mut ctx).await;

        // own votes and approvals after the finalized slot are re-broadcast
        assert_eq!(slot, slot2);
        assert_eq!(votes.len(), 2);
        for vote in votes {
            assert_eq!(vote.signer(), own_id);
            match vote {
                Vote::Final(_) => assert_eq!(vote.slot(), slot2),
                Vote::Notar(_) => assert_eq!(vote.slot(), slot3),
                _ => unreachable!("unexpected vote {vote:?}"),
            }
        }
        assert_eq!(approvals.len(), 1);
        assert_eq!(approvals[0].signer(), own_id);
        assert_eq!(approvals[0].slot(), slot3);
        assert_eq!(approvals[0].kind(), &ApprovalKind::Skip);
    }

    #[tokio::test]
    async fn standstill_recovery_before_first_finalization() {
        let mut ctx = setup();

        // we vote for slot 1, see a notarization for slot 2, nothing is finalized
        let slot1 = Slot::genesis().next();
        ctx.add_notar_votes(slot1, &random_hash(), 0..1).await;
        let slot2 = slot1.next();
        let hash2 = random_hash();
        ctx.add_notar_votes(slot2, &hash2, 0..7).await;
        ctx.add_approvals(slot2, &ApprovalKind::Notar(hash2), 0..1)
            .await;
        assert_eq!(ctx.pool.finalized_slot(), Slot::genesis());

        ctx.pool.recover_from_standstill().await;
        let (slot, votes, approvals) = recv_standstill(&mut ctx).await;

        // there is no final cert yet, so everything after genesis is re-broadcast
        assert_eq!(slot, slot1);
        assert_eq!(votes.len(), 2);
        assert!(
            votes
                .iter()
                .all(|vote| vote.signer() == ValidatorIndex::new(0))
        );
        assert_eq!(approvals.len(), 1);
    }

    #[tokio::test]
    async fn no_parent_ready_upon_finalization() {
        let mut ctx = setup();
        let window2 = Slot::windows().nth(1).unwrap();
        let window3 = Slot::windows().nth(2).unwrap();

        // fast-finalize a block in window 3 whose parent is in window 1, so window 2 is
        // implicitly skipped and the parent implicitly finalized
        let parent = random_block_id(window2.prev());
        let block = random_block_id(window3);
        ctx.pool.add_block(block.clone(), parent.clone()).await;
        ctx.fast_finalize(block.0, &block.1).await;
        assert_eq!(ctx.pool.finalized_slot(), block.0);

        // finality alone makes no parent ready (Definition 15, D21)
        let parent_ready = |events: &[PoolEvent]| {
            events
                .iter()
                .filter(|event| matches!(event, PoolEvent::ParentReady { .. }))
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(parent_ready(&ctx.drain_events()), []);

        // the finalized block's strong notar-fallback cert makes it a parent of the next
        // window, once the rest of its window is skipped by strong certs
        ctx.add_approvals(block.0, &ApprovalKind::Notar(block.1.clone()), 0..7)
            .await;
        for slot in block.0.slots_in_window().skip(1) {
            ctx.skip_strongly(slot).await;
        }
        let next = window3.slots_in_window().last().unwrap().next();
        assert_eq!(
            parent_ready(&ctx.drain_events()),
            [PoolEvent::ParentReady {
                slot: next,
                parent: block
            }]
        );
    }

    #[tokio::test]
    async fn safe_to_notar_parent_notarized_by_approvals() {
        let mut ctx = setup();
        let slot1 = Slot::genesis().next();
        let slot2 = slot1.next();
        let (hash1, hash2) = (random_hash(), random_hash());

        // parent (slot1) is notarized only via approvals
        ctx.add_approvals(slot1, &ApprovalKind::Notar(hash1.clone()), 0..3)
            .await;

        // register the child block
        ctx.pool
            .add_block((slot2, hash2.clone()), (slot1, hash1.clone()))
            .await;

        // we skip slot2, but 40% of others notarize the child
        ctx.add_skip_votes(slot2, 0..1).await;
        ctx.add_notar_votes(slot2, &hash2, 1..6).await;

        assert!(
            ctx.drained_safe_to_notar(slot2, &hash2),
            "child should be safe-to-notar once its parent is notarized via approvals"
        );
    }

    #[tokio::test]
    async fn safe_to_notar_parent_certified_after_child() {
        let mut ctx = setup();
        let slot1 = Slot::genesis().next();
        let slot2 = slot1.next();
        let (hash1, hash2) = (random_hash(), random_hash());

        // register the child block, before its parent is certified
        ctx.pool
            .add_block((slot2, hash2.clone()), (slot1, hash1.clone()))
            .await;

        // we skip slot2, but 40% of others notarize the child
        ctx.add_skip_votes(slot2, 0..1).await;
        ctx.add_notar_votes(slot2, &hash2, 1..6).await;
        assert!(!ctx.drained_safe_to_notar(slot2, &hash2));

        // parent (slot1) is fast-finalized via votes
        ctx.add_notar_votes(slot1, &hash1, 0..9).await;
        assert!(ctx.drained_safe_to_notar(slot2, &hash2));
    }

    #[tokio::test]
    async fn safe_to_notar_two_children_wait_for_one_parent() {
        let mut ctx = setup();
        let slot1 = Slot::genesis().next();
        let children = [
            (slot1.next(), random_hash()),
            (slot1.next().next(), random_hash()),
        ];
        let hash1 = random_hash();

        // register both children, before their parent is certified
        for child in &children {
            ctx.pool
                .add_block(child.clone(), (slot1, hash1.clone()))
                .await;
            ctx.add_skip_votes(child.0, 0..1).await;
            ctx.add_notar_votes(child.0, &child.1, 1..6).await;
        }
        assert!(
            ctx.drain_events()
                .iter()
                .all(|event| !matches!(event, PoolEvent::SafeToNotar(_)))
        );

        // once the parent is certified, both are safe-to-notar
        ctx.add_notar_votes(slot1, &hash1, 0..9).await;
        let events = ctx.drain_events();
        for child in children {
            assert!(events.contains(&PoolEvent::SafeToNotar(child)));
        }
        assert!(ctx.pool.s2n_waiting_parent_cert.is_empty());
    }

    #[tokio::test]
    async fn cert_votes_prove_cert() {
        let mut ctx = setup();
        let slot = Slot::new(1);
        let hash = random_hash();
        let kind = CertKind::Notar(hash.clone());
        ctx.add_notar_votes(slot, &hash, 0..6).await;
        assert_eq!(ctx.pool.cert_votes(slot, &kind), None);
        ctx.add_notar_votes(slot, &hash, 6..7).await;
        let votes = ctx.pool.cert_votes(slot, &kind).unwrap();
        assert_eq!(votes.len(), 7);
        assert!(votes.iter().all(|vote| vote.block_hash() == Some(&hash)));

        // a cert recorded from approvals has no votes to prove it to others
        let slot = slot.next();
        let hash = random_hash();
        ctx.add_approvals(slot, &ApprovalKind::Notar(hash.clone()), 0..3)
            .await;
        assert!(ctx.pool.has_notar_cert(slot));
        assert_eq!(ctx.pool.cert_votes(slot, &CertKind::Notar(hash)), None);
    }

    #[tokio::test]
    async fn finality_proofs_from_pool() {
        use crate::test_utils::generate_validators_with_ax_keys;

        let (signers, epoch) = generate_validators_with_ax_keys(11);
        let epoch_info = wrap_epoch_info(epoch);
        let roots = epoch_info.ax_keys().unwrap().roots().clone();
        let (votor_tx, _votor_rx) = mpsc::channel(1 << 16);
        let (repair_tx, repair_rx) = mpsc::channel(1 << 16);
        let mut ctx = TestContext {
            signers,
            pool: PoolImpl::new(Arc::clone(&epoch_info), votor_tx, repair_tx),
            votor_rx: mpsc::channel(1).1,
            _repair_rx: repair_rx,
        };

        // not finalized yet
        let slot = Slot::new(1);
        let hash = random_hash();
        ctx.add_notar_votes(slot, &hash, 0..8).await;
        assert!(ctx.pool.finality_proof(slot).is_none());

        // fast finalized by votes
        ctx.add_notar_votes(slot, &hash, 8..9).await;
        let proof = ctx.pool.finality_proof(slot).unwrap();
        assert_eq!(proof.block_id(), (slot, hash));
        let finalization = proof.verify(epoch_info.epoch_info(), &roots);
        assert_eq!(finalization, Ok(Finalization::Fast));

        // slow finalized by notarization approvals and finalization votes
        let slot = Slot::new(2);
        let hash = random_hash();
        ctx.add_final_votes(slot, 0..7).await;
        ctx.add_approvals(slot, &ApprovalKind::Notar(hash.clone()), 0..3)
            .await;
        let proof = ctx.pool.finality_proof(slot).unwrap();
        assert_eq!(proof.block_hash, hash);
        let finalization = proof.verify(epoch_info.epoch_info(), &roots);
        assert_eq!(finalization, Ok(Finalization::Slow));
    }
}
