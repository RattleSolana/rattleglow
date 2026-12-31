// Copyright (c) Rattleglow contributors
// SPDX-License-Identifier: Apache-2.0

//! Votor's decisions, apart from signing, sending and timers.
//!
//! [`VotorCore`] takes one event at a time and decides which votes and approvals to cast and
//! which timeouts to set, through [`Effects`]. It does no I/O and holds no keys, so its
//! decisions can be checked on every short sequence of events: see `exhaustive.rs`, which
//! checks them against the rules that the proofs in `proofs/` take as hypotheses.

use std::collections::{BTreeMap, BTreeSet};

use log::{debug, trace, warn};

use crate::consensus::blockstore::{BlockInfo, BlockstoreEvent};
use crate::consensus::pool::PoolEvent;
use crate::consensus::{ApprovalKind, CertKind};
use crate::crypto::merkle::{BlockHash, GENESIS_BLOCK_HASH};
use crate::{BlockId, Slot};

/// A vote or approval Votor decided to cast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Intent {
    /// Notarization vote for the block.
    Notar(Slot, BlockHash),
    /// Skip vote.
    Skip(Slot),
    /// Finalization vote.
    Final(Slot),
    /// Notar-fallback vote for the block.
    NotarFallback(Slot, BlockHash),
    /// Skip-fallback vote.
    SkipFallback(Slot),
    /// Approval of a weak cert.
    Approve(Slot, ApprovalKind),
}

/// What Votor's decisions act on: the signer and the network, and its timers.
pub(crate) trait Effects {
    /// Signs and sends what `intent` says.
    ///
    /// Returns `false` if the signer refused, as the Ax signer does for a second message
    /// under a one-time key.
    fn cast(&mut self, intent: Intent) -> bool;

    /// Sets the timeouts of the leader window starting at `window`.
    fn set_timeouts(&mut self, window: Slot);
}

/// Timeout events, which the timers that [`Effects::set_timeouts`] sets deliver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Timeout {
    /// Regular timeout for the given slot has fired.
    Timeout(Slot),
    /// Early timeout for a crashed leader (nothing was received) has fired.
    CrashedLeader(Slot),
}

impl Timeout {
    /// Returns the slot this event refers to.
    #[must_use]
    pub(crate) const fn slot(&self) -> Slot {
        match self {
            Self::Timeout(slot) | Self::CrashedLeader(slot) => *slot,
        }
    }
}

/// Votor's state for one slot.
#[derive(Clone, Debug, Default)]
pub(crate) struct SlotState {
    /// Whether we already voted notar or skip for this slot.
    pub(crate) voted: bool,
    /// The hash we voted notar for, if any.
    pub(crate) voted_notar: Option<BlockHash>,
    /// Whether the 'bad window' flag is set for this slot.
    pub(crate) bad_window: bool,
    /// Hash of the block with a notarization certificate (not notar-fallback).
    pub(crate) block_notarized: Option<BlockHash>,
    /// Valid parents for this slot, as `(parent_slot, parent_hash)` pairs.
    pub(crate) parents_ready: BTreeSet<BlockId>,
    /// Whether we received at least one shred for this slot.
    pub(crate) received_shred: bool,
    /// Block waiting for previous slots to be notarized.
    pub(crate) pending_block: Option<BlockInfo>,
    /// Whether Votor is done with this slot (`ItsOver` in the paper).
    pub(crate) retired: bool,
}

/// Votor's state and decisions.
#[derive(Clone, Debug)]
pub(crate) struct VotorCore {
    /// Per-slot voting state, keyed by slot.
    pub(crate) slots: BTreeMap<Slot, SlotState>,
    /// Highest slot for which we have seen a (slow) final or fast-final cert.
    ///
    /// This is *not* equivalent to e.g. [`crate::consensus::Pool::finalized_slot`],
    /// because we may have seen a (slow) final cert without a matching notar.
    /// We only use it to decide when our own vote for a slot no longer matters,
    /// at which point the per-slot state for earlier leader windows is pruned.
    pub(crate) highest_final_cert_slot: Slot,
}

impl Default for VotorCore {
    fn default() -> Self {
        Self::new()
    }
}

impl VotorCore {
    /// Creates the state of a votor that starts at genesis.
    ///
    /// The caller sets the timeouts of the first window, as Votor does when it starts.
    #[must_use]
    pub(crate) fn new() -> Self {
        // pre-populate the dummy genesis block's state
        let genesis_state = SlotState {
            voted: true,
            voted_notar: Some(GENESIS_BLOCK_HASH),
            block_notarized: Some(GENESIS_BLOCK_HASH),
            parents_ready: [(Slot::genesis(), GENESIS_BLOCK_HASH)]
                .into_iter()
                .collect(),
            retired: true,
            ..Default::default()
        };
        Self {
            slots: [(Slot::genesis(), genesis_state)].into_iter().collect(),
            highest_final_cert_slot: Slot::genesis(),
        }
    }

    /// Returns `true` iff the given slot has been retired.
    #[must_use]
    pub(crate) fn is_retired(&self, slot: Slot) -> bool {
        self.slots.get(&slot).is_some_and(|s| s.retired)
    }

    /// Returns `true` iff we already voted notar or skip for the given slot.
    fn has_voted(&self, slot: Slot) -> bool {
        self.slots.get(&slot).is_some_and(|s| s.voted)
    }

    /// Returns `true` iff we received at least one shred for the given slot.
    fn received_shred(&self, slot: Slot) -> bool {
        self.slots.get(&slot).is_some_and(|s| s.received_shred)
    }

    /// Returns a mutable reference to the given slot's state.
    ///
    /// Inserts a default (empty) state if none exists yet.
    fn state_mut(&mut self, slot: Slot) -> &mut SlotState {
        self.slots.entry(slot).or_default()
    }

    /// First slot whose state is still retained, i.e. the start of the leader
    /// window containing [`Self::highest_final_cert_slot`].
    ///
    /// Everything below this has been (or will be) dropped by [`Self::prune`].
    #[must_use]
    pub(crate) fn first_unpruned_slot(&self) -> Slot {
        self.highest_final_cert_slot.first_slot_in_window()
    }

    /// Returns `true` iff this pool event is for a slot we no longer act on.
    ///
    /// For the most part, we should ignore events for slots that are `retired`
    /// or older than the window with the highest finalization certificate.
    ///
    /// However, this comes with exceptions based on the event type:
    /// - [`PoolEvent::Standstill`] is never ignored.
    ///   It carries a recovery bundle spanning multiple slots.
    ///   See also [`crate::consensus::Pool::recover_from_standstill`] for more info.
    ///   Simply gating based on [`Self::highest_final_cert_slot`] would not be correct.
    ///   It can run ahead of Pool's finalized slot (final cert vs. final + notar).
    ///   We could drop a bundle that Pool emitted precisely because it is stuck.
    /// - [`PoolEvent::WeakCert`] and [`PoolEvent::Approve`] are not ignored for retired
    ///   slots, so we still send the approvals that let others record strong certs.
    #[must_use]
    pub(crate) fn should_ignore_pool_event(&self, event: &PoolEvent) -> bool {
        let slot = event.slot();
        match event {
            PoolEvent::Standstill { .. } => false,
            PoolEvent::WeakCert(..) | PoolEvent::Approve(..) => slot < self.first_unpruned_slot(),
            PoolEvent::ParentReady { .. }
            | PoolEvent::SafeToNotar(_)
            | PoolEvent::SafeToSkip(_) => {
                slot < self.first_unpruned_slot() || self.is_retired(slot)
            }
        }
    }

    /// Takes in an event from the pool.
    ///
    /// A [`PoolEvent::Standstill`] changes no state: its votes and approvals are only sent
    /// again, which the caller does.
    pub(crate) fn handle_pool_event(&mut self, event: PoolEvent, fx: &mut impl Effects) {
        let slot = event.slot();
        if self.should_ignore_pool_event(&event) {
            trace!("ignoring pool event for old or retired slot {slot}");
            return;
        }
        trace!("votor pool event: {event:?}");
        match event {
            PoolEvent::ParentReady { slot, parent } => {
                let (parent_slot, parent_hash) = &parent;
                trace!(
                    "slot {slot} has new valid parent {} in slot {parent_slot}",
                    parent_hash.short_hex()
                );
                self.state_mut(slot).parents_ready.insert(parent);
                self.check_pending_blocks(fx);
                fx.set_timeouts(slot);
            }
            PoolEvent::SafeToNotar((slot, hash)) => {
                debug!("voted notar-fallback in slot {slot}");
                fx.cast(Intent::NotarFallback(slot, hash));
                self.try_skip_window(slot, fx);
                self.state_mut(slot).bad_window = true;
            }
            PoolEvent::SafeToSkip(slot) => {
                debug!("voted skip-fallback in slot {slot}");
                fx.cast(Intent::SkipFallback(slot));
                self.try_skip_window(slot, fx);
                self.state_mut(slot).bad_window = true;
            }
            PoolEvent::WeakCert(slot, kind) => self.handle_weak_cert(slot, kind, fx),
            PoolEvent::Approve(slot, kind) => {
                debug!("approving {kind:?} in slot {slot}");
                fx.cast(Intent::Approve(slot, kind));
            }
            PoolEvent::Standstill(..) => {}
        }
    }

    /// Reacts to a weak cert recorded by the pool.
    ///
    /// Unlike in Alpenglow, the cert is not broadcast. The pool has the node send an
    /// approval for it instead, see [`PoolEvent::Approve`].
    fn handle_weak_cert(&mut self, slot: Slot, kind: CertKind, fx: &mut impl Effects) {
        match &kind {
            // Slot 0 holds only the genesis block, which no correct node votes to notarize,
            // and which this node counts as voted for: a cert of it is ignored (D27).
            CertKind::Notar(_) if slot.is_genesis() => {}
            CertKind::Notar(hash) => {
                self.state_mut(slot).block_notarized = Some(hash.clone());
                self.try_final(slot, hash, fx);
            }
            CertKind::Final | CertKind::FastFinal(_) => {
                fx.set_timeouts(slot.first_slot_in_window());
                self.highest_final_cert_slot = self.highest_final_cert_slot.max(slot);
                self.prune();
            }
            CertKind::Skip | CertKind::NotarFallback(_) => {}
        }
    }

    /// Takes in an event from the blockstore.
    pub(crate) fn handle_blockstore_event(
        &mut self,
        event: BlockstoreEvent,
        fx: &mut impl Effects,
    ) {
        let slot = event.slot();
        if slot <= self.highest_final_cert_slot || self.is_retired(slot) {
            trace!("ignoring blockstore event for old or retired slot {slot}");
            return;
        }
        trace!("votor blockstore event: {event:?}");
        match event {
            BlockstoreEvent::FirstShred(slot) => {
                self.state_mut(slot).received_shred = true;
            }
            BlockstoreEvent::InvalidBlock(slot) => {
                warn!("invalid block from leader for slot {slot}, skipping window");
                self.try_skip_window(slot, fx);
            }
            BlockstoreEvent::Block { slot, block_info } => {
                if self.has_voted(slot) {
                    warn!(
                        "not voting for block {} in slot {slot}, already voted",
                        block_info.hash.short_hex()
                    );
                    return;
                }
                if self.try_notar(slot, block_info.clone(), fx) {
                    self.check_pending_blocks(fx);
                } else {
                    self.state_mut(slot).pending_block = Some(block_info);
                }
            }
        }
    }

    /// Takes in a timeout.
    pub(crate) fn handle_timeout(&mut self, event: Timeout, fx: &mut impl Effects) {
        let slot = event.slot();
        if slot <= self.highest_final_cert_slot || self.is_retired(slot) {
            trace!("ignoring timeout for old or retired slot {slot}");
            return;
        }
        trace!("votor timeout event: {event:?}");
        match event {
            Timeout::Timeout(slot) => {
                trace!("timeout for slot {slot}");
                if !self.has_voted(slot) {
                    self.try_skip_window(slot, fx);
                }
            }
            Timeout::CrashedLeader(slot) => {
                trace!("timeout (crashed leader) for slot {slot}");
                if !self.received_shred(slot) && !self.has_voted(slot) {
                    self.try_skip_window(slot, fx);
                }
            }
        }
    }

    /// Sends a notarization vote for the given block if the conditions are met.
    ///
    /// Returns `true` iff we decided to send a notarization vote for the block.
    fn try_notar(&mut self, slot: Slot, block_info: BlockInfo, fx: &mut impl Effects) -> bool {
        assert!(slot >= self.first_unpruned_slot());
        if self.has_voted(slot) {
            return false;
        }
        let BlockInfo { hash, parent } = block_info;
        let (parent_slot, parent_hash) = &parent;
        let first_slot_in_window = slot.first_slot_in_window();
        if slot == first_slot_in_window {
            let valid_parent = self
                .slots
                .get(&slot)
                .is_some_and(|s| s.parents_ready.contains(&parent));
            trace!(
                "try notar slot {slot} with parent {} in slot {parent_slot} (valid {valid_parent})",
                parent_hash.short_hex()
            );
            if !valid_parent {
                return false;
            }
        } else if *parent_slot != slot.prev()
            || self
                .slots
                .get(parent_slot)
                .and_then(|s| s.voted_notar.as_ref())
                != Some(parent_hash)
        {
            return false;
        }
        if !fx.cast(Intent::Notar(slot, hash.clone())) {
            return false;
        }
        debug!("voted notar for slot {slot}");
        let state = self.state_mut(slot);
        state.voted = true;
        state.voted_notar = Some(hash.clone());
        state.pending_block = None;
        self.try_final(slot, &hash, fx);
        true
    }

    /// Sends a finalization vote for the given block if the conditions are met.
    fn try_final(&mut self, slot: Slot, hash: &BlockHash, fx: &mut impl Effects) {
        assert!(slot >= self.first_unpruned_slot());
        let state = self.slots.get(&slot);
        let notarized = state.and_then(|s| s.block_notarized.as_ref()) == Some(hash);
        let voted_notar = state.and_then(|s| s.voted_notar.as_ref()) == Some(hash);
        let not_bad = !state.is_some_and(|s| s.bad_window);
        if notarized && voted_notar && not_bad {
            fx.cast(Intent::Final(slot));
            self.state_mut(slot).retired = true;
        }
    }

    /// Sends skip votes for all unvoted slots in the window that `slot` belongs to.
    fn try_skip_window(&mut self, slot: Slot, fx: &mut impl Effects) {
        assert!(slot >= self.first_unpruned_slot());
        trace!("try skip window of slot {slot}");
        for s in slot.slots_in_window() {
            if self.has_voted(s) {
                continue;
            }
            let state = self.state_mut(s);
            state.voted = true;
            state.bad_window = true;
            fx.cast(Intent::Skip(s));
            debug!("voted skip for slot {s}");
        }
    }

    /// Checks if we can vote on any of the pending blocks by now.
    fn check_pending_blocks(&mut self, fx: &mut impl Effects) {
        let slots = self
            .slots
            .iter()
            .filter(|(_, s)| s.pending_block.is_some())
            .map(|(slot, _)| *slot)
            .collect::<Vec<_>>();
        for slot in slots {
            if let Some(block_info) = self.slots.get(&slot).and_then(|s| s.pending_block.clone()) {
                self.try_notar(slot, block_info, fx);
            }
        }
    }

    /// Drops voting state for old slots that are no longer relevant.
    ///
    /// Afterwards, [`Self::slots`] only contains entries within or after the
    /// leader window of [`Self::highest_final_cert_slot`].
    fn prune(&mut self) {
        self.slots = self.slots.split_off(&self.first_unpruned_slot());
    }
}
