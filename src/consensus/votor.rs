// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Main voting logic for the consensus protocol.
//!
//! Besides [`super::Pool`], [`Votor`] is the other main internal component Alpenglow.
//! It handles the main voting decisions for the consensus protocol.
//! As input it receives events from [`super::Pool`] (on a [`PoolEvent`] channel),
//! from [`super::Blockstore`] (on a [`BlockstoreEvent`] channel),
//! and its own internal timeout events.
//! Votor keeps its own internal state for each slot based on previous events and votes.
//!
//! Votor has access to an instance of [`All2All`] for broadcasting votes.

#[cfg(test)]
mod exhaustive;
mod logic;
#[cfg(test)]
mod transcript;

use std::sync::Arc;

use log::{error, warn};
use tokio::sync::mpsc::{Receiver, Sender};

use self::logic::{Effects, Intent, Timeout, VotorCore};
use super::blockstore::BlockstoreEvent;
use super::pool::PoolEvent;
use super::{Approval, ConsensusMessage, DELTA_BLOCK, DELTA_TIMEOUT, Vote};
use crate::consensus::DELTA_FIRST_SLICE;
use crate::crypto::ax::AxSigner;
use crate::{All2All, Slot, ValidatorIndex};

/// Votor implements the decision process of which votes to cast.
///
/// Its decisions are made by `VotorCore`, in `votor/logic.rs`, which keeps some state for
/// each slot and checks the conditions for voting; Votor signs, sends and sets timers.
pub struct Votor<A: All2All> {
    /// Votor's state and decisions.
    core: VotorCore,

    /// Own validator index.
    validator_index: ValidatorIndex,
    /// Secret key used to sign votes.
    voting_signer: Arc<AxSigner>,

    /// Channel for receiving events from Pool.
    pool_receiver: Receiver<PoolEvent>,
    /// Channel for receiving events from Blockstore.
    blockstore_receiver: Receiver<BlockstoreEvent>,
    /// Channel for receiving internal timeout events.
    timeout_receiver: Receiver<Timeout>,
    /// Sender side of the timeout channel. Used for scheduling timeouts.
    timeout_sender: Sender<Timeout>,
    /// [`All2All`] instance used to broadcast votes.
    all2all: Arc<A>,
}

/// What one event made Votor decide: the messages to send, in order, and the windows to
/// set timeouts for.
struct Outbox<'a> {
    validator_index: ValidatorIndex,
    signer: &'a AxSigner,
    messages: Vec<ConsensusMessage>,
    timeouts: Vec<Slot>,
}

impl Effects for Outbox<'_> {
    fn cast(&mut self, intent: Intent) -> bool {
        let (signer, v) = (self.signer, self.validator_index);
        let (msg, what): (Option<ConsensusMessage>, _) = match intent {
            Intent::Notar(slot, hash) => {
                let Some(vote) = Vote::new_notar(slot, hash, signer, v) else {
                    error!("not voting notar in slot {slot}: its Ax one-time key already signed");
                    return false;
                };
                (Some(vote.into()), "notarization vote")
            }
            Intent::Skip(slot) => (Vote::new_skip(slot, signer, v).map(Into::into), "skip vote"),
            Intent::Final(slot) => (
                Vote::new_final(slot, signer, v).map(Into::into),
                "finalization vote",
            ),
            Intent::NotarFallback(slot, hash) => (
                Vote::new_notar_fallback(slot, hash, signer, v).map(Into::into),
                "notar-fallback vote",
            ),
            Intent::SkipFallback(slot) => (
                Vote::new_skip_fallback(slot, signer, v).map(Into::into),
                "skip-fallback vote",
            ),
            Intent::Approve(slot, kind) => (
                Approval::new(slot, kind, signer, v).map(Into::into),
                "approval",
            ),
        };
        if let Some(msg) = msg {
            self.messages.push(msg);
            true
        } else {
            // NOTE: For a skip vote, this is expected after this node, as leader,
            // committed to its block in the slot, see `AxSigner::sign`.
            warn!("not sending {what}: the Ax signer refused to sign it");
            false
        }
    }

    fn set_timeouts(&mut self, window: Slot) {
        self.timeouts.push(window);
    }
}

impl<A: All2All> Votor<A> {
    /// Creates a new Votor instance with empty state.
    ///
    /// On `pool_receiver` and `blockstore_receiver`, it receives events from
    /// [`super::Pool`] and [`super::Blockstore`] respectively.
    /// Informed by these events Votor updates its state and generates votes.
    /// Votes are signed with `voting_signer` and broadcast using `all2all`.
    pub fn new(
        validator_index: ValidatorIndex,
        voting_signer: Arc<AxSigner>,
        pool_receiver: Receiver<PoolEvent>,
        blockstore_receiver: Receiver<BlockstoreEvent>,
        all2all: Arc<A>,
    ) -> Self {
        let (timeout_sender, timeout_receiver) = tokio::sync::mpsc::channel(256);
        let votor = Self {
            core: VotorCore::new(),
            validator_index,
            voting_signer,
            pool_receiver,
            blockstore_receiver,
            timeout_receiver,
            timeout_sender,
            all2all,
        };
        votor.set_timeouts(Slot::new(0));
        votor
    }

    /// Handles the voting (leader and non-leader) side of consensus protocol.
    ///
    /// Checks consensus conditions and broadcasts new votes.
    #[fastrace::trace]
    pub async fn voting_loop(&mut self) {
        loop {
            tokio::select! {
                Some(event) = self.pool_receiver.recv() => self.handle_pool_event(event).await,
                Some(event) = self.blockstore_receiver.recv() => self.handle_blockstore_event(event).await,
                Some(event) = self.timeout_receiver.recv() => self.handle_timeout_event(event).await,
                else => break,
            }
        }
    }

    /// Sends what one event made Votor decide, and sets its timeouts.
    async fn flush(&self, messages: Vec<ConsensusMessage>, timeouts: Vec<Slot>) {
        for window in timeouts {
            self.set_timeouts(window);
        }
        for msg in messages {
            self.broadcast(msg).await;
        }
    }

    async fn handle_pool_event(&mut self, event: PoolEvent) {
        if let PoolEvent::Standstill(_, votes, approvals) = &event {
            for vote in votes {
                self.broadcast(vote.clone().into()).await;
            }
            for approval in approvals {
                self.broadcast(approval.clone().into()).await;
            }
            return;
        }
        let mut outbox = Outbox {
            validator_index: self.validator_index,
            signer: &self.voting_signer,
            messages: Vec::new(),
            timeouts: Vec::new(),
        };
        self.core.handle_pool_event(event, &mut outbox);
        let Outbox {
            messages, timeouts, ..
        } = outbox;
        self.flush(messages, timeouts).await;
    }

    async fn handle_blockstore_event(&mut self, event: BlockstoreEvent) {
        let mut outbox = Outbox {
            validator_index: self.validator_index,
            signer: &self.voting_signer,
            messages: Vec::new(),
            timeouts: Vec::new(),
        };
        self.core.handle_blockstore_event(event, &mut outbox);
        let Outbox {
            messages, timeouts, ..
        } = outbox;
        self.flush(messages, timeouts).await;
    }

    async fn handle_timeout_event(&mut self, event: Timeout) {
        let mut outbox = Outbox {
            validator_index: self.validator_index,
            signer: &self.voting_signer,
            messages: Vec::new(),
            timeouts: Vec::new(),
        };
        self.core.handle_timeout(event, &mut outbox);
        let Outbox {
            messages, timeouts, ..
        } = outbox;
        self.flush(messages, timeouts).await;
    }

    /// Broadcasts a consensus message to all validators.
    ///
    /// A message that fails to go out is not retried: standstill recovery rebroadcasts
    /// own votes and approvals, see [`PoolEvent::Standstill`].
    async fn broadcast(&self, msg: ConsensusMessage) {
        if let Err(err) = self.all2all.broadcast(&msg).await {
            error!("failed to broadcast consensus message: {err}");
        }
    }

    /// Sets timeouts for the leader window starting at the given `slot`.
    ///
    /// # Panics
    ///
    /// Panics if `slot` is not the first slot of a window.
    fn set_timeouts(&self, slot: Slot) {
        assert!(slot.is_start_of_window());

        log::trace!(
            "setting timeouts for slots {slot}-{}",
            slot.last_slot_in_window()
        );
        let sender = self.timeout_sender.clone();
        tokio::spawn(async move {
            tokio::time::sleep(DELTA_TIMEOUT.saturating_add(DELTA_FIRST_SLICE)).await;
            // HACK: ignoring errors to prevent panic when shutting down votor
            let _ = sender.send(Timeout::CrashedLeader(slot)).await;
            for s in slot.slots_in_window() {
                if s.is_start_of_window() {
                    tokio::time::sleep(DELTA_BLOCK.saturating_sub(DELTA_FIRST_SLICE)).await;
                } else {
                    tokio::time::sleep(DELTA_BLOCK).await;
                }
                let _ = sender.send(Timeout::Timeout(s)).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::Duration;

    use either::Either;
    use tokio::sync::mpsc;

    use super::*;
    use crate::BlockId;
    use crate::all2all::TrivialAll2All;
    use crate::consensus::blockstore::BlockInfo;
    use crate::consensus::{ApprovalKind, CertKind, ConsensusMessage, ValidatorEpochInfo};
    use crate::crypto::Hash;
    use crate::crypto::merkle::BlockHash;
    use crate::network::SimulatedNetwork;
    use crate::test_utils::{
        generate_all2all_instances, generate_validators_with_ax_keys, genesis_block_id,
        random_block_id, test_ax_signer,
    };
    use crate::types::SLOTS_PER_WINDOW;

    type A2A = TrivialAll2All<SimulatedNetwork<ConsensusMessage, ConsensusMessage>>;

    struct TestContext {
        other_a2a: A2A,
        pool_tx: mpsc::Sender<PoolEvent>,
        blockstore_tx: mpsc::Sender<BlockstoreEvent>,
        /// Epoch info as validator 1, which receives the votor's broadcasts, sees it.
        epoch_info: ValidatorEpochInfo,
    }

    impl TestContext {
        /// Notifies the votor of a new block and waits for the resulting notar vote.
        async fn send_block_and_expect_notar(&self, slot: Slot, parent: (Slot, BlockHash)) -> Vote {
            self.blockstore_tx
                .send(BlockstoreEvent::FirstShred(slot))
                .await
                .unwrap();
            let block_info = BlockInfo {
                hash: Hash::random_for_test().into(),
                parent,
            };
            self.blockstore_tx
                .send(BlockstoreEvent::Block { slot, block_info })
                .await
                .unwrap();
            match self.other_a2a.receive().await.unwrap() {
                ConsensusMessage::Vote(v) => {
                    assert!(matches!(v, Vote::Notar(_)));
                    assert_eq!(v.slot(), slot);
                    v
                }
                msg @ ConsensusMessage::Approval(_) => panic!("other msg: {msg:?}"),
            }
        }

        /// Waits for the next broadcast, which must be an approval, and returns it.
        async fn expect_approval(&self) -> Approval {
            match self.other_a2a.receive().await.unwrap() {
                ConsensusMessage::Approval(approval) => approval,
                msg @ ConsensusMessage::Vote(_) => panic!("other msg: {msg:?}"),
            }
        }

        /// Asserts that nothing is broadcast for a while (network latency is 100ms).
        async fn expect_silence(&self) {
            let receive = self.other_a2a.receive();
            let result = tokio::time::timeout(Duration::from_millis(500), receive).await;
            assert!(result.is_err(), "unexpected broadcast: {result:?}");
        }
    }

    /// Creates a fresh fully wired-up [`Votor`] instance.
    ///
    /// The returned votor is not running its event loop.
    /// Callers either run its [`Votor::voting_loop`] (see [`start_votor`])
    /// or drive its handlers manually.
    async fn build_votor() -> (Votor<A2A>, TestContext) {
        let (signers, epoch_info) = generate_validators_with_ax_keys(2);
        let mut a2a = generate_all2all_instances(epoch_info.validators().to_vec()).await;
        let (pool_tx, pool_rx) = mpsc::channel(100);
        let (blockstore_tx, blockstore_rx) = mpsc::channel(100);
        let other_a2a = a2a.pop().unwrap();
        let votor_a2a = a2a.pop().unwrap();
        let votor = Votor::new(
            ValidatorIndex::new(0),
            Arc::new(signers.into_iter().next().unwrap()),
            pool_rx,
            blockstore_rx,
            Arc::new(votor_a2a),
        );
        let ctx = TestContext {
            other_a2a,
            pool_tx,
            blockstore_tx,
            epoch_info: ValidatorEpochInfo::new(ValidatorIndex::new(1), Arc::new(epoch_info)),
        };
        (votor, ctx)
    }

    /// Builds a votor and spawns its [`Votor::voting_loop`].
    ///
    /// Returns the votor instance and the test context.
    async fn start_votor() -> TestContext {
        let (mut votor, ctx) = build_votor().await;
        tokio::spawn(async move {
            votor.voting_loop().await;
        });
        ctx
    }

    #[tokio::test]
    async fn timeouts() {
        let ctx = start_votor().await;

        // should vote skip for all slots
        let mut skipped_slots = Vec::new();
        let mut slots = Slot::genesis().slots_in_window().collect::<Vec<_>>();
        slots.remove(0);
        for _ in slots.clone() {
            if let Ok(msg) = ctx.other_a2a.receive().await {
                match msg {
                    ConsensusMessage::Vote(v) => {
                        assert!(matches!(v, Vote::Skip(_)));
                        skipped_slots.push(v.slot());
                    }
                    msg @ ConsensusMessage::Approval(_) => panic!("other msg: {msg:?}"),
                }
            }
        }
        assert_eq!(skipped_slots, slots);
    }

    #[tokio::test]
    async fn notar_and_final() {
        let ctx = start_votor().await;
        let slot = Slot::genesis().next();
        let parent = genesis_block_id();

        // vote notar after seeing block
        let vote = ctx.send_block_and_expect_notar(slot, parent).await;

        // vote finalize after the pool recorded a weak notarization cert
        let hash = vote.block_hash().unwrap().clone();
        let event = PoolEvent::WeakCert(slot, CertKind::Notar(hash));
        ctx.pool_tx.send(event).await.unwrap();
        match ctx.other_a2a.receive().await.unwrap() {
            ConsensusMessage::Vote(v) => {
                assert!(matches!(v, Vote::Final(_)));
                assert_eq!(v.slot(), slot);
            }
            msg @ ConsensusMessage::Approval(_) => panic!("other msg: {msg:?}"),
        }

        // the cert itself is never broadcast
        ctx.expect_silence().await;
    }

    #[tokio::test]
    async fn approve() {
        let (mut votor, ctx) = build_votor().await;
        let keys = ctx.epoch_info.ax_keys().expect("keys were generated");
        let slot = Slot::genesis().next();
        let hash: BlockHash = Hash::random_for_test().into();

        for kind in [
            ApprovalKind::Notar(hash.clone()),
            ApprovalKind::NotarFallback(hash.clone()),
            ApprovalKind::Skip,
        ] {
            votor
                .handle_pool_event(PoolEvent::Approve(slot, kind.clone()))
                .await;
            let approval = ctx.expect_approval().await;
            assert_eq!(approval.slot(), slot);
            assert_eq!(approval.kind(), &kind);
            assert_eq!(approval.signer(), ValidatorIndex::new(0));
            assert!(approval.check_sig(keys));
        }
    }

    /// Drives the votor with the notar-fallback requests that `proofs/src/Fallback.antt` bounds.
    ///
    /// `fallback_votes_never_refused` and `fallback_approvals_never_refused` prove that a correct
    /// validator asks for notar-fallback votes on at most 3 blocks and approvals on at most 4
    /// blocks of a slot, so its signer refuses none. Here the votor signs every request within
    /// those bounds, repeats included, and refuses a block beyond them.
    #[tokio::test]
    async fn notar_fallback_budget() {
        let (mut votor, ctx) = build_votor().await;
        let slot = Slot::genesis().next();
        let hashes: Vec<BlockHash> = (0..5).map(|_| Hash::random_for_test().into()).collect();

        for hash in hashes.iter().take(4).chain([&hashes[0]]) {
            let kind = ApprovalKind::NotarFallback(hash.clone());
            votor
                .handle_pool_event(PoolEvent::Approve(slot, kind.clone()))
                .await;
            assert_eq!(ctx.expect_approval().await.kind(), &kind);
        }
        let kind = ApprovalKind::NotarFallback(hashes[4].clone());
        votor
            .handle_pool_event(PoolEvent::Approve(slot, kind))
            .await;
        ctx.expect_silence().await;

        let mut fallback_votes = Vec::new();
        for hash in hashes.iter().take(4).chain([&hashes[1]]) {
            votor
                .handle_pool_event(PoolEvent::SafeToNotar((slot, hash.clone())))
                .await;
            // NOTE: The first notar-fallback vote also has the votor skip the rest of the window.
            while let Ok(Ok(msg)) =
                tokio::time::timeout(Duration::from_millis(500), ctx.other_a2a.receive()).await
            {
                if let ConsensusMessage::Vote(Vote::NotarFallback(v)) = msg {
                    fallback_votes.push(v.block_hash().clone());
                }
            }
        }
        let expected = [&hashes[0], &hashes[1], &hashes[2], &hashes[1]];
        assert_eq!(fallback_votes.iter().collect::<Vec<_>>(), expected);
    }

    #[tokio::test]
    async fn no_conflicting_notar_approval() {
        let (mut votor, ctx) = build_votor().await;
        let slot = Slot::genesis().next();
        let (hash1, hash2): (BlockHash, BlockHash) = (
            Hash::random_for_test().into(),
            Hash::random_for_test().into(),
        );

        let event = PoolEvent::Approve(slot, ApprovalKind::Notar(hash1));
        votor.handle_pool_event(event).await;
        ctx.expect_approval().await;

        // the one-time key for notar approvals already signed, so nothing is sent
        let event = PoolEvent::Approve(slot, ApprovalKind::Notar(hash2));
        votor.handle_pool_event(event).await;
        ctx.expect_silence().await;
    }

    #[tokio::test]
    async fn standstill_rebroadcasts() {
        let (mut votor, ctx) = build_votor().await;
        let slot = Slot::genesis().next();
        let v0 = ValidatorIndex::new(0);
        // NOTE: A fresh signer with the same seed stands in for the votor's past signatures.
        let signer = test_ax_signer(0);
        let hash: BlockHash = Hash::random_for_test().into();
        let votes = vec![
            Vote::new_notar(slot, hash.clone(), &signer, v0).unwrap(),
            Vote::new_final(slot, &signer, v0).unwrap(),
        ];
        let approvals = vec![Approval::new(slot, ApprovalKind::Notar(hash), &signer, v0).unwrap()];

        let event = PoolEvent::Standstill(slot, votes.clone(), approvals.clone());
        votor.handle_pool_event(event).await;

        let mut received_votes = Vec::new();
        let mut received_approvals = Vec::new();
        for _ in 0..votes.len() + approvals.len() {
            match ctx.other_a2a.receive().await.unwrap() {
                ConsensusMessage::Vote(v) => received_votes.push(v),
                ConsensusMessage::Approval(a) => received_approvals.push(a),
            }
        }
        assert_eq!(received_votes, votes);
        assert_eq!(received_approvals, approvals);
    }

    #[tokio::test]
    async fn notar_out_of_order() {
        let ctx = start_votor().await;
        let (slot1, hash1) = (Slot::genesis().next(), Hash::random_for_test());
        let (slot2, hash2) = (slot1.next(), Hash::random_for_test());

        // give later block to votor first
        ctx.blockstore_tx
            .send(BlockstoreEvent::FirstShred(slot2))
            .await
            .unwrap();
        let block_info = BlockInfo {
            hash: hash2.into(),
            parent: (slot1, hash1.clone().into()),
        };
        ctx.blockstore_tx
            .send(BlockstoreEvent::Block {
                slot: slot2,
                block_info,
            })
            .await
            .unwrap();

        // should not vote yet
        assert!(
            tokio::time::timeout(Duration::from_secs(1), ctx.other_a2a.receive())
                .await
                .is_err()
        );

        // now notify votor of earlier block
        ctx.blockstore_tx
            .send(BlockstoreEvent::FirstShred(slot1))
            .await
            .unwrap();
        let block_info = BlockInfo {
            hash: hash1.into(),
            parent: genesis_block_id(),
        };
        ctx.blockstore_tx
            .send(BlockstoreEvent::Block {
                slot: slot1,
                block_info,
            })
            .await
            .unwrap();

        // should now see notar votes
        for _ in 0..2 {
            match ctx.other_a2a.receive().await.unwrap() {
                ConsensusMessage::Vote(vote) => {
                    assert!(matches!(vote, Vote::Notar(_)));
                    assert!(vote.slot() == slot1 || vote.slot() == slot2);
                }
                msg @ ConsensusMessage::Approval(_) => panic!("other msg: {msg:?}"),
            };
        }
    }

    #[tokio::test]
    async fn pending_block_not_notarized_after_skip() {
        let (mut votor, ctx) = build_votor().await;

        // first slot of the second leader window; its parent is not ready yet
        let slot = Slot::new(SLOTS_PER_WINDOW);
        assert!(slot.is_start_of_window());
        let parent = (slot.prev(), Hash::random_for_test().into());

        // block reconstructs before its parent is ready:
        // stashed as pending, no vote yet (parent not in `parents_ready`)
        let block_info = BlockInfo {
            hash: Hash::random_for_test().into(),
            parent: parent.clone(),
        };
        let block_event = BlockstoreEvent::Block { slot, block_info };
        votor.handle_blockstore_event(block_event).await;

        // window times out: we vote skip for every slot in the window
        let timeout_event = Timeout::Timeout(slot);
        votor.handle_timeout_event(timeout_event).await;

        // parent becomes ready late: re-checks pending blocks
        let parent_ready_event = PoolEvent::ParentReady { slot, parent };
        votor.handle_pool_event(parent_ready_event).await;

        // collect every vote broadcast for `slot` (network latency is 100ms)
        let mut votes_for_slot = Vec::new();
        while let Ok(Ok(msg)) =
            tokio::time::timeout(Duration::from_millis(500), ctx.other_a2a.receive()).await
        {
            if let ConsensusMessage::Vote(v) = msg
                && v.slot() == slot
            {
                votes_for_slot.push(v);
            }
        }

        // must not notarize `slot`, which we already voted skip for
        assert!(
            votes_for_slot.iter().any(|v| matches!(v, Vote::Skip(_))),
            "expected a skip vote for slot {slot}",
        );
        assert!(
            !votes_for_slot.iter().any(|v| matches!(v, Vote::Notar(_))),
            "slot {slot} notarized after voting skip (slashable skip-and-notarize)",
        );
    }

    #[tokio::test]
    async fn safe_to_notar() {
        let ctx = start_votor().await;
        let slot = Slot::genesis().next();

        // wait for skip votes
        for s in slot.slots_in_window() {
            if s.is_genesis() {
                continue;
            }
            if let Ok(msg) = ctx.other_a2a.receive().await {
                match msg {
                    ConsensusMessage::Vote(v) => assert!(matches!(v, Vote::Skip(_))),
                    msg @ ConsensusMessage::Approval(_) => panic!("other msg: {msg:?}"),
                }
            }
        }

        // vote notar-fallback after safe-to-notar
        let block = random_block_id(slot);
        ctx.pool_tx
            .send(PoolEvent::SafeToNotar(block.clone()))
            .await
            .unwrap();
        match ctx.other_a2a.receive().await.unwrap() {
            ConsensusMessage::Vote(v) => {
                assert!(matches!(v, Vote::NotarFallback(_)));
                assert_eq!(v.slot(), block.0);
                assert_eq!(v.block_hash(), Some(&block.1));
            }
            msg @ ConsensusMessage::Approval(_) => panic!("other msg: {msg:?}"),
        }
    }

    #[tokio::test]
    async fn safe_to_skip() {
        let ctx = start_votor().await;
        let slot = Slot::genesis().next();
        let parent = genesis_block_id();

        // vote notar after seeing block
        ctx.send_block_and_expect_notar(slot, parent).await;

        // vote skip-fallback after safe-to-skip
        ctx.pool_tx.send(PoolEvent::SafeToSkip(slot)).await.unwrap();
        match ctx.other_a2a.receive().await.unwrap() {
            ConsensusMessage::Vote(v) => {
                assert!(matches!(v, Vote::SkipFallback(_)));
                assert_eq!(v.slot(), slot);
            }
            msg @ ConsensusMessage::Approval(_) => panic!("other msg: {msg:?}"),
        }
    }

    #[tokio::test]
    async fn prunes_to_finalized_window() {
        let (mut votor, ctx) = build_votor().await;

        // drain broadcasts so votor's sends never block on the bounded network
        let other_a2a = ctx.other_a2a;
        tokio::spawn(async move { while other_a2a.receive().await.is_ok() {} });

        // finalize a slot that is NOT first in its window and isn't in the genesis window
        let finalized = Slot::new(SLOTS_PER_WINDOW + 1);
        let window_start = finalized.first_slot_in_window();
        assert!(window_start > Slot::genesis());
        assert!(window_start < finalized);

        // populate per-slot state across the previous window and into the next one
        let highest = Slot::new(2 * SLOTS_PER_WINDOW);
        for i in 1..=highest.inner() {
            let event = BlockstoreEvent::FirstShred(Slot::new(i));
            votor.handle_blockstore_event(event).await;
        }
        assert!((0..=highest.inner()).all(|i| votor.core.slots.contains_key(&Slot::new(i))));

        // finalizing a mid-window slot should drop only the slots before its window
        let event = PoolEvent::WeakCert(finalized, CertKind::Final);
        votor.handle_pool_event(event).await;
        assert_eq!(votor.core.highest_final_cert_slot, finalized);

        // the whole finalized window is kept
        assert!(votor.core.slots.keys().all(|s| *s >= window_start));
        for slot in window_start.slots_in_window() {
            assert!(
                votor.core.slots.contains_key(&slot),
                "slot {slot} in finalized window should be retained",
            );
        }

        // earlier windows are dropped
        assert!(!votor.core.slots.contains_key(&Slot::genesis()));
        assert!(!votor.core.slots.contains_key(&window_start.prev()));
    }

    /// An [`All2All`] that records what is broadcast and never receives.
    #[derive(Default)]
    struct RecordingAll2All {
        sent: std::sync::Mutex<Vec<ConsensusMessage>>,
    }

    impl All2All for RecordingAll2All {
        async fn broadcast(&self, msg: &ConsensusMessage) -> std::io::Result<()> {
            self.sent.lock().unwrap().push(msg.clone());
            Ok(())
        }

        async fn receive(&self) -> std::io::Result<ConsensusMessage> {
            std::future::pending().await
        }
    }

    /// What the events given to a votor so far allow it to vote, by the rules that
    /// `Run` in `proofs/src/Safety.antt` takes as hypotheses.
    #[derive(Default)]
    struct RuleMonitor {
        /// Blocks the blockstore announced, with their parents.
        blocks: BTreeMap<BlockId, BlockId>,
        parents_ready: BTreeSet<(Slot, BlockId)>,
        notar_certs: BTreeSet<BlockId>,
        safe_to_notar: BTreeSet<BlockId>,
        safe_to_skip: BTreeSet<Slot>,
        /// The votor's notarization votes so far.
        notar_votes: BTreeSet<BlockId>,
        /// Slots in which the votor cast a notarization or skip vote.
        first_round: BTreeSet<Slot>,
        fallback: BTreeSet<Slot>,
        finalized: BTreeSet<Slot>,
        /// Blocks the votor cast notar-fallback votes for.
        notar_fallback_votes: BTreeSet<BlockId>,
        /// Slots the votor cast skip-fallback votes in.
        skip_fallback_votes: BTreeSet<Slot>,
        /// Votes checked, by kind: notar, skip, final, notar-fallback, skip-fallback.
        counts: [usize; 5],
        /// Duties checked, by kind: vote on timeout, skip-fallback, notar-fallback, retired
        /// slots; then duties waived because the slot was before the window of a final cert.
        duties: [usize; 5],
    }

    /// What `Live` in `proofs/src/Liveness.antt` says the votor must do after one event.
    enum Duty {
        /// `votes_on_timeout`: a notarization or skip vote in the slot.
        Vote(Slot),
        /// `skip_fallback_on`: a skip-fallback vote in the slot.
        SkipFallback(Slot),
        /// `notar_fallback_on`: a notar-fallback vote for the block.
        NotarFallback(BlockId),
    }

    impl RuleMonitor {
        fn record_pool_event(&mut self, event: &PoolEvent) {
            match event {
                PoolEvent::ParentReady { slot, parent } => {
                    self.parents_ready.insert((*slot, parent.clone()));
                }
                PoolEvent::SafeToNotar(block) => {
                    self.safe_to_notar.insert(block.clone());
                }
                PoolEvent::SafeToSkip(slot) => {
                    self.safe_to_skip.insert(*slot);
                }
                PoolEvent::WeakCert(slot, CertKind::Notar(hash)) => {
                    self.notar_certs.insert((*slot, hash.clone()));
                }
                _ => {}
            }
        }

        /// Checks one vote the votor cast, then records it.
        fn check(&mut self, vote: &Vote) -> Result<(), String> {
            let slot = vote.slot();
            match vote {
                // Lemma 22, and Algorithm 2, line 11 (`notar_signed`, `notar_in_window`,
                // `notar_after_parent_ready`).
                Vote::Notar(_) => {
                    let block = (slot, vote.block_hash().unwrap().clone());
                    if !self.first_round.insert(slot) {
                        return Err(format!("second first-round vote in slot {slot}"));
                    }
                    let Some(parent) = self.blocks.get(&block) else {
                        return Err(format!("notarization of an unknown block in slot {slot}"));
                    };
                    let allowed = if slot.is_start_of_window() {
                        self.parents_ready.contains(&(slot, parent.clone()))
                    } else {
                        parent.0 == slot.prev()
                            && (parent == &genesis_block_id() || self.notar_votes.contains(parent))
                    };
                    if !allowed {
                        return Err(format!(
                            "notarization in slot {slot} without its parent rule"
                        ));
                    }
                    self.notar_votes.insert(block);
                    self.counts[0] += 1;
                }
                // Lemma 22 (`skip_signed`).
                Vote::Skip(_) => {
                    if !self.first_round.insert(slot) {
                        return Err(format!("second first-round vote in slot {slot}"));
                    }
                    self.counts[1] += 1;
                }
                // Algorithm 2, line 19, and Lemma 24 (`final_notarized`, `final_no_fallback`,
                // `final_no_skip_fallback`).
                Vote::Final(_) => {
                    let notarized = self
                        .notar_votes
                        .iter()
                        .any(|b| b.0 == slot && self.notar_certs.contains(b));
                    if !notarized {
                        return Err(format!("finalization in slot {slot} without notarization"));
                    }
                    if self.fallback.contains(&slot) {
                        return Err(format!("finalization after a fallback vote in slot {slot}"));
                    }
                    self.finalized.insert(slot);
                    self.counts[2] += 1;
                }
                // Definition 16, and Lemma 24 (`safe_to_notar`, `safe_to_skip`).
                Vote::NotarFallback(_) | Vote::SkipFallback(_) => {
                    let allowed = match vote {
                        Vote::NotarFallback(_) => {
                            let block = (slot, vote.block_hash().unwrap().clone());
                            self.counts[3] += 1;
                            let allowed = self.safe_to_notar.contains(&block);
                            self.notar_fallback_votes.insert(block);
                            allowed
                        }
                        _ => {
                            self.counts[4] += 1;
                            self.skip_fallback_votes.insert(slot);
                            self.safe_to_skip.contains(&slot)
                        }
                    };
                    if !allowed {
                        return Err(format!("fallback vote in slot {slot} without its event"));
                    }
                    if self.finalized.contains(&slot) {
                        return Err(format!("fallback vote after finalization in slot {slot}"));
                    }
                    self.fallback.insert(slot);
                }
            }
            Ok(())
        }

        /// Checks that the votor did what `duty` asks.
        fn check_duty(&mut self, duty: &Duty) -> Result<(), String> {
            let (done, kind) = match duty {
                Duty::Vote(slot) => (self.first_round.contains(slot), 0),
                Duty::SkipFallback(slot) => (self.skip_fallback_votes.contains(slot), 1),
                Duty::NotarFallback(block) => (self.notar_fallback_votes.contains(block), 2),
            };
            if !done {
                let name = [
                    "vote on timeout",
                    "skip-fallback vote",
                    "notar-fallback vote",
                ];
                return Err(format!("no {} in slot {}", name[kind], duty.slot()));
            }
            self.duties[kind] += 1;
            Ok(())
        }

        /// Checks `its_over_notarized`: the votor retires a slot (`ItsOver`) only after it
        /// voted to notarize a block whose notarization cert it got.
        fn check_retired<B: All2All>(&mut self, votor: &Votor<B>) -> Result<(), String> {
            for (slot, state) in &votor.core.slots {
                if !state.retired || *slot == Slot::genesis() {
                    continue;
                }
                let Some(hash) = &state.voted_notar else {
                    return Err(format!("slot {slot} retired without a notarization vote"));
                };
                let block = (*slot, hash.clone());
                if !self.notar_votes.contains(&block) || !self.notar_certs.contains(&block) {
                    return Err(format!(
                        "slot {slot} retired before its block was notarized"
                    ));
                }
                self.duties[3] += 1;
            }
            Ok(())
        }
    }

    impl Duty {
        const fn slot(&self) -> Slot {
            match self {
                Self::Vote(slot) | Self::SkipFallback(slot) => *slot,
                Self::NotarFallback(block) => block.0,
            }
        }
    }

    /// Runs a votor on random events and checks each vote it casts by [`RuleMonitor`], and
    /// that it does what the liveness rules ask after each event.
    async fn run_rule_monitor(seed: u64) -> Result<([usize; 5], [usize; 5]), String> {
        use rand::rngs::StdRng;
        use rand::{RngExt, SeedableRng};

        const SLOTS: u64 = 3 * SLOTS_PER_WINDOW;
        let mut rng = StdRng::seed_from_u64(seed);
        let a2a = Arc::new(RecordingAll2All::default());
        // NOTE: The senders are kept so that the receivers stay open; events are handed to
        // the votor's handlers directly, in an order the test controls.
        let (_pool_tx, pool_rx) = mpsc::channel(1);
        let (_blockstore_tx, blockstore_rx) = mpsc::channel(1);
        let mut votor = Votor::new(
            ValidatorIndex::new(0),
            Arc::new(test_ax_signer(0)),
            pool_rx,
            blockstore_rx,
            Arc::clone(&a2a),
        );

        // two candidate blocks per slot, each built on genesis or a candidate of an earlier
        // slot, mostly the slot before
        let mut candidates: Vec<(BlockId, BlockId)> = Vec::new();
        for s in 1..=SLOTS {
            for _ in 0..2 {
                let earlier: Vec<BlockId> = candidates
                    .iter()
                    .map(|(block, _)| block.clone())
                    .filter(|b| b.0.inner() + 1 == s || rng.random_bool(0.2))
                    .collect();
                let parent = if earlier.is_empty() || rng.random_bool(0.15) {
                    genesis_block_id()
                } else {
                    earlier[rng.random_range(0..earlier.len())].clone()
                };
                candidates.push(((Slot::new(s), Hash::random_for_test().into()), parent));
            }
        }

        let mut monitor = RuleMonitor::default();
        let mut checked = 0;
        for _ in 0..80 {
            let (block, parent) = candidates[rng.random_range(0..candidates.len())].clone();
            let slot = block.0;
            // NOTE: `Live` has no pruning. The votor drops events for slots before the window
            // of its highest final cert, which liveness does not need: their duties are waived.
            let retired = votor.core.is_retired(slot);
            let pruned = slot < votor.core.first_unpruned_slot();
            let pool_duty = |duty: Duty, duties: &mut [usize; 5]| {
                if pruned && !retired {
                    duties[4] += 1;
                }
                (!retired && !pruned).then_some(duty)
            };
            let mut duty = None;
            match rng.random_range(0..14) {
                0..=4 => {
                    monitor.blocks.insert(block.clone(), parent.clone());
                    let block_info = BlockInfo {
                        hash: block.1,
                        parent,
                    };
                    let event = BlockstoreEvent::Block { slot, block_info };
                    votor.handle_blockstore_event(event).await;
                }
                5 | 6 => {
                    // mostly the parent of a candidate in the first slot of its window
                    let first: Vec<_> = candidates
                        .iter()
                        .filter(|(b, _)| b.0.is_start_of_window())
                        .collect();
                    let (block, parent) = if rng.random_bool(0.8) {
                        first[rng.random_range(0..first.len())].clone()
                    } else {
                        (block, parent)
                    };
                    let window = block.0.first_slot_in_window();
                    if parent.0 < window {
                        let event = PoolEvent::ParentReady {
                            slot: window,
                            parent,
                        };
                        monitor.record_pool_event(&event);
                        votor.handle_pool_event(event).await;
                    }
                }
                7 | 8 => {
                    // mostly for a block the votor voted to notarize
                    let voted: Vec<_> = monitor.notar_votes.iter().cloned().collect();
                    let (slot, hash) = if !voted.is_empty() && rng.random_bool(0.7) {
                        voted[rng.random_range(0..voted.len())].clone()
                    } else {
                        block
                    };
                    let event = PoolEvent::WeakCert(slot, CertKind::Notar(hash));
                    monitor.record_pool_event(&event);
                    votor.handle_pool_event(event).await;
                }
                9 => {
                    duty = pool_duty(Duty::NotarFallback(block.clone()), &mut monitor.duties);
                    let event = PoolEvent::SafeToNotar(block);
                    monitor.record_pool_event(&event);
                    votor.handle_pool_event(event).await;
                }
                10 => {
                    duty = pool_duty(Duty::SkipFallback(slot), &mut monitor.duties);
                    let event = PoolEvent::SafeToSkip(slot);
                    monitor.record_pool_event(&event);
                    votor.handle_pool_event(event).await;
                }
                11 => {
                    let kind = if rng.random_bool(0.5) {
                        CertKind::Final
                    } else {
                        CertKind::FastFinal(block.1)
                    };
                    votor
                        .handle_pool_event(PoolEvent::WeakCert(slot, kind))
                        .await;
                }
                12 => {
                    let timeout = if rng.random_bool(0.5) {
                        if slot > votor.core.highest_final_cert_slot {
                            duty = Some(Duty::Vote(slot));
                        } else if !retired {
                            monitor.duties[4] += 1;
                        }
                        Timeout::Timeout(slot)
                    } else {
                        Timeout::CrashedLeader(slot)
                    };
                    votor.handle_timeout_event(timeout).await;
                }
                _ => {
                    let event = if rng.random_bool(0.5) {
                        BlockstoreEvent::FirstShred(slot)
                    } else {
                        BlockstoreEvent::InvalidBlock(slot)
                    };
                    votor.handle_blockstore_event(event).await;
                }
            }

            let sent = a2a.sent.lock().unwrap().clone();
            for msg in &sent[checked..] {
                if let ConsensusMessage::Vote(vote) = msg {
                    monitor
                        .check(vote)
                        .map_err(|e| format!("seed {seed}: {e}"))?;
                }
            }
            checked = sent.len();
            if let Some(duty) = duty {
                monitor
                    .check_duty(&duty)
                    .map_err(|e| format!("seed {seed}: {e}"))?;
            }
            monitor
                .check_retired(&votor)
                .map_err(|e| format!("seed {seed}: {e}"))?;
        }
        Ok((monitor.counts, monitor.duties))
    }

    /// The votor casts only votes that the rules `Run` takes as hypotheses allow, and does
    /// what the rules `Live` takes as hypotheses ask, on random sequences of blocks, pool
    /// events and timeouts.
    #[tokio::test]
    async fn follows_proved_rules() {
        let mut totals = [0; 5];
        let mut duty_totals = [0; 5];
        for seed in 0..150 {
            let (counts, duties) = run_rule_monitor(seed).await.unwrap();
            for (total, count) in totals.iter_mut().zip(counts) {
                *total += count;
            }
            for (total, count) in duty_totals.iter_mut().zip(duties) {
                *total += count;
            }
        }
        // every kind of vote and duty was checked
        println!("votes checked (notar, skip, final, notar-fallback, skip-fallback): {totals:?}");
        let duty_names = "vote on timeout, skip-fallback, notar-fallback, retired; waived";
        println!("duties checked ({duty_names}): {duty_totals:?}");
        assert!(totals.iter().all(|&n| n > 0), "vote counts: {totals:?}");
        assert!(
            duty_totals[..4].iter().all(|&n| n > 0),
            "duty counts: {duty_totals:?}"
        );
    }

    /// An [`All2All`] that records when each message is broadcast, and never receives.
    #[derive(Default)]
    struct TimedAll2All {
        sent: std::sync::Mutex<Vec<(tokio::time::Instant, ConsensusMessage)>>,
    }

    impl All2All for TimedAll2All {
        async fn broadcast(&self, msg: &ConsensusMessage) -> std::io::Result<()> {
            let now = tokio::time::Instant::now();
            self.sent.lock().unwrap().push((now, msg.clone()));
            Ok(())
        }

        async fn receive(&self) -> std::io::Result<ConsensusMessage> {
            std::future::pending().await
        }
    }

    /// One run of the votor's loop over window 1, on a paused clock.
    struct TimedRun {
        /// When ParentReady for the window, with the genesis block as parent, arrives.
        parent_ready: Duration,
        /// When the leader's block of each slot of the window arrives.
        blocks: [Duration; 4],
        /// When the first shred of the window's first slot arrives, if at all.
        first_shred: Option<Duration>,
        /// The first-round vote in each slot of the window: when, and whether a notarization.
        votes: [Option<(Duration, bool)>; 4],
    }

    impl TimedRun {
        /// Timeout(4 + m), by Definition 17: `∆timeout + (m + 1) ∆block` after ParentReady.
        fn timeout(&self, m: usize) -> Duration {
            self.parent_ready + DELTA_TIMEOUT + DELTA_BLOCK * (m as u32 + 1)
        }

        /// The votor's early timeout for a crashed leader.
        fn crashed_leader_timeout(&self) -> Duration {
            self.parent_ready + DELTA_TIMEOUT + DELTA_FIRST_SLICE
        }
    }

    /// Runs the votor's loop on random arrival times of ParentReady, blocks and first shred
    /// for window 1, with the leader's blocks built on each other.
    async fn timed_run(seed: u64) -> TimedRun {
        use rand::rngs::StdRng;
        use rand::{RngExt, SeedableRng};

        let mut rng = StdRng::seed_from_u64(seed);
        // NOTE: The timer counts whole milliseconds. ParentReady comes at an even millisecond,
        // blocks and shreds at odd ones, and timeouts an even number of milliseconds after
        // ParentReady. So nothing arrives at the same instant as a timeout, which `Window` in
        // the proof also rules out.
        let even = |n: u64| Duration::from_millis(2 * n);
        let odd = |n: u64| Duration::from_millis(2 * n + 1);
        let parent_ready = even(rng.random_range(0..1000));
        let mut run = TimedRun {
            parent_ready,
            blocks: [Duration::ZERO; 4],
            first_shred: None,
            votes: [None; 4],
        };
        // blocks before ParentReady, before their timeouts, or after
        let late = rng.random_bool(0.4);
        for m in 0..4 {
            let latest = if late {
                run.timeout(m) + DELTA_BLOCK
            } else {
                run.timeout(m).saturating_sub(Duration::from_millis(1))
            };
            let latest = latest.as_millis() as u64 / 2;
            run.blocks[m] = odd(rng.random_range(0..latest));
        }
        if rng.random_bool(0.85) {
            let first = run.blocks[0].as_millis() as u64 / 2;
            run.first_shred = Some(odd(rng.random_range(0..=first)));
        }

        let a2a = Arc::new(TimedAll2All::default());
        let (pool_tx, pool_rx) = mpsc::channel(16);
        let (blockstore_tx, blockstore_rx) = mpsc::channel(16);
        let mut votor = Votor::new(
            ValidatorIndex::new(0),
            Arc::new(test_ax_signer(0)),
            pool_rx,
            blockstore_rx,
            Arc::clone(&a2a),
        );
        let start = tokio::time::Instant::now();
        let looping = tokio::spawn(async move { votor.voting_loop().await });

        let window = Slot::new(SLOTS_PER_WINDOW);
        let hashes: Vec<BlockHash> = (0..4).map(|_| Hash::random_for_test().into()).collect();
        let mut events: Vec<(Duration, Either<PoolEvent, BlockstoreEvent>)> = Vec::new();
        let parent = genesis_block_id();
        events.push((
            run.parent_ready,
            Either::Left(PoolEvent::ParentReady {
                slot: window,
                parent,
            }),
        ));
        for (m, slot) in window.slots_in_window().enumerate() {
            let parent = if m == 0 {
                genesis_block_id()
            } else {
                (slot.prev(), hashes[m - 1].clone())
            };
            let block_info = BlockInfo {
                hash: hashes[m].clone(),
                parent,
            };
            let event = BlockstoreEvent::Block { slot, block_info };
            events.push((run.blocks[m], Either::Right(event)));
        }
        if let Some(at) = run.first_shred {
            events.push((at, Either::Right(BlockstoreEvent::FirstShred(window))));
        }
        events.sort_by_key(|(at, _)| *at);
        for (at, event) in events {
            tokio::time::sleep_until(start + at).await;
            match event {
                Either::Left(event) => pool_tx.send(event).await.unwrap(),
                Either::Right(event) => blockstore_tx.send(event).await.unwrap(),
            }
        }
        // every timeout of the window has fired by then
        tokio::time::sleep_until(start + run.timeout(3) + DELTA_BLOCK).await;
        looping.abort();

        for (at, msg) in a2a.sent.lock().unwrap().iter() {
            let ConsensusMessage::Vote(vote) = msg else {
                continue;
            };
            let Some(m) = vote.slot().inner().checked_sub(SLOTS_PER_WINDOW) else {
                continue;
            };
            let notar = match vote {
                Vote::Notar(_) => true,
                Vote::Skip(_) => false,
                _ => continue,
            };
            if let Some(entry) = run.votes.get_mut(m as usize)
                && entry.is_none()
            {
                *entry = Some((*at - start, notar));
            }
        }
        run
    }

    /// Checks one timed run against the hypotheses about the votor of `Window` in
    /// `proofs/src/Timing.antt`, and Theorem 4's conclusion for it. Returns whether all its
    /// blocks arrived in time, and whether a timeout or the crashed-leader timeout skipped.
    fn check_timed_run(run: &TimedRun) -> Result<[bool; 3], String> {
        let voted_before = |m: usize, at: Duration| run.votes[m].is_some_and(|(t, _)| t < at);
        let mut causes = [false; 3];
        for m in 0..4 {
            // Lemma 36: every slot gets a first-round vote
            let Some((at, notar)) = run.votes[m] else {
                return Err(format!("no vote in slot {m} of the window"));
            };
            if notar {
                // a notarization only once the block is there
                if at < run.blocks[m] {
                    return Err(format!("notarization in slot {m} before its block"));
                }
            } else {
                // `skip_cause`: Timeout(j) of a slot without a vote yet, or the code's
                // crashed-leader timeout (which `Window` does not have) without a first shred
                let timeout = (0..4).any(|j| at == run.timeout(j) && !voted_before(j, at));
                let crashed = at == run.crashed_leader_timeout()
                    && run.first_shred.is_none_or(|f| f > at)
                    && !voted_before(0, at);
                if !timeout && !crashed {
                    return Err(format!("skip in slot {m} at {at:?} without a timeout"));
                }
                causes[1] |= timeout;
                causes[2] |= crashed;
            }
            // `notar_by`: once the block is there and ParentReady (first slot), or the vote
            // for the block before, the votor has voted in the slot
            let condition = if m == 0 {
                Some(run.parent_ready)
            } else {
                run.votes[m - 1].and_then(|(t, notar)| notar.then_some(t))
            };
            if let Some(condition) = condition {
                let due = condition.max(run.blocks[m]);
                if at > due {
                    return Err(format!("vote in slot {m} at {at:?}, due at {due:?}"));
                }
            }
        }
        // Theorem 4, for this node: with every block before its timeout, and the first shred
        // before the crashed-leader timeout, it votes for all of them
        let in_time = (0..4).all(|m| run.blocks[m] < run.timeout(m))
            && run
                .first_shred
                .is_some_and(|f| f < run.crashed_leader_timeout());
        if in_time && run.votes.iter().any(|v| !v.is_some_and(|(_, notar)| notar)) {
            return Err(format!("blocks in time, votes {:?}", run.votes));
        }
        causes[0] = in_time;
        Ok(causes)
    }

    /// The votor's loop meets the hypotheses about the votor of `Window` in
    /// `proofs/src/Timing.antt`, on a paused clock with random arrival times: its timeouts fire
    /// at Definition 17's times; it skips only on a timeout of a slot without a vote, or on its
    /// early timeout for a crashed leader, which the model does not have; it votes for a block
    /// as soon as the block and its parent condition are there; and with every block in time,
    /// it votes for all of them (Theorem 4's conclusion, for one node).
    #[tokio::test(start_paused = true)]
    async fn follows_timed_rules() {
        let mut seen = [0; 3];
        for seed in 0..300 {
            let run = timed_run(seed).await;
            let causes = check_timed_run(&run)
                .map_err(|e| format!("seed {seed}: {e}"))
                .unwrap();
            for (n, cause) in seen.iter_mut().zip(causes) {
                *n += usize::from(cause);
            }
        }
        // runs with every block in time, skips on timeouts, and on the crashed-leader timeout
        println!("timed runs (in time, timeout skip, crashed-leader skip): {seen:?}");
        assert!(seen.iter().all(|&n| n > 0), "{seen:?}");
    }

    /// Lemmas 34 and 36 for the votor (`timeouts_set`, `votes_on_timeout`): after ParentReady
    /// for a window, its timeouts fire and the votor votes in each of its slots. Window 0's
    /// timeouts are set when the votor starts, from the genesis block.
    #[tokio::test(start_paused = true)]
    async fn parent_ready_leads_to_votes_in_its_window() {
        let a2a = Arc::new(RecordingAll2All::default());
        let (_pool_tx, pool_rx) = mpsc::channel(1);
        let (_blockstore_tx, blockstore_rx) = mpsc::channel(1);
        let mut votor = Votor::new(
            ValidatorIndex::new(0),
            Arc::new(test_ax_signer(0)),
            pool_rx,
            blockstore_rx,
            Arc::clone(&a2a),
        );
        let window = Slot::new(SLOTS_PER_WINDOW);
        let event = PoolEvent::ParentReady {
            slot: window,
            parent: genesis_block_id(),
        };
        votor.handle_pool_event(event).await;

        // the clock moves on whenever every task waits
        while let Ok(Some(timeout)) =
            tokio::time::timeout(Duration::from_secs(60), votor.timeout_receiver.recv()).await
        {
            votor.handle_timeout_event(timeout).await;
        }

        let voted: BTreeSet<Slot> = a2a
            .sent
            .lock()
            .unwrap()
            .iter()
            .filter_map(|msg| match msg {
                ConsensusMessage::Vote(vote @ (Vote::Notar(_) | Vote::Skip(_))) => {
                    Some(vote.slot())
                }
                _ => None,
            })
            .collect();
        let expected: BTreeSet<Slot> = (1..2 * SLOTS_PER_WINDOW).map(Slot::new).collect();
        assert_eq!(voted, expected);
    }
}
