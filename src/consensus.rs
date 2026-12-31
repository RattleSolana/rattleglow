// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Core consensus logic and data structures.
//!
//! The central structure of the consensus protocol is [`Alpenglow`].
//! It contains all state for a single consensus instance and also has access
//! to the different necessary network protocols.
//!
//! Most important component data structures defined in this module are:
//! - [`Blockstore`] holds individual shreds and reconstructed blocks for each slot.
//! - [`Pool`] holds votes and certificates for each slot.
//! - [`Votor`] handles the main voting logic.
//!
//! Some other data types for consensus are also defined here:
//! - [`Approval`] is what a node sends when it records a cert, in place of the cert.
//! - [`CertKind`] names a cert a node records, which it never sends.
//! - [`Vote`] represents a vote of a specific type.
//! - [`EpochInfo`] holds information about the epoch and all validators.

mod approval;
mod block_producer;
mod blockstore;
mod cert;
mod epoch_info;
mod finality_proof;
mod pool;
mod signer_set;
mod validated_vote;
mod vote;
mod votor;

use std::marker::{Send, Sync};
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use fastrace::Span;
use fastrace::future::FutureExt;
use log::{trace, warn};
use tokio::sync::{RwLock, mpsc};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use wincode::{SchemaRead, SchemaWrite};

pub use self::approval::{Approval, ApprovalKind, ApprovalValidationError, ValidatedApproval};
pub use self::blockstore::{
    AddShredError, BlockInfo, Blockstore, BlockstoreEvent, BlockstoreImpl, SharedBlockstore,
};
pub use self::cert::CertKind;
pub use self::epoch_info::{EpochInfo, ValidatorEpochInfo};
pub use self::finality_proof::{
    FinalityEntry, FinalityMessage, FinalityProof, FinalityProofError, Finalization,
};
#[cfg(feature = "test-utils")]
pub use self::pool::bench_replay_votes;
pub use self::pool::{
    AddApprovalError, AddVoteError, Pool, PoolEvent, PoolImpl, SharedPool, SlashableOffence,
};
pub use self::validated_vote::{ValidatedVote, VoteValidationError};
pub use self::vote::{FinalVote, NotarFallbackVote, NotarVote, SkipFallbackVote, SkipVote, Vote};
pub use self::votor::Votor;
use crate::consensus::block_producer::BlockProducer;
use crate::crypto::ax::AxSigner;
use crate::disseminator::{BlockCommitment, DisseminatorMessage};
use crate::network::{RepairRequesterNetwork, RepairResponderNetwork, TransactionNetwork};
use crate::repair::{Repair, RepairRequestHandler};
use crate::shredder::{Shred, ValidatedShred};
use crate::types::Fraction;
use crate::{All2All, Disseminator, Slot, ValidatorInfo};

/// Time bound assumed on network transmission delays during periods of synchrony.
pub const DELTA: Duration = Duration::from_millis(250);
/// Time the leader has for producing and sending the block.
const DELTA_BLOCK: Duration = Duration::from_millis(400);
/// Time the leader has for producing and sending the first slice.
const DELTA_FIRST_SLICE: Duration = Duration::from_millis(10);
const _: () = assert!(DELTA_FIRST_SLICE.as_nanos() <= DELTA_BLOCK.as_nanos());
/// Base timeout for when leader's first slice should arrive if they sent it immediately.
///
/// Quantumglow raises Alpenglow's timeout by one `DELTA` (white paper v1.2, Definition 65),
/// as `ParentReady` now waits for strong certs, which take an extra round of approvals.
const DELTA_TIMEOUT: Duration = DELTA.checked_mul(4).unwrap();
/// Timeout for standstill detection mechanism.
const DELTA_STANDSTILL: Duration = Duration::from_millis(10_000);

/// Minimum fraction of total stake required for a weakest quorum (20%).
pub const WEAKEST_QUORUM_THRESHOLD: Fraction = Fraction::new(1, NonZeroU64::new(5).unwrap());
/// Minimum fraction of total stake required for a weak quorum (40%).
pub const WEAK_QUORUM_THRESHOLD: Fraction = Fraction::new(2, NonZeroU64::new(5).unwrap());
/// Minimum fraction of total stake required for a standard quorum (60%).
///
/// Used for notar, notar-fallback, skip, and final certificates.
pub const QUORUM_THRESHOLD: Fraction = Fraction::new(3, NonZeroU64::new(5).unwrap());
/// Minimum fraction of total stake required for a strong quorum (80%).
///
/// Used for fast-final certificates.
pub const STRONG_QUORUM_THRESHOLD: Fraction = Fraction::new(4, NonZeroU64::new(5).unwrap());

/// A message nodes send to all others for consensus.
///
/// Quantumglow has no certificate messages (white paper v1.2, Section 5.4).
#[derive(Clone, Debug, SchemaRead, SchemaWrite)]
pub enum ConsensusMessage {
    /// A vote.
    Vote(Vote),
    /// An approval of a cert the sender recorded.
    Approval(Approval),
}

impl From<Vote> for ConsensusMessage {
    fn from(vote: Vote) -> Self {
        Self::Vote(vote)
    }
}

impl From<Approval> for ConsensusMessage {
    fn from(approval: Approval) -> Self {
        Self::Approval(approval)
    }
}

/// Alpenglow consensus protocol implementation.
pub struct Alpenglow<A: All2All, D: Disseminator, T>
where
    T: TransactionNetwork + 'static,
{
    /// Other validators' info.
    epoch_info: Arc<ValidatorEpochInfo>,

    /// Blockstore for storing raw block data.
    blockstore: SharedBlockstore,
    /// Pool of votes and certificates.
    pool: SharedPool,

    /// Block production (i.e. leader side) component of the consensus protocol.
    block_producer: Arc<BlockProducer<D, T>>,

    /// All-to-all broadcast network protocol for consensus messages.
    all2all: Arc<A>,
    /// Block dissemination network protocol for shreds.
    disseminator: Arc<D>,

    /// Indicates whether the node is shutting down.
    cancel_token: CancellationToken,
    /// Votor task handle.
    votor_handle: tokio::task::JoinHandle<()>,
    /// Repair loop and repair request handler tasks.
    ///
    /// Shut down together with the other loops,
    /// so a stopped node neither sends nor answers repair requests.
    /// Dropping the set aborts them as well.
    repair_tasks: JoinSet<()>,
}

/// Interprets a joined task result during shutdown.
///
/// On shutdown the loops are aborted.
/// So a [`JoinError`] from cancellation is the expected outcome and maps to `Ok(())`.
/// A panic still propagates, as does any error the task itself returned.
///
/// [`JoinError`]: tokio::task::JoinError
fn join_for_shutdown(res: Result<Result<()>, tokio::task::JoinError>) -> Result<()> {
    match res {
        Ok(inner) => inner,
        Err(err) if err.is_cancelled() => Ok(()),
        Err(err) => Err(err.into()),
    }
}

impl<A, D, T> Alpenglow<A, D, T>
where
    A: All2All + Send + Sync + 'static,
    D: Disseminator + Send + Sync + 'static,
    T: TransactionNetwork + 'static,
{
    /// Creates a new Alpenglow consensus node.
    ///
    /// `repair_requester_network` - [`RepairRequesterNetwork`] for sending requests and receiving responses.
    /// `repair_responder_network` - [`RepairResponderNetwork`] for answering incoming requests.
    #[must_use]
    pub fn new<RQ, RP>(
        voting_signer: Arc<AxSigner>,
        all2all: A,
        disseminator: D,
        repair_requester_network: RQ,
        repair_responder_network: RP,
        epoch_info: Arc<ValidatorEpochInfo>,
        txs_receiver: T,
    ) -> Self
    where
        RQ: RepairRequesterNetwork + 'static,
        RP: RepairResponderNetwork + 'static,
    {
        let cancel_token = CancellationToken::new();
        let (blockstore_tx, blockstore_rx) = mpsc::channel(1024);
        let (pool_tx, pool_rx) = mpsc::channel(1024);
        let (repair_tx, repair_rx) = mpsc::channel(1024);
        let all2all = Arc::new(all2all);

        let commitment_threshold = disseminator.commitment_threshold();
        let blockstore: SharedBlockstore = Arc::new(RwLock::new(
            BlockstoreImpl::new(blockstore_tx).with_commitment_threshold(commitment_threshold),
        ));

        let pool: SharedPool = Arc::new(RwLock::new(PoolImpl::new(
            epoch_info.clone(),
            pool_tx,
            repair_tx,
        )));

        let repair_request_handler = RepairRequestHandler::new(
            epoch_info.clone(),
            blockstore.clone(),
            repair_responder_network,
        );
        let mut repair_tasks = JoinSet::new();
        repair_tasks.spawn(async move { repair_request_handler.run().await });

        let mut repair = Repair::new(
            Arc::clone(&blockstore),
            Arc::clone(&pool),
            repair_requester_network,
            epoch_info.clone(),
        );

        repair_tasks.spawn(
            async move { repair.repair_loop(repair_rx).await }
                .in_span(Span::enter_with_local_parent("repair loop")),
        );

        let mut votor = Votor::new(
            epoch_info.own_id(),
            Arc::clone(&voting_signer),
            pool_rx,
            blockstore_rx,
            all2all.clone(),
        );
        let votor_handle = tokio::spawn(
            async move { votor.voting_loop().await }
                .in_span(Span::enter_with_local_parent("voting loop")),
        );

        let disseminator = Arc::new(disseminator);

        let block_producer = Arc::new(BlockProducer::new(
            voting_signer,
            epoch_info.clone(),
            disseminator.clone(),
            txs_receiver,
            blockstore.clone(),
            pool.clone(),
            cancel_token.clone(),
            DELTA_BLOCK,
            DELTA_FIRST_SLICE,
        ));

        Self {
            epoch_info,
            blockstore,
            pool,
            block_producer,
            all2all,
            disseminator,
            cancel_token,
            votor_handle,
            repair_tasks,
        }
    }

    /// Starts the different tasks of the Alpenglow node.
    ///
    /// # Errors
    ///
    /// Returns an error only if any of the tasks panics.
    #[fastrace::trace(short_name = true)]
    pub async fn run(mut self) -> Result<()> {
        // take the repair tasks out before sharing `self`, joining them needs `&mut`
        let mut repair_tasks = std::mem::take(&mut self.repair_tasks);
        let msg_loop_span = Span::enter_with_local_parent("message loop");
        let node = Arc::new(self);
        let nn = node.clone();
        let msg_loop = tokio::spawn(async move { nn.message_loop().await }.in_span(msg_loop_span));

        let standstill_loop_span = Span::enter_with_local_parent("standstill detection loop");
        let nn = node.clone();
        let standstill_loop =
            tokio::spawn(async move { nn.standstill_loop().await }.in_span(standstill_loop_span));

        let block_production_span = Span::enter_with_local_parent("block production");
        let block_producer = Arc::clone(&node.block_producer);
        let prod_loop = tokio::spawn(
            async move { block_producer.block_production_loop().await }
                .in_span(block_production_span),
        );

        node.cancel_token.cancelled().await;
        node.votor_handle.abort();
        repair_tasks.abort_all();
        msg_loop.abort();
        standstill_loop.abort();
        prod_loop.abort();

        let (msg_res, prod_res) = tokio::join!(msg_loop, prod_loop);
        join_for_shutdown(msg_res)?;
        join_for_shutdown(prod_res)?;
        while let Some(res) = repair_tasks.join_next().await {
            join_for_shutdown(res.map(Ok))?;
        }
        Ok(())
    }

    /// Returns the [`ValidatorInfo`] of this node.
    pub fn get_info(&self) -> &ValidatorInfo {
        self.epoch_info
            .epoch_info()
            .validator(self.epoch_info.own_id())
    }

    /// Returns a handle to this node's [`Pool`].
    pub fn get_pool(&self) -> SharedPool {
        Arc::clone(&self.pool)
    }

    /// Returns a token that shuts this node down when cancelled.
    pub fn get_cancel_token(&self) -> CancellationToken {
        self.cancel_token.clone()
    }

    /// Handles incoming messages on all the different network interfaces.
    ///
    /// [`All2All`]: Handles incoming votes and approvals. Adds them to the [`Pool`].
    /// [`Disseminator`]: Handles incoming shreds and block commitments, forwards them if
    /// this node is a relay, and adds them to the [`Blockstore`].
    ///
    /// NOTE: Messages are handled one at a time. [`Self::handle_block_commitment`]
    /// relies on that, as it checks whether a commitment is new before adding it.
    ///
    /// # Errors
    ///
    /// Returns an error if receiving fails. Failing to forward a message is only logged.
    async fn message_loop(self: &Arc<Self>) -> Result<()> {
        loop {
            tokio::select! {
                res = self.all2all.receive() => self.handle_all2all_message(res?).await,
                res = self.disseminator.receive() => match res? {
                    DisseminatorMessage::Shred(shred) => self.handle_disseminator_shred(shred).await,
                    DisseminatorMessage::Commitment(c) => self.handle_block_commitment(c).await,
                },

                () = self.cancel_token.cancelled() => return Ok(()),
            };
        }
    }

    /// Handles standstill detection and triggers recovery.
    ///
    /// Keeps track of when consensus progresses, i.e., [`Pool`] finalizes new blocks.
    /// Triggers standstill recovery if no progress was detected for a long time.
    async fn standstill_loop(self: &Arc<Self>) -> Result<()> {
        let mut finalized_slot = Slot::new(0);
        let mut last_progress = Instant::now();
        loop {
            let slot = self.pool.read().await.finalized_slot();
            if slot > finalized_slot {
                finalized_slot = slot;
                last_progress = Instant::now();
                // NOTE: Commitments only gate voting, which is over for finalized slots.
                // Block data is kept, as repair serves it to nodes that fell behind.
                self.blockstore.write().await.prune_commitments(slot);
            } else if last_progress.elapsed() > DELTA_STANDSTILL {
                self.pool.read().await.recover_from_standstill().await;
                last_progress = Instant::now();
            }
            tokio::time::sleep(DELTA_BLOCK).await;
        }
    }

    #[fastrace::trace(short_name = true)]
    async fn handle_all2all_message(&self, msg: ConsensusMessage) {
        trace!("received all2all msg: {msg:?}");

        // verify signatures BEFORE taking the pool lock,
        // mirroring the `ValidatedShred` pattern on the shred path
        match msg {
            ConsensusMessage::Vote(v) => {
                let vote = match ValidatedVote::try_new(v, &self.epoch_info) {
                    Ok(vote) => vote,
                    Err(err) => {
                        trace!("ignoring invalid vote: {err}");
                        return;
                    }
                };
                match self.pool.write().await.add_vote(vote).await {
                    Ok(()) => {}
                    Err(AddVoteError::Slashable(offence)) => {
                        warn!("slashable offence detected: {offence}");
                    }
                    Err(err) => trace!("ignoring invalid vote: {err}"),
                }
            }
            ConsensusMessage::Approval(a) => {
                let approval = match ValidatedApproval::try_new(a, &self.epoch_info) {
                    Ok(approval) => approval,
                    Err(err) => {
                        trace!("ignoring invalid approval: {err}");
                        return;
                    }
                };
                match self.pool.write().await.add_approval(approval).await {
                    Ok(()) => {}
                    Err(AddApprovalError::Slashable(offence)) => {
                        warn!("slashable offence detected: {offence}");
                    }
                    Err(err) => trace!("ignoring approval: {err}"),
                }
            }
        }
    }

    /// Checks a copy of a leader's block commitment, forwards it, and adds it to the blockstore.
    ///
    /// See [`handle_block_commitment`].
    async fn handle_block_commitment(&self, commitment: BlockCommitment) {
        handle_block_commitment(
            commitment,
            &*self.disseminator,
            &self.blockstore,
            &self.epoch_info,
        )
        .await;
    }

    #[fastrace::trace(short_name = true)]
    #[hotpath::measure]
    async fn handle_disseminator_shred(&self, shred: Shred) {
        // NOTE: The disseminator only delivers shreds from the validator that may send them:
        // the relay of their position, or, at that relay, the leader. Shreds are not signed,
        // so which slice they make up is decided in the blockstore, by their predominant
        // slice root.
        let slot = shred.payload().header.slot;
        let validated = ValidatedShred::new(shred);

        // potentially forward shred
        if let Err(err) = self.disseminator.forward(validated.as_shred()).await {
            warn!("failed to forward shred for slot {slot}: {err}");
        }

        // if we are the leader, we already have the shred
        if self.epoch_info.epoch_info().leader(slot).id == self.epoch_info.own_id() {
            return;
        }

        // otherwise, ingest into blockstore
        let res = self
            .blockstore
            .write()
            .await
            .add_shred_from_dissemination(validated)
            .await;
        if let Ok(Some(block_info)) = res {
            let block_id = (slot, block_info.hash);
            self.pool
                .write()
                .await
                .add_block(block_id, block_info.parent)
                .await;
        }
    }
}

/// Checks a copy of a leader's block commitment, forwards it, and adds it to the blockstore.
///
/// Drops it unless it is a notarization vote signed by the slot's leader,
/// received through one of the relay positions for commitments, and new.
async fn handle_block_commitment<D: Disseminator>(
    commitment: BlockCommitment,
    disseminator: &D,
    blockstore: &SharedBlockstore,
    epoch_info: &ValidatorEpochInfo,
) {
    let BlockCommitment { vote, position } = commitment;
    if usize::from(position) >= disseminator.commitment_positions() {
        return;
    }
    let slot = vote.slot();
    if vote.signer() != epoch_info.epoch_info().leader(slot).id {
        return;
    }
    // NOTE: Replayed copies are dropped before they cost a verification or get
    // forwarded again, so a byzantine sender cannot use relays to amplify traffic.
    // PERF: Copies with invalid signatures are not recorded, so each costs one
    // verification, as any invalid vote does.
    // NOTE: Checking here and adding below under separate locks is only atomic
    // because `message_loop` handles one message at a time. Handling them
    // concurrently would let two copies both pass this check.
    let known = blockstore
        .read()
        .await
        .knows_block_commitment(slot, vote.block_hash(), position);
    if known {
        return;
    }
    let Ok(validated) = ValidatedVote::try_new(Vote::Notar(vote.clone()), epoch_info) else {
        return;
    };
    // NOTE: The leader records its own commitments too, only so that it drops replays.
    // Its own blocks never wait for commitments, and no one else can sign for it.
    blockstore
        .write()
        .await
        .add_block_commitment(validated, position)
        .await;
    let commitment = BlockCommitment { vote, position };
    if let Err(err) = disseminator.forward_commitment(&commitment).await {
        warn!("failed to forward block commitment for slot {slot}: {err}");
    }
}

#[cfg(test)]
mod tests {
    use mockall::predicate::eq;

    use super::*;
    use crate::ValidatorIndex;
    use crate::consensus::blockstore::MockBlockstore;
    use crate::crypto::ax::AxSigner;
    use crate::disseminator::MockDisseminator;
    use crate::shredder::TOTAL_SHREDS;
    use crate::test_utils::{generate_validators_with_ax_keys, random_block_id};

    /// Slot the commitments in these tests are for.
    const SLOT: Slot = Slot::new(5);

    /// Returns the epoch of validator 0, and all validators' signers.
    fn setup() -> (ValidatorEpochInfo, Vec<AxSigner>) {
        let (signers, epoch) = generate_validators_with_ax_keys(4);
        let epoch_info = ValidatorEpochInfo::new(ValidatorIndex::new(0), Arc::new(epoch));
        (epoch_info, signers)
    }

    /// Returns a commitment at `position`, signed with `signer`'s keys for `claimed`.
    fn commitment(signer: &AxSigner, claimed: ValidatorIndex, position: u16) -> BlockCommitment {
        let hash = random_block_id(SLOT).1;
        BlockCommitment {
            vote: NotarVote::new(SLOT, hash, signer, claimed).expect("fresh signer signs"),
            position,
        }
    }

    /// Returns a disseminator that expects `forwards` commitments to be forwarded.
    fn disseminator(forwards: usize) -> MockDisseminator {
        let mut disseminator = MockDisseminator::new();
        disseminator
            .expect_commitment_positions()
            .return_const(TOTAL_SHREDS);
        disseminator
            .expect_forward_commitment()
            .times(forwards)
            .returning(|_| Box::pin(async { Ok(()) }));
        disseminator
    }

    /// Returns a blockstore that reports commitments as `known`, and expects `adds` of
    /// them to be added.
    fn blockstore(known: bool, adds: usize) -> SharedBlockstore {
        let mut blockstore = MockBlockstore::new();
        blockstore
            .expect_knows_block_commitment()
            .returning(move |_, _, _| known);
        blockstore
            .expect_add_block_commitment()
            .times(adds)
            .returning(|_, _| Box::pin(async {}));
        Arc::new(RwLock::new(blockstore))
    }

    #[tokio::test]
    async fn new_commitment_is_added_and_forwarded() {
        let (epoch_info, signers) = setup();
        let leader = epoch_info.epoch_info().leader(SLOT).id;
        let commitment = commitment(&signers[leader.as_usize()], leader, 3);

        let expected = commitment.vote.clone();
        let mut blockstore = MockBlockstore::new();
        blockstore
            .expect_knows_block_commitment()
            .with(eq(SLOT), eq(commitment.vote.block_hash().clone()), eq(3))
            .times(1)
            .returning(|_, _, _| false);
        blockstore
            .expect_add_block_commitment()
            .withf(move |vote, position| {
                vote.clone().into_vote() == Vote::Notar(expected.clone()) && *position == 3
            })
            .times(1)
            .returning(|_, _| Box::pin(async {}));
        let blockstore: SharedBlockstore = Arc::new(RwLock::new(blockstore));
        handle_block_commitment(commitment, &disseminator(1), &blockstore, &epoch_info).await;
    }

    #[tokio::test]
    async fn position_beyond_the_relays_is_dropped() {
        let (epoch_info, signers) = setup();
        let leader = epoch_info.epoch_info().leader(SLOT).id;
        let position = u16::try_from(TOTAL_SHREDS).unwrap();
        let commitment = commitment(&signers[leader.as_usize()], leader, position);
        let blockstore = blockstore(false, 0);
        handle_block_commitment(commitment, &disseminator(0), &blockstore, &epoch_info).await;
    }

    #[tokio::test]
    async fn commitment_of_another_validator_is_dropped() {
        let (epoch_info, signers) = setup();
        let leader = epoch_info.epoch_info().leader(SLOT).id;
        let other = ValidatorIndex::new((leader.inner() + 1) % 4);
        let commitment = commitment(&signers[other.as_usize()], other, 0);
        let blockstore = blockstore(false, 0);
        handle_block_commitment(commitment, &disseminator(0), &blockstore, &epoch_info).await;
    }

    #[tokio::test]
    async fn known_commitment_is_dropped() {
        let (epoch_info, signers) = setup();
        let leader = epoch_info.epoch_info().leader(SLOT).id;
        // validly signed, so only the known check can stop it being added and forwarded
        let commitment = commitment(&signers[leader.as_usize()], leader, 0);
        let blockstore = blockstore(true, 0);
        handle_block_commitment(commitment, &disseminator(0), &blockstore, &epoch_info).await;
    }

    #[tokio::test]
    async fn commitment_with_invalid_signature_is_dropped() {
        let (epoch_info, signers) = setup();
        let leader = epoch_info.epoch_info().leader(SLOT).id;
        let other = ValidatorIndex::new((leader.inner() + 1) % 4);
        let commitment = commitment(&signers[other.as_usize()], leader, 0);
        let blockstore = blockstore(false, 0);
        handle_block_commitment(commitment, &disseminator(0), &blockstore, &epoch_info).await;
    }
}
