// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Block repair sub-protocol.
//!
//! This module implements the double-Merkle based block repair protocol.
//! It uses the fact that the block hash is the root of a Merkle tree, where
//! the leaves of this tree are the Merkle roots of each of the block's slices.
//! Each repair response is accompanied by a Merkle proof and can thus be
//! individually verified.
//!
//! The same requests and responses carry the validators' Ax public keys before they are
//! needed (Section 5.2 of the white paper): a node asks for the keys of each validator it
//! lacks, one slot at a time, and checks each answer by its Merkle path to the root the
//! validator committed to. It asks the validator itself and two others, as any node that
//! holds the keys can serve them.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use log::{debug, trace, warn};
use wincode::{SchemaRead, SchemaWrite};

use crate::consensus::{DELTA, SharedBlockstore, SharedPool, ValidatorEpochInfo};
use crate::crypto::ax::SlotKeysProof;
use crate::crypto::merkle::{DoubleMerkleProof, DoubleMerkleTree, SliceRoot};
use crate::crypto::{Hash, hash};
use crate::disseminator::rotor::{SamplingStrategy, StakeWeightedSampler};
use crate::network::{Network, RepairRequesterNetwork, RepairResponderNetwork};
use crate::shredder::{Shred, ShredIndex, ValidatedShred};
use crate::types::SliceIndex;
use crate::{BlockId, Slot, ValidatorIndex};

/// Most requests for Ax public keys a node has outstanding at once.
const AX_KEYS_IN_FLIGHT: usize = 256;

/// Maximum time to wait for a response to a repair request.
///
/// After a request times out we retry it from another node.
const REPAIR_TIMEOUT: Duration = DELTA.checked_mul(2).unwrap();

/// Different types of [`RepairRequest`] messages.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub enum RepairRequestType {
    /// Request for the total number of slices in block with a given hash.
    LastSliceRoot(BlockId),
    /// Request for the root hash of a slice, identified by block hash and slice index.
    SliceRoot(BlockId, SliceIndex),
    /// Request for shred, identified by block hash, slice index and shred index.
    Shred(BlockId, SliceIndex, ShredIndex),
    /// Request for a validator's Ax public keys of one slot.
    AxSlotKeys(ValidatorIndex, Slot),
}

impl RepairRequestType {
    /// Digests the [`RepairRequestType`] into a [`crate::crypto::Hash`].
    fn hash(&self) -> Hash {
        let repair = RepairRequest {
            req_type: self.clone(),
            sender: ValidatorIndex::new(0),
        };
        let msg_bytes = crate::serialize(&repair);
        hash(&msg_bytes)
    }
}

/// Request messages for the repair sub-protocol.
#[derive(Clone, Debug, SchemaRead, SchemaWrite)]
pub struct RepairRequest {
    /// The validator that sent the message.
    sender: ValidatorIndex,
    /// The type of repair message sent.
    req_type: RepairRequestType,
}

/// Response messages for the repair sub-protocol.
///
/// Each response type corresponds to a specific request message type.
/// Each response contains the request message that it is a response to.
/// If well-formed, it thus contains the corresponding variant of [`RepairRequest`].
#[derive(Clone, Debug, SchemaRead, SchemaWrite)]
pub enum RepairResponse {
    /// Response with the last slice's Merkle root hash, plus corresponding proof.
    LastSliceRoot(RepairRequestType, SliceIndex, SliceRoot, DoubleMerkleProof),
    /// Response with the Merkle root hash of a specific slice, plus corresponding proof.
    SliceRoot(RepairRequestType, SliceRoot, DoubleMerkleProof),
    /// Response with a specific shred.
    Shred(RepairRequestType, Shred),
    /// Response with a validator's Ax public keys of one slot, and their Merkle path to the
    /// validator's root.
    AxSlotKeys(RepairRequestType, Box<SlotKeysProof>),
    /// Negative acknowledgment indicating the requested data cannot be served.
    ///
    /// Sent when a node cannot fulfil a repair request.
    /// This lets the requester immediately try another peer instead of waiting for a timeout.
    Nack(RepairRequestType),
}

impl RepairResponse {
    /// Returns a reference to the [`RepairRequestType`] that this response corresponds to.
    #[must_use]
    const fn request_type(&self) -> &RepairRequestType {
        match self {
            Self::LastSliceRoot(req_type, _, _, _)
            | Self::SliceRoot(req_type, _, _)
            | Self::Shred(req_type, _)
            | Self::AxSlotKeys(req_type, _)
            | Self::Nack(req_type) => req_type,
        }
    }
}

/// Handle repair requests from other nodes.
///
/// This is separated from [`Repair`] to handle repair requests and responses on separate sockets and tokio tasks.
/// This allows us to prioritise repairing blocks for ourselves over serving repair requests for other nodes.
pub struct RepairRequestHandler<N: Network> {
    epoch_info: Arc<ValidatorEpochInfo>,
    blockstore: SharedBlockstore,
    network: N,
}

impl<N> RepairRequestHandler<N>
where
    N: RepairResponderNetwork,
{
    /// Creates a new repair request handler instance.
    ///
    /// Given `network` instance will be used for receiving repair requests and sending repair responses.
    /// The blockstore will be used to handle the repair requests.
    pub fn new(
        epoch_info: Arc<ValidatorEpochInfo>,
        blockstore: SharedBlockstore,
        network: N,
    ) -> Self {
        Self {
            epoch_info,
            blockstore,
            network,
        }
    }

    /// Main loop of the repair request handler.
    ///
    /// Listens for repair requests on `self.network`.
    /// Looks up the corresponding data in `self.blockstore` and sends replies.
    pub async fn run(&self) {
        loop {
            let request = match self.network.receive().await {
                Ok(req) => req,
                Err(err) => {
                    warn!("receiving repair request failed: {err}");
                    continue;
                }
            };
            if let Err(err) = self.answer_request(request).await {
                warn!("answering repair request failed: {err}");
            }
        }
    }

    /// Tries to answer the given repair request.
    ///
    /// If we have the information in blockstore, it is sent to the requester.
    /// Otherwise, a [`RepairResponse::Nack`] is sent back to the requester.
    #[hotpath::measure]
    async fn answer_request(&self, request: RepairRequest) -> std::io::Result<()> {
        trace!("answering repair request: {request:?}");

        // drop requests from validators outside the current epoch's set,
        // otherwise `validator()` indexing in `send_response` would panic on byzantine input
        let epoch = self.epoch_info.epoch_info();
        if request.sender.as_usize() >= epoch.validators().len() {
            warn!(
                "dropping repair request from unknown validator {:?}",
                request.sender
            );
            return Ok(());
        }

        let response = self
            .try_build_response(&request)
            .await
            .unwrap_or_else(|| RepairResponse::Nack(request.req_type.clone()));
        self.send_response(response, request.sender).await
    }

    /// Tries to build a positive response for the given repair request.
    ///
    /// Returns `None` if the requested data is not available in the blockstore.
    async fn try_build_response(&self, request: &RepairRequest) -> Option<RepairResponse> {
        match &request.req_type {
            RepairRequestType::LastSliceRoot(block_id) => {
                let blockstore = self.blockstore.read().await;
                let last_slice = blockstore.get_last_slice_index(block_id)?;
                let root = blockstore.get_slice_root(block_id, last_slice)?;
                let proof = blockstore.create_double_merkle_proof(block_id, last_slice)?;
                drop(blockstore);
                Some(RepairResponse::LastSliceRoot(
                    request.req_type.clone(),
                    last_slice,
                    root,
                    proof,
                ))
            }
            RepairRequestType::SliceRoot(block_id, slice) => {
                let blockstore = self.blockstore.read().await;
                let root = blockstore.get_slice_root(block_id, *slice)?;
                let proof = blockstore.create_double_merkle_proof(block_id, *slice)?;
                drop(blockstore);
                Some(RepairResponse::SliceRoot(
                    request.req_type.clone(),
                    root,
                    proof,
                ))
            }
            RepairRequestType::Shred(block_id, slice, shred_index) => {
                let blockstore = self.blockstore.read().await;
                let shred = blockstore
                    .get_shred(block_id, *slice, *shred_index)
                    .cloned()?;
                drop(blockstore);
                Some(RepairResponse::Shred(
                    request.req_type.clone(),
                    shred.into_shred(),
                ))
            }
            RepairRequestType::AxSlotKeys(validator, slot) => {
                let proof = self
                    .epoch_info
                    .ax_keys()?
                    .slot_keys_proof(*validator, *slot)?;
                Some(RepairResponse::AxSlotKeys(
                    request.req_type.clone(),
                    Box::new(proof),
                ))
            }
        }
    }

    #[hotpath::measure]
    async fn send_response(
        &self,
        response: RepairResponse,
        validator: ValidatorIndex,
    ) -> std::io::Result<()> {
        let to = self
            .epoch_info
            .epoch_info()
            .validator(validator)
            .repair_requester_address;
        self.network.send(&response, to).await
    }
}

/// Instance of double-Merkle based block repair protocol.
///
/// This is used by the node to repair blocks that it is missing.
/// This does not answer repair requests from other nodes, that is handled by [`RepairRequestHandler`].
pub struct Repair<N: Network> {
    blockstore: SharedBlockstore,
    pool: SharedPool,
    slice_roots: BTreeMap<(BlockId, SliceIndex), SliceRoot>,
    /// Index of the last slice of each block being repaired, proved by its block hash.
    ///
    /// Shreds are not signed and their header is not covered by the slice root, so a
    /// repaired shred's last-slice flag is checked against this.
    last_slices: BTreeMap<BlockId, SliceIndex>,
    outstanding_requests: BTreeMap<Hash, RepairRequestType>,
    /// Expiry times of outstanding requests, earliest first (min-heap via [`Reverse`]).
    request_timeouts: BinaryHeap<Reverse<(Instant, Hash)>>,
    network: N,
    sampler: StakeWeightedSampler,
    epoch_info: Arc<ValidatorEpochInfo>,
    /// Offset in the epoch of the next slot to ask Ax public keys for.
    ax_cursor: u64,
    /// Requests for Ax public keys outstanding.
    ax_in_flight: usize,
}

impl<N> Repair<N>
where
    N: RepairRequesterNetwork,
{
    /// Creates a new repair instance.
    ///
    /// Given `network` will be used for sending repair requests and receiving repair responses.
    /// Any repaired shreds will be written into the provided `blockstore`.
    pub fn new(
        blockstore: SharedBlockstore,
        pool: SharedPool,
        network: N,
        epoch_info: Arc<ValidatorEpochInfo>,
    ) -> Self {
        let validators = epoch_info.epoch_info().validators().to_vec();
        let sampler = StakeWeightedSampler::new(validators);
        Self {
            blockstore,
            pool,
            slice_roots: BTreeMap::new(),
            last_slices: BTreeMap::new(),
            outstanding_requests: BTreeMap::new(),
            request_timeouts: BinaryHeap::new(),
            network,
            ax_cursor: 0,
            ax_in_flight: 0,
            sampler,
            epoch_info,
        }
    }

    /// Main loop of the repair protocol.
    ///
    /// Listens to incoming requests for blocks to repair on `self.repair_channel`.
    /// Initiates the corresponding repair process and handles ongoing repairs.
    pub async fn repair_loop(&mut self, mut repair_receiver: tokio::sync::mpsc::Receiver<BlockId>) {
        self.request_ax_keys().await;
        loop {
            let next_timeout = self.request_timeouts.peek().map(|Reverse((t, _))| t);
            let sleep_duration = match next_timeout {
                None => std::time::Duration::MAX,
                Some(t) => t.duration_since(Instant::now()),
            };
            tokio::select! {
                // handle repair response from network
                res = self.network.receive() => match res {
                    Ok(response) => self.handle_response(response).await,
                    Err(err) => warn!("receiving repair response failed: {err}"),
                },
                // handle request for repairing new block
                Some(block_id) = repair_receiver.recv() => {
                    self.repair_block(block_id).await;
                }
                // handle next request timeout
                () = tokio::time::sleep(sleep_duration) => {
                    let Some(Reverse((_, hash))) = self.request_timeouts.pop() else {
                        continue;
                    };
                    if let Some(request) = self.outstanding_requests.remove(&hash) {
                        debug!("retrying timed-out repair request {request:?}");
                        if let Err(err) = self.send_request(request).await {
                            warn!("sending timed-out repair request failed: {err}");
                        }
                    }
                }
            }
        }
    }

    /// Starts repair process for the block specified by `slot` and `block_hash`.
    pub async fn repair_block(&mut self, block_id: BlockId) {
        let (slot, block_hash) = &block_id;
        if self.blockstore.read().await.get_block(&block_id).is_some() {
            trace!(
                "ignoring repair for block {} in slot {slot}, already have the block",
                block_hash.short_hex()
            );
            return;
        }

        debug!("repairing block {} in slot {slot}", block_hash.short_hex());
        let req = RepairRequestType::LastSliceRoot(block_id);
        if let Err(err) = self.send_request(req).await {
            warn!("sending initial repair request failed: {err}");
        }
    }

    /// Handles a repair response, storing the received data.
    ///
    /// If the response contains a shred, it will be stored in the blockstore.
    /// Otherwise, metadata is stored in the [`Repair`] struct itself.
    /// Does nothing if the provided `response` is not well-formed.
    #[hotpath::measure]
    async fn handle_response(&mut self, response: RepairResponse) {
        trace!("handling repair response: {response:?}");
        let request_hash = response.request_type().hash();

        // check whether we are (still) waiting on response to this request
        // NOTE: The request stays outstanding until a valid response arrives, so a peer
        // answering first with an invalid one cannot cancel it.
        if !self.outstanding_requests.contains_key(&request_hash) {
            warn!("received repair response for unknown request {response:?}");
            return;
        }

        match response {
            RepairResponse::Nack(RepairRequestType::AxSlotKeys(..)) => {
                // NOTE: Few nodes may hold the keys yet, and the validator itself was asked
                // too, so this waits for the timeout rather than asking again at once.
                trace!("received NACK for Ax public keys");
            }
            RepairResponse::Nack(req_type) => {
                self.outstanding_requests.remove(&request_hash);
                debug!("received NACK for repair request {req_type:?}, retrying immediately");
                if let Err(err) = self.send_request(req_type).await {
                    warn!("retrying NACKed repair request failed: {err}");
                }
            }
            RepairResponse::LastSliceRoot(req_type, last_slice, root, proof) => {
                // check validity of response
                let RepairRequestType::LastSliceRoot(block_id) = &req_type else {
                    warn!("repair response (LastSliceRoot) to mismatching request {req_type:?}");
                    return;
                };
                let (_, block_hash) = block_id;
                if !DoubleMerkleTree::check_proof_last(
                    &root,
                    last_slice.inner(),
                    block_hash,
                    &proof,
                ) {
                    warn!("repair response (LastSliceRoot) with invalid proof");
                    return;
                }
                self.outstanding_requests.remove(&request_hash);

                // store slice Merkle root
                self.slice_roots
                    .insert((block_id.clone(), last_slice), root);
                self.last_slices.insert(block_id.clone(), last_slice);

                // issue next requests
                // TODO: do not request last slice root again
                // TODO: already requests shreds for last slice here
                for slice in last_slice.until() {
                    let req_type = RepairRequestType::SliceRoot(block_id.clone(), slice);
                    if let Err(err) = self.send_request(req_type).await {
                        warn!("sending SliceRoot repair request failed: {err}");
                    }
                }
            }
            RepairResponse::SliceRoot(req_type, root, proof) => {
                // check validity of response
                let RepairRequestType::SliceRoot(ref block_id, slice) = req_type else {
                    warn!("repair response (SliceRoot) to mismatching request {req_type:?}");
                    return;
                };
                let (_, block_hash) = block_id;
                if !DoubleMerkleTree::check_proof(&root, slice.inner(), block_hash, &proof) {
                    warn!("repair response (SliceRoot) with invalid proof");
                    return;
                }
                self.outstanding_requests.remove(&request_hash);

                // store slice Merkle root
                self.slice_roots.insert((block_id.clone(), slice), root);

                // issue next requests
                // HACK: workaround for when other nodes don't have the first `DATA_SHREDS` shreds
                for shred_index in ShredIndex::all() {
                    let req = RepairRequestType::Shred(block_id.clone(), slice, shred_index);
                    if let Err(err) = self.send_request(req).await {
                        warn!("sending Shred repair request failed: {err}");
                    }
                }
            }
            RepairResponse::AxSlotKeys(req_type, proof) => {
                let RepairRequestType::AxSlotKeys(validator, slot) = req_type else {
                    warn!("repair response (AxSlotKeys) to mismatching request {req_type:?}");
                    return;
                };
                let Some(keys) = self.epoch_info.ax_keys() else {
                    return;
                };
                if let Err(err) = keys.insert_slot(validator, slot, &proof) {
                    warn!("repair response (AxSlotKeys) with invalid keys: {err}");
                    return;
                }
                self.outstanding_requests.remove(&request_hash);
                self.ax_in_flight = self.ax_in_flight.saturating_sub(1);
                if keys.has_public_keys(validator) {
                    debug!("received the Ax public keys of validator {validator}");
                }
                self.request_ax_keys().await;
            }
            RepairResponse::Shred(req_type, shred) => {
                // check validity of response
                let RepairRequestType::Shred(ref block_id, slice, index) = req_type else {
                    warn!("repair response (Shred) to mismatching request {req_type:?}");
                    return;
                };
                let (slot, block_hash) = block_id;
                if shred.payload().header.slot != *slot
                    || shred.payload().header.slice_index != slice
                    || shred.payload().shred_index != index
                {
                    warn!("repair response (Shred) for mismatching shred index");
                    return;
                }
                let Some(root) = self.slice_roots.get(&(block_id.clone(), slice)) else {
                    unreachable!("issued repair request (Shred) before knowing slice root");
                };
                // NOTE: Shreds are not signed. The slice root, proved against the block hash,
                // authenticates the shred's data and index; the last-slice flag is checked
                // against the last slice proved the same way.
                let validated = ValidatedShred::new(shred);
                if validated.slice_root() != root {
                    warn!("repair response (Shred) with slice root not matching proved slice root");
                    return;
                }
                let is_last = self.last_slices.get(block_id) == Some(&slice);
                if validated.payload().header.is_last != is_last {
                    warn!("repair response (Shred) with a wrong last-slice flag");
                    return;
                }
                self.outstanding_requests.remove(&request_hash);

                // store shred
                let res = self
                    .blockstore
                    .write()
                    .await
                    .add_shred_from_repair(block_hash.clone(), validated)
                    .await;
                if let Ok(Some(block_info)) = res {
                    // NOTE: Every slice root is proved against the block hash, so the block
                    // put together from them has that hash.
                    debug_assert_eq!(&block_info.hash, block_hash);
                    self.pool
                        .write()
                        .await
                        .add_block((*slot, block_info.hash), block_info.parent)
                        .await;
                    debug!(
                        "successfully repaired block {} in slot {}",
                        block_hash.short_hex(),
                        slot
                    );
                }
            }
        }
    }

    /// Asks for the Ax public keys of validators whose keys this node lacks, slot by slot,
    /// keeping about [`AX_KEYS_IN_FLIGHT`] requests outstanding.
    ///
    /// It asks for one slot of every such validator before the next slot, so that the keys
    /// of the epoch's first slots, which consensus needs first, arrive first. Lost requests
    /// are sent again when they time out, like all repair requests.
    async fn request_ax_keys(&mut self) {
        let Some(keys) = self.epoch_info.ax_keys() else {
            return;
        };
        let roots = keys.roots();
        let (first_slot, num_slots) = (roots.first_slot(), roots.num_slots());
        let own = self.epoch_info.own_id();
        let lacking: Vec<_> = (0..roots.num_validators() as u64)
            .map(ValidatorIndex::new)
            .filter(|v| *v != own && !keys.has_public_keys(*v))
            .collect();
        let mut requests = Vec::new();
        while !lacking.is_empty()
            && self.ax_cursor < num_slots
            && self.ax_in_flight < AX_KEYS_IN_FLIGHT
        {
            let slot = Slot::new(first_slot.inner().saturating_add(self.ax_cursor));
            self.ax_cursor = self.ax_cursor.saturating_add(1);
            for validator in &lacking {
                self.ax_in_flight = self.ax_in_flight.saturating_add(1);
                requests.push(RepairRequestType::AxSlotKeys(*validator, slot));
            }
        }
        for request in requests {
            if let Err(err) = self.send_request(request).await {
                warn!("sending AxSlotKeys repair request failed: {err}");
            }
        }
    }

    #[hotpath::measure]
    async fn send_request(&mut self, req_type: RepairRequestType) -> std::io::Result<()> {
        let hash = req_type.hash();

        let expiry = Instant::now()
            .checked_add(REPAIR_TIMEOUT)
            .expect("the repair timeout is a few seconds");
        self.outstanding_requests
            .insert(hash.clone(), req_type.clone());
        self.request_timeouts.retain(|Reverse((_, h))| h != &hash);
        self.request_timeouts.push(Reverse((expiry, hash)));

        let request = RepairRequest {
            sender: self.epoch_info.own_id(),
            req_type,
        };
        // HACK: magic number to fix high-failure scenarios
        let mut to_all = HashSet::new();
        if let RepairRequestType::AxSlotKeys(validator, _) = &request.req_type {
            let epoch = self.epoch_info.epoch_info();
            if validator.as_usize() < epoch.validators().len() {
                to_all.insert(epoch.validator(*validator).repair_responder_address);
            }
        }
        for _ in 0..10 {
            to_all.insert(self.pick_random_peer());
            if to_all.len() == 3 {
                break;
            }
        }
        self.network.send_to_many(&request, to_all).await?;
        Ok(())
    }

    fn pick_random_peer(&self) -> SocketAddr {
        let mut rng = rand::rng();
        let mut peer_info = self.sampler.sample_info(&mut rng);
        while peer_info.id == self.epoch_info.own_id() {
            peer_info = self.sampler.sample_info(&mut rng);
        }
        peer_info.repair_responder_address
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use tokio::sync::RwLock;
    use tokio::sync::mpsc::Sender;

    use super::*;
    use crate::ValidatorIndex;
    use crate::consensus::{BlockstoreImpl, EpochInfo, PoolImpl};
    use crate::crypto::ax::{AxEpochRoots, AxMessage};
    use crate::crypto::merkle::GENESIS_BLOCK_HASH;
    use crate::network::simulated::SimulatedNetworkCore;
    use crate::network::{SimulatedNetwork, localhost_ip_sockaddr};
    use crate::shredder::TOTAL_SHREDS;
    use crate::test_utils::{create_random_shredded_block, generate_validators, random_block_id};
    use crate::types::Slot;
    use crate::types::slice_index::MAX_SLICES_PER_BLOCK;

    /// Test context for repair tests.
    ///
    /// Sets up a small network of 2 validators:
    /// - Validator 0: leader of the genesis window, no repair instance.
    /// - Validator 1: has repair set up, is not the leader.
    struct TestContext {
        repair_tx: Sender<BlockId>,
        blockstore: SharedBlockstore,
        /// Validator 0's network endpoint for handling repair requests
        /// (receives [`RepairRequest`] messages, sends [`RepairResponse`] messages).
        v0_request_net: SimulatedNetwork<RepairResponse, RepairRequest>,
        /// Validator 0's network endpoint for handling repair responses
        /// (sends [`RepairRequest`] messages, receives [`RepairResponse`] messages).
        v0_reply_net: SimulatedNetwork<RepairRequest, RepairResponse>,
    }

    async fn setup() -> TestContext {
        // create EpochInfo for 2 validators and the corresponding network
        let (_, epoch_info) = generate_validators(2);
        let mut validators = epoch_info.validators().to_vec();
        validators[0].repair_requester_address = localhost_ip_sockaddr(0);
        validators[0].repair_responder_address = localhost_ip_sockaddr(1);
        validators[1].repair_requester_address = localhost_ip_sockaddr(2);
        validators[1].repair_responder_address = localhost_ip_sockaddr(3);

        let core = Arc::new(SimulatedNetworkCore::new(1, 0.0, 0.0));
        let v0_repair_requester_network = core.join_unlimited(ValidatorIndex::new(0)).await;
        let v0_repair_responder_network = core.join_unlimited(ValidatorIndex::new(1)).await;
        let v1_repair_requester_network = core.join_unlimited(ValidatorIndex::new(2)).await;
        let v1_repair_responder_network = core.join_unlimited(ValidatorIndex::new(3)).await;

        let epoch_info = Arc::new(EpochInfo::new(validators));
        let epoch_info = Arc::new(ValidatorEpochInfo::new(ValidatorIndex::new(1), epoch_info));

        // set up blockstore
        let (blockstore_tx, blockstore_rx) = tokio::sync::mpsc::channel(100);
        let blockstore: SharedBlockstore =
            Arc::new(RwLock::new(BlockstoreImpl::new(blockstore_tx)));

        // set up pool
        let (pool_tx, pool_rx) = tokio::sync::mpsc::channel(100);
        let (repair_tx, repair_rx) = tokio::sync::mpsc::channel(100);
        let pool: SharedPool = Arc::new(RwLock::new(PoolImpl::new(
            epoch_info.clone(),
            pool_tx,
            repair_tx.clone(),
        )));

        // create and start Repair instance
        let mut repair = Repair::new(
            Arc::clone(&blockstore),
            pool,
            v1_repair_requester_network,
            epoch_info.clone(),
        );
        tokio::spawn(async move {
            repair.repair_loop(repair_rx).await;
            // keep event receivers alive so sends from blockstore/pool don't fail
            drop(blockstore_rx);
            drop(pool_rx);
        });
        let repair_request_handler =
            RepairRequestHandler::new(epoch_info, blockstore.clone(), v1_repair_responder_network);
        tokio::spawn(async move {
            repair_request_handler.run().await;
        });
        TestContext {
            repair_tx,
            blockstore,
            v0_request_net: v0_repair_responder_network,
            v0_reply_net: v0_repair_requester_network,
        }
    }

    /// Nodes that start with only their own Ax public keys and everyone's roots receive
    /// all others' keys through repair, and can serve the keys they received.
    #[tokio::test]
    async fn ax_keys_are_exchanged() {
        const NODES: u64 = 3;
        const SLOTS: u64 = 40;
        let (signers, epoch_info) = generate_validators(NODES);
        let mut validators = epoch_info.validators().to_vec();
        for (i, v) in validators.iter_mut().enumerate() {
            v.repair_requester_address = localhost_ip_sockaddr(2 * i as u16);
            v.repair_responder_address = localhost_ip_sockaddr(2 * i as u16 + 1);
        }
        let public_keys: Vec<_> = signers
            .iter()
            .map(|signer| Arc::new(signer.epoch_public_keys(Slot::genesis(), SLOTS)))
            .collect();
        let roots = public_keys.iter().map(|keys| keys.root()).collect();
        let cluster = signers[0].cluster();
        let roots = AxEpochRoots::new(cluster, Slot::genesis(), SLOTS, roots);
        let epoch = Arc::new(EpochInfo::new(validators).with_ax_roots(roots));

        let core = Arc::new(SimulatedNetworkCore::new(1, 0.0, 0.0));
        let mut nodes = Vec::new();
        for i in 0..NODES {
            let own = ValidatorIndex::new(i);
            let node = Arc::new(ValidatorEpochInfo::new(own, Arc::clone(&epoch)));
            let keys = node.ax_keys().unwrap();
            keys.insert(own, Arc::clone(&public_keys[i as usize]))
                .unwrap();
            let requester = core.join_unlimited(ValidatorIndex::new(2 * i)).await;
            let responder = core.join_unlimited(ValidatorIndex::new(2 * i + 1)).await;
            let (blockstore_tx, blockstore_rx) = tokio::sync::mpsc::channel(100);
            let blockstore: SharedBlockstore =
                Arc::new(RwLock::new(BlockstoreImpl::new(blockstore_tx)));
            let (pool_tx, pool_rx) = tokio::sync::mpsc::channel(100);
            let (repair_tx, repair_rx) = tokio::sync::mpsc::channel(100);
            let pool: SharedPool = Arc::new(RwLock::new(PoolImpl::new(
                Arc::clone(&node),
                pool_tx,
                repair_tx.clone(),
            )));
            let mut repair =
                Repair::new(Arc::clone(&blockstore), pool, requester, Arc::clone(&node));
            tokio::spawn(async move {
                repair.repair_loop(repair_rx).await;
                drop((blockstore_rx, pool_rx, repair_tx));
            });
            let handler = RepairRequestHandler::new(Arc::clone(&node), blockstore, responder);
            tokio::spawn(async move { handler.run().await });
            nodes.push(node);
        }

        let all = |nodes: &[Arc<ValidatorEpochInfo>]| {
            nodes.iter().all(|node| {
                (0..NODES).all(|v| {
                    node.ax_keys()
                        .unwrap()
                        .has_public_keys(ValidatorIndex::new(v))
                })
            })
        };
        for _ in 0..100 {
            if all(&nodes) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            all(&nodes),
            "every node holds every validator's Ax public keys"
        );
        // and the keys received are the ones committed to
        let keys = nodes[0].ax_keys().unwrap();
        for v in 1..NODES {
            let v = ValidatorIndex::new(v);
            let slot = Slot::new(17);
            let proof = keys.slot_keys_proof(v, slot).unwrap();
            let signature = signers[v.as_usize()]
                .sign(slot, AxMessage::SkipVote)
                .unwrap();
            assert_eq!(
                signature.verify_with_proof(keys.roots(), &proof, v, slot, AxMessage::SkipVote),
                Ok(())
            );
        }
    }

    #[tokio::test]
    async fn repair_tiny_block() {
        repair_block(1, false).await;
    }

    #[tokio::test]
    async fn repair_regular_block() {
        repair_block(10, false).await;
    }

    #[tokio::test]
    #[ignore = "slow in debug mode; runs in release via `just test-sequential`"]
    async fn repair_large_block() {
        repair_block(MAX_SLICES_PER_BLOCK, false).await;
    }

    #[tokio::test]
    async fn repair_ignores_wrong_last_slice_flags() {
        // the slice root does not cover the header, so a responder can flip the flag
        repair_block(1, true).await;
        repair_block(3, true).await;
    }

    /// Repairs a block of `num_slices` slices, answering every request.
    ///
    /// With `flip_last`, every shred is first answered with a copy whose last-slice flag
    /// is flipped, which repair must ignore.
    async fn repair_block(num_slices: usize, flip_last: bool) {
        let ctx = setup().await;

        // create a block to repair
        let slot = Slot::genesis().next();
        let (block_hash, merkle_tree, shreds) = create_random_shredded_block(slot, num_slices);
        let block_to_repair = (slot, block_hash);

        // ask repair instance to repair this block
        ctx.repair_tx.send(block_to_repair.clone()).await.unwrap();

        // expect LastSliceRoot request first
        let msg = ctx.v0_request_net.receive().await.unwrap();
        let req_type = RepairRequestType::LastSliceRoot(block_to_repair.clone());
        assert_eq!(msg.req_type, req_type);

        // answer LastSliceRoot request
        let response = RepairResponse::LastSliceRoot(
            req_type,
            SliceIndex::new_for_test(num_slices - 1),
            shreds.last().unwrap()[0].slice_root().clone(),
            merkle_tree.create_proof(num_slices - 1),
        );
        // responses go to v1's repair requester socket (joined at index 2)
        let port1 = localhost_ip_sockaddr(2);
        ctx.v0_request_net.send(&response, port1).await.unwrap();

        // expect SliceRoot requests next
        let mut slice_roots_requested = BTreeSet::new();
        while slice_roots_requested.len() < num_slices {
            let msg = ctx.v0_request_net.receive().await.unwrap();

            for slice in SliceIndex::all().take(num_slices) {
                let req_type = RepairRequestType::SliceRoot(block_to_repair.clone(), slice);
                if msg.req_type == req_type {
                    slice_roots_requested.insert(slice);
                    break;
                }
            }
        }

        // assert all other slice roots requested + answer the requests
        for slice in SliceIndex::all().take(num_slices) {
            assert!(slice_roots_requested.contains(&slice));
            let req_type = RepairRequestType::SliceRoot(block_to_repair.clone(), slice);
            let root = shreds[slice.inner()][0].slice_root().clone();
            let proof = merkle_tree.create_proof(slice.inner());
            let response = RepairResponse::SliceRoot(req_type, root, proof);
            ctx.v0_request_net.send(&response, port1).await.unwrap();

            // expect Shred requests for this slice next
            let mut shreds_requested = BTreeSet::new();
            while shreds_requested.len() < TOTAL_SHREDS {
                let msg = ctx.v0_request_net.receive().await.unwrap();
                for shred_index in ShredIndex::all() {
                    let req_type =
                        RepairRequestType::Shred(block_to_repair.clone(), slice, shred_index);
                    if msg.req_type == req_type {
                        shreds_requested.insert(shred_index);
                        break;
                    }
                }
            }

            // assert all shreds requested + answer the requests
            let slice_shreds = shreds[slice.inner()].clone();
            for (shred_index, shred) in slice_shreds.into_iter().take(TOTAL_SHREDS).enumerate() {
                let shred_index = ShredIndex::new(shred_index).unwrap();
                assert!(shreds_requested.contains(&shred_index));
                let req_type =
                    RepairRequestType::Shred(block_to_repair.clone(), slice, shred_index);
                let shred = shred.into_shred();
                if flip_last {
                    let mut flipped = shred.clone();
                    flipped.payload_mut().header.is_last ^= true;
                    let response = RepairResponse::Shred(req_type.clone(), flipped);
                    ctx.v0_request_net.send(&response, port1).await.unwrap();
                }
                let response = RepairResponse::Shred(req_type, shred);
                ctx.v0_request_net.send(&response, port1).await.unwrap();
            }
        }

        // block should be repaired shortly; poll until it lands rather than
        // relying on a fixed sleep, which is racy under CI load
        let repaired = tokio::time::timeout(Duration::from_secs(10), async {
            while ctx
                .blockstore
                .read()
                .await
                .get_block(&block_to_repair)
                .is_none()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(repaired.is_ok(), "block was not repaired within timeout");
    }

    #[tokio::test]
    async fn oldest_timed_out_request_retried_first() {
        let ctx = setup().await;

        // ask to repair two different blocks, then never answer any requests
        let block_a = random_block_id(Slot::genesis().next());
        let block_b = random_block_id(Slot::genesis().next().next());
        ctx.repair_tx.send(block_a.clone()).await.unwrap();
        ctx.repair_tx.send(block_b.clone()).await.unwrap();

        // consume the two initial requests
        let msg = ctx.v0_request_net.receive().await.unwrap();
        let req_type_a = RepairRequestType::LastSliceRoot(block_a);
        assert_eq!(msg.req_type, req_type_a);
        let msg = ctx.v0_request_net.receive().await.unwrap();
        assert_eq!(msg.req_type, RepairRequestType::LastSliceRoot(block_b));

        // both requests time out, the one sent first must be retried first
        let msg = ctx.v0_request_net.receive().await.unwrap();
        assert_eq!(msg.req_type, req_type_a);
    }

    #[tokio::test]
    async fn unknown_sender_request_dropped() {
        let ctx = setup().await;
        let num_validators = 2;
        let block_id = (Slot::genesis().next(), GENESIS_BLOCK_HASH);

        // send a request with an out-of-bounds `sender`
        // the handler must drop it instead of panicking on `validator()` lookup
        let request = RepairRequest {
            req_type: RepairRequestType::LastSliceRoot(block_id.clone()),
            sender: ValidatorIndex::new(num_validators),
        };
        let port1 = localhost_ip_sockaddr(3);
        ctx.v0_reply_net.send(&request, port1).await.unwrap();

        // no response is expected; verify by following up with a valid request
        // and checking we get its response (proves the handler is still alive)
        let valid_request = RepairRequest {
            req_type: RepairRequestType::SliceRoot(block_id, SliceIndex::new_for_test(0)),
            sender: ValidatorIndex::new(0),
        };
        ctx.v0_reply_net.send(&valid_request, port1).await.unwrap();
        let msg = ctx.v0_reply_net.receive().await.unwrap();
        assert!(matches!(
            msg,
            RepairResponse::Nack(RepairRequestType::SliceRoot(..))
        ));
    }

    #[tokio::test]
    async fn answer_requests() {
        const SLICES: usize = 2;
        let ctx = setup().await;

        // create a block to repair
        let slot = Slot::genesis().next();
        let (block_hash, _, shreds) = create_random_shredded_block(slot, SLICES);
        let block_to_repair = (slot, block_hash.clone());

        // ingest the block into blockstore
        let mut b = ctx.blockstore.write().await;
        for slice_shreds in shreds.clone() {
            for shred in slice_shreds {
                let _ = b.add_shred_from_dissemination(shred).await;
            }
        }
        drop(b);
        assert_eq!(
            ctx.blockstore.read().await.disseminated_block_hash(slot),
            Some(&block_hash)
        );
        assert!(
            ctx.blockstore
                .read()
                .await
                .get_block(&block_to_repair)
                .is_some()
        );

        // request last slice root to learn how many slices there are
        let request = RepairRequest {
            req_type: RepairRequestType::LastSliceRoot(block_to_repair.clone()),
            sender: ValidatorIndex::new(0),
        };
        // requests go to v1's repair responder socket (joined at index 3)
        let port1 = localhost_ip_sockaddr(3);
        ctx.v0_reply_net.send(&request, port1).await.unwrap();

        // verify response
        let msg = ctx.v0_reply_net.receive().await.unwrap();
        let RepairResponse::LastSliceRoot(req_type, last_slice, root, proof) = msg else {
            panic!("not LastSliceRoot response");
        };
        assert_eq!(req_type, request.req_type);
        assert_eq!(last_slice.inner(), SLICES - 1);
        assert_eq!(&root, shreds[last_slice.inner()][0].slice_root());
        let correct_proof = ctx
            .blockstore
            .read()
            .await
            .create_double_merkle_proof(&block_to_repair, last_slice)
            .unwrap();
        assert_eq!(proof, correct_proof);

        // request slice roots
        for slice in SliceIndex::all().take(SLICES) {
            let request = RepairRequest {
                req_type: RepairRequestType::SliceRoot(block_to_repair.clone(), slice),
                sender: ValidatorIndex::new(0),
            };
            ctx.v0_reply_net.send(&request, port1).await.unwrap();

            // verify response
            let msg = ctx.v0_reply_net.receive().await.unwrap();
            let RepairResponse::SliceRoot(req_type, root, proof) = msg else {
                panic!("not SliceRoot response");
            };
            assert_eq!(req_type, request.req_type);
            assert_eq!(&root, shreds[slice.inner()][0].slice_root());
            let correct_proof = ctx
                .blockstore
                .read()
                .await
                .create_double_merkle_proof(&block_to_repair, slice)
                .unwrap();
            assert_eq!(proof, correct_proof);

            // request slice shreds
            for shred_index in ShredIndex::all() {
                let request = RepairRequest {
                    req_type: RepairRequestType::Shred(block_to_repair.clone(), slice, shred_index),
                    sender: ValidatorIndex::new(0),
                };
                ctx.v0_reply_net.send(&request, port1).await.unwrap();

                // verify response
                let msg = ctx.v0_reply_net.receive().await.unwrap();
                let RepairResponse::Shred(req_type, shred) = msg else {
                    panic!("not Shred response");
                };
                assert_eq!(req_type, request.req_type);
                assert_eq!(
                    shred.payload().data,
                    shreds[slice.inner()][*shred_index].payload().data
                );
            }
        }
    }
}
