// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Alpenglow: Global High-Performance Proof-of-Stake Blockchain with Erasure Coding
//!
//! Research reference implementation of the Alpenglow consensus protocol.

#![cfg_attr(
    test,
    expect(
        clippy::arithmetic_side_effects,
        reason = "tests compute expected values freely"
    )
)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod all2all;
pub mod consensus;
pub mod crypto;
pub mod disseminator;
pub mod execution;
pub mod logging;
pub mod network;
pub mod repair;
pub mod shredder;
#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;
pub mod types;
pub mod validator;
#[cfg(test)]
mod vectors;

use std::net::SocketAddr;
use std::sync::Arc;

use rand::RngExt as _;
use serde::{Deserialize, Serialize};
use wincode::config::DefaultConfig;
use wincode::{SchemaRead, SchemaWrite};

pub use self::all2all::All2All;
pub use self::consensus::Alpenglow;
use self::crypto::signature;
pub use self::disseminator::Disseminator;
use self::types::Slot;
pub use self::types::{Stake, ValidatorIndex};
pub use self::validator::Validator;
use crate::all2all::TrivialAll2All;
use crate::consensus::{ConsensusMessage, EpochInfo, ValidatorEpochInfo};
use crate::crypto::ax::{AxClusterTag, AxSigner};
use crate::crypto::merkle::BlockHash;
use crate::crypto::relay::{RelayKeys, RelayPublicKey};
use crate::crypto::signature::SecretKey;
#[cfg(feature = "test-utils")]
use crate::disseminator::DisseminatorMessage;
#[cfg(feature = "test-utils")]
use crate::disseminator::HopPacket;
use crate::disseminator::rotor::{IidQuorumSampler, StakeWeightedSampler};
use crate::disseminator::{DisseminatorPacket, Rotor};
use crate::network::{UdpNetwork, localhost_ip_sockaddr};
use crate::repair::{RepairRequest, RepairResponse};

// NOTE: In many places we assume that `usize` is 64 bits wide.
// So, for now, we only support 64-bit architectures.
const _: () = assert!(std::mem::size_of::<usize>() == 8);

/// Serializes an in-memory value with [`wincode`].
///
/// Panics on encoder failure,
/// which can't happen with a `Vec` writer:
/// wincode only fails on writer I/O errors, and a `Vec` never errors.
pub(crate) fn serialize<T>(value: &T) -> Vec<u8>
where
    T: SchemaWrite<DefaultConfig, Src = T> + ?Sized,
{
    wincode::serialize(value).expect("serializing an in-memory value should not fail")
}

/// Block identifier type.
pub type BlockId = (Slot, BlockHash);

/// Maximum number of bytes a transaction payload can contain.
pub const MAX_TRANSACTION_SIZE: usize = 512;

/// Parsed block with information about parent and transactions as payload.
#[derive(Clone, Debug)]
pub struct Block {
    // TODO: unused
    _slot: Slot,
    hash: BlockHash,
    parent: Slot,
    parent_hash: BlockHash,
    // TODO: unused
    _transactions: Vec<Transaction>,
}

/// Dummy transaction containing payload bytes.
///
/// A transaction cannot hold more than [`MAX_TRANSACTION_SIZE`] payload bytes.
#[derive(Clone, Debug, SchemaRead, SchemaWrite)]
pub struct Transaction(pub Vec<u8>);

/// Validator information as known about other validators.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ValidatorInfo {
    /// Index of the validator in the epoch.
    pub id: ValidatorIndex,
    /// Stake of the validator in the epoch.
    pub stake: Stake,
    /// Ed25519 identity key, which takes part in deriving relay keys ([`crypto::relay`]).
    pub pubkey: signature::PublicKey,
    /// ML-KEM-768 encapsulation key, which takes part in deriving relay keys.
    pub relay_key: RelayPublicKey,
    /// Address the node receives votes and approvals on.
    pub all2all_address: SocketAddr,
    /// Address the node receives shreds and block commitments on.
    pub disseminator_address: SocketAddr,
    /// Address of the node's repair requester; send [`RepairResponse`] messages here when
    /// replying to its [`RepairRequest`].
    pub repair_requester_address: SocketAddr,
    /// Address of the node's repair responder; send [`RepairRequest`] messages here to ask
    /// it to repair a block.
    pub repair_responder_address: SocketAddr,
}

/// Creates Ax signers with random seeds for the validators of a local cluster.
///
/// Adds their public keys for the first [`LOCAL_AX_SLOTS`] slots to `epoch`,
/// so that every node created from it holds the public keys of all.
#[must_use]
pub fn with_local_ax_signers(epoch: EpochInfo) -> (Vec<Arc<AxSigner>>, EpochInfo) {
    let (_keys, signers, epoch) = local_ax_signers(epoch);
    (signers, epoch)
}

/// Like [`with_local_ax_signers`], but also returns the secret key material.
fn local_ax_signers(epoch: EpochInfo) -> (LocalAxKeys, Vec<Arc<AxSigner>>, EpochInfo) {
    let mut rng = rand::rng();
    let keys = LocalAxKeys {
        cluster: AxClusterTag::new(&rng.random()),
        seeds: (0..epoch.validators().len())
            .map(|_| rng.random())
            .collect(),
    };
    let signers: Vec<_> = (0..epoch.validators().len() as u64)
        .map(|id| keys.signer(ValidatorIndex::new(id)))
        .collect();
    let epoch = epoch.with_generated_ax_keys(&signers, LOCAL_AX_SLOTS);
    (keys, signers.into_iter().map(Arc::new).collect(), epoch)
}

/// The secret Ax key material of a local cluster.
struct LocalAxKeys {
    cluster: AxClusterTag,
    seeds: Vec<[u8; 32]>,
}

impl LocalAxKeys {
    /// Creates a signer for the validator that has not signed anything yet.
    fn signer(&self, validator: ValidatorIndex) -> AxSigner {
        AxSigner::new(self.seeds[validator.as_usize()], self.cluster, validator)
    }
}

/// Number of slots from genesis on that local clusters hold Ax public keys for.
///
/// Key generation takes about 0.3 ms per slot and validator, spread over all cores.
pub const LOCAL_AX_SLOTS: u64 = 1024;

type TestNode = Alpenglow<
    TrivialAll2All<UdpNetwork<ConsensusMessage, ConsensusMessage>>,
    Rotor<
        UdpNetwork<DisseminatorPacket, DisseminatorPacket>,
        IidQuorumSampler<StakeWeightedSampler>,
    >,
    UdpNetwork<Transaction, Transaction>,
>;

struct Networks {
    all2all: UdpNetwork<ConsensusMessage, ConsensusMessage>,
    disseminator: UdpNetwork<DisseminatorPacket, DisseminatorPacket>,
    repair_requester: UdpNetwork<RepairRequest, RepairResponse>,
    repair_responder: UdpNetwork<RepairResponse, RepairRequest>,
    txs: UdpNetwork<Transaction, Transaction>,
}

impl Networks {
    fn new() -> Self {
        Self {
            all2all: UdpNetwork::new_with_any_port(),
            disseminator: UdpNetwork::new_with_any_port(),
            repair_requester: UdpNetwork::new_with_any_port(),
            repair_responder: UdpNetwork::new_with_any_port(),
            txs: UdpNetwork::new_with_any_port(),
        }
    }
}

/// Creates [`Alpenglow`] instances for testing and benchmarking purposes.
///
/// This code lives here to enable sharing between different testing and benchmarking.
/// It should not be used in production code.
///
/// The nodes hold each other's Ax public keys for the first [`LOCAL_AX_SLOTS`] slots,
/// and cannot vote after that.
#[must_use]
pub fn create_test_nodes(count: u64) -> Vec<TestNode> {
    build_test_nodes(count).0
}

/// What byzantine validators of a local test cluster know, to attack it from a test.
///
/// It holds the secret keys of the validators it was created for, and none other.
#[cfg(feature = "test-utils")]
pub struct TestAdversary {
    keys: LocalAxKeys,
    byzantine: Vec<ValidatorIndex>,
    /// Relay keys of each byzantine validator, in the order of `byzantine`.
    relay_keys: Vec<RelayKeys>,
    epoch: Arc<EpochInfo>,
    socket: std::net::UdpSocket,
}

#[cfg(feature = "test-utils")]
impl TestAdversary {
    /// Returns the byzantine validators.
    #[must_use]
    pub fn byzantine(&self) -> &[ValidatorIndex] {
        &self.byzantine
    }

    /// Returns the epoch of the cluster, with the addresses of all validators.
    #[must_use]
    pub fn epoch(&self) -> &EpochInfo {
        &self.epoch
    }

    /// Creates a signer for a byzantine validator.
    ///
    /// Each call starts with no keys used, so the adversary can sign conflicting messages
    /// with the same one-time keys, as a byzantine validator would.
    ///
    /// # Panics
    ///
    /// If `validator` is not byzantine.
    #[must_use]
    pub fn signer(&self, validator: ValidatorIndex) -> AxSigner {
        assert!(
            self.byzantine.contains(&validator),
            "not a byzantine validator"
        );
        self.keys.signer(validator)
    }

    /// Sends raw bytes to an address, ignoring errors as UDP would lose the datagram.
    pub fn send_raw(&self, bytes: &[u8], to: SocketAddr) {
        let _ = self.socket.send_to(bytes, to);
    }

    /// Sends a consensus message to a validator's all-to-all port.
    pub fn send_consensus(&self, msg: &ConsensusMessage, to: &ValidatorInfo) {
        self.send_raw(&serialize(msg), to.all2all_address);
    }

    /// Sends a message to a validator's disseminator port, as sent by the byzantine
    /// validator `from` and tagged with the key it shares with `to`.
    ///
    /// # Panics
    ///
    /// If `from` is not byzantine.
    pub fn send_disseminator(
        &self,
        from: ValidatorIndex,
        msg: &DisseminatorMessage,
        to: &ValidatorInfo,
    ) {
        let i = self
            .byzantine
            .iter()
            .position(|v| *v == from)
            .expect("not a byzantine validator");
        let tag = self.relay_keys[i]
            .tag_to(to.id, &serialize(msg))
            .expect("test validators have valid keys");
        let packet = DisseminatorPacket::Hop(HopPacket {
            sender: from,
            tag,
            message: msg.clone(),
        });
        self.send_raw(&serialize(&packet), to.disseminator_address);
    }
}

/// Creates test nodes like [`create_test_nodes`], and a [`TestAdversary`] holding the
/// secret keys of the `byzantine` validators.
///
/// The nodes of byzantine validators are created like all others; a test usually does
/// not run them, and attacks with the adversary instead.
///
/// # Panics
///
/// If a byzantine validator is not one of the `count` validators.
#[cfg(feature = "test-utils")]
#[must_use]
pub fn create_test_nodes_with_adversary(
    count: u64,
    byzantine: &[ValidatorIndex],
) -> (Vec<TestNode>, TestAdversary) {
    assert!(byzantine.iter().all(|v| v.inner() < count));
    let (nodes, keys, epoch, sks) = build_test_nodes(count);
    let mut relay_keys: Vec<_> = RelayKeys::local_cluster(&sks, epoch.validators())
        .into_iter()
        .map(Some)
        .collect();
    let relay_keys = byzantine
        .iter()
        .map(|v| {
            relay_keys[v.as_usize()]
                .take()
                .expect("byzantine validators are distinct")
        })
        .collect();
    let adversary = TestAdversary {
        keys,
        byzantine: byzantine.to_vec(),
        relay_keys,
        epoch,
        socket: std::net::UdpSocket::bind("127.0.0.1:0").expect("binding to any port works"),
    };
    (nodes, adversary)
}

/// Creates `count` test nodes, returning them with the cluster's secret Ax keys, epoch and
/// the validators' secret identity keys.
fn build_test_nodes(count: u64) -> (Vec<TestNode>, LocalAxKeys, Arc<EpochInfo>, Vec<SecretKey>) {
    // open sockets with arbitrary ports
    let networks = (0..count).map(|_| Networks::new()).collect::<Vec<_>>();

    // prepare validator info for all nodes
    let mut rng = rand::rng();
    let mut sks = Vec::new();
    let mut validators = Vec::new();
    for (id, network) in networks.iter().enumerate() {
        sks.push(SecretKey::new(&mut rng));
        let all2all_address = localhost_ip_sockaddr(network.all2all.port());
        let disseminator_address = localhost_ip_sockaddr(network.disseminator.port());
        let repair_requester_address = localhost_ip_sockaddr(network.repair_requester.port());
        let repair_responder_address = localhost_ip_sockaddr(network.repair_responder.port());
        validators.push(ValidatorInfo {
            id: ValidatorIndex::new(id as u64),
            stake: Stake::new(1),
            pubkey: sks[id].to_pk(),
            relay_key: RelayPublicKey::of(&sks[id]),
            all2all_address,
            disseminator_address,
            repair_requester_address,
            repair_responder_address,
        });
    }

    // give every node an Ax signer, and every node the public keys of all
    let (keys, signers, epoch) = local_ax_signers(EpochInfo::new(validators.clone()));

    // turn validator info into actual nodes
    let shared_epoch = Arc::new(epoch);
    let relay_keys = RelayKeys::local_cluster(&sks, &validators);
    let nodes = networks
        .into_iter()
        .zip(relay_keys)
        .enumerate()
        .map(|(id, (network, relay_keys))| {
            let v = ValidatorIndex::new(id as u64);
            let epoch_info = Arc::new(ValidatorEpochInfo::new(v, shared_epoch.clone()));
            let all2all = TrivialAll2All::new(validators.clone(), network.all2all);
            let disseminator = Rotor::new(network.disseminator, epoch_info.clone(), relay_keys);
            let repair_requester_network = network.repair_requester;
            let repair_responder_network = network.repair_responder;
            let txs_receiver = network.txs;
            Alpenglow::new(
                Arc::clone(&signers[id]),
                all2all,
                disseminator,
                repair_requester_network,
                repair_responder_network,
                epoch_info,
                txs_receiver,
            )
        })
        .collect();
    (nodes, keys, shared_epoch, sks)
}
