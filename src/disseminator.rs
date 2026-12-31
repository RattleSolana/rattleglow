// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Fast block dissemination protocols.
//!
//! This module provides the [`Disseminator`] trait for block dissemination protocols.
//!
//! Besides shreds, a disseminator spreads the leader's [`BlockCommitment`] for each block,
//! which Quantumglow adds to Rotor (white paper v1.2, Definition 53).
//!
//! Every hop is authenticated: a [`HopPacket`] names its sender and carries a tag
//! under the key the sender shares with the receiver (see [`crate::crypto::relay`]).
//! Shreds carry no signature of the leader (Definitions 51 and 52), so this is what keeps a
//! validator from claiming to be a relay it is not. Before two validators share a key, they
//! exchange [`RelayHandshake`]s, which each disseminator sends and takes in while it
//! receives packets.
//!
//! Also, this module provides implementations of three dissemination protocols:
//! - [`TrivialDisseminator`] implements a leader-to-everyone broadcast protocol.
//! - [`Rotor`] implements Alpenglow's Rotor, which is an evolution of Turbine.
//! - [`Turbine`] implements Solana's basic Turbine protocol.

pub mod rotor;
pub mod trivial;
pub mod turbine;

use std::sync::Arc;

use wincode::{SchemaRead, SchemaWrite};

pub use self::rotor::Rotor;
pub use self::trivial::TrivialDisseminator;
pub use self::turbine::Turbine;
use crate::consensus::NotarVote;
use crate::crypto::relay::{RelayHandshake, RelayKeys, RelayTag};
use crate::network::DisseminatorNetwork;
use crate::shredder::Shred;
use crate::{ValidatorIndex, ValidatorInfo, serialize};

/// The leader's commitment to a block, as sent through one relay (Definition 53).
///
/// The commitment is the leader's own notarization vote for the block. After sending
/// all slices of a block, the leader sends a copy to each of the relays for commitments,
/// which forward it to everyone. Relays are sampled like those of a slice, so one
/// validator can hold several positions among them, just as it can relay several shreds.
/// A validator only takes the block as received once it holds the commitment through
/// enough different positions, see [`Disseminator::commitment_threshold`].
/// Two valid commitments for different blocks in a slot prove that the leader equivocated.
#[derive(Clone, Debug, SchemaRead, SchemaWrite)]
pub struct BlockCommitment {
    /// The leader's notarization vote for the block.
    pub vote: NotarVote,
    /// Position of the relay this copy goes through, among the relays for commitments.
    ///
    /// Rotor only accepts a copy from the relay sampled for its position, or, at that relay,
    /// from the leader; the hop's tag authenticates the sender.
    pub position: u16,
}

/// A message a disseminator sends: a shred, or a block commitment.
#[derive(Clone, Debug, SchemaRead, SchemaWrite)]
pub enum DisseminatorMessage {
    /// A shred of a block.
    Shred(Shred),
    /// A copy of a block commitment.
    Commitment(BlockCommitment),
}

/// A packet a disseminator sends: a message for one hop, or a relay-key handshake.
#[derive(Clone, Debug, SchemaRead, SchemaWrite)]
#[wincode(tag_encoding = "u8")]
pub enum DisseminatorPacket {
    /// A message, tagged for its receiver.
    Hop(HopPacket),
    /// One validator's half of the key exchange with the receiver, see [`RelayKeys`].
    Handshake(Box<RelayHandshake>),
}

/// A [`DisseminatorMessage`] as it travels one hop.
///
/// The tag authenticates the message as sent by `sender` to the receiver, under the key the
/// two share (see [`RelayKeys`]). A packet is tagged for one receiver only, so sending a
/// message to many validators sends a different packet to each.
#[derive(Clone, Debug, SchemaRead, SchemaWrite)]
pub struct HopPacket {
    /// The validator that sent this hop.
    pub sender: ValidatorIndex,
    /// The sender's tag over the message, for the receiver.
    pub tag: RelayTag,
    /// The message.
    pub message: DisseminatorMessage,
}

/// Tags the packets a disseminator sends and checks those it receives.
#[derive(Clone, Debug)]
pub(crate) struct HopAuth {
    /// The keys, shared by all clones of the disseminator.
    keys: Arc<RelayKeys>,
}

impl HopAuth {
    /// Creates the authenticator of the validator the keys belong to.
    pub(crate) fn new(keys: RelayKeys) -> Self {
        Self {
            keys: Arc::new(keys),
        }
    }

    /// Returns the index of the validator this authenticator sends as.
    pub(crate) fn own(&self) -> ValidatorIndex {
        self.keys.own()
    }

    /// Sends `message` to each of `to`, tagged for each.
    ///
    /// Keeps sending after an error, so that the others still get the message.
    /// Validators without a usable key are skipped.
    ///
    /// # Errors
    ///
    /// Returns the first error the network returned, if any.
    pub(crate) async fn send_to<'a, N: DisseminatorNetwork>(
        &self,
        network: &N,
        message: &DisseminatorMessage,
        to: impl IntoIterator<Item = &'a ValidatorInfo>,
    ) -> std::io::Result<()> {
        let bytes = serialize(message);
        let mut first_err = None;
        // PERF: Each receiver gets its own tag, so a broadcast costs one MAC and one
        // packet per receiver instead of one shared packet.
        let mut packet = DisseminatorPacket::Hop(HopPacket {
            sender: self.own(),
            tag: [0; 32],
            message: message.clone(),
        });
        for v in to {
            let Some(tag) = self.keys.tag_to(v.id, &bytes) else {
                continue;
            };
            if let DisseminatorPacket::Hop(hop) = &mut packet {
                hop.tag = tag;
            }
            if let Err(err) = network.send(&packet, v.disseminator_address).await {
                first_err.get_or_insert(err);
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    /// Receives the next message with a valid tag, and returns it with its sender.
    ///
    /// Meanwhile, takes in relay-key handshakes, answers them, and sends the handshakes that
    /// are due, see [`RelayKeys::due_handshakes`]. Messages with an invalid tag, or from a
    /// validator no key is shared with yet, are dropped.
    ///
    /// Cancel-safe, as long as the network's `receive` is: a handshake cut off while it is
    /// sent goes out again in a later round.
    ///
    /// # Errors
    ///
    /// Returns the error of the network's `receive`, if it fails.
    pub(crate) async fn receive<N: DisseminatorNetwork>(
        &self,
        network: &N,
    ) -> std::io::Result<(ValidatorIndex, DisseminatorMessage)> {
        loop {
            let next_round = self.keys.next_round();
            let packet = tokio::select! {
                packet = network.receive() => packet?,
                () = sleep_until(next_round) => {
                    let due = self.keys.due_handshakes(tokio::time::Instant::now());
                    send_handshakes(network, due).await;
                    continue;
                }
            };
            match packet {
                DisseminatorPacket::Hop(hop) => {
                    if let Some(opened) = self.open(hop) {
                        return Ok(opened);
                    }
                }
                DisseminatorPacket::Handshake(handshake) => {
                    let now = tokio::time::Instant::now();
                    if let Some(answer) = self.keys.handle_handshake(&handshake, now) {
                        send_handshakes(network, [answer]).await;
                    }
                }
            }
        }
    }

    /// Checks the packet's tag, and returns its sender and message if it is valid.
    pub(crate) fn open(&self, hop: HopPacket) -> Option<(ValidatorIndex, DisseminatorMessage)> {
        let HopPacket {
            sender,
            tag,
            message,
        } = hop;
        let bytes = serialize(&message);
        self.keys
            .verify_from(sender, &bytes, &tag)
            .then_some((sender, message))
    }
}

/// Sleeps until `at`, or forever if it is `None`.
async fn sleep_until(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Sends relay-key handshakes, each to its address.
///
/// Errors are only logged: a handshake that is lost goes out again in a later round.
async fn send_handshakes<N: DisseminatorNetwork>(
    network: &N,
    handshakes: impl IntoIterator<Item = (std::net::SocketAddr, RelayHandshake)>,
) {
    for (address, handshake) in handshakes {
        let receiver = handshake.receiver;
        let packet = DisseminatorPacket::Handshake(Box::new(handshake));
        if let Err(err) = network.send(&packet, address).await {
            log::debug!("can not send relay handshake to {receiver}: {err}");
        }
    }
}

/// Abstraction of a block dissemination protocol.
#[cfg_attr(test, mockall::automock)]
pub trait Disseminator {
    /// Sends the given shred to the network as the original source.
    fn send(&self, shred: &Shred) -> impl Future<Output = std::io::Result<()>> + Send;

    /// Performs any necessary forwarding of the given shred.
    fn forward(&self, shred: &Shred) -> impl Future<Output = std::io::Result<()>> + Send;

    /// Sends the leader's commitment to its block, to every relay for commitments.
    fn send_commitment(&self, vote: &NotarVote)
    -> impl Future<Output = std::io::Result<()>> + Send;

    /// Performs any necessary forwarding of the given commitment.
    fn forward_commitment(
        &self,
        commitment: &BlockCommitment,
    ) -> impl Future<Output = std::io::Result<()>> + Send;

    /// Returns the number of relay positions for commitments, Γ in the white paper.
    fn commitment_positions(&self) -> usize;

    /// Returns through how many different positions a commitment has to be received,
    /// γ in the white paper.
    fn commitment_threshold(&self) -> usize;

    /// Receives the next shred or commitment from the network.
    ///
    /// Drops packets whose tag is not valid, or whose sender may not send their message.
    fn receive(&self) -> impl Future<Output = std::io::Result<DisseminatorMessage>> + Send;
}
