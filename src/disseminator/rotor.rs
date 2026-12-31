// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Implementation of Alpenglow's new Rotor block dissemination protocol.
//!
//! This is an evolution of Solana's original Turbine block dissemination protocol.
//! Instead of a multi-layered tree, it always uses a single layer of relayers.
//!
//! Rotor can be instantiated with any [`QuorumSamplingStrategy`].
//! Therefore, this module also provides multiple implementations of such.
//! See also, the [`sampling_strategy`] module.
//!
//! For an implementation of Turbine, see [`crate::disseminator::turbine::Turbine`].
//!
//! Each shred and each copy of a block commitment has a position, which has one relay.
//! A validator accepts a shred or commitment copy only from that relay, or, if it is that
//! relay itself, only from the leader (white paper v1.2, Section 5.3). The hop's tag
//! authenticates the sender, see [`super::DisseminatorPacket`].

pub mod sampling_strategy;

use std::sync::Arc;

use quick_cache::sync::Cache;
use rand::prelude::*;

use self::sampling_strategy::PartitionSampler;
pub use self::sampling_strategy::{
    FaitAccompli1Sampler, IidQuorumSampler, QuorumSamplingStrategy, SamplingStrategy,
    StakeWeightedSampler,
};
use super::{BlockCommitment, Disseminator, DisseminatorMessage, HopAuth};
use crate::consensus::{NotarVote, ValidatorEpochInfo};
use crate::crypto::relay::RelayKeys;
use crate::network::{DisseminatorNetwork, Network};
use crate::shredder::{DATA_SHREDS, Shred, TOTAL_SHREDS};
use crate::{Slot, ValidatorIndex};

/// Slice index the relays for block commitments are sampled for.
///
/// No slice has this index, so the commitment relays are sampled independently of
/// those of every slice, but in the same way (white paper v1.2, Definition 53).
const COMMITMENT_SLICE: usize = usize::MAX;

/// Maximum number of per-slice relay committees cached.
///
/// Each committee is a `[ValidatorIndex; TOTAL_SHREDS]` (~512 B).
/// Caching up to 2^14 of them occupies on the order of 8 MiB of memory.
/// This comfortably covers the slices of all recently active slots.
const MAX_CACHED_COMMITTEES: usize = 1 << 14;

/// Rotor is a new block dissemination protocol presented together with Alpenglow.
///
/// Uses a [`QuorumSamplingStrategy`] to select all relays for a slice at once.
pub struct Rotor<N: Network, S: QuorumSamplingStrategy> {
    network: N,
    sampler: S,
    epoch_info: Arc<ValidatorEpochInfo>,
    /// Tags sent packets and checks received ones.
    auth: HopAuth,
    /// Caches the full relay committee indexed by `(slot, slice)`.
    ///
    /// The same committee is needed for all [`TOTAL_SHREDS`] shreds of a slice.
    /// So computing it once and caching it avoids re-seeding the RNG and
    /// re-running [`QuorumSamplingStrategy::sample_quorum`] for every shred.
    relay_cache: Cache<(Slot, usize), Arc<[ValidatorIndex]>>,
}

impl<N: Network> Rotor<N, IidQuorumSampler<StakeWeightedSampler>> {
    /// Creates a new Rotor instance with the default sampling strategy.
    ///
    /// Contact information for all validators is provided in `epoch_info`.
    /// Provided `network` will be used to send and receive shreds, and `relay_keys`
    /// to authenticate each hop.
    pub fn new(network: N, epoch_info: Arc<ValidatorEpochInfo>, relay_keys: RelayKeys) -> Self {
        let validators = epoch_info.epoch_info().validators().to_vec();
        let sampler = StakeWeightedSampler::new(validators).into_quorum_strategy(TOTAL_SHREDS);
        Self {
            network,
            sampler,
            epoch_info,
            auth: HopAuth::new(relay_keys),
            relay_cache: Cache::new(MAX_CACHED_COMMITTEES),
        }
    }
}

impl<N: Network> Rotor<N, FaitAccompli1Sampler<PartitionSampler>> {
    /// Creates a new Rotor instance with the FA1 sampling strategy.
    ///
    /// Contact information for all validators is provided in `epoch_info`.
    /// Provided `network` will be used to send and receive shreds, and `relay_keys`
    /// to authenticate each hop.
    pub fn new_fa1(network: N, epoch_info: Arc<ValidatorEpochInfo>, relay_keys: RelayKeys) -> Self {
        let validators = epoch_info.epoch_info().validators().to_vec();
        let sampler =
            FaitAccompli1Sampler::new_with_partition_fallback(validators, TOTAL_SHREDS as u64);
        Self {
            network,
            sampler,
            epoch_info,
            auth: HopAuth::new(relay_keys),
            relay_cache: Cache::new(MAX_CACHED_COMMITTEES),
        }
    }
}

impl<N, S: QuorumSamplingStrategy> Rotor<N, S>
where
    N: DisseminatorNetwork,
{
    /// Turns this instance into a new instance with a different sampling strategy.
    ///
    /// The sampler has to sample quorums of [`TOTAL_SHREDS`] relays, one per shred of a
    /// slice and per position of a block commitment. With fewer, shreds and commitments
    /// would lack relays, and blocks would never gather enough commitments.
    ///
    /// This invalidates all cached relay committees.
    #[must_use]
    pub fn with_sampler(self, sampler: S) -> Self {
        Self {
            sampler,
            relay_cache: Cache::new(MAX_CACHED_COMMITTEES),
            ..self
        }
    }

    /// Sends the shred to the correct relay.
    #[hotpath::measure]
    async fn send_as_leader(&self, shred: &Shred) -> std::io::Result<()> {
        let relay = self.sample_relay(shred);
        let v = self.epoch_info.epoch_info().validator(relay);
        // PERF: One clone, about 1.3 KB, per call; serializing and sending cost more.
        let msg = DisseminatorMessage::Shred(shred.clone());
        self.auth.send_to(&self.network, &msg, [v]).await
    }

    /// Broadcasts a shred to all validators except for the leader and itself.
    /// Does nothing if we are not the dedicated relay for this shred.
    #[hotpath::measure]
    async fn broadcast_if_relay(&self, shred: &Shred) -> std::io::Result<()> {
        let relay = self.sample_relay(shred);
        if self.epoch_info.own_id() != relay {
            return Ok(());
        }
        let leader = self
            .epoch_info
            .epoch_info()
            .leader(shred.payload().header.slot)
            .id;
        // PERF: One clone, about 1.3 KB, per call; serializing and sending cost more.
        let msg = DisseminatorMessage::Shred(shred.clone());
        self.broadcast(&msg, relay, leader).await
    }

    /// Sends a copy of the commitment to each relay for commitments of its slot.
    async fn send_commitment_as_leader(&self, vote: &NotarVote) -> std::io::Result<()> {
        let relays = self.sample_relays(vote.slot(), COMMITMENT_SLICE);
        // NOTE: Keeps sending after an error, so other relays still get their copy.
        let mut first_err = None;
        for (position, relay) in relays.iter().enumerate() {
            let commitment = BlockCommitment {
                vote: vote.clone(),
                position: u16::try_from(position).expect("relay positions fit in u16"),
            };
            let v = self.epoch_info.epoch_info().validator(*relay);
            let msg = DisseminatorMessage::Commitment(commitment);
            if let Err(err) = self.auth.send_to(&self.network, &msg, [v]).await {
                first_err.get_or_insert(err);
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    /// Broadcasts a commitment to all validators except for the leader and itself.
    /// Does nothing if we are not the relay at the commitment's position.
    async fn broadcast_commitment_if_relay(
        &self,
        commitment: &BlockCommitment,
    ) -> std::io::Result<()> {
        let slot = commitment.vote.slot();
        let relays = self.sample_relays(slot, COMMITMENT_SLICE);
        let own_id = self.epoch_info.own_id();
        if relays.get(usize::from(commitment.position)) != Some(&own_id) {
            return Ok(());
        }
        let leader = self.epoch_info.epoch_info().leader(slot).id;
        let msg = DisseminatorMessage::Commitment(commitment.clone());
        self.broadcast(&msg, own_id, leader).await
    }

    /// Sends `msg` to every validator except `relay` and `leader`.
    async fn broadcast(
        &self,
        msg: &DisseminatorMessage,
        relay: ValidatorIndex,
        leader: ValidatorIndex,
    ) -> std::io::Result<()> {
        let validators = self.epoch_info.epoch_info().validators();
        // NOTE: Collected before sending, so the future does not hold the iterator.
        let to: Vec<_> = validators
            .iter()
            .filter(|v| v.id != relay && v.id != leader)
            .collect();
        self.auth.send_to(&self.network, msg, to).await
    }

    /// Returns the validator that may send `msg` to this validator.
    ///
    /// That is the relay at the message's position, or, at that relay, the leader.
    /// Returns `None` for a commitment at a position that does not exist.
    fn expected_sender(&self, msg: &DisseminatorMessage) -> Option<ValidatorIndex> {
        let (slot, relay) = match msg {
            DisseminatorMessage::Shred(shred) => {
                (shred.payload().header.slot, self.sample_relay(shred))
            }
            DisseminatorMessage::Commitment(commitment) => {
                let slot = commitment.vote.slot();
                let relays = self.sample_relays(slot, COMMITMENT_SLICE);
                (slot, *relays.get(usize::from(commitment.position))?)
            }
        };
        if relay == self.epoch_info.own_id() {
            Some(self.epoch_info.epoch_info().leader(slot).id)
        } else {
            Some(relay)
        }
    }

    /// Deterministically samples the relay for a given shred.
    ///
    /// Picks the relay at the shred's position from the slice's relay committee
    /// (see [`Self::sample_relays`]).
    fn sample_relay(&self, shred: &Shred) -> ValidatorIndex {
        let slot = shred.payload().header.slot;
        let slice = shred.payload().header.slice_index.inner();
        let shred = shred.payload().shred_index.inner();
        self.sample_relays(slot, slice)[shred]
    }

    /// Deterministically samples the full relay committee for a given slice.
    ///
    /// Seeds an RNG from `(slot, slice)` and calls [`QuorumSamplingStrategy::sample_quorum`]
    /// to obtain all [`TOTAL_SHREDS`] relays for that slice at once.
    /// The committee is then cached for `(slot, slice)` and reused in subsequent calls.
    fn sample_relays(&self, slot: Slot, slice: usize) -> Arc<[ValidatorIndex]> {
        if let Some(relays) = self.relay_cache.get(&(slot, slice)) {
            return relays;
        }
        let seed = [
            slot.inner().to_be_bytes(),
            slice.to_be_bytes(),
            [0; 8],
            [0; 8],
        ]
        .concat();
        let mut rng = StdRng::from_seed(
            seed.try_into()
                .expect("rotor seed should be exactly 32 bytes"),
        );
        // PERF: Could avoid an allocation here if we had `SamplingStrategy::sample_quorum_into`.
        let relays: Arc<[ValidatorIndex]> = self.sampler.sample_quorum(&mut rng).into();
        self.relay_cache.insert((slot, slice), relays.clone());
        relays
    }
}

impl<N, S: QuorumSamplingStrategy + Send + Sync + 'static> Disseminator for Rotor<N, S>
where
    N: DisseminatorNetwork,
{
    async fn send(&self, shred: &Shred) -> std::io::Result<()> {
        Self::send_as_leader(self, shred).await
    }

    async fn forward(&self, shred: &Shred) -> std::io::Result<()> {
        Self::broadcast_if_relay(self, shred).await
    }

    async fn send_commitment(&self, vote: &NotarVote) -> std::io::Result<()> {
        self.send_commitment_as_leader(vote).await
    }

    async fn forward_commitment(&self, commitment: &BlockCommitment) -> std::io::Result<()> {
        self.broadcast_commitment_if_relay(commitment).await
    }

    fn commitment_positions(&self) -> usize {
        TOTAL_SHREDS
    }

    fn commitment_threshold(&self) -> usize {
        DATA_SHREDS
    }

    async fn receive(&self) -> std::io::Result<DisseminatorMessage> {
        loop {
            let (sender, msg) = self.auth.receive(&self.network).await?;
            if self.expected_sender(&msg) == Some(sender) {
                return Ok(msg);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::Mutex;
    use tokio::task;

    use super::*;
    use crate::consensus::EpochInfo;
    use crate::crypto::relay::RelayPublicKey;
    use crate::crypto::signature::SecretKey;
    use crate::disseminator::{DisseminatorPacket, HopPacket};
    use crate::network::{UdpNetwork, dontcare_sockaddr, localhost_ip_sockaddr};
    use crate::shredder::{MAX_DATA_PER_SLICE, RegularShredder, Shredder, TOTAL_SHREDS};
    use crate::types::slice::create_slice_with_invalid_txs;
    use crate::{Stake, ValidatorIndex, ValidatorInfo};

    type MyRotor = Rotor<
        UdpNetwork<DisseminatorPacket, DisseminatorPacket>,
        IidQuorumSampler<StakeWeightedSampler>,
    >;

    fn create_rotor_instances(count: u64, base_port: u16) -> (Vec<SecretKey>, Vec<MyRotor>) {
        let mut sks = Vec::new();
        let mut validators = Vec::new();
        for i in 0..count {
            sks.push(SecretKey::new(&mut rand::rng()));
            validators.push(ValidatorInfo {
                id: ValidatorIndex::new(i),
                stake: Stake::new(1),
                pubkey: sks[i as usize].to_pk(),
                relay_key: RelayPublicKey::of(&sks[i as usize]),
                all2all_address: dontcare_sockaddr(),
                disseminator_address: localhost_ip_sockaddr(base_port + i as u16),
                repair_requester_address: dontcare_sockaddr(),
                repair_responder_address: dontcare_sockaddr(),
            });
        }

        let epoch_info = Arc::new(EpochInfo::new(validators.clone()));
        let mut rotors = Vec::new();
        let relay_keys = RelayKeys::local_cluster(&sks, &validators);
        for (i, keys) in (0..count).zip(relay_keys) {
            let v = ValidatorIndex::new(i);
            let validator_epoch_info = Arc::new(ValidatorEpochInfo::new(v, epoch_info.clone()));
            let network = UdpNetwork::new(base_port + i as u16);
            rotors.push(Rotor::new(network, validator_epoch_info, keys));
        }
        (sks, rotors)
    }

    async fn test_rotor_dissemination(count: u64, base_port: u16) {
        let (_, mut rotors) = create_rotor_instances(count, base_port);
        let slice = create_slice_with_invalid_txs(MAX_DATA_PER_SLICE);
        let shreds = RegularShredder::default().shred(&slice).unwrap();

        let mut shreds_received = Vec::with_capacity(rotors.len());
        (0..rotors.len()).for_each(|_| shreds_received.push(Arc::new(Mutex::new(HashSet::new()))));
        let mut rotor_tasks = Vec::with_capacity(rotors.len());

        // forward & receive shreds on "non-leader" Rotor instance
        for i in 0..rotors.len() - 1 {
            let shreds_received = shreds_received[i].clone();
            let rotor_non_leader = rotors.pop().unwrap();
            rotor_tasks.push(task::spawn(async move {
                loop {
                    match rotor_non_leader.receive().await {
                        Ok(DisseminatorMessage::Shred(shred)) => {
                            rotor_non_leader.forward(&shred).await.unwrap();
                            let mut guard = shreds_received.lock().await;
                            assert!(!guard.contains(&*shred.payload().shred_index));
                            guard.insert(*shred.payload().shred_index);
                        }
                        _ => continue,
                    }
                }
            }));
        }

        tokio::time::sleep(Duration::from_millis(10)).await;

        assert_eq!(rotors.len(), 1);
        for shred in shreds {
            rotors[0].send(shred.as_shred()).await.unwrap();
        }

        // forward shreds on the "leader" Rotor instance
        let rotor_leader = rotors.pop().unwrap();
        let rotor_task_leader = task::spawn(async move {
            loop {
                match rotor_leader.receive().await {
                    Ok(DisseminatorMessage::Shred(shred)) => {
                        rotor_leader.forward(&shred).await.unwrap();
                    }
                    _ => continue,
                }
            }
        });

        // poll until every non-leader has all shreds rather than relying on a
        // fixed sleep, which is racy under CI load
        let received = tokio::time::timeout(Duration::from_secs(10), async {
            'wait: loop {
                for i in 0..(count - 1) {
                    if shreds_received[i as usize].lock().await.len() < TOTAL_SHREDS {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        continue 'wait;
                    }
                }
                break;
            }
        })
        .await;
        assert!(received.is_ok(), "not all shreds arrived within timeout");

        // non-leader instances should have received all shreds via Rotor
        for i in 0..(count - 1) {
            assert_eq!(shreds_received[i as usize].lock().await.len(), TOTAL_SHREDS);
        }
        rotor_task_leader.abort();
        for task in rotor_tasks {
            task.abort();
        }
    }

    #[tokio::test]
    async fn two_instances() {
        test_rotor_dissemination(2, 3000).await
    }

    #[tokio::test]
    async fn many_instances() {
        test_rotor_dissemination(10, 3100).await
    }

    /// Network that records every packet sent, and receives the packets put in its inbox.
    #[derive(Default)]
    struct RecordingNetwork {
        sent: std::sync::Mutex<Vec<(DisseminatorPacket, std::net::SocketAddr)>>,
        inbox: std::sync::Mutex<std::collections::VecDeque<DisseminatorPacket>>,
    }

    impl RecordingNetwork {
        fn take_sent(&self) -> Vec<(DisseminatorPacket, std::net::SocketAddr)> {
            std::mem::take(&mut self.sent.lock().unwrap())
        }
    }

    impl Network for RecordingNetwork {
        type Send = DisseminatorPacket;
        type Recv = DisseminatorPacket;

        async fn send(
            &self,
            message: &DisseminatorPacket,
            addr: std::net::SocketAddr,
        ) -> std::io::Result<()> {
            self.sent.lock().unwrap().push((message.clone(), addr));
            Ok(())
        }

        async fn send_to_many(
            &self,
            message: &DisseminatorPacket,
            addrs: impl IntoIterator<Item = std::net::SocketAddr> + Send,
        ) -> std::io::Result<()> {
            let copies = addrs.into_iter().map(|addr| (message.clone(), addr));
            self.sent.lock().unwrap().extend(copies);
            Ok(())
        }

        async fn receive(&self) -> std::io::Result<DisseminatorPacket> {
            let next = self.inbox.lock().unwrap().pop_front();
            match next {
                Some(packet) => Ok(packet),
                None => std::future::pending().await,
            }
        }
    }

    /// Creates a Rotor instance on a [`RecordingNetwork`] for each of `count` validators,
    /// each validator with its own address.
    fn recording_rotors(
        count: u64,
    ) -> Vec<Rotor<RecordingNetwork, IidQuorumSampler<StakeWeightedSampler>>> {
        let sks: Vec<_> = (0..count)
            .map(|_| SecretKey::new(&mut rand::rng()))
            .collect();
        let validators: Vec<_> = (0..count)
            .map(|i| ValidatorInfo {
                id: ValidatorIndex::new(i),
                stake: Stake::new(1),
                pubkey: sks[i as usize].to_pk(),
                relay_key: RelayPublicKey::of(&sks[i as usize]),
                all2all_address: dontcare_sockaddr(),
                disseminator_address: localhost_ip_sockaddr(10_000 + i as u16),
                repair_requester_address: dontcare_sockaddr(),
                repair_responder_address: dontcare_sockaddr(),
            })
            .collect();
        let epoch_info = Arc::new(EpochInfo::new(validators.clone()));
        let relay_keys = RelayKeys::local_cluster(&sks, &validators);
        (0..count)
            .zip(relay_keys)
            .map(|(i, keys)| {
                let v = ValidatorIndex::new(i);
                let epoch_info = Arc::new(ValidatorEpochInfo::new(v, epoch_info.clone()));
                Rotor::new(RecordingNetwork::default(), epoch_info, keys)
            })
            .collect()
    }

    /// Returns a notarization vote of the slot's leader, as its block commitment.
    fn leader_commitment(
        rotor: &Rotor<RecordingNetwork, IidQuorumSampler<StakeWeightedSampler>>,
        slot: Slot,
    ) -> NotarVote {
        let leader = rotor.epoch_info.epoch_info().leader(slot).id;
        let hash = crate::test_utils::random_block_id(slot).1;
        let signer = crate::test_utils::test_ax_signer(leader.inner());
        NotarVote::new(slot, hash, &signer, leader).unwrap()
    }

    #[tokio::test]
    async fn leader_sends_one_commitment_per_relay_position() {
        let rotors = recording_rotors(10);
        let slot = Slot::new(5);
        let vote = leader_commitment(&rotors[0], slot);
        let leader = &rotors[vote.signer().as_usize()];
        leader.send_commitment(&vote).await.unwrap();

        let sent = leader.network.take_sent();
        let relays = leader.sample_relays(slot, COMMITMENT_SLICE);
        assert_eq!(sent.len(), TOTAL_SHREDS);
        assert_eq!(leader.commitment_positions(), TOTAL_SHREDS);
        for (position, (packet, addr)) in sent.iter().enumerate() {
            let DisseminatorPacket::Hop(HopPacket {
                message: DisseminatorMessage::Commitment(commitment),
                ..
            }) = packet
            else {
                panic!("leader sent something other than a commitment");
            };
            assert_eq!(usize::from(commitment.position), position);
            assert_eq!(&commitment.vote, &vote);
            let relay = leader.epoch_info.epoch_info().validator(relays[position]);
            assert_eq!(addr, &relay.disseminator_address);
        }
    }

    #[tokio::test]
    async fn only_the_relay_of_a_position_forwards_it() {
        let rotors = recording_rotors(10);
        let slot = Slot::new(5);
        let vote = leader_commitment(&rotors[0], slot);
        let leader = vote.signer();
        let relays = rotors[0].sample_relays(slot, COMMITMENT_SLICE);

        assert!(
            relays.contains(&leader),
            "the leader should be a relay itself, to cover that case"
        );
        for position in 0..TOTAL_SHREDS {
            let commitment = BlockCommitment {
                vote: vote.clone(),
                position: u16::try_from(position).unwrap(),
            };
            let relay = relays[position];
            for rotor in &rotors {
                rotor.forward_commitment(&commitment).await.unwrap();
                let sent = rotor.network.take_sent();
                let own_id = rotor.epoch_info.own_id();
                if own_id != relay {
                    assert!(sent.is_empty(), "validator that is not the relay forwarded");
                    continue;
                }
                // the relay sends to everyone but itself and the leader, also when the
                // leader is the relay
                let expected: HashSet<_> = rotor
                    .epoch_info
                    .epoch_info()
                    .validators()
                    .iter()
                    .filter(|v| v.id != own_id && v.id != leader)
                    .map(|v| v.disseminator_address)
                    .collect();
                let addrs: HashSet<_> = sent.iter().map(|(_, addr)| *addr).collect();
                assert_eq!(sent.len(), expected.len(), "a validator got two copies");
                assert_eq!(addrs, expected);
            }
        }
    }

    #[tokio::test]
    async fn position_beyond_the_relays_is_not_forwarded() {
        let rotors = recording_rotors(4);
        let slot = Slot::new(5);
        let commitment = BlockCommitment {
            vote: leader_commitment(&rotors[0], slot),
            position: u16::try_from(TOTAL_SHREDS).unwrap(),
        };
        for rotor in &rotors {
            rotor.forward_commitment(&commitment).await.unwrap();
            assert!(rotor.network.take_sent().is_empty());
        }
    }

    /// Has `from` send `msg` to `to`, and returns the packet tagged for `to`.
    async fn packet(
        rotors: &[Rotor<RecordingNetwork, IidQuorumSampler<StakeWeightedSampler>>],
        from: ValidatorIndex,
        to: ValidatorIndex,
        msg: &DisseminatorMessage,
    ) -> HopPacket {
        let sender = &rotors[from.as_usize()];
        let receiver = sender.epoch_info.epoch_info().validator(to);
        sender
            .auth
            .send_to(&sender.network, msg, [receiver])
            .await
            .unwrap();
        let DisseminatorPacket::Hop(hop) = sender.network.take_sent().pop().unwrap().0 else {
            panic!("a disseminator sends messages as hops");
        };
        hop
    }

    /// Returns whether `rotor` delivers the packet.
    async fn delivers(
        rotor: &Rotor<RecordingNetwork, IidQuorumSampler<StakeWeightedSampler>>,
        hop: HopPacket,
    ) -> bool {
        let packet = DisseminatorPacket::Hop(hop);
        rotor.network.inbox.lock().unwrap().push_back(packet);
        let received = tokio::time::timeout(Duration::from_millis(50), rotor.receive()).await;
        received.is_ok()
    }

    #[tokio::test]
    async fn shreds_only_from_their_relay_or_leader() {
        let rotors = recording_rotors(10);
        let slice = create_slice_with_invalid_txs(MAX_DATA_PER_SLICE);
        let shreds = RegularShredder::default().shred(&slice).unwrap();
        let slot = slice.header().slot;
        let leader = rotors[0].epoch_info.epoch_info().leader(slot).id;

        for shred in shreds.iter().take(8) {
            let msg = DisseminatorMessage::Shred(shred.as_shred().clone());
            let relay = rotors[0].sample_relay(shred.as_shred());
            for rotor in &rotors {
                let own = rotor.epoch_info.own_id();
                if own == leader {
                    continue;
                }
                let expected = if own == relay { leader } else { relay };
                for from in rotors.iter().map(|r| r.epoch_info.own_id()) {
                    if from == own {
                        continue;
                    }
                    let packet = packet(&rotors, from, own, &msg).await;
                    assert_eq!(
                        delivers(rotor, packet).await,
                        from == expected,
                        "shred from {from} at {own}, relay {relay}, leader {leader}",
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn commitments_only_from_their_relay_or_leader() {
        let rotors = recording_rotors(6);
        let slot = Slot::new(5);
        let vote = leader_commitment(&rotors[0], slot);
        let leader = vote.signer();
        let relays = rotors[0].sample_relays(slot, COMMITMENT_SLICE);
        for position in [0, 1, TOTAL_SHREDS - 1] {
            let msg = DisseminatorMessage::Commitment(BlockCommitment {
                vote: vote.clone(),
                position: u16::try_from(position).unwrap(),
            });
            let relay = relays[position];
            for rotor in &rotors {
                let own = rotor.epoch_info.own_id();
                let expected = if own == relay { leader } else { relay };
                for from in rotors.iter().map(|r| r.epoch_info.own_id()) {
                    if from == own {
                        continue;
                    }
                    let packet = packet(&rotors, from, own, &msg).await;
                    assert_eq!(delivers(rotor, packet).await, from == expected);
                }
            }
        }
    }

    #[tokio::test]
    async fn forged_tags_and_misdirected_packets_are_dropped() {
        let rotors = recording_rotors(6);
        let slot = Slot::new(5);
        let vote = leader_commitment(&rotors[0], slot);
        let leader = vote.signer();
        let relays = rotors[0].sample_relays(slot, COMMITMENT_SLICE);
        let relay = relays[0];
        let msg = DisseminatorMessage::Commitment(BlockCommitment { vote, position: 0 });
        let receiver = rotors
            .iter()
            .map(|r| r.epoch_info.own_id())
            .find(|v| *v != relay && *v != leader)
            .unwrap();
        let other = rotors
            .iter()
            .map(|r| r.epoch_info.own_id())
            .find(|v| *v != relay && *v != receiver)
            .unwrap();

        // the genuine packet is delivered
        let genuine = packet(&rotors, relay, receiver, &msg).await;
        assert!(delivers(&rotors[receiver.as_usize()], genuine.clone()).await);

        // a flipped tag bit
        let mut forged = genuine.clone();
        forged.tag[0] ^= 1;
        assert!(!delivers(&rotors[receiver.as_usize()], forged).await);

        // the relay's packet for another receiver
        let misdirected = packet(&rotors, relay, other, &msg).await;
        assert!(!delivers(&rotors[receiver.as_usize()], misdirected).await);

        // another validator claiming to be the relay, with its own tag
        let mut spoofed = packet(&rotors, other, receiver, &msg).await;
        spoofed.sender = relay;
        assert!(!delivers(&rotors[receiver.as_usize()], spoofed).await);

        // another message under the genuine tag
        let mut swapped = genuine;
        let DisseminatorMessage::Commitment(commitment) = &mut swapped.message else {
            unreachable!()
        };
        commitment.position = 1;
        assert!(!delivers(&rotors[receiver.as_usize()], swapped).await);
    }
}
