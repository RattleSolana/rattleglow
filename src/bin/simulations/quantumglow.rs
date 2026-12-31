// Copyright (c) Rattleglow contributors
// SPDX-License-Identifier: Apache-2.0

//! Latency simulation of the happy path of Quantumglow, against Alpenglow in the same model.
//!
//! One model, two variants, so that the difference between them comes only from what
//! Quantumglow changes (white paper v1.2, Section 5):
//!
//! - **Block commitments** (Definition 53). A validator votes for a block only once the
//!   leader's commitment has arrived through γ relay positions. The leader sends it after
//!   its last shred, and each relay forwards it to everyone.
//! - **Message sizes.** Votes and approvals carry a WOTS-TS signature, about 1 kB, instead
//!   of a BLS signature.
//! - **No certificates on the wire** (Definitions 59 to 63). Alpenglow nodes broadcast a
//!   cert once they assemble it. Quantumglow nodes record certs locally and approve each
//!   weak cert. Approvals from 20% of stake give the weak cert, and from 60% the strong
//!   cert that `ParentReady` needs (Definition 64). Finalization is local: nothing is
//!   approved or broadcast for it.
//!
//! The model is the upstream Alpenglow latency simulation, with two changes. Each vote and
//! approval is broadcast once, so the network time it reserves is counted once. Per-stage
//! thresholds are read from that one broadcast. Like upstream, it covers one slot without
//! faults, and it ignores CPU time, including signature checks.

use std::marker::PhantomData;
use std::path::Path;

use alpenglow::ValidatorIndex;
use alpenglow::disseminator::rotor::{
    QuorumSamplingStrategy, SamplingStrategy, StakeWeightedSampler,
};
use alpenglow::shredder::MAX_DATA_PER_SHRED;
use log::info;
use rand::prelude::*;
use rayon::prelude::*;

use crate::discrete_event_simulator::{
    Builder, Event, Protocol, Resources, SimTime, SimulationEngine, SimulationEnvironment, Stage,
    Timings, broadcast, column_max, column_min,
};
use crate::rotor::{RotorInstance, RotorInstanceBuilder, RotorLatencySimulation, RotorParams};

/// Size (in bytes) of an Alpenglow vote, as in the upstream simulation.
const ALPENGLOW_VOTE_SIZE: usize = 128 /* sig */ + 64 /* slot, hash, flags */;
/// Size (in bytes) of an Alpenglow certificate, as in the upstream simulation.
const ALPENGLOW_CERT_SIZE: usize = 128 /* sig */ + 256 /* bitmap */ + 64 /* slot, hash, flags */;
/// Size (in bytes) of a serialized Quantumglow notarization vote; skip and finalization votes
/// are smaller, by the block hash.
///
/// Checked against the serialized message in the tests.
const QUANTUMGLOW_VOTE_SIZE: usize = 1009;
/// Size (in bytes) of a serialized Quantumglow notarization approval.
///
/// Checked against the serialized message in the tests.
const QUANTUMGLOW_APPROVAL_SIZE: usize = 1009;
/// Size (in bytes) of a serialized block commitment packet, with sender and relay tag.
///
/// Checked against the serialized packet in the tests.
const COMMITMENT_PACKET_SIZE: usize = 1048;

/// The protocol the model is run for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Variant {
    /// Upstream Alpenglow: BLS votes and broadcast certs.
    Alpenglow,
    /// Quantumglow: block commitments, WOTS-TS votes and approvals, local certs.
    Quantumglow,
}

impl Variant {
    /// Returns the name used in file names and logs.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Alpenglow => "alpenglow",
            Self::Quantumglow => "quantumglow",
        }
    }

    const fn vote_size(self) -> usize {
        match self {
            Self::Alpenglow => ALPENGLOW_VOTE_SIZE,
            Self::Quantumglow => QUANTUMGLOW_VOTE_SIZE,
        }
    }
}

/// Marker type for the Quantumglow latency simulation.
pub(crate) struct QuantumglowLatencySimulation<L: SamplingStrategy, R: QuorumSamplingStrategy> {
    _leader_sampler: PhantomData<L>,
    _rotor_sampler: PhantomData<R>,
}

impl<L: SamplingStrategy, R: QuorumSamplingStrategy> Protocol
    for QuantumglowLatencySimulation<L, R>
{
    type Event = LatencyEvent;
    type Stage = LatencyTestStage;
    type Params = QuantumglowSimParams;
    type Instance = QuantumglowSimInstance;
    type Builder = QuantumglowSimInstanceBuilder<L, R>;
}

/// The sequential stages of the simulation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum LatencyTestStage {
    Dissemination,
    Ready,
    NotarVotes,
    Notar,
    Approvals,
    FinalVotes,
    Final1,
    Final2,
}

impl Stage for LatencyTestStage {
    type Event = LatencyEvent;
    type Params = QuantumglowSimParams;

    fn first() -> Self {
        Self::Dissemination
    }

    fn next(&self) -> Option<Self> {
        match self {
            Self::Dissemination => Some(Self::Ready),
            Self::Ready => Some(Self::NotarVotes),
            Self::NotarVotes => Some(Self::Notar),
            Self::Notar => Some(Self::Approvals),
            Self::Approvals => Some(Self::FinalVotes),
            Self::FinalVotes => Some(Self::Final1),
            Self::Final1 => Some(Self::Final2),
            Self::Final2 => None,
        }
    }

    fn events(&self, _params: &Self::Params) -> Vec<LatencyEvent> {
        match self {
            Self::Dissemination => vec![LatencyEvent::Block, LatencyEvent::Commitment],
            Self::Ready => vec![LatencyEvent::Ready],
            Self::NotarVotes => vec![LatencyEvent::NotarVotesSent],
            Self::Notar => vec![LatencyEvent::LocalNotar, LatencyEvent::LocalFastFinal],
            Self::Approvals => vec![
                LatencyEvent::ApprovalsSent,
                LatencyEvent::Notar,
                LatencyEvent::ParentReady,
            ],
            Self::FinalVotes => vec![LatencyEvent::FinalVotesSent],
            Self::Final1 => vec![LatencyEvent::LocalSlowFinal, LatencyEvent::LocalFinal],
            Self::Final2 => vec![LatencyEvent::Final],
        }
    }
}

/// Events at each validator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum LatencyEvent {
    /// The block is reconstructed from Rotor.
    Block,
    /// The leader's commitment arrived through γ relay positions (Quantumglow only).
    Commitment,
    /// The node holds both, and votes.
    Ready,
    /// The node starts sending its notarization vote.
    NotarVotesSent,
    /// Notarization votes from 60% of stake arrived.
    LocalNotar,
    /// Notarization votes from 80% of stake arrived.
    LocalFastFinal,
    /// The node starts sending its approval of the weak notarization cert (Quantumglow only).
    ApprovalsSent,
    /// The node holds the weak notarization cert: from votes, or a received cert
    /// (Alpenglow) or approvals from 20% of stake (Quantumglow).
    Notar,
    /// The node may build on the block: the strong cert, from approvals from 60% of stake
    /// (Quantumglow), or the notarization cert (Alpenglow).
    ParentReady,
    /// The node starts sending its finalization vote.
    FinalVotesSent,
    /// Finalization votes from 60% of stake arrived.
    LocalSlowFinal,
    /// The node finalized the block itself, on either path.
    LocalFinal,
    /// The node knows the block final: itself, or from a received cert (Alpenglow).
    Final,
}

impl Event for LatencyEvent {
    type Params = QuantumglowSimParams;
    type Instance = QuantumglowSimInstance;

    fn name(&self) -> String {
        match self {
            Self::Block => "block",
            Self::Commitment => "commitment",
            Self::Ready => "ready",
            Self::NotarVotesSent => "notar_votes_sent",
            Self::LocalNotar => "local_notar",
            Self::LocalFastFinal => "local_fast_final",
            Self::ApprovalsSent => "approvals_sent",
            Self::Notar => "notar",
            Self::ParentReady => "parent_ready",
            Self::FinalVotesSent => "final_votes_sent",
            Self::LocalSlowFinal => "local_slow_final",
            Self::LocalFinal => "local_final",
            Self::Final => "final",
        }
        .to_owned()
    }

    fn should_track_stats(&self) -> bool {
        !matches!(
            self,
            Self::NotarVotesSent | Self::ApprovalsSent | Self::FinalVotesSent
        )
    }

    fn dependencies(&self, _params: &QuantumglowSimParams) -> Vec<Self> {
        match self {
            Self::Block | Self::Commitment => vec![],
            Self::Ready => vec![Self::Block, Self::Commitment],
            Self::NotarVotesSent => vec![Self::Ready],
            Self::LocalNotar | Self::LocalFastFinal => vec![Self::NotarVotesSent],
            Self::ApprovalsSent => vec![Self::LocalNotar],
            Self::Notar | Self::ParentReady => vec![Self::LocalNotar, Self::ApprovalsSent],
            Self::FinalVotesSent => vec![Self::Notar],
            Self::LocalSlowFinal => vec![Self::FinalVotesSent],
            Self::LocalFinal => vec![Self::LocalFastFinal, Self::LocalSlowFinal],
            Self::Final => vec![Self::LocalFinal],
        }
    }

    fn calculate_timing(
        &self,
        start_time: SimTime,
        deps: &[&[SimTime]],
        instance: &QuantumglowSimInstance,
        resources: &mut Resources,
        environment: &SimulationEnvironment,
    ) -> Vec<SimTime> {
        let variant = instance.params.variant;
        let vote_size = variant.vote_size();
        match self {
            Self::Block => disseminate_block(start_time, &instance.rotor, environment),
            Self::Commitment => match variant {
                Variant::Alpenglow => vec![start_time; environment.num_validators()],
                Variant::Quantumglow => commitment_arrivals(start_time, instance, environment),
            },
            Self::Ready => column_max(deps),
            Self::NotarVotesSent | Self::FinalVotesSent => {
                broadcast(deps[0], resources, environment, vote_size)
            }
            Self::LocalNotar => stake_threshold_arrivals(deps[0], environment, vote_size, 0.6),
            Self::LocalFastFinal => stake_threshold_arrivals(deps[0], environment, vote_size, 0.8),
            Self::ApprovalsSent => match variant {
                // NOTE: Alpenglow sends the cert instead, which `Notar` broadcasts.
                Variant::Alpenglow => deps[0].to_vec(),
                Variant::Quantumglow => {
                    broadcast(deps[0], resources, environment, QUANTUMGLOW_APPROVAL_SIZE)
                }
            },
            Self::Notar => match variant {
                Variant::Alpenglow => {
                    let sent = broadcast(deps[0], resources, environment, ALPENGLOW_CERT_SIZE);
                    let first = first_arrivals(&sent, environment, ALPENGLOW_CERT_SIZE);
                    column_min(&[deps[0], &first])
                }
                Variant::Quantumglow => {
                    let approvals = stake_threshold_arrivals(
                        deps[1],
                        environment,
                        QUANTUMGLOW_APPROVAL_SIZE,
                        0.2,
                    );
                    column_min(&[deps[0], &approvals])
                }
            },
            Self::ParentReady => match variant {
                // NOTE: Recomputes the Alpenglow cert's arrival without reserving the
                // network again; `Notar` already did.
                Variant::Alpenglow => {
                    let first = first_arrivals(deps[0], environment, ALPENGLOW_CERT_SIZE);
                    column_min(&[deps[0], &first])
                }
                Variant::Quantumglow => {
                    stake_threshold_arrivals(deps[1], environment, QUANTUMGLOW_APPROVAL_SIZE, 0.6)
                }
            },
            Self::LocalSlowFinal => stake_threshold_arrivals(deps[0], environment, vote_size, 0.6),
            Self::LocalFinal => column_min(deps),
            Self::Final => match variant {
                Variant::Alpenglow => {
                    let sent = broadcast(deps[0], resources, environment, ALPENGLOW_CERT_SIZE);
                    let first = first_arrivals(&sent, environment, ALPENGLOW_CERT_SIZE);
                    column_min(&[deps[0], &first])
                }
                Variant::Quantumglow => deps[0].to_vec(),
            },
        }
    }
}

/// Runs the Rotor simulation of the slot's block, and returns when each node holds it.
fn disseminate_block(
    start_time: SimTime,
    rotor: &RotorInstance,
    environment: &SimulationEnvironment,
) -> Vec<SimTime> {
    // NOTE: The engine needs a builder, as upstream's; the instance is sampled already,
    // so the samplers are never asked.
    let validators = environment.validators.clone();
    let builder = RotorInstanceBuilder::new(
        StakeWeightedSampler::new(validators.clone()).into_quorum_strategy(1),
        StakeWeightedSampler::new(validators).into_quorum_strategy(rotor.params.shreds),
        rotor.params,
    );
    let engine =
        SimulationEngine::<RotorLatencySimulation<_, _>>::new(builder, environment.clone());
    let mut timings = Timings::new(start_time);
    engine.run(rotor, &mut timings);
    timings
        .get(crate::rotor::LatencyEvent::Block)
        .expect("rotor block event should be recorded")
        .to_vec()
}

/// Returns when each node holds the leader's commitment from γ relay positions.
///
/// The leader sends one copy to each position's relay once it has sent its last shred, and
/// each relay forwards it to every node. A relay holds its own copy on arrival, and the
/// leader does not wait for its own commitment.
fn commitment_arrivals(
    start_time: SimTime,
    instance: &QuantumglowSimInstance,
    environment: &SimulationEnvironment,
) -> Vec<SimTime> {
    let rotor = &instance.rotor;
    let leader = rotor.leader;
    let block_bytes = rotor.params.slices * rotor.params.shreds * MAX_DATA_PER_SHRED;
    let sent = start_time + environment.transmission_delay(block_bytes, leader);
    let at_relay: Vec<SimTime> = instance
        .commitment_relays
        .iter()
        .enumerate()
        .map(|(position, relay)| {
            let tx =
                environment.transmission_delay((position + 1) * COMMITMENT_PACKET_SIZE, leader);
            sent + environment.propagation_delay(leader, *relay) + tx
        })
        .collect();
    let mut copies = vec![SimTime::NEVER; instance.commitment_relays.len()];
    (0..environment.num_validators())
        .map(|recipient| {
            let recipient = ValidatorIndex::new(recipient as u64);
            if recipient == leader {
                return sent;
            }
            for (copy, (relay, arrived)) in copies
                .iter_mut()
                .zip(instance.commitment_relays.iter().zip(&at_relay))
            {
                *copy = if *relay == recipient {
                    *arrived
                } else {
                    let tx = environment.transmission_delay(
                        (recipient.as_usize() + 1) * COMMITMENT_PACKET_SIZE,
                        *relay,
                    );
                    *arrived + environment.propagation_delay(*relay, recipient) + tx
                };
            }
            copies.sort_unstable();
            copies[rotor.params.data_shreds - 1]
        })
        .collect()
}

/// Returns when messages from `threshold` of stake have arrived at each node, given when
/// each node started sending its message to everyone.
///
/// Like `broadcast_stake_threshold`, without reserving the network a second time.
fn stake_threshold_arrivals(
    send_starts: &[SimTime],
    environment: &SimulationEnvironment,
    message_size: usize,
    threshold: f64,
) -> Vec<SimTime> {
    let needed = threshold * environment.total_stake.inner() as f64;
    (0..environment.num_validators())
        .map(|recipient| {
            let mut arrivals = arrival_times(send_starts, environment, message_size, recipient);
            arrivals.sort_unstable();
            let mut stake = 0.0;
            for (arrival, sender) in &arrivals {
                stake += environment.validators[sender.as_usize()].stake.inner() as f64;
                if stake >= needed {
                    return *arrival;
                }
            }
            SimTime::NEVER
        })
        .collect()
}

/// Returns when the first message arrives at each node, given when each node started sending.
fn first_arrivals(
    send_starts: &[SimTime],
    environment: &SimulationEnvironment,
    message_size: usize,
) -> Vec<SimTime> {
    (0..environment.num_validators())
        .map(|recipient| {
            arrival_times(send_starts, environment, message_size, recipient)
                .into_iter()
                .map(|(arrival, _)| arrival)
                .min()
                .unwrap_or(SimTime::NEVER)
        })
        .collect()
}

/// Returns when each sender's message arrives at `recipient`.
fn arrival_times(
    send_starts: &[SimTime],
    environment: &SimulationEnvironment,
    message_size: usize,
    recipient: usize,
) -> Vec<(SimTime, ValidatorIndex)> {
    let to = ValidatorIndex::new(recipient as u64);
    send_starts
        .iter()
        .enumerate()
        .map(|(sender, start)| {
            let sender = ValidatorIndex::new(sender as u64);
            let tx = environment.transmission_delay((recipient + 1) * message_size, sender);
            (
                *start + environment.propagation_delay(sender, to) + tx,
                sender,
            )
        })
        .collect()
}

/// Parameters of the simulation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct QuantumglowSimParams {
    rotor_params: RotorParams,
    variant: Variant,
}

impl QuantumglowSimParams {
    /// Creates parameters for one variant.
    pub(crate) const fn new(rotor_params: RotorParams, variant: Variant) -> Self {
        Self {
            rotor_params,
            variant,
        }
    }
}

/// Builder of simulation instances.
pub(crate) struct QuantumglowSimInstanceBuilder<L: SamplingStrategy, R: QuorumSamplingStrategy> {
    rotor_builder: RotorInstanceBuilder<L, R>,
    params: QuantumglowSimParams,
}

impl<L: SamplingStrategy, R: QuorumSamplingStrategy> QuantumglowSimInstanceBuilder<L, R> {
    /// Creates a builder from a builder of Rotor instances.
    pub(crate) const fn new(
        rotor_builder: RotorInstanceBuilder<L, R>,
        params: QuantumglowSimParams,
    ) -> Self {
        Self {
            rotor_builder,
            params,
        }
    }
}

impl<L: SamplingStrategy, R: QuorumSamplingStrategy> Builder
    for QuantumglowSimInstanceBuilder<L, R>
{
    type Params = QuantumglowSimParams;
    type Instance = QuantumglowSimInstance;

    fn build(&self, rng: &mut impl Rng) -> QuantumglowSimInstance {
        QuantumglowSimInstance {
            rotor: self.rotor_builder.build(rng),
            // NOTE: Sampled like a slice's relays (Definition 53).
            commitment_relays: self.rotor_builder.rotor_sampler.sample_quorum(rng),
            params: self.params.clone(),
        }
    }

    fn params(&self) -> &Self::Params {
        &self.params
    }
}

/// One sampled slot: the leader, the relays of each slice and of the commitment.
pub(crate) struct QuantumglowSimInstance {
    rotor: RotorInstance,
    commitment_relays: Vec<ValidatorIndex>,
    params: QuantumglowSimParams,
}

/// Events reported in the comparison summary, in protocol order.
const SUMMARY_EVENTS: [LatencyEvent; 7] = [
    LatencyEvent::Block,
    LatencyEvent::Commitment,
    LatencyEvent::Ready,
    LatencyEvent::Notar,
    LatencyEvent::ParentReady,
    LatencyEvent::LocalFinal,
    LatencyEvent::Final,
];

/// Stake percentiles reported in the comparison summary.
const SUMMARY_PERCENTILES: [u8; 3] = [50, 90, 99];

/// Runs both variants `iterations` times each on the same environment and samplers.
///
/// Writes each variant's percentiles to `{out_dir}/{prefix}-{variant}.csv`, and a summary
/// of selected events and percentiles, in milliseconds from the start of the slot, to
/// `{out_dir}/{prefix}-comparison.csv`, which it also logs.
///
/// # Errors
///
/// Returns an error if writing a file fails.
pub(crate) fn run_comparison<L, R>(
    environment: &SimulationEnvironment,
    rotor_builder: impl Fn() -> RotorInstanceBuilder<L, R>,
    iterations: u64,
    out_dir: &Path,
    prefix: &str,
) -> std::io::Result<()>
where
    L: SamplingStrategy + Send + Sync,
    R: QuorumSamplingStrategy + Send + Sync,
{
    std::fs::create_dir_all(out_dir)?;
    let mut summary = String::from("event,variant");
    for p in SUMMARY_PERCENTILES {
        summary.push_str(&format!(",p{p}_ms"));
    }
    summary.push('\n');
    let mut rows = Vec::new();
    for variant in [Variant::Alpenglow, Variant::Quantumglow] {
        let builder = rotor_builder();
        let params = QuantumglowSimParams::new(builder.params, variant);
        let engine_builder = QuantumglowSimInstanceBuilder::new(rotor_builder(), params.clone());
        let builder = QuantumglowSimInstanceBuilder::new(builder, params.clone());
        let engine = SimulationEngine::<QuantumglowLatencySimulation<L, R>>::new(
            builder,
            environment.clone(),
        );
        info!(
            "{prefix} latency sim, {} ({iterations} runs)",
            variant.name()
        );
        // NOTE: Slot `i` is sampled from seed `i` in both variants, so they are compared on
        // the same leaders and relays.
        (0..iterations).into_par_iter().for_each(|seed| {
            let instance = engine_builder.build(&mut StdRng::seed_from_u64(seed));
            engine.run(&instance, &mut Timings::default());
        });
        let stats = engine.into_stats();
        stats.write_to_csv(
            out_dir.join(format!("{prefix}-{}.csv", variant.name())),
            &params,
        )?;
        for event in SUMMARY_EVENTS {
            let event_stats = stats.get(&event).expect("summary events are tracked");
            let values: Vec<f64> = SUMMARY_PERCENTILES
                .iter()
                .map(|p| event_stats.get_avg_percentile_latency(*p))
                .collect();
            rows.push((event, variant, values));
        }
    }
    rows.sort_by_key(|(event, variant, _)| (*event, *variant));
    for (event, variant, values) in rows {
        let values: Vec<String> = values.iter().map(|v| format!("{v:.1}")).collect();
        let line = format!("{},{},{}", event.name(), variant.name(), values.join(","));
        info!("{line}");
        summary.push_str(&line);
        summary.push('\n');
    }
    std::fs::write(out_dir.join(format!("{prefix}-comparison.csv")), summary)
}

#[cfg(all(test, feature = "test-utils"))]
mod tests {
    use alpenglow::consensus::{Approval, ApprovalKind, ConsensusMessage, NotarVote, Vote};
    use alpenglow::disseminator::{
        BlockCommitment, DisseminatorMessage, DisseminatorPacket, HopPacket,
    };
    use alpenglow::test_utils::{random_block_id, test_ax_signer};
    use alpenglow::types::Slot;

    use super::*;

    #[test]
    fn message_sizes_match_serialized_messages() {
        let v = ValidatorIndex::new(3);
        let (slot, hash) = random_block_id(Slot::new(5));
        let signer = test_ax_signer(v.inner());

        let vote: ConsensusMessage = Vote::new_notar(slot, hash.clone(), &signer, v)
            .unwrap()
            .into();
        assert_eq!(
            wincode::serialize(&vote).unwrap().len(),
            QUANTUMGLOW_VOTE_SIZE
        );

        let approval: ConsensusMessage =
            Approval::new(slot, ApprovalKind::Notar(hash.clone()), &signer, v)
                .unwrap()
                .into();
        let approval_size = wincode::serialize(&approval).unwrap().len();
        assert_eq!(approval_size, QUANTUMGLOW_APPROVAL_SIZE);

        let signer = test_ax_signer(v.inner());
        let packet = DisseminatorPacket::Hop(HopPacket {
            sender: v,
            tag: [0; 32],
            message: DisseminatorMessage::Commitment(BlockCommitment {
                vote: NotarVote::new(slot, hash, &signer, v).unwrap(),
                position: 7,
            }),
        });
        assert_eq!(
            wincode::serialize(&packet).unwrap().len(),
            COMMITMENT_PACKET_SIZE
        );
    }
}
