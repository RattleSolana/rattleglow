// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Dissemination by direct sends from the leader to every validator.

use super::{BlockCommitment, Disseminator, DisseminatorMessage, HopAuth};
use crate::ValidatorInfo;
use crate::consensus::NotarVote;
use crate::crypto::relay::RelayKeys;
use crate::network::{DisseminatorNetwork, Network};
use crate::shredder::Shred;

/// A trivial implementation for a block disseminator.
/// The leader just sends each shred, and its block commitment, directly to every validator.
///
/// Packets from any validator with a valid tag are accepted, as there are no relays.
/// It is meant for tests and comparisons only.
pub struct TrivialDisseminator<N: Network> {
    validators: Vec<ValidatorInfo>,
    network: N,
    auth: HopAuth,
}

impl<N: Network> TrivialDisseminator<N> {
    /// Creates a disseminator that sends to the given validators over `network`,
    /// authenticating each packet with `relay_keys`.
    pub fn new(validators: Vec<ValidatorInfo>, network: N, relay_keys: RelayKeys) -> Self {
        Self {
            validators,
            network,
            auth: HopAuth::new(relay_keys),
        }
    }
}

impl<N> Disseminator for TrivialDisseminator<N>
where
    N: DisseminatorNetwork,
{
    async fn send(&self, shred: &Shred) -> std::io::Result<()> {
        // PERF: One clone, about 1.3 KB, per call; serializing and sending cost more.
        let msg = DisseminatorMessage::Shred(shred.clone());
        self.auth
            .send_to(&self.network, &msg, &self.validators)
            .await
    }

    async fn forward(&self, _shred: &Shred) -> std::io::Result<()> {
        // nothing to do
        Ok(())
    }

    async fn send_commitment(&self, vote: &NotarVote) -> std::io::Result<()> {
        let commitment = BlockCommitment {
            vote: vote.clone(),
            position: 0,
        };
        let msg = DisseminatorMessage::Commitment(commitment);
        self.auth
            .send_to(&self.network, &msg, &self.validators)
            .await
    }

    async fn forward_commitment(&self, _commitment: &BlockCommitment) -> std::io::Result<()> {
        // nothing to do
        Ok(())
    }

    fn commitment_positions(&self) -> usize {
        1
    }

    fn commitment_threshold(&self) -> usize {
        1
    }

    async fn receive(&self) -> std::io::Result<DisseminatorMessage> {
        let (_, msg) = self.auth.receive(&self.network).await?;
        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::Mutex;
    use tokio::task;

    use super::*;
    use crate::crypto::relay::RelayPublicKey;
    use crate::crypto::signature::SecretKey;
    use crate::disseminator::DisseminatorPacket;
    use crate::network::simulated::SimulatedNetworkCore;
    use crate::network::{SimulatedNetwork, UdpNetwork, dontcare_sockaddr, localhost_ip_sockaddr};
    use crate::shredder::{MAX_DATA_PER_SLICE, RegularShredder, Shredder, TOTAL_SHREDS};
    use crate::types::slice::create_slice_with_invalid_txs;
    use crate::{Stake, ValidatorIndex};

    fn create_disseminator_instances(
        count: u64,
        base_port: u16,
    ) -> (
        Vec<SecretKey>,
        Vec<TrivialDisseminator<UdpNetwork<DisseminatorPacket, DisseminatorPacket>>>,
    ) {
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

        let mut disseminators = Vec::new();
        let relay_keys = RelayKeys::local_cluster(&sks, &validators);
        for (i, keys) in (0..count).zip(relay_keys) {
            let network = UdpNetwork::new(base_port + i as u16);
            disseminators.push(TrivialDisseminator::new(validators.clone(), network, keys));
        }
        (sks, disseminators)
    }

    #[tokio::test]
    async fn dissemination() {
        let (_, mut disseminators) = create_disseminator_instances(20, 5000);
        let slice = create_slice_with_invalid_txs(MAX_DATA_PER_SLICE);
        let shreds = RegularShredder::default().shred(&slice).unwrap();

        let shreds_received = Arc::new(Mutex::new(0_usize));
        let mut tasks = Vec::new();

        // forward & receive shreds on "non-leader" disseminator instance
        for _ in 0..disseminators.len() - 1 {
            let sr = shreds_received.clone();
            let diss_non_leader = disseminators.pop().unwrap();
            tasks.push(task::spawn(async move {
                loop {
                    match diss_non_leader.receive().await {
                        Ok(DisseminatorMessage::Shred(shred)) => {
                            diss_non_leader.forward(&shred).await.unwrap();
                            *sr.lock().await += 1;
                        }
                        _ => continue,
                    }
                }
            }));
        }

        tokio::time::sleep(Duration::from_millis(10)).await;
        for shred in shreds {
            disseminators[0].send(shred.as_shred()).await.unwrap();
        }

        // forward shreds on the "leader" disseminator instance
        assert_eq!(disseminators.len(), 1);
        let rotor_leader = disseminators.pop().unwrap();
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

        // poll until all shreds arrive rather than relying on a fixed sleep,
        // which is racy under CI load; the counter is monotonic so it can't
        // overshoot the expected total
        let expected = 19 * TOTAL_SHREDS;
        let received = tokio::time::timeout(Duration::from_secs(10), async {
            while *shreds_received.lock().await < expected {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(received.is_ok(), "not all shreds arrived within timeout");

        // non-leaders should have received all shreds via Rotor
        assert_eq!(*shreds_received.lock().await, expected);
        rotor_task_leader.abort();
        for task in tasks {
            task.abort();
        }
    }

    #[tokio::test]
    async fn keys_are_agreed_over_a_lossy_network() {
        // no keys are shared at the start, and a third of all packets are lost
        let count = 4;
        let core = Arc::new(SimulatedNetworkCore::default().with_packet_loss(0.3));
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
                disseminator_address: localhost_ip_sockaddr(i as u16),
                repair_requester_address: dontcare_sockaddr(),
                repair_responder_address: dontcare_sockaddr(),
            })
            .collect();
        let mut disseminators: Vec<TrivialDisseminator<SimulatedNetwork<_, _>>> = Vec::new();
        for (i, sk) in sks.iter().enumerate() {
            let v = ValidatorIndex::new(i as u64);
            let network = core.join_unlimited(v).await;
            let keys = RelayKeys::new(v, sk, &validators);
            disseminators.push(TrivialDisseminator::new(validators.clone(), network, keys));
        }
        let disseminators: Vec<_> = disseminators.into_iter().map(Arc::new).collect();

        // every node takes in packets, the last one only after a while
        let received: Vec<_> = (0..count).map(|_| Arc::new(Mutex::new(false))).collect();
        let mut tasks = Vec::new();
        for (i, disseminator) in disseminators.iter().enumerate() {
            let (disseminator, received) = (disseminator.clone(), received[i].clone());
            tasks.push(task::spawn(async move {
                if i == 3 {
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                }
                loop {
                    if let Ok(DisseminatorMessage::Shred(_)) = disseminator.receive().await {
                        *received.lock().await = true;
                    }
                }
            }));
        }

        // the leader keeps sending a shred until everyone took one in
        let slice = create_slice_with_invalid_txs(MAX_DATA_PER_SLICE);
        let shreds = RegularShredder::default().shred(&slice).unwrap();
        let all_received = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                disseminators[0].send(shreds[0].as_shred()).await.unwrap();
                let mut all = true;
                for received in &received[1..] {
                    all &= *received.lock().await;
                }
                if all {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        for task in tasks {
            task.abort();
        }
        assert!(
            all_received.is_ok(),
            "not every node agreed on a key with the leader"
        );
    }
}
