// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Benchmarks of Rotor and Turbine dissemination.

#![expect(
    clippy::arithmetic_side_effects,
    reason = "benchmarks compute sizes from their own constants"
)]
#![expect(clippy::unwrap_used, reason = "benchmarks panic on setup failure")]

use std::sync::Arc;

use alpenglow::consensus::{EpochInfo, ValidatorEpochInfo};
use alpenglow::crypto::relay::{RelayKeys, RelayPublicKey};
use alpenglow::crypto::signature::SecretKey;
use alpenglow::disseminator::Turbine;
use alpenglow::network::UdpNetwork;
use alpenglow::shredder::{MAX_DATA_PER_SLICE, RegularShredder, Shredder};
use alpenglow::types::Stake;
use alpenglow::types::slice::create_slice_with_invalid_txs;
use alpenglow::{ValidatorIndex, ValidatorInfo};
use divan::counter::ItemsCount;

fn main() {
    // run registered benchmarks.
    // TODO: enable once divan supports tokio
    // divan::main();
}

#[divan::bench]
fn turbine_tree(bencher: divan::Bencher) {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    bencher
        .counter(ItemsCount::new(1_usize))
        .with_inputs(|| {
            let net1 = UdpNetwork::new_with_any_port();
            let net2 = UdpNetwork::new_with_any_port();
            let mut rng = rand::rng();
            let addr = alpenglow::network::dontcare_sockaddr();
            let sks: Vec<_> = (0..2).map(|_| SecretKey::new(&mut rng)).collect();
            let validators: Vec<_> = (0..2)
                .map(|i| ValidatorInfo {
                    id: ValidatorIndex::new(i),
                    stake: Stake::new(1),
                    pubkey: sks[i as usize].to_pk(),
                    relay_key: RelayPublicKey::of(&sks[i as usize]),
                    all2all_address: addr,
                    disseminator_address: addr,
                    repair_requester_address: addr,
                    repair_responder_address: addr,
                })
                .collect();
            let (v0, v1) = (ValidatorIndex::new(0), ValidatorIndex::new(1));
            let [keys0, keys1]: [RelayKeys; 2] = RelayKeys::local_cluster(&sks, &validators)
                .try_into()
                .unwrap();
            let epoch_info = Arc::new(EpochInfo::new(validators));
            let turbine1 = Turbine::new(
                net1,
                Arc::new(ValidatorEpochInfo::new(v0, epoch_info.clone())),
                keys0,
            );
            let turbine2 = Turbine::new(
                net2,
                Arc::new(ValidatorEpochInfo::new(v1, epoch_info)),
                keys1,
            );

            let slice = create_slice_with_invalid_txs(MAX_DATA_PER_SLICE);
            let shreds = RegularShredder::default().shred(&slice).unwrap();
            let shred = shreds[shreds.len() - 1].clone();

            (shred, turbine1, turbine2)
        })
        .bench_values(|(shred, turbine1, _turbine2)| {
            runtime
                .block_on(turbine1.send_shred_to_root(shred.as_shred()))
                .unwrap()
        });
}
