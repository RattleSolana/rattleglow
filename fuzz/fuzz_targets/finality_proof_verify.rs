// Copyright (c) Rattleglow contributors
// SPDX-License-Identifier: Apache-2.0

#![no_main]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, LazyLock};

use alpenglow::consensus::{EpochInfo, FinalityProof, ValidatorEpochInfo};
use alpenglow::crypto::ax::{AxClusterTag, AxSigner};
use alpenglow::crypto::relay::RelayPublicKey;
use alpenglow::crypto::signature::SecretKey;
use alpenglow::{Stake, ValidatorIndex, ValidatorInfo};
use libfuzzer_sys::fuzz_target;

/// A small epoch with Ax keys for a few slots, built once and quickly.
static EPOCH: LazyLock<ValidatorEpochInfo> = LazyLock::new(|| {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let validators = (0..4)
        .map(|id| ValidatorInfo {
            id: ValidatorIndex::new(id),
            stake: Stake::new(1),
            pubkey: SecretKey::new(&mut rand::rng()).to_pk(),
            relay_key: RelayPublicKey::of(&SecretKey::new(&mut rand::rng())),
            all2all_address: address,
            disseminator_address: address,
            repair_requester_address: address,
            repair_responder_address: address,
        })
        .collect();
    let cluster = AxClusterTag::new(&[7; 32]);
    let signers: Vec<_> = (0..4)
        .map(|id| AxSigner::new([id as u8; 32], cluster, ValidatorIndex::new(id)))
        .collect();
    let epoch = EpochInfo::new(validators).with_generated_ax_keys(&signers, 16);
    ValidatorEpochInfo::new(ValidatorIndex::new(0), Arc::new(epoch))
});

// Third parties check finality proofs from untrusted nodes.
// Verifying an arbitrary proof must never panic, and must reject it,
// as no one but the epoch's validators can sign for the epoch.
fuzz_target!(|data: &[u8]| {
    let Ok(proof) = wincode::deserialize::<FinalityProof>(data) else {
        return;
    };
    let roots = EPOCH.ax_keys().expect("the epoch has Ax keys").roots();
    let result = proof.verify(EPOCH.epoch_info(), roots);
    assert!(result.is_err(), "accepted a forged finality proof");
});
