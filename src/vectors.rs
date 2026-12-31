// Copyright (c) Rattleglow contributors
// SPDX-License-Identifier: Apache-2.0

//! Conformance test vectors.
//!
//! [`generate`] computes, from fixed seeds, what another implementation of Quantumglow has
//! to reproduce byte for byte to interoperate with this one: WOTS-TS one-time signatures,
//! Ax keys and signatures, the wire encoding of votes and approvals, and relay handshakes
//! and tags. The test checks them against `vectors/quantumglow-v1.json`; run
//! `just vectors` to write that file again after an intended change. `vectors/README.md`
//! describes the format.

use std::net::{Ipv4Addr, SocketAddr};

use serde_json::{Value, json};

use crate::consensus::{Approval, ApprovalKind, ConsensusMessage, Vote};
use crate::crypto::ax::{AxClusterTag, AxMessage, AxSigner};
use crate::crypto::merkle::BlockHash;
use crate::crypto::relay::{RelayKeys, RelayPublicKey};
use crate::crypto::signature::SecretKey;
use crate::crypto::{Hash, wots};
use crate::{Slot, Stake, ValidatorIndex, ValidatorInfo};

/// Path of the vectors, from the crate root.
const PATH: &str = "vectors/quantumglow-v1.json";

fn hex(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// Returns 32 bytes counting up from `first`.
fn bytes32(first: u8) -> [u8; 32] {
    std::array::from_fn(|i| first.wrapping_add(i as u8))
}

fn block_hash(first: u8) -> BlockHash {
    Hash::from_bytes_for_test(bytes32(first)).into()
}

fn wots_vectors() -> Value {
    let cases: [(u8, u8, u8); 3] = [(0x00, 0x40, 0x80), (0x10, 0x50, 0x90), (0xa0, 0x00, 0xff)];
    let cases: Vec<_> = cases
        .into_iter()
        .map(|(seed, key, message)| {
            let seed_bytes = bytes32(seed);
            let key_id = wots::KeyId(std::array::from_fn(|i| key.wrapping_add(i as u8)));
            let message = bytes32(message);
            let seed = wots::Seed(seed_bytes);
            let public_key = wots::public_key(&seed, key_id);
            let signature = wots::sign(&seed, key_id, &message);
            assert!(wots::verify(&public_key, key_id, &message, &signature));
            let preimage = wots::preimage(&seed, key_id);
            json!({
                "seed": hex(seed_bytes),
                "key_id": hex(key_id.0),
                "message": hex(message),
                "public_key": hex(public_key),
                "signature": hex(crate::serialize(&signature)),
                "preimage": hex(preimage),
                "commitment": hex(wots::commitment(key_id, &preimage)),
            })
        })
        .collect();
    Value::Array(cases)
}

fn ax_vectors() -> Value {
    let seed = bytes32(0x30);
    let cluster_id = bytes32(0x60);
    let cluster = AxClusterTag::new(&cluster_id);
    let validator = ValidatorIndex::new(3);
    let signer = AxSigner::new(seed, cluster, validator);
    let root = signer.epoch_public_keys(Slot::new(0), 8).root();
    let hash = bytes32(0x70);
    let messages = [
        (1, AxMessage::NotarVote(hash)),
        (2, AxMessage::NotarFallbackVote(hash)),
        (2, AxMessage::NotarApproval(hash)),
        (3, AxMessage::NotarFallbackApproval(hash)),
        (4, AxMessage::SkipVote),
        (4, AxMessage::SkipFallbackVote),
        (5, AxMessage::SkipApproval),
        (6, AxMessage::FinalVote),
        (6, AxMessage::FinalApproval),
    ];
    let signatures: Vec<_> = messages
        .into_iter()
        .map(|(slot, message)| {
            let name = format!("{message:?}");
            let name = name.split('(').next().unwrap_or_default().to_owned();
            let signature = signer
                .sign(Slot::new(slot), message)
                .expect("each message uses a fresh one-time key");
            json!({
                "slot": slot,
                "message": name,
                "signature": hex(crate::serialize(&signature)),
            })
        })
        .collect();
    json!({
        "seed": hex(seed),
        "cluster_id": hex(cluster_id),
        "validator": validator.inner(),
        "epoch_first_slot": 0,
        "epoch_slots": 8,
        "epoch_root": hex(root.as_ref()),
        "hash_signed": hex(hash),
        "signatures": signatures,
    })
}

fn message_vectors() -> Value {
    let signer = AxSigner::new(
        bytes32(0x31),
        AxClusterTag::new(&bytes32(0x61)),
        ValidatorIndex::new(1),
    );
    let v = ValidatorIndex::new(1);
    let hash = block_hash(0x71);
    let messages: Vec<(&str, ConsensusMessage)> = vec![
        (
            "notar_vote",
            Vote::new_notar(Slot::new(9), hash.clone(), &signer, v)
                .unwrap()
                .into(),
        ),
        (
            "notar_fallback_vote",
            Vote::new_notar_fallback(Slot::new(10), hash.clone(), &signer, v)
                .unwrap()
                .into(),
        ),
        (
            "skip_vote",
            Vote::new_skip(Slot::new(11), &signer, v).unwrap().into(),
        ),
        (
            "skip_fallback_vote",
            Vote::new_skip_fallback(Slot::new(11), &signer, v)
                .unwrap()
                .into(),
        ),
        (
            "final_vote",
            Vote::new_final(Slot::new(12), &signer, v).unwrap().into(),
        ),
        (
            "notar_approval",
            Approval::new(Slot::new(13), ApprovalKind::Notar(hash), &signer, v)
                .unwrap()
                .into(),
        ),
        (
            "skip_approval",
            Approval::new(Slot::new(14), ApprovalKind::Skip, &signer, v)
                .unwrap()
                .into(),
        ),
    ];
    let messages: Vec<_> = messages
        .into_iter()
        .map(|(name, msg)| json!({"name": name, "encoding": hex(crate::serialize(&msg))}))
        .collect();
    json!({
        "seed": hex(bytes32(0x31)),
        "cluster_id": hex(bytes32(0x61)),
        "validator": 1,
        "block_hash": hex(bytes32(0x71)),
        "messages": messages,
    })
}

fn relay_vectors() -> Value {
    let seeds = [bytes32(0x01), bytes32(0x41)];
    let sks = seeds.map(SecretKey::from_seed_for_test);
    let infos: Vec<_> = sks
        .iter()
        .enumerate()
        .map(|(i, sk)| {
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 9000 + i as u16));
            ValidatorInfo {
                id: ValidatorIndex::new(i as u64),
                stake: Stake::new(1),
                pubkey: sk.to_pk(),
                relay_key: RelayPublicKey::of(sk),
                all2all_address: addr,
                disseminator_address: addr,
                repair_requester_address: addr,
                repair_responder_address: addr,
            }
        })
        .collect();
    let a = RelayKeys::new(ValidatorIndex::new(0), &sks[0], &infos);
    let first = a.handshake(ValidatorIndex::new(1)).expect("valid keys");
    let keys = RelayKeys::local_cluster(&sks, &infos);
    let message = b"quantumglow test vector";
    let tag = keys[0]
        .tag_to(ValidatorIndex::new(1), message)
        .expect("keys agreed");
    json!({
        "identity_seeds": [hex(seeds[0]), hex(seeds[1])],
        "relay_public_keys": [
            hex(infos[0].relay_key.as_bytes()),
            hex(infos[1].relay_key.as_bytes()),
        ],
        "first_handshake_0_to_1": hex(crate::serialize(&first)),
        "message": hex(message),
        "tag_0_to_1": hex(tag),
    })
}

/// Computes all vectors.
fn generate() -> Value {
    json!({
        "version": 1,
        "wots": wots_vectors(),
        "ax": ax_vectors(),
        "messages": message_vectors(),
        "relay": relay_vectors(),
    })
}

#[test]
fn vectors_match() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(PATH);
    let generated = generate();
    if std::env::var_os("UPDATE_VECTORS").is_some() {
        let text = serde_json::to_string_pretty(&generated).unwrap() + "\n";
        std::fs::write(&path, text).unwrap();
        return;
    }
    let committed: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap())
        .expect("the vectors file is JSON");
    assert!(
        committed == generated,
        "the vectors in {PATH} changed; if that is intended, run `just vectors`"
    );
}
